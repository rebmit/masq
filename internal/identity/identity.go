// Package identity implements the hybrid RFC 10073 composite identity
// (ML-DSA-87/65 + ECDSA P-384 or RSA-4096-PSS) and TLS 1.3 channel binding
// used to authenticate MASQUE peers without reusing composite component keys.
//
// In accordance with RFC 10073 §9.3, the traditional component of a composite
// key is never reused as a standalone TLS key:
//
//   - Server TLS 1.3 certificates use a fresh ephemeral ECDSA P-384 key with
//     no identifying subject or custom extensions.
//   - Client TLS 1.3 certificates use a fresh ephemeral ECDSA P-384 key whose
//     SPKI is endorsed by the node's long-term composite key inside a custom
//     X.509 extension (encrypted in TLS 1.3), allowing the server to reject
//     unauthenticated clients during the mTLS handshake before HTTP/3.
//   - Inside the authenticated TLS 1.3 channel, both peers sign a transcript
//     binding their role, node name, and the RFC 5705 TLS exporter with their
//     full long-term composite key, exchanged in the masq-identity HTTP header.
package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	// Header carries a peer's composite signature over the connection
	// transcript: "<base64url(nodeName)>.<endpointID>.<base64url(signature)>".
	Header = "masq-identity"

	// ExporterLabel is the RFC 5705 TLS exporter label used for channel binding.
	ExporterLabel = "EXPORTER-masq-identity"

	// ExporterLength is the byte length of the derived channel binding.
	ExporterLength = 32

	// RoleClient is the transcript role signed by the dialing peer.
	RoleClient = "client"
	// RoleServer is the transcript role signed by the accepting peer.
	RoleServer = "server"

	// bindingContext is the RFC 10073 application context string for HTTP/3
	// transcript signatures.
	bindingContext = "masq v1 identity"

	// clientCertContext is the RFC 10073 application context string for
	// endorsing an ephemeral mTLS client certificate.
	clientCertContext = "masq v1 tls client cert"

	maxNodeNameLen = 255
	maxHeaderLen   = 16384
)

// oidClientEndorsement is the X.509 extension OID carrying a client's
// composite endorsement of its ephemeral mTLS public key.
var oidClientEndorsement = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 61697, 1, 1}

type clientEndorsement struct {
	NodeName  string `asn1:"utf8"`
	Signature []byte
}

// Key holds a node's long-term RFC 10073 composite key pair.
type Key struct {
	Private *CompositePrivateKey
	Public  *CompositePublicKey
}

// Load reads an RFC 10073 PKCS#8 PEM composite private key from path.
// For regular files, it rejects keys readable by group or others.
func Load(path string) (*Key, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("identity: stat private key: %w", err)
	}
	if info.Mode().IsRegular() && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("identity: private key %q has insecure permissions %04o (must not be group/world accessible)", path, info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("identity: read private key: %w", err)
	}
	return ParsePrivateKeyPEM(data)
}

// ParsePrivateKeyPEM parses an RFC 10073 PKCS#8 PEM composite private key.
func ParsePrivateKeyPEM(data []byte) (*Key, error) {
	private, err := ParseCompositePrivateKeyPEM(data)
	if err != nil {
		return nil, err
	}
	return &Key{
		Private: private,
		Public:  private.Public(),
	}, nil
}

// GenerateKeyPEM generates a new default composite ML-DSA-87 + ECDSA P-384
// private key encoded as PKCS#8 PEM.
func GenerateKeyPEM() ([]byte, error) {
	return GenerateKeyPEMWithAlg(AlgMLDSA87ECDSAP384)
}

// GenerateKeyPEMWithAlg generates a new RFC 10073 composite private key for
// algID encoded as PKCS#8 PEM.
func GenerateKeyPEMWithAlg(algID string) ([]byte, error) {
	private, _, err := GenerateCompositeKeyWithAlg(algID)
	if err != nil {
		return nil, err
	}
	return private.MarshalPKCS8PEM()
}

// ParsePublicKeyPEM parses an RFC 10073 SPKI PEM composite public key.
func ParsePublicKeyPEM(data []byte) (*CompositePublicKey, error) {
	return ParseCompositePublicKeyPEM(data)
}

// EncodePublicKeyPEM encodes a composite public key as RFC 10073 SPKI PEM.
func EncodePublicKeyPEM(public *CompositePublicKey) ([]byte, error) {
	return public.MarshalPKIXPEM()
}

// NewServerCertificate generates a self-signed TLS 1.3 server certificate
// backed by a fresh ephemeral ECDSA P-384 key (independent of the long-term
// composite key, with an empty subject and no custom extensions).
func NewServerCertificate() (tls.Certificate, error) {
	tlsKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("identity: generate ephemeral server TLS key: %w", err)
	}
	return buildEphemeralCert(tlsKey, x509.ExtKeyUsageServerAuth, nil)
}

// NewClientCertificate generates a self-signed TLS 1.3 client certificate
// backed by a fresh ephemeral ECDSA P-384 key and embeds a composite signature
// from k endorsing that ephemeral key for nodeName.
func (k *Key) NewClientCertificate(nodeName string) (tls.Certificate, error) {
	if err := ValidateNodeName(nodeName); err != nil {
		return tls.Certificate{}, err
	}
	tlsKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("identity: generate ephemeral client TLS key: %w", err)
	}
	spkiDER, err := x509.MarshalPKIXPublicKey(&tlsKey.PublicKey)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("identity: marshal ephemeral client SPKI: %w", err)
	}
	sig, err := k.Private.Sign(clientCertTranscript(nodeName, spkiDER), []byte(clientCertContext))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("identity: sign client certificate endorsement: %w", err)
	}
	extVal, err := asn1.Marshal(clientEndorsement{
		NodeName:  nodeName,
		Signature: sig,
	})
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("identity: marshal client endorsement extension: %w", err)
	}
	ext := []pkix.Extension{{
		Id:    oidClientEndorsement,
		Value: extVal,
	}}
	return buildEphemeralCert(tlsKey, x509.ExtKeyUsageClientAuth, ext)
}

func buildEphemeralCert(tlsKey *ecdsa.PrivateKey, eku x509.ExtKeyUsage, extraExt []pkix.Extension) (tls.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("identity: generate serial number: %w", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serial,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		SignatureAlgorithm:    x509.ECDSAWithSHA384,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{eku},
		BasicConstraintsValid: true,
		ExtraExtensions:       extraExt,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &tlsKey.PublicKey, tlsKey)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("identity: create certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("identity: parse certificate: %w", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  tlsKey,
		Leaf:        leaf,
	}, nil
}

func clientCertTranscript(nodeName string, spkiDER []byte) []byte {
	h := sha256.Sum256(spkiDER)
	msg := make([]byte, 0, len(nodeName)+1+len(h))
	msg = append(msg, nodeName...)
	msg = append(msg, 0)
	msg = append(msg, h[:]...)
	return msg
}

// VerifyClientCertificate verifies a peer's ephemeral mTLS client certificate:
// it checks the self-signature, extracts the composite endorsement extension,
// looks up the peer's long-term composite public key via lookup, and verifies
// the composite signature over the certificate's SPKI.
func VerifyClientCertificate(cert *x509.Certificate, lookup func(nodeName string) (*CompositePublicKey, bool)) (string, error) {
	now := time.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return "", errors.New("identity: client certificate is not valid at current time")
	}
	pubEC, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || pubEC.Curve != elliptic.P384() {
		return "", errors.New("identity: client certificate must use ECDSA P-384")
	}
	if cert.SignatureAlgorithm != x509.ECDSAWithSHA384 {
		return "", fmt.Errorf("identity: client certificate uses signature algorithm %s, want ECDSA-SHA384", cert.SignatureAlgorithm)
	}
	if cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return "", errors.New("identity: client certificate missing DigitalSignature key usage")
	}
	hasClientAuth := false
	for _, eku := range cert.ExtKeyUsage {
		if eku == x509.ExtKeyUsageClientAuth {
			hasClientAuth = true
			break
		}
	}
	if !hasClientAuth {
		return "", errors.New("identity: client certificate missing ClientAuth extended key usage")
	}
	if err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
		return "", fmt.Errorf("identity: invalid client certificate self-signature: %w", err)
	}

	var extVal []byte
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(oidClientEndorsement) {
			if extVal != nil {
				return "", errors.New("identity: duplicate client endorsement extension")
			}
			extVal = ext.Value
		}
	}
	if extVal == nil {
		return "", errors.New("identity: client certificate missing composite endorsement")
	}

	var endorsement clientEndorsement
	rest, err := asn1.Unmarshal(extVal, &endorsement)
	if err != nil {
		return "", fmt.Errorf("identity: parse client endorsement: %w", err)
	}
	if len(rest) != 0 {
		return "", errors.New("identity: trailing data in client endorsement")
	}
	if err := ValidateNodeName(endorsement.NodeName); err != nil {
		return "", err
	}
	pub, ok := lookup(endorsement.NodeName)
	if !ok || pub == nil {
		return "", fmt.Errorf("identity: unknown peer %q", endorsement.NodeName)
	}
	if err := pub.Verify(clientCertTranscript(endorsement.NodeName, cert.RawSubjectPublicKeyInfo), endorsement.Signature, []byte(clientCertContext)); err != nil {
		return "", fmt.Errorf("identity: invalid client certificate endorsement for %q: %w", endorsement.NodeName, err)
	}
	return endorsement.NodeName, nil
}

// Exporter derives the per-connection TLS channel binding.
func Exporter(state tls.ConnectionState) ([]byte, error) {
	binding, err := state.ExportKeyingMaterial(ExporterLabel, nil, ExporterLength)
	if err != nil {
		return nil, fmt.Errorf("identity: export keying material: %w", err)
	}
	return binding, nil
}

// Transcript constructs the signed connection transcript:
// role || 0x00 || nodeName || 0x00 || uint16_be(endpointID) || 0x00 || exporter.
func Transcript(role, nodeName string, endpointID uint16, exporter []byte) []byte {
	msg := make([]byte, 0, len(role)+1+len(nodeName)+1+2+1+len(exporter))
	msg = append(msg, role...)
	msg = append(msg, 0)
	msg = append(msg, nodeName...)
	msg = append(msg, 0)
	msg = append(msg, byte(endpointID>>8), byte(endpointID))
	msg = append(msg, 0)
	msg = append(msg, exporter...)
	return msg
}

// SignTranscript signs the per-connection transcript with the composite key.
func (k *Key) SignTranscript(role, nodeName string, endpointID uint16, exporter []byte) ([]byte, error) {
	if len(exporter) == 0 {
		return nil, errors.New("identity: empty exporter")
	}
	return k.Private.Sign(Transcript(role, nodeName, endpointID, exporter), []byte(bindingContext))
}

// VerifyTranscript verifies a peer's composite signature over the connection
// transcript.
func (k *CompositePublicKey) VerifyTranscript(role, nodeName string, endpointID uint16, exporter, signature []byte) error {
	if len(exporter) == 0 {
		return errors.New("identity: empty exporter")
	}
	return k.Verify(Transcript(role, nodeName, endpointID, exporter), signature, []byte(bindingContext))
}

// ValidateNodeName checks that a node name is non-empty, bounded in length,
// and contains no ASCII control characters.
func ValidateNodeName(name string) error {
	if strings.TrimSpace(name) == "" {
		return errors.New("identity: empty node name")
	}
	if len(name) > maxNodeNameLen {
		return fmt.Errorf("identity: node name exceeds %d bytes", maxNodeNameLen)
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("identity: invalid control character %q in node name", r)
		}
	}
	return nil
}

// EncodeHeader formats a masq-identity header value.
func EncodeHeader(nodeName string, endpointID uint16, signature []byte) string {
	return base64.RawURLEncoding.EncodeToString([]byte(nodeName)) + "." +
		strconv.FormatUint(uint64(endpointID), 10) + "." +
		base64.RawURLEncoding.EncodeToString(signature)
}

// DecodeHeader parses a masq-identity header value.
func DecodeHeader(value string) (nodeName string, endpointID uint16, signature []byte, err error) {
	if len(value) > maxHeaderLen {
		return "", 0, nil, errors.New("identity: identity header too large")
	}
	namePart, rest, ok := strings.Cut(value, ".")
	if !ok || namePart == "" || rest == "" {
		return "", 0, nil, errors.New("identity: malformed identity header")
	}
	epPart, sigPart, ok := strings.Cut(rest, ".")
	if !ok || epPart == "" || sigPart == "" {
		return "", 0, nil, errors.New("identity: malformed identity header")
	}
	rawName, err := base64.RawURLEncoding.DecodeString(namePart)
	if err != nil {
		return "", 0, nil, fmt.Errorf("identity: decode node name: %w", err)
	}
	epVal, err := strconv.ParseUint(epPart, 10, 16)
	if err != nil {
		return "", 0, nil, fmt.Errorf("identity: decode endpoint id: %w", err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigPart)
	if err != nil {
		return "", 0, nil, fmt.Errorf("identity: decode signature: %w", err)
	}
	name := string(rawName)
	if err := ValidateNodeName(name); err != nil {
		return "", 0, nil, err
	}
	return name, uint16(epVal), sig, nil
}
