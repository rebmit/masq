package identity

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"

	"filippo.io/mldsa"
)

// RFC 10073 composite ML-DSA signature schemes.
//
// Wire formats (RFC 10073, Section 4):
//
//	ECDSA P-384:
//	  public key:  ML-DSA public key || uncompressed X9.62 P-384 point
//	  private key: 32-byte ML-DSA seed || SEC1 ECPrivateKey (no publicKey field)
//	  signature:   ML-DSA signature || ASN.1 DER Ecdsa-Sig-Value
//
//	RSA-4096 PSS:
//	  public key:  ML-DSA public key || DER PKCS#1 RSAPublicKey
//	  private key: 32-byte ML-DSA seed || DER PKCS#1 RSAPrivateKey (version 0, 2 primes)
//	  signature:   ML-DSA signature || raw 512-byte RSASSA-PSS signature (SHA-384, saltLen=48)
//
// All three are carried raw inside SPKI / PKCS#8 / BIT STRING with the
// composite algorithm OID and absent parameters.

type traditionalKind int

const (
	tradECDSAP384 traditionalKind = iota
	tradRSA4096PSS
)

type compositeAlg struct {
	id          string
	name        string
	oid         asn1.ObjectIdentifier
	label       string
	params      mldsa.Parameters
	trad        traditionalKind
	mldsaPKSize int
	mldsaSigLen int
}

const (
	// AlgMLDSA87ECDSAP384 is the CLI/API identifier for ML-DSA-87 + ECDSA P-384.
	AlgMLDSA87ECDSAP384 = "mldsa87+ecdsa384"
	// AlgMLDSA65ECDSAP384 is the CLI/API identifier for ML-DSA-65 + ECDSA P-384.
	AlgMLDSA65ECDSAP384 = "mldsa65+ecdsa384"
	// AlgMLDSA87RSA4096PSS is the CLI/API identifier for ML-DSA-87 + RSA-4096-PSS.
	AlgMLDSA87RSA4096PSS = "mldsa87+rsa4096"
	// AlgMLDSA65RSA4096PSS is the CLI/API identifier for ML-DSA-65 + RSA-4096-PSS.
	AlgMLDSA65RSA4096PSS = "mldsa65+rsa4096"
)

var (
	// id-MLDSA65-RSA4096-PSS-SHA512 (OID 1.3.6.1.5.5.7.6.43).
	algMLDSA65RSA4096PSS = &compositeAlg{
		id:          AlgMLDSA65RSA4096PSS,
		name:        "ML-DSA-65 + RSA-4096-PSS",
		oid:         asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 43},
		label:       "COMPSIG-MLDSA65-RSA4096-PSS-SHA512",
		params:      mldsa.MLDSA65(),
		trad:        tradRSA4096PSS,
		mldsaPKSize: 1952,
		mldsaSigLen: 3309,
	}
	// id-MLDSA65-ECDSA-P384-SHA512 (OID 1.3.6.1.5.5.7.6.46).
	algMLDSA65P384 = &compositeAlg{
		id:          AlgMLDSA65ECDSAP384,
		name:        "ML-DSA-65 + ECDSA P-384",
		oid:         asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 46},
		label:       "COMPSIG-MLDSA65-ECDSA-P384-SHA512",
		params:      mldsa.MLDSA65(),
		trad:        tradECDSAP384,
		mldsaPKSize: 1952,
		mldsaSigLen: 3309,
	}
	// id-MLDSA87-ECDSA-P384-SHA512 (OID 1.3.6.1.5.5.7.6.49).
	algMLDSA87P384 = &compositeAlg{
		id:          AlgMLDSA87ECDSAP384,
		name:        "ML-DSA-87 + ECDSA P-384",
		oid:         asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 49},
		label:       "COMPSIG-MLDSA87-ECDSA-P384-SHA512",
		params:      mldsa.MLDSA87(),
		trad:        tradECDSAP384,
		mldsaPKSize: 2592,
		mldsaSigLen: 4627,
	}
	// id-MLDSA87-RSA4096-PSS-SHA512 (OID 1.3.6.1.5.5.7.6.53).
	algMLDSA87RSA4096PSS = &compositeAlg{
		id:          AlgMLDSA87RSA4096PSS,
		name:        "ML-DSA-87 + RSA-4096-PSS",
		oid:         asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 53},
		label:       "COMPSIG-MLDSA87-RSA4096-PSS-SHA512",
		params:      mldsa.MLDSA87(),
		trad:        tradRSA4096PSS,
		mldsaPKSize: 2592,
		mldsaSigLen: 4627,
	}

	supportedAlgs = []*compositeAlg{
		algMLDSA87P384,
		algMLDSA65P384,
		algMLDSA87RSA4096PSS,
		algMLDSA65RSA4096PSS,
	}

	curveOIDP384    = asn1.ObjectIdentifier{1, 3, 132, 0, 34}
	compositePrefix = []byte("CompositeAlgorithmSignatures2025")

	// RFC 10073 Table 3: 4096-bit RSA-PSS uses SHA-384, MGF1(SHA-384), saltLength=48.
	rsaPSSOpts = &rsa.PSSOptions{
		SaltLength: rsa.PSSSaltLengthEqualsHash,
		Hash:       crypto.SHA384,
	}
)

const (
	mldsaSeedLen        = 32
	p384ScalarLen       = 48
	p384UncompressedLen = 1 + 2*p384ScalarLen
	rsa4096Bits         = 4096
	rsa4096SigLen       = rsa4096Bits / 8
)

func algFromOID(oid asn1.ObjectIdentifier) (*compositeAlg, error) {
	for _, alg := range supportedAlgs {
		if oid.Equal(alg.oid) {
			return alg, nil
		}
	}
	return nil, fmt.Errorf("identity: unsupported composite algorithm OID %s", oid)
}

func algFromID(id string) (*compositeAlg, error) {
	for _, alg := range supportedAlgs {
		if alg.id == id {
			return alg, nil
		}
	}
	return nil, fmt.Errorf("identity: unsupported composite algorithm %q", id)
}

// CompositePublicKey is an RFC 10073 composite ML-DSA + traditional public key.
// Exactly one of ECDSA or RSA is non-nil depending on the composite algorithm.
type CompositePublicKey struct {
	alg   *compositeAlg
	MLDSA *mldsa.PublicKey
	ECDSA *ecdsa.PublicKey
	RSA   *rsa.PublicKey
}

// Algorithm returns the human-readable composite algorithm name.
func (k *CompositePublicKey) Algorithm() string {
	if k == nil || k.alg == nil {
		return ""
	}
	return k.alg.name
}

// TraditionalPublicKey returns the underlying ECDSA or RSA public key.
func (k *CompositePublicKey) TraditionalPublicKey() crypto.PublicKey {
	if k == nil || k.alg == nil {
		return nil
	}
	switch k.alg.trad {
	case tradECDSAP384:
		return k.ECDSA
	case tradRSA4096PSS:
		return k.RSA
	default:
		return nil
	}
}

// Equal reports whether k and other represent the same composite public key.
func (k *CompositePublicKey) Equal(other *CompositePublicKey) bool {
	if k == nil || other == nil {
		return k == other
	}
	if k.alg == nil || k.alg != other.alg || k.MLDSA == nil || other.MLDSA == nil || !k.MLDSA.Equal(other.MLDSA) {
		return false
	}
	switch k.alg.trad {
	case tradECDSAP384:
		return k.ECDSA != nil && k.ECDSA.Equal(other.ECDSA)
	case tradRSA4096PSS:
		return k.RSA != nil && k.RSA.Equal(other.RSA)
	default:
		return false
	}
}

// MarshalSPKIDER encodes the public key as a DER SubjectPublicKeyInfo.
func (k *CompositePublicKey) MarshalSPKIDER() ([]byte, error) {
	if k == nil || k.alg == nil || k.MLDSA == nil {
		return nil, errors.New("identity: nil composite public key")
	}
	var tradBytes []byte
	var err error
	switch k.alg.trad {
	case tradECDSAP384:
		tradBytes, err = marshalP384PublicKey(k.ECDSA)
		if err != nil {
			return nil, err
		}
	case tradRSA4096PSS:
		if err := validateRSA4096PublicKey(k.RSA); err != nil {
			return nil, err
		}
		tradBytes = x509.MarshalPKCS1PublicKey(k.RSA)
	default:
		return nil, errors.New("identity: unsupported traditional key type")
	}

	raw := make([]byte, 0, k.alg.mldsaPKSize+len(tradBytes))
	raw = append(raw, k.MLDSA.Bytes()...)
	raw = append(raw, tradBytes...)

	spki := subjectPublicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: k.alg.oid},
		PublicKey: asn1.BitString{Bytes: raw, BitLength: 8 * len(raw)},
	}
	der, err := asn1.Marshal(spki)
	if err != nil {
		return nil, fmt.Errorf("identity: marshal SubjectPublicKeyInfo: %w", err)
	}
	return der, nil
}

// MarshalPKIXPEM encodes the public key as an RFC 10073 SPKI PEM block.
func (k *CompositePublicKey) MarshalPKIXPEM() ([]byte, error) {
	der, err := k.MarshalSPKIDER()
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// Verify checks an RFC 10073 composite signature over message with application
// context ctx.
func (k *CompositePublicKey) Verify(message, signature, ctx []byte) error {
	if k == nil || k.alg == nil {
		return errors.New("identity: nil composite public key")
	}
	return k.alg.verify(k, message, signature, ctx)
}

// CompositePrivateKey is an RFC 10073 composite ML-DSA + traditional private key.
// Exactly one of ECDSA or RSA is non-nil depending on the composite algorithm.
type CompositePrivateKey struct {
	alg   *compositeAlg
	seed  []byte
	MLDSA *mldsa.PrivateKey
	ECDSA *ecdsa.PrivateKey
	RSA   *rsa.PrivateKey
}

// GenerateCompositeKey generates a fresh ML-DSA-87 + ECDSA P-384 key pair.
func GenerateCompositeKey() (*CompositePrivateKey, *CompositePublicKey, error) {
	return GenerateCompositeKeyWithAlg(AlgMLDSA87ECDSAP384)
}

// GenerateCompositeKeyWithAlg generates a fresh RFC 10073 composite key pair
// for algID (e.g. AlgMLDSA87ECDSAP384, AlgMLDSA87RSA4096PSS).
func GenerateCompositeKeyWithAlg(algID string) (*CompositePrivateKey, *CompositePublicKey, error) {
	alg, err := algFromID(algID)
	if err != nil {
		return nil, nil, err
	}
	seed := make([]byte, mldsaSeedLen)
	if _, err := rand.Read(seed); err != nil {
		return nil, nil, fmt.Errorf("identity: generate ML-DSA seed: %w", err)
	}
	switch alg.trad {
	case tradECDSAP384:
		ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return nil, nil, fmt.Errorf("identity: generate ECDSA P-384 key: %w", err)
		}
		return newCompositeKey(alg, seed, ecKey, nil)
	case tradRSA4096PSS:
		rsaKey, err := rsa.GenerateKey(rand.Reader, rsa4096Bits)
		if err != nil {
			return nil, nil, fmt.Errorf("identity: generate RSA-4096 key: %w", err)
		}
		return newCompositeKey(alg, seed, nil, rsaKey)
	default:
		return nil, nil, fmt.Errorf("identity: unsupported algorithm %q", algID)
	}
}

func newCompositeKey(alg *compositeAlg, seed []byte, ecKey *ecdsa.PrivateKey, rsaKey *rsa.PrivateKey) (*CompositePrivateKey, *CompositePublicKey, error) {
	if len(seed) != mldsaSeedLen {
		return nil, nil, fmt.Errorf("identity: ML-DSA seed must be %d bytes, got %d", mldsaSeedLen, len(seed))
	}
	mldsaKey, err := mldsa.NewPrivateKey(alg.params, seed)
	if err != nil {
		return nil, nil, fmt.Errorf("identity: derive ML-DSA key: %w", err)
	}
	priv := &CompositePrivateKey{
		alg:   alg,
		seed:  append([]byte(nil), seed...),
		MLDSA: mldsaKey,
		ECDSA: ecKey,
		RSA:   rsaKey,
	}
	return priv, priv.Public(), nil
}

// Public returns the corresponding composite public key.
func (k *CompositePrivateKey) Public() *CompositePublicKey {
	if k == nil || k.alg == nil || k.MLDSA == nil {
		return nil
	}
	pub := &CompositePublicKey{
		alg:   k.alg,
		MLDSA: k.MLDSA.PublicKey(),
	}
	switch k.alg.trad {
	case tradECDSAP384:
		if k.ECDSA == nil {
			return nil
		}
		pub.ECDSA = &k.ECDSA.PublicKey
	case tradRSA4096PSS:
		if k.RSA == nil {
			return nil
		}
		pub.RSA = &k.RSA.PublicKey
	}
	return pub
}

// TraditionalSigner returns the underlying ECDSA or RSA crypto.Signer used for
// the TLS 1.3 handshake certificate.
func (k *CompositePrivateKey) TraditionalSigner() crypto.Signer {
	if k == nil || k.alg == nil {
		return nil
	}
	switch k.alg.trad {
	case tradECDSAP384:
		return k.ECDSA
	case tradRSA4096PSS:
		return k.RSA
	default:
		return nil
	}
}

// Algorithm returns the human-readable composite algorithm name.
func (k *CompositePrivateKey) Algorithm() string {
	if k == nil || k.alg == nil {
		return ""
	}
	return k.alg.name
}

// DeriveStatelessResetKey derives a deterministic 32-byte key for RFC 9000
// QUIC Stateless Reset from the persistent private key material. Using a
// stable key across restarts allows peers to detect an abruptly restarted
// passive node in milliseconds instead of waiting for MaxIdleTimeout.
func (k *CompositePrivateKey) DeriveStatelessResetKey() [32]byte {
	var out [32]byte
	if k == nil || k.alg == nil {
		return out
	}
	h := sha256.New()
	h.Write([]byte("masq v1 quic stateless reset\x00"))
	h.Write(k.seed)
	switch k.alg.trad {
	case tradECDSAP384:
		if k.ECDSA != nil && k.ECDSA.D != nil {
			h.Write(padBytes(k.ECDSA.D.Bytes(), p384ScalarLen))
		}
	case tradRSA4096PSS:
		if k.RSA != nil {
			h.Write(x509.MarshalPKCS1PrivateKey(k.RSA))
		}
	}
	copy(out[:], h.Sum(nil))
	return out
}

// Sign computes an RFC 10073 composite signature over message with application
// context ctx.
func (k *CompositePrivateKey) Sign(message, ctx []byte) ([]byte, error) {
	if k == nil || k.alg == nil || k.MLDSA == nil {
		return nil, errors.New("identity: nil composite private key")
	}
	return k.alg.sign(k, message, ctx)
}

// MarshalPKCS8PEM encodes the private key as an RFC 10073 PKCS#8 PEM block.
func (k *CompositePrivateKey) MarshalPKCS8PEM() ([]byte, error) {
	if k == nil || k.alg == nil {
		return nil, errors.New("identity: nil composite private key")
	}
	var tradDER []byte
	var err error
	switch k.alg.trad {
	case tradECDSAP384:
		if k.ECDSA == nil || k.ECDSA.D == nil {
			return nil, errors.New("identity: nil ECDSA private key")
		}
		tradDER, err = asn1.Marshal(sec1ECPrivateKey{
			Version:       1,
			PrivateKey:    padBytes(k.ECDSA.D.Bytes(), p384ScalarLen),
			NamedCurveOID: curveOIDP384,
		})
		if err != nil {
			return nil, fmt.Errorf("identity: marshal SEC1 ECPrivateKey: %w", err)
		}
	case tradRSA4096PSS:
		if k.RSA == nil || k.RSA.N == nil || k.RSA.N.BitLen() != rsa4096Bits {
			return nil, errors.New("identity: invalid RSA-4096 private key")
		}
		tradDER = x509.MarshalPKCS1PrivateKey(k.RSA)
	default:
		return nil, errors.New("identity: unsupported traditional key type")
	}

	raw := make([]byte, 0, len(k.seed)+len(tradDER))
	raw = append(raw, k.seed...)
	raw = append(raw, tradDER...)

	der, err := asn1.Marshal(pkcs8PrivateKeyInfo{
		Version:    0,
		Algorithm:  pkix.AlgorithmIdentifier{Algorithm: k.alg.oid},
		PrivateKey: raw,
	})
	if err != nil {
		return nil, fmt.Errorf("identity: marshal PKCS#8: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// messageRepresentative computes M' = Prefix || Label || len(ctx) || ctx || SHA-512(message).
func (a *compositeAlg) messageRepresentative(message, ctx []byte) ([]byte, error) {
	if len(ctx) > 255 {
		return nil, fmt.Errorf("identity: context string too long (%d bytes)", len(ctx))
	}
	digest := sha512.Sum512(message)
	m := make([]byte, 0, len(compositePrefix)+len(a.label)+1+len(ctx)+len(digest))
	m = append(m, compositePrefix...)
	m = append(m, a.label...)
	m = append(m, byte(len(ctx)))
	m = append(m, ctx...)
	m = append(m, digest[:]...)
	return m, nil
}

func (a *compositeAlg) sign(sk *CompositePrivateKey, message, ctx []byte) ([]byte, error) {
	m, err := a.messageRepresentative(message, ctx)
	if err != nil {
		return nil, err
	}
	mldsaSig, err := sk.MLDSA.Sign(rand.Reader, m, &mldsa.Options{Context: a.label})
	if err != nil {
		return nil, fmt.Errorf("identity: ML-DSA sign: %w", err)
	}
	if len(mldsaSig) != a.mldsaSigLen {
		return nil, fmt.Errorf("identity: unexpected ML-DSA signature length %d", len(mldsaSig))
	}

	h := sha512.Sum384(m)
	var tradSig []byte
	switch a.trad {
	case tradECDSAP384:
		tradSig, err = ecdsa.SignASN1(rand.Reader, sk.ECDSA, h[:])
		if err != nil {
			return nil, fmt.Errorf("identity: ECDSA sign: %w", err)
		}
	case tradRSA4096PSS:
		tradSig, err = rsa.SignPSS(rand.Reader, sk.RSA, crypto.SHA384, h[:], rsaPSSOpts)
		if err != nil {
			return nil, fmt.Errorf("identity: RSA-PSS sign: %w", err)
		}
		if len(tradSig) != rsa4096SigLen {
			return nil, fmt.Errorf("identity: unexpected RSA-4096 signature length %d", len(tradSig))
		}
	default:
		return nil, errors.New("identity: unsupported traditional algorithm")
	}

	sig := make([]byte, 0, len(mldsaSig)+len(tradSig))
	sig = append(sig, mldsaSig...)
	sig = append(sig, tradSig...)
	return sig, nil
}

func (a *compositeAlg) verify(pk *CompositePublicKey, message, signature, ctx []byte) error {
	if pk.alg != a {
		return errors.New("identity: composite public key algorithm mismatch")
	}
	if len(signature) <= a.mldsaSigLen {
		return errors.New("identity: composite signature too short")
	}
	m, err := a.messageRepresentative(message, ctx)
	if err != nil {
		return err
	}
	mldsaSig := signature[:a.mldsaSigLen]
	tradSig := signature[a.mldsaSigLen:]
	if err := mldsa.Verify(pk.MLDSA, m, mldsaSig, &mldsa.Options{Context: a.label}); err != nil {
		return fmt.Errorf("identity: invalid ML-DSA signature: %w", err)
	}

	h := sha512.Sum384(m)
	switch a.trad {
	case tradECDSAP384:
		if !ecdsa.VerifyASN1(pk.ECDSA, h[:], tradSig) {
			return errors.New("identity: invalid ECDSA signature")
		}
	case tradRSA4096PSS:
		if len(tradSig) != rsa4096SigLen {
			return fmt.Errorf("identity: invalid RSA-4096 signature length %d", len(tradSig))
		}
		if err := rsa.VerifyPSS(pk.RSA, crypto.SHA384, h[:], tradSig, rsaPSSOpts); err != nil {
			return fmt.Errorf("identity: invalid RSA-PSS signature: %w", err)
		}
	default:
		return errors.New("identity: unsupported traditional algorithm")
	}
	return nil
}

type pkcs8PrivateKeyInfo struct {
	Version    int
	Algorithm  pkix.AlgorithmIdentifier
	PrivateKey []byte
}

type sec1ECPrivateKey struct {
	Version       int
	PrivateKey    []byte
	NamedCurveOID asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
	PublicKey     asn1.BitString        `asn1:"optional,explicit,tag:1"`
}

type subjectPublicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// ParseCompositePrivateKeyPEM parses an RFC 10073 PKCS#8 PEM private key.
func ParseCompositePrivateKeyPEM(data []byte) (*CompositePrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("identity: no PEM block found")
	}
	if block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("identity: unexpected PEM block type %q, want PRIVATE KEY", block.Type)
	}
	return parseCompositePrivateKeyDER(block.Bytes)
}

func parseCompositePrivateKeyDER(der []byte) (*CompositePrivateKey, error) {
	var info pkcs8PrivateKeyInfo
	rest, err := asn1.Unmarshal(der, &info)
	if err != nil {
		return nil, fmt.Errorf("identity: parse PKCS#8: %w", err)
	}
	if len(rest) != 0 {
		return nil, errors.New("identity: trailing data after PKCS#8 structure")
	}
	if info.Version != 0 {
		return nil, fmt.Errorf("identity: unsupported PKCS#8 version %d", info.Version)
	}
	if len(info.Algorithm.Parameters.FullBytes) != 0 {
		return nil, errors.New("identity: composite algorithm parameters must be absent")
	}
	alg, err := algFromOID(info.Algorithm.Algorithm)
	if err != nil {
		return nil, err
	}
	if len(info.PrivateKey) < mldsaSeedLen {
		return nil, errors.New("identity: composite private key too short")
	}
	seed := info.PrivateKey[:mldsaSeedLen]
	tradDER := info.PrivateKey[mldsaSeedLen:]

	switch alg.trad {
	case tradECDSAP384:
		var ec sec1ECPrivateKey
		rest, err = asn1.Unmarshal(tradDER, &ec)
		if err != nil {
			return nil, fmt.Errorf("identity: parse SEC1 ECPrivateKey: %w", err)
		}
		if len(rest) != 0 {
			return nil, errors.New("identity: trailing data after SEC1 ECPrivateKey")
		}
		if ec.Version != 1 {
			return nil, fmt.Errorf("identity: unsupported ECPrivateKey version %d", ec.Version)
		}
		if len(ec.NamedCurveOID) != 0 && !ec.NamedCurveOID.Equal(curveOIDP384) {
			return nil, fmt.Errorf("identity: unexpected EC curve OID %s", ec.NamedCurveOID)
		}
		ecKey, err := parseP384PrivateScalar(ec.PrivateKey)
		if err != nil {
			return nil, err
		}
		priv, _, err := newCompositeKey(alg, seed, ecKey, nil)
		return priv, err

	case tradRSA4096PSS:
		rsaKey, err := x509.ParsePKCS1PrivateKey(tradDER)
		if err != nil {
			return nil, fmt.Errorf("identity: parse PKCS#1 RSAPrivateKey: %w", err)
		}
		if len(rsaKey.Primes) != 2 {
			return nil, errors.New("identity: multi-prime RSA keys are not allowed by RFC 10073")
		}
		if err := validateRSA4096PublicKey(&rsaKey.PublicKey); err != nil {
			return nil, err
		}
		if err := rsaKey.Validate(); err != nil {
			return nil, fmt.Errorf("identity: invalid RSA private key: %w", err)
		}
		priv, _, err := newCompositeKey(alg, seed, nil, rsaKey)
		return priv, err

	default:
		return nil, errors.New("identity: unsupported traditional key type")
	}
}

// ParseCompositePublicKeyPEM parses an RFC 10073 SPKI PEM public key.
func ParseCompositePublicKeyPEM(data []byte) (*CompositePublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("identity: no PEM block found")
	}
	if block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("identity: unexpected PEM block type %q, want PUBLIC KEY", block.Type)
	}
	return parseCompositePublicKeyDER(block.Bytes)
}

func parseCompositePublicKeyDER(der []byte) (*CompositePublicKey, error) {
	var spki subjectPublicKeyInfo
	rest, err := asn1.Unmarshal(der, &spki)
	if err != nil {
		return nil, fmt.Errorf("identity: parse SubjectPublicKeyInfo: %w", err)
	}
	if len(rest) != 0 {
		return nil, errors.New("identity: trailing data after SubjectPublicKeyInfo")
	}
	if len(spki.Algorithm.Parameters.FullBytes) != 0 {
		return nil, errors.New("identity: composite algorithm parameters must be absent")
	}
	alg, err := algFromOID(spki.Algorithm.Algorithm)
	if err != nil {
		return nil, err
	}
	raw := spki.PublicKey.RightAlign()
	if spki.PublicKey.BitLength != len(raw)*8 || len(raw) <= alg.mldsaPKSize {
		return nil, fmt.Errorf("identity: invalid composite public key length (%d bits)", spki.PublicKey.BitLength)
	}
	mldsaPub, err := mldsa.NewPublicKey(alg.params, raw[:alg.mldsaPKSize])
	if err != nil {
		return nil, fmt.Errorf("identity: parse ML-DSA public key: %w", err)
	}
	tradRaw := raw[alg.mldsaPKSize:]

	switch alg.trad {
	case tradECDSAP384:
		if len(tradRaw) != p384UncompressedLen {
			return nil, fmt.Errorf("identity: invalid ECDSA P-384 public key length %d, want %d", len(tradRaw), p384UncompressedLen)
		}
		ecdsaPub, err := parseP384PublicKey(tradRaw)
		if err != nil {
			return nil, err
		}
		return &CompositePublicKey{alg: alg, MLDSA: mldsaPub, ECDSA: ecdsaPub}, nil

	case tradRSA4096PSS:
		rsaPub, err := x509.ParsePKCS1PublicKey(tradRaw)
		if err != nil {
			return nil, fmt.Errorf("identity: parse PKCS#1 RSAPublicKey: %w", err)
		}
		if err := validateRSA4096PublicKey(rsaPub); err != nil {
			return nil, err
		}
		return &CompositePublicKey{alg: alg, MLDSA: mldsaPub, RSA: rsaPub}, nil

	default:
		return nil, errors.New("identity: unsupported traditional key type")
	}
}

func validateRSA4096PublicKey(pub *rsa.PublicKey) error {
	if pub == nil || pub.N == nil {
		return errors.New("identity: nil RSA public key")
	}
	if pub.N.BitLen() != rsa4096Bits {
		return fmt.Errorf("identity: RSA key size is %d bits, want %d", pub.N.BitLen(), rsa4096Bits)
	}
	if pub.E < 3 || pub.E%2 == 0 {
		return fmt.Errorf("identity: invalid RSA public exponent %d", pub.E)
	}
	return nil
}

func parseP384PrivateScalar(raw []byte) (*ecdsa.PrivateKey, error) {
	d := new(big.Int).SetBytes(raw)
	if d.Sign() <= 0 || d.Cmp(elliptic.P384().Params().N) >= 0 {
		return nil, errors.New("identity: invalid ECDSA P-384 private scalar")
	}
	ecdhKey, err := ecdh.P384().NewPrivateKey(padBytes(d.Bytes(), p384ScalarLen))
	if err != nil {
		return nil, fmt.Errorf("identity: invalid ECDSA P-384 private key: %w", err)
	}
	pub, err := parseP384PublicKey(ecdhKey.PublicKey().Bytes())
	if err != nil {
		return nil, err
	}
	return &ecdsa.PrivateKey{D: d, PublicKey: *pub}, nil
}

func parseP384PublicKey(uncompressed []byte) (*ecdsa.PublicKey, error) {
	ecdhPub, err := ecdh.P384().NewPublicKey(uncompressed)
	if err != nil {
		return nil, fmt.Errorf("identity: invalid ECDSA P-384 public key point: %w", err)
	}
	b := ecdhPub.Bytes()
	if len(b) != p384UncompressedLen || b[0] != 0x04 {
		return nil, errors.New("identity: unexpected P-384 point encoding")
	}
	return &ecdsa.PublicKey{
		Curve: elliptic.P384(),
		X:     new(big.Int).SetBytes(b[1 : 1+p384ScalarLen]),
		Y:     new(big.Int).SetBytes(b[1+p384ScalarLen:]),
	}, nil
}

func marshalP384PublicKey(pub *ecdsa.PublicKey) ([]byte, error) {
	if pub == nil || pub.Curve != elliptic.P384() {
		return nil, errors.New("identity: public key is not ECDSA P-384")
	}
	ecdhPub, err := pub.ECDH()
	if err != nil {
		return nil, fmt.Errorf("identity: encode ECDSA P-384 public key: %w", err)
	}
	b := ecdhPub.Bytes()
	if len(b) != p384UncompressedLen {
		return nil, fmt.Errorf("identity: unexpected ECDSA P-384 point length %d", len(b))
	}
	return b, nil
}

func padBytes(b []byte, size int) []byte {
	if len(b) >= size {
		return b
	}
	out := make([]byte, size)
	copy(out[size-len(b):], b)
	return out
}
