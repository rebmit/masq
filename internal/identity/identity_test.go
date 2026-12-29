package identity

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func newTestKey(t *testing.T) *Key {
	t.Helper()
	data, err := GenerateKeyPEM()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	path := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	key, err := Load(path)
	if err != nil {
		t.Fatalf("load key: %v", err)
	}
	return key
}

func TestLoadUsesMLDSA87AndP384AndRejectsInsecurePerms(t *testing.T) {
	key := newTestKey(t)
	if got := key.Public.Algorithm(); got != "ML-DSA-87 + ECDSA P-384" {
		t.Errorf("composite algorithm = %s", got)
	}

	// Ensure Load rejects group/world-readable private keys.
	data, err := GenerateKeyPEM()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	badPath := filepath.Join(t.TempDir(), "insecure.pem")
	if err := os.WriteFile(badPath, data, 0o644); err != nil {
		t.Fatalf("write key: %v", err)
	}
	if _, err := Load(badPath); err == nil {
		t.Fatal("Load accepted a 0644 private key")
	}
}

func TestEphemeralCertificatesNoKeyReuse(t *testing.T) {
	key := newTestKey(t)
	other := newTestKey(t)

	srvCert, err := NewServerCertificate()
	if err != nil {
		t.Fatalf("NewServerCertificate: %v", err)
	}
	if srvCert.Leaf.Subject.CommonName != "" {
		t.Errorf("server cert should have empty CN, got %q", srvCert.Leaf.Subject.CommonName)
	}
	if len(srvCert.Leaf.Extensions) > 0 {
		for _, ext := range srvCert.Leaf.Extensions {
			if ext.Id.Equal(oidClientEndorsement) {
				t.Fatal("server cert must not carry client endorsement extension")
			}
		}
	}

	cliCert, err := key.NewClientCertificate("node-a")
	if err != nil {
		t.Fatalf("NewClientCertificate: %v", err)
	}
	// Verify the ephemeral TLS key is completely distinct from the composite P-384 component.
	if ephemPub, ok := cliCert.Leaf.PublicKey.(*ecdsa.PublicKey); ok && ephemPub.Equal(key.Public.ECDSA) {
		t.Fatal("client TLS cert reused long-term composite ECDSA key")
	}

	lookup := func(name string) (*CompositePublicKey, bool) {
		if name == "node-a" {
			return key.Public, true
		}
		return nil, false
	}
	gotName, err := VerifyClientCertificate(cliCert.Leaf, lookup)
	if err != nil {
		t.Fatalf("VerifyClientCertificate: %v", err)
	}
	if gotName != "node-a" {
		t.Fatalf("got peer %q, want node-a", gotName)
	}

	// Server cert (no endorsement extension) must be rejected as a client cert.
	if _, err := VerifyClientCertificate(srvCert.Leaf, lookup); err == nil {
		t.Fatal("accepted unendorsed cert as client cert")
	}
	// Client cert endorsed by an unknown key must be rejected.
	otherCert, err := other.NewClientCertificate("node-a")
	if err != nil {
		t.Fatalf("other NewClientCertificate: %v", err)
	}
	if _, err := VerifyClientCertificate(otherCert.Leaf, lookup); err == nil {
		t.Fatal("accepted client cert endorsed by wrong key")
	}
}

func TestPrivateAndPublicKeyPEMRoundTrip(t *testing.T) {
	key := newTestKey(t)

	privPEM, err := key.Private.MarshalPKCS8PEM()
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	if block, _ := pem.Decode(privPEM); block == nil || block.Type != "PRIVATE KEY" {
		t.Fatalf("unexpected private PEM block: %+v", block)
	}
	reloaded, err := ParsePrivateKeyPEM(privPEM)
	if err != nil {
		t.Fatalf("parse private key: %v", err)
	}
	if !reloaded.Public.Equal(key.Public) {
		t.Fatal("reloaded public key does not match")
	}

	pubPEM, err := EncodePublicKeyPEM(key.Public)
	if err != nil {
		t.Fatalf("encode public key: %v", err)
	}
	if block, _ := pem.Decode(pubPEM); block == nil || block.Type != "PUBLIC KEY" {
		t.Fatalf("unexpected public PEM block: %+v", block)
	}
	decoded, err := ParsePublicKeyPEM(pubPEM)
	if err != nil {
		t.Fatalf("parse public key: %v", err)
	}
	if !decoded.Equal(key.Public) {
		t.Fatal("decoded public key does not match")
	}
}

// TestMLDSA65P384TestVector verifies byte-level RFC 10073 SPKI derivation
// against the id-MLDSA65-ECDSA-P384-SHA512 test vector.
func TestMLDSA65P384TestVector(t *testing.T) {
	const privateKey = `-----BEGIN PRIVATE KEY-----
MHECAQAwCgYIKwYBBQUHBi4EYBgc2VRq4ArYzXexbTc6MZs11RHB5IvTUnJu30rC
aJKgMD4CAQEEMB4IoETfLrIIo2cGUavV6NMLuWnmrmIH5E0yhpjxX6KJs+BSQacJ
pOaEVRwfHsq7R6AHBgUrgQQAIg==
-----END PRIVATE KEY-----
`
	key, err := ParsePrivateKeyPEM([]byte(privateKey))
	if err != nil {
		t.Fatalf("parse ML-DSA-65 + P-384 test key: %v", err)
	}
	der, err := key.Public.MarshalSPKIDER()
	if err != nil {
		t.Fatalf("marshal SPKI: %v", err)
	}
	const want = "0b77f4d31bdf017e8c4be3b2fe4731b980d1c23d0019ffdb5e10337aff8575dc"
	if got := sha256Hex(der); got != want {
		t.Fatalf("SPKI digest = %s, want %s", got, want)
	}
	sig, err := key.SignTranscript(RoleClient, "node-a", 0, []byte("exporter"))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := key.Public.VerifyTranscript(RoleClient, "node-a", 0, []byte("exporter"), sig); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

func TestTranscriptWireFormat(t *testing.T) {
	got := Transcript(RoleClient, "node-a", 0x0102, []byte{0xde, 0xad, 0xbe, 0xef})
	want := []byte("client\x00node-a\x00\x01\x02\x00\xde\xad\xbe\xef")
	if !bytes.Equal(got, want) {
		t.Fatalf("Transcript = %x, want %x", got, want)
	}
}

func TestTranscriptSignatureAndTampering(t *testing.T) {
	key := newTestKey(t)
	other := newTestKey(t)
	exporter := []byte("0123456789abcdef0123456789abcdef")

	sig, err := key.SignTranscript(RoleClient, "node-a", 1, exporter)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := key.Public.VerifyTranscript(RoleClient, "node-a", 1, exporter, sig); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if err := key.Public.VerifyTranscript(RoleServer, "node-a", 1, exporter, sig); err == nil {
		t.Error("accepted signature with wrong role")
	}
	if err := key.Public.VerifyTranscript(RoleClient, "node-b", 1, exporter, sig); err == nil {
		t.Error("accepted signature with wrong node name")
	}
	if err := key.Public.VerifyTranscript(RoleClient, "node-a", 2, exporter, sig); err == nil {
		t.Error("accepted signature with wrong endpoint id")
	}
	if err := key.Public.VerifyTranscript(RoleClient, "node-a", 1, []byte("different"), sig); err == nil {
		t.Error("accepted signature with wrong exporter")
	}
	if err := other.Public.VerifyTranscript(RoleClient, "node-a", 1, exporter, sig); err == nil {
		t.Error("accepted signature with wrong public key")
	}

	tamperedMLDSA := append([]byte(nil), sig...)
	tamperedMLDSA[0] ^= 0xff
	if err := key.Public.VerifyTranscript(RoleClient, "node-a", 1, exporter, tamperedMLDSA); err == nil {
		t.Error("accepted signature with tampered ML-DSA component")
	}

	tamperedECDSA := append([]byte(nil), sig...)
	tamperedECDSA[len(tamperedECDSA)-1] ^= 0xff
	if err := key.Public.VerifyTranscript(RoleClient, "node-a", 1, exporter, tamperedECDSA); err == nil {
		t.Error("accepted signature with tampered ECDSA component")
	}
}

func TestHeaderRoundTrip(t *testing.T) {
	key := newTestKey(t)
	sig, err := key.SignTranscript(RoleClient, "node-a", 7, []byte("exporter"))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	value := EncodeHeader("node-a", 7, sig)
	name, epID, decoded, err := DecodeHeader(value)
	if err != nil {
		t.Fatalf("decode header: %v", err)
	}
	if name != "node-a" || epID != 7 {
		t.Errorf("got (%q, %d), want (node-a, 7)", name, epID)
	}
	if string(decoded) != string(sig) {
		t.Error("signature mismatch")
	}
	for _, bad := range []string{"", "nodot", ".", "a.b", "a.0.", "a.notnum.YWJj", "a.70000.YWJj", "!!!.0.!!!", "Cg.0.YWJj", strings.Repeat("A", maxHeaderLen+1)} {
		if _, _, _, err := DecodeHeader(bad); err == nil {
			t.Errorf("DecodeHeader(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestParsePrivateKeyRejectsGarbage(t *testing.T) {
	if _, err := ParsePrivateKeyPEM([]byte("not a pem")); err == nil {
		t.Fatal("expected an error for invalid PEM")
	}
	block := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("garbage")})
	if _, err := ParsePrivateKeyPEM(block); err == nil {
		t.Fatal("expected an error for invalid DER")
	}
}

func TestTLSHandshakeWithEndorsement(t *testing.T) {
	server := newTestKey(t)
	client := newTestKey(t)

	srvCert, err := NewServerCertificate()
	if err != nil {
		t.Fatalf("NewServerCertificate: %v", err)
	}
	cliCert, err := client.NewClientCertificate("client")
	if err != nil {
		t.Fatalf("NewClientCertificate: %v", err)
	}

	serverRaw, clientRaw := net.Pipe()
	t.Cleanup(func() {
		serverRaw.Close()
		clientRaw.Close()
	})

	serverConf := &tls.Config{
		Certificates:           []tls.Certificate{srvCert},
		ClientAuth:             tls.RequireAnyClientCert,
		MinVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
	}
	clientConf := &tls.Config{
		Certificates:           []tls.Certificate{cliCert},
		InsecureSkipVerify:     true, //nolint:gosec
		MinVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
	}

	type serverResult struct {
		state tls.ConnectionState
		err   error
	}
	serverDone := make(chan serverResult, 1)
	go func() {
		conn := tls.Server(serverRaw, serverConf)
		err := conn.Handshake()
		serverDone <- serverResult{state: conn.ConnectionState(), err: err}
	}()

	clientConn := tls.Client(clientRaw, clientConf)
	if err := clientConn.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	srvRes := <-serverDone
	if srvRes.err != nil {
		t.Fatalf("server handshake: %v", srvRes.err)
	}

	gotPeer, err := VerifyClientCertificate(srvRes.state.PeerCertificates[0], func(name string) (*CompositePublicKey, bool) {
		if name == "client" {
			return client.Public, true
		}
		return nil, false
	})
	if err != nil || gotPeer != "client" {
		t.Fatalf("VerifyClientCertificate: peer=%q err=%v", gotPeer, err)
	}

	clientExp, err := Exporter(clientConn.ConnectionState())
	if err != nil {
		t.Fatalf("client exporter: %v", err)
	}
	serverExp, err := Exporter(srvRes.state)
	if err != nil {
		t.Fatalf("server exporter: %v", err)
	}

	sig, err := server.SignTranscript(RoleServer, "server", 0, serverExp)
	if err != nil {
		t.Fatalf("server sign: %v", err)
	}
	if err := server.Public.VerifyTranscript(RoleServer, "server", 0, clientExp, sig); err != nil {
		t.Fatalf("verify server transcript: %v", err)
	}
}

func TestRSA4096PSSCompositeAlgs(t *testing.T) {
	algs := []struct {
		id       string
		wantName string
	}{
		{AlgMLDSA65RSA4096PSS, "ML-DSA-65 + RSA-4096-PSS"},
		{AlgMLDSA87RSA4096PSS, "ML-DSA-87 + RSA-4096-PSS"},
	}
	exporter := []byte("0123456789abcdef0123456789abcdef")

	for _, tc := range algs {
		t.Run(tc.id, func(t *testing.T) {
			privPEM, err := GenerateKeyPEMWithAlg(tc.id)
			if err != nil {
				t.Fatalf("generate %s: %v", tc.id, err)
			}
			key, err := ParsePrivateKeyPEM(privPEM)
			if err != nil {
				t.Fatalf("parse private key: %v", err)
			}
			if got := key.Public.Algorithm(); got != tc.wantName {
				t.Fatalf("algorithm = %q, want %q", got, tc.wantName)
			}

			cliCert, err := key.NewClientCertificate("rsa-node")
			if err != nil {
				t.Fatalf("NewClientCertificate: %v", err)
			}
			gotName, err := VerifyClientCertificate(cliCert.Leaf, func(name string) (*CompositePublicKey, bool) {
				if name == "rsa-node" {
					return key.Public, true
				}
				return nil, false
			})
			if err != nil || gotName != "rsa-node" {
				t.Fatalf("VerifyClientCertificate: peer=%q err=%v", gotName, err)
			}

			rePrivPEM, err := key.Private.MarshalPKCS8PEM()
			if err != nil {
				t.Fatalf("MarshalPKCS8PEM: %v", err)
			}
			reloaded, err := ParsePrivateKeyPEM(rePrivPEM)
			if err != nil {
				t.Fatalf("reload private key: %v", err)
			}
			if !reloaded.Public.Equal(key.Public) {
				t.Fatal("reloaded public key mismatch")
			}
			if reloaded.Private.DeriveStatelessResetKey() != key.Private.DeriveStatelessResetKey() {
				t.Fatal("stateless reset key not deterministic across reload")
			}

			pubPEM, err := EncodePublicKeyPEM(key.Public)
			if err != nil {
				t.Fatalf("EncodePublicKeyPEM: %v", err)
			}
			decodedPub, err := ParsePublicKeyPEM(pubPEM)
			if err != nil {
				t.Fatalf("ParsePublicKeyPEM: %v", err)
			}
			if !decodedPub.Equal(key.Public) {
				t.Fatal("decoded SPKI public key mismatch")
			}

			sig, err := key.SignTranscript(RoleClient, "rsa-node", 0, exporter)
			if err != nil {
				t.Fatalf("SignTranscript: %v", err)
			}
			if err := decodedPub.VerifyTranscript(RoleClient, "rsa-node", 0, exporter, sig); err != nil {
				t.Fatalf("VerifyTranscript: %v", err)
			}
			tamperedMLDSA := append([]byte(nil), sig...)
			tamperedMLDSA[0] ^= 0xff
			if err := decodedPub.VerifyTranscript(RoleClient, "rsa-node", 0, exporter, tamperedMLDSA); err == nil {
				t.Error("accepted signature with tampered ML-DSA component")
			}
			tamperedRSA := append([]byte(nil), sig...)
			tamperedRSA[len(tamperedRSA)-1] ^= 0xff
			if err := decodedPub.VerifyTranscript(RoleClient, "rsa-node", 0, exporter, tamperedRSA); err == nil {
				t.Error("accepted signature with tampered RSA-PSS component")
			}
		})
	}
}
