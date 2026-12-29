package masq

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	connectip "github.com/quic-go/connect-ip-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"

	"github.com/rebmit/masq/internal/identity"
	"github.com/rebmit/masq/internal/tun"
)

type fakeTUN struct {
	name    string
	toTun   chan []byte
	fromTun chan []byte
	closed  chan struct{}
	once    sync.Once
}

func newFakeTUN(name string) *fakeTUN {
	return &fakeTUN{
		name:    name,
		toTun:   make(chan []byte, 32),
		fromTun: make(chan []byte, 32),
		closed:  make(chan struct{}),
	}
}

func (d *fakeTUN) Name() string { return d.name }

func (d *fakeTUN) Read(p []byte) (int, error) {
	select {
	case pkt := <-d.toTun:
		return copy(p, pkt), nil
	case <-d.closed:
		return 0, io.EOF
	}
}

func (d *fakeTUN) Write(p []byte) (int, error) {
	select {
	case <-d.closed:
		return 0, io.EOF
	default:
	}
	cp := append([]byte(nil), p...)
	select {
	case d.fromTun <- cp:
		return len(p), nil
	case <-d.closed:
		return 0, io.EOF
	}
}

func (d *fakeTUN) Close() error {
	d.once.Do(func() { close(d.closed) })
	return nil
}

type testIdentity struct {
	name    string
	id      uint32
	key     *identity.Key
	keyPath string
	pubPEM  string
}

func newTestIdentity(t *testing.T, name string, id uint32) testIdentity {
	t.Helper()
	return newTestIdentityWithAlg(t, name, id, identity.AlgMLDSA87ECDSAP384)
}

func newTestIdentityWithAlg(t *testing.T, name string, id uint32, alg string) testIdentity {
	t.Helper()
	privPEM, err := identity.GenerateKeyPEMWithAlg(alg)
	if err != nil {
		t.Fatalf("generate key (%s): %v", alg, err)
	}
	keyPath := filepath.Join(t.TempDir(), name+".pem")
	if err := os.WriteFile(keyPath, privPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	key, err := identity.ParsePrivateKeyPEM(privPEM)
	if err != nil {
		t.Fatalf("parse key: %v", err)
	}
	pubPEM, err := identity.EncodePublicKeyPEM(key.Public)
	if err != nil {
		t.Fatalf("encode pubkey: %v", err)
	}
	return testIdentity{
		name:    name,
		id:      id,
		key:     key,
		keyPath: keyPath,
		pubPEM:  string(pubPEM),
	}
}

func regNode(id testIdentity, eps ...RegistryEndpoint) RegistryNode {
	return RegistryNode{
		Name:         id.name,
		ID:           id.id,
		PublicKeyPEM: id.pubPEM,
		Endpoints:    eps,
	}
}

func startTestEndpoint(t *testing.T, self testIdentity, peers ...testIdentity) *Endpoint {
	t.Helper()
	list := make([]Peer, 0, len(peers))
	for _, p := range peers {
		list = append(list, Peer{Name: p.name, ID: p.id, PublicKey: p.key.Public})
	}
	ep, err := ListenEndpoint(EndpointConfig{
		Name:          self.name,
		ListenAddress: "127.0.0.1:0",
		Key:           self.key,
		Peers:         list,
		RateLimit:     RateLimitConfig{Rate: 1000, Burst: 1000},
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("ListenEndpoint %s: %v", self.name, err)
	}
	t.Cleanup(func() { _ = ep.Close() })
	return ep
}

func buildIPv6Packet(src, dst netip.Addr, hopLimit byte, payload []byte) []byte {
	pkt := make([]byte, 40+len(payload))
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(payload)))
	pkt[6] = 59
	pkt[7] = hopLimit
	s := src.As16()
	d := dst.As16()
	copy(pkt[8:24], s[:])
	copy(pkt[24:40], d[:])
	copy(pkt[40:], payload)
	return pkt
}

func buildIPv4Packet(src, dst netip.Addr, ttl byte, payload []byte) []byte {
	pkt := make([]byte, 20+len(payload))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = ttl
	pkt[9] = 17
	s := src.As4()
	d := dst.As4()
	copy(pkt[12:16], s[:])
	copy(pkt[16:20], d[:])
	binary.BigEndian.PutUint16(pkt[10:12], ipv4HeaderChecksum(pkt[:20]))
	copy(pkt[20:], payload)
	return pkt
}

func ipv4HeaderChecksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i < len(hdr); i += 2 {
		if i == 10 {
			continue
		}
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func TestLastAddr(t *testing.T) {
	tests := map[string]string{
		"::/0":                    "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
		"2001:db8:1234:a000::/60": "2001:db8:1234:a00f:ffff:ffff:ffff:ffff",
		"0.0.0.0/0":               "255.255.255.255",
		"192.0.2.0/24":            "192.0.2.255",
		"192.0.2.1/32":            "192.0.2.1",
		"fd00::/8":                "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
	}
	for prefix, want := range tests {
		got := lastAddr(netip.MustParsePrefix(prefix))
		if got != netip.MustParseAddr(want) {
			t.Errorf("lastAddr(%s) = %s, want %s", prefix, got, want)
		}
	}
}

func TestCompensateHopLimitAndIPv4Checksum(t *testing.T) {
	src4 := netip.MustParseAddr("192.0.2.1")
	dst4 := netip.MustParseAddr("192.0.2.2")
	for ttl := 0; ttl <= 255; ttl++ {
		pkt := buildIPv4Packet(src4, dst4, byte(ttl), []byte("test"))
		compensateHopLimit(pkt)
		wantTTL := byte(ttl)
		if ttl > 0 && ttl < 255 {
			wantTTL = byte(ttl + 1)
		}
		if pkt[8] != wantTTL {
			t.Fatalf("ttl=%d: got %d, want %d", ttl, pkt[8], wantTTL)
		}
		if got, want := binary.BigEndian.Uint16(pkt[10:12]), ipv4HeaderChecksum(pkt[:20]); got != want {
			t.Fatalf("ttl=%d: checksum = %#04x, want %#04x", ttl, got, want)
		}
	}

	src6 := netip.MustParseAddr("fd00::1")
	dst6 := netip.MustParseAddr("fd00::2")
	for _, tc := range []struct{ in, want byte }{{0, 0}, {1, 2}, {64, 65}, {255, 255}} {
		pkt := buildIPv6Packet(src6, dst6, tc.in, nil)
		compensateHopLimit(pkt)
		if pkt[7] != tc.want {
			t.Errorf("ipv6 hl=%d: got %d, want %d", tc.in, pkt[7], tc.want)
		}
	}
}

func TestEndpointDialAndRejectUnknownOrForged(t *testing.T) {
	srv := newTestIdentity(t, "server", 0x1001)
	cli := newTestIdentity(t, "client", 0x1002)
	other := newTestIdentity(t, "other", 0x1003)

	srvEp := startTestEndpoint(t, srv, cli)
	cliEp := startTestEndpoint(t, cli, srv)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. Valid mutual handshake succeeds.
	out, err := cliEp.Dial(ctx, srv.name, 0, srvEp.Addr().String())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer out.Close()

	var in *Session
	select {
	case in = <-srvEp.Accepted():
	case <-ctx.Done():
		t.Fatal("timed out waiting for inbound session")
	}
	defer in.Close()

	if in.Peer.Name != cli.name || in.EndpointID != 0 || !in.Inbound || out.Inbound {
		t.Fatalf("unexpected session metadata: in=%+v out=%+v", in, out)
	}

	// 2. Client with unknown server fails.
	untrustedCli := startTestEndpoint(t, cli)
	if _, err := untrustedCli.Dial(ctx, srv.name, 0, srvEp.Addr().String()); err == nil {
		t.Fatal("expected dial to unknown server to fail")
	}

	// 3. Server that does not trust client's composite endorsement rejects TLS handshake.
	strictSrv := startTestEndpoint(t, srv, other)
	if _, err := cliEp.Dial(ctx, srv.name, 0, strictSrv.Addr().String()); err == nil {
		t.Fatal("expected dial to strict server to fail")
	}

	// 4. Random unendorsed client (active prober) is rejected during TLS 1.3 handshake before HTTP/3.
	udpAddr, err := net.ResolveUDPAddr("udp", srvEp.Addr().String())
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	plainCert, err := identity.NewServerCertificate()
	if err != nil {
		t.Fatalf("NewServerCertificate: %v", err)
	}
	probeTLS := &tls.Config{
		Certificates:           []tls.Certificate{plainCert},
		InsecureSkipVerify:     true, //nolint:gosec
		NextProtos:             []string{http3.NextProtoH3},
		MinVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		CurvePreferences:       pqCurvePreferences,
	}
	if probeConn, err := cliEp.transport.Dial(ctx, udpAddr, probeTLS, cliEp.quicConfig()); err == nil {
		defer probeConn.CloseWithError(0, "")
		probeCtx, probeCancel := context.WithTimeout(ctx, 2*time.Second)
		defer probeCancel()
		if _, err := probeConn.AcceptUniStream(probeCtx); err == nil {
			t.Fatal("expected unendorsed prober to be rejected before receiving HTTP/3 streams")
		} else if errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("server did not close unendorsed prober connection")
		}
	}

	// 5. Valid mTLS client cert but forged masq-identity header is rejected with 404.
	qconn, err := cliEp.transport.Dial(ctx, udpAddr, cliEp.clientTLSConfig(""), cliEp.quicConfig())
	if err != nil {
		t.Fatalf("raw QUIC dial: %v", err)
	}
	defer qconn.CloseWithError(0, "")

	switch qconn.ConnectionState().TLS.CurveID {
	case tls.SecP384r1MLKEM1024, tls.X25519MLKEM768, tls.SecP256r1MLKEM768:
	default:
		t.Fatalf("expected hybrid PQ key exchange, negotiated CurveID=%v", qconn.ConnectionState().TLS.CurveID)
	}

	tmpl, err := uritemplate.New("https://" + srvEp.Addr().String() + DefaultPath)
	if err != nil {
		t.Fatalf("uritemplate: %v", err)
	}
	req, err := connectip.NewRequest(ctx, tmpl)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	exporter, err := identity.Exporter(qconn.ConnectionState().TLS)
	if err != nil {
		t.Fatalf("Exporter: %v", err)
	}
	badSig, err := cli.key.SignTranscript(identity.RoleServer, cli.name, 0, exporter)
	if err != nil {
		t.Fatalf("SignTranscript: %v", err)
	}
	req.Header().Set(identity.Header, identity.EncodeHeader(cli.name, 0, badSig))

	tr := &connectip.Transport{}
	cc, err := tr.NewClientConn(qconn)
	if err != nil {
		t.Fatalf("NewClientConn: %v", err)
	}
	_, rsp, err := cc.Dial(req)
	if err == nil {
		t.Fatal("expected server to reject forged composite signature")
	}
	if rsp == nil || rsp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected HTTP 404, got rsp=%v err=%v", rsp, err)
	}
}

func TestNodeRelaysIPv6AndIPv4AndMulticast(t *testing.T) {
	srv := newTestIdentity(t, "node-a", 0x1001)
	cli := newTestIdentity(t, "node-b", 0x1002)
	discardLog := slog.New(slog.NewTextHandler(io.Discard, nil))

	// Start server first on ephemeral port, then populate shared registry with its bound address.
	placeholderReg := []RegistryNode{
		regNode(srv, RegistryEndpoint{ID: 0, Address: "127.0.0.1:1"}),
		regNode(cli),
	}
	srvTUNs := make(chan *fakeTUN, 4)
	srvNode, err := NewNode(&Config{
		Node:               srv.name,
		Listen:             "127.0.0.1:0",
		Identity:           IdentityConfig{PrivateKeyPath: srv.keyPath},
		Tunnel:             TunnelConfig{Pattern: "masq%04x_%x", MTU: 1400, VRF: "vrf0"},
		RouteAdvertisement: []string{"::/0", "0.0.0.0/0"},
	}, WithLogger(discardLog), WithRegistry(placeholderReg), WithTUNOpener(func(opts tun.Options) (tun.Device, error) {
		if opts.Name != "masq1002_0" || opts.MTU != 1400 || opts.VRF != "vrf0" {
			t.Errorf("unexpected server tun opts: %+v", opts)
		}
		dev := newFakeTUN(opts.Name)
		srvTUNs <- dev
		return dev, nil
	}))
	if err != nil {
		t.Fatalf("NewNode server: %v", err)
	}

	sharedReg := []RegistryNode{
		regNode(srv, RegistryEndpoint{ID: 0, Address: srvNode.Addr().String()}),
		regNode(cli), // behind NAT -> dials srv's endpoint 0
	}
	cliTUNs := make(chan *fakeTUN, 4)
	cliNode, err := NewNode(&Config{
		Node:               cli.name,
		Listen:             "127.0.0.1:0",
		Identity:           IdentityConfig{PrivateKeyPath: cli.keyPath},
		Tunnel:             TunnelConfig{Pattern: "masq%04x_%x", MTU: 1400, VRF: "vrf0"},
		RouteAdvertisement: []string{"::/0", "0.0.0.0/0"},
	}, WithLogger(discardLog), WithRegistry(sharedReg), WithTUNOpener(func(opts tun.Options) (tun.Device, error) {
		if opts.Name != "masq1001_0" {
			t.Errorf("unexpected client tun opts: %+v", opts)
		}
		dev := newFakeTUN(opts.Name)
		cliTUNs <- dev
		return dev, nil
	}))
	if err != nil {
		t.Fatalf("NewNode client: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); errs <- srvNode.Run(ctx) }()
	go func() { defer wg.Done(); errs <- cliNode.Run(ctx) }()

	var srvTUN, cliTUN *fakeTUN
	select {
	case srvTUN = <-srvTUNs:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for server TUN")
	}
	select {
	case cliTUN = <-cliTUNs:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for client TUN")
	}

	time.Sleep(100 * time.Millisecond)

	// 1. IPv6 unicast across hop limit boundaries (1, 64, 254 preserved; 255 -> 254).
	for _, tc := range []struct{ in, want byte }{{1, 1}, {64, 64}, {254, 254}, {255, 254}} {
		pkt6 := buildIPv6Packet(netip.MustParseAddr("fd00::1"), netip.MustParseAddr("fd00::2"), tc.in, []byte("hello-v6"))
		cliTUN.toTun <- pkt6
		select {
		case got := <-srvTUN.fromTun:
			if !bytes.Equal(got[40:], []byte("hello-v6")) || got[7] != tc.want {
				t.Fatalf("ipv6 hl=%d mismatch: got hl=%d want=%d payload=%q", tc.in, got[7], tc.want, got[40:])
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for IPv6 unicast hl=%d", tc.in)
		}
	}

	// 2. IPv6 link-local multicast with hop limit 1 (Babel hello to ff02::1:6).
	mcast := buildIPv6Packet(netip.MustParseAddr("fe80::1"), netip.MustParseAddr("ff02::1:6"), 1, []byte("babel-hello"))
	srvTUN.toTun <- mcast
	select {
	case got := <-cliTUN.fromTun:
		if !bytes.Equal(got[40:], []byte("babel-hello")) || got[7] != 1 {
			t.Fatalf("ipv6 multicast mismatch: hl=%d payload=%q", got[7], got[40:])
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for IPv6 multicast")
	}

	// 3. IPv4 unicast across TTL boundaries (1, 64, 254 preserved; 255 -> 254) with valid checksum.
	for _, tc := range []struct{ in, want byte }{{1, 1}, {64, 64}, {254, 254}, {255, 254}} {
		pkt4 := buildIPv4Packet(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), tc.in, []byte("hello-v4"))
		cliTUN.toTun <- pkt4
		select {
		case got := <-srvTUN.fromTun:
			if !bytes.Equal(got[20:], []byte("hello-v4")) || got[8] != tc.want {
				t.Fatalf("ipv4 ttl=%d mismatch: got ttl=%d want=%d payload=%q", tc.in, got[8], tc.want, got[20:])
			}
			if gotCsum, wantCsum := binary.BigEndian.Uint16(got[10:12]), ipv4HeaderChecksum(got[:20]); gotCsum != wantCsum {
				t.Fatalf("ipv4 ttl=%d header checksum corrupted: got %#04x, want %#04x", tc.in, gotCsum, wantCsum)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for IPv4 unicast ttl=%d", tc.in)
		}
	}

	cancel()
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("Node.Run returned error: %v", err)
		}
	}
}

// TestNodeMultipleEndpointsPerPeer verifies that a peer with two registry
// endpoints (e.g. IPv4 + IPv6) establishes two independent TUN interfaces
// sharing a single UDP socket per node.
func TestNodeMultipleEndpointsPerPeer(t *testing.T) {
	srv := newTestIdentity(t, "node-a", 0x1001)
	cli := newTestIdentity(t, "node-b", 0x1002)
	discardLog := slog.New(slog.NewTextHandler(io.Discard, nil))

	srvReg := []RegistryNode{
		regNode(srv,
			RegistryEndpoint{ID: 0, Address: "127.0.0.1:1"},
			RegistryEndpoint{ID: 1, Address: "127.0.0.1:2"},
		),
		regNode(cli),
	}
	srvTUNs := make(chan *fakeTUN, 4)
	srvNode, err := NewNode(&Config{
		Node:               srv.name,
		Listen:             "127.0.0.1:0",
		Identity:           IdentityConfig{PrivateKeyPath: srv.keyPath},
		RouteAdvertisement: []string{"::/0"},
	}, WithLogger(discardLog), WithRegistry(srvReg), WithTUNOpener(func(opts tun.Options) (tun.Device, error) {
		dev := newFakeTUN(opts.Name)
		srvTUNs <- dev
		return dev, nil
	}))
	if err != nil {
		t.Fatalf("NewNode server: %v", err)
	}

	cliReg := []RegistryNode{
		regNode(srv,
			RegistryEndpoint{ID: 0, Address: srvNode.Addr().String()},
			RegistryEndpoint{ID: 1, Address: srvNode.Addr().String()},
		),
		regNode(cli),
	}
	cliTUNs := make(chan *fakeTUN, 4)
	cliNode, err := NewNode(&Config{
		Node:               cli.name,
		Listen:             "127.0.0.1:0",
		Identity:           IdentityConfig{PrivateKeyPath: cli.keyPath},
		RouteAdvertisement: []string{"::/0"},
	}, WithLogger(discardLog), WithRegistry(cliReg), WithTUNOpener(func(opts tun.Options) (tun.Device, error) {
		dev := newFakeTUN(opts.Name)
		cliTUNs <- dev
		return dev, nil
	}))
	if err != nil {
		t.Fatalf("NewNode client: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _ = srvNode.Run(ctx) }()
	go func() { defer wg.Done(); _ = cliNode.Run(ctx) }()

	gotSrv := make(map[string]*fakeTUN)
	gotCli := make(map[string]*fakeTUN)
	for range 2 {
		select {
		case d := <-srvTUNs:
			gotSrv[d.Name()] = d
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for 2 server TUNs, got %v", gotSrv)
		}
		select {
		case d := <-cliTUNs:
			gotCli[d.Name()] = d
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for 2 client TUNs, got %v", gotCli)
		}
	}

	if gotSrv["masq1002x0"] == nil || gotSrv["masq1002x1"] == nil {
		t.Fatalf("unexpected server TUN names: %v", gotSrv)
	}
	if gotCli["masq1001x0"] == nil || gotCli["masq1001x1"] == nil {
		t.Fatalf("unexpected client TUN names: %v", gotCli)
	}

	time.Sleep(100 * time.Millisecond)

	// Send independent packets over endpoint 0 and endpoint 1 and confirm isolation.
	gotCli["masq1001x0"].toTun <- buildIPv6Packet(netip.MustParseAddr("fd00::1"), netip.MustParseAddr("fd00::2"), 64, []byte("via-ep0"))
	gotCli["masq1001x1"].toTun <- buildIPv6Packet(netip.MustParseAddr("fd00::1"), netip.MustParseAddr("fd00::2"), 64, []byte("via-ep1"))

	select {
	case pkt := <-gotSrv["masq1002x0"].fromTun:
		if !bytes.Equal(pkt[40:], []byte("via-ep0")) {
			t.Fatalf("ep0 payload = %q, want via-ep0", pkt[40:])
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for ep0 packet")
	}
	select {
	case pkt := <-gotSrv["masq1002x1"].fromTun:
		if !bytes.Equal(pkt[40:], []byte("via-ep1")) {
			t.Fatalf("ep1 payload = %q, want via-ep1", pkt[40:])
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for ep1 packet")
	}

	cancel()
	wg.Wait()
}

func TestNodeSessionPreemption(t *testing.T) {
	srv := newTestIdentity(t, "node-a", 0x1001)
	cli := newTestIdentity(t, "node-b", 0x1002)

	var tunMu sync.Mutex
	openNames := make(map[string]bool)
	srvTUNs := make(chan *fakeTUN, 4)

	discardLog := slog.New(slog.NewTextHandler(io.Discard, nil))
	srvNode, err := NewNode(&Config{
		Node:               srv.name,
		Listen:             "127.0.0.1:0",
		Identity:           IdentityConfig{PrivateKeyPath: srv.keyPath},
		RouteAdvertisement: []string{"::/0"},
	}, WithLogger(discardLog), WithRegistry([]RegistryNode{
		regNode(srv, RegistryEndpoint{ID: 0, Address: "127.0.0.1:1"}),
		regNode(cli),
	}), WithTUNOpener(func(opts tun.Options) (tun.Device, error) {
		tunMu.Lock()
		defer tunMu.Unlock()
		if openNames[opts.Name] {
			t.Errorf("TUN %q opened before previous instance was closed", opts.Name)
		}
		openNames[opts.Name] = true
		dev := newFakeTUN(opts.Name)
		go func() {
			<-dev.closed
			tunMu.Lock()
			delete(openNames, opts.Name)
			tunMu.Unlock()
		}()
		srvTUNs <- dev
		return dev, nil
	}))
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srvNode.Run(ctx) }()

	cliEp1 := startTestEndpoint(t, cli, srv)
	s1, err := cliEp1.Dial(ctx, srv.name, 0, srvNode.Addr().String())
	if err != nil {
		t.Fatalf("Dial 1: %v", err)
	}
	defer s1.Close()

	var tun1 *fakeTUN
	select {
	case tun1 = <-srvTUNs:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for tun1")
	}

	cliEp2 := startTestEndpoint(t, cli, srv)
	s2, err := cliEp2.Dial(ctx, srv.name, 0, srvNode.Addr().String())
	if err != nil {
		t.Fatalf("Dial 2: %v", err)
	}
	defer s2.Close()

	select {
	case <-tun1.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("old TUN was not closed on preemption")
	}
	select {
	case <-srvTUNs:
	case <-time.After(5 * time.Second):
		t.Fatal("replacement TUN was not created")
	}

	cancel()
	if err := <-done; err != nil {
		t.Errorf("srvNode.Run: %v", err)
	}
}

func TestEndpointAndSessionCloseConcurrent(t *testing.T) {
	srv := newTestIdentity(t, "srv", 0x1001)
	cli := newTestIdentity(t, "cli", 0x1002)

	srvEp := startTestEndpoint(t, srv, cli)
	cliEp := startTestEndpoint(t, cli, srv)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	out, err := cliEp.Dial(ctx, srv.name, 0, srvEp.Addr().String())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	in := <-srvEp.Accepted()

	var wg sync.WaitGroup
	for range 4 {
		wg.Add(2)
		go func() { defer wg.Done(); _ = out.Close() }()
		go func() { defer wg.Done(); _ = in.Close() }()
	}
	wg.Wait()

	for range 4 {
		wg.Add(2)
		go func() { defer wg.Done(); _ = srvEp.Close() }()
		go func() { defer wg.Done(); _ = cliEp.Close() }()
	}
	wg.Wait()
}

func TestNewNodeAppliesDefaultsWithoutMutatingCaller(t *testing.T) {
	srv := newTestIdentity(t, "node-a", 0x1001)
	cfg := &Config{
		Node:               srv.name,
		Listen:             "127.0.0.1:0",
		Identity:           IdentityConfig{PrivateKeyPath: srv.keyPath},
		RouteAdvertisement: []string{"::/0"},
	}
	node, err := NewNode(cfg, WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))), WithRegistry([]RegistryNode{regNode(srv)}))
	if err != nil {
		t.Fatalf("NewNode without ApplyDefaults failed: %v", err)
	}
	defer node.endpoint.Close()
	if cfg.Path != "" || cfg.Tunnel.MTU != 0 || cfg.QUIC.KeepAlive != 0 || cfg.RegistryPath != "" {
		t.Fatalf("NewNode mutated caller's Config: %+v", cfg)
	}
}

func TestNodeOpenTUNFailureRetriesCleanly(t *testing.T) {
	srv := newTestIdentity(t, "node-a", 0x1001)
	cli := newTestIdentity(t, "node-b", 0x1002)
	discardLog := slog.New(slog.NewTextHandler(io.Discard, nil))

	var attempts atomic.Int32
	srvTUNs := make(chan *fakeTUN, 2)
	srvNode, err := NewNode(&Config{
		Node:               srv.name,
		Listen:             "127.0.0.1:0",
		Identity:           IdentityConfig{PrivateKeyPath: srv.keyPath},
		RouteAdvertisement: []string{"::/0"},
	}, WithLogger(discardLog), WithRegistry([]RegistryNode{
		regNode(srv, RegistryEndpoint{ID: 0, Address: "127.0.0.1:1"}),
		regNode(cli),
	}), WithTUNOpener(func(opts tun.Options) (tun.Device, error) {
		if attempts.Add(1) == 1 {
			return nil, errors.New("tun: lookup VRF: Link not found")
		}
		dev := newFakeTUN(opts.Name)
		srvTUNs <- dev
		return dev, nil
	}))
	if err != nil {
		t.Fatalf("NewNode server: %v", err)
	}

	cliTUNs := make(chan *fakeTUN, 4)
	cliNode, err := NewNode(&Config{
		Node:               cli.name,
		Listen:             "127.0.0.1:0",
		Identity:           IdentityConfig{PrivateKeyPath: cli.keyPath},
		RouteAdvertisement: []string{"::/0"},
	}, WithLogger(discardLog), WithRegistry([]RegistryNode{
		regNode(srv, RegistryEndpoint{ID: 0, Address: srvNode.Addr().String()}),
		regNode(cli),
	}), WithTUNOpener(func(opts tun.Options) (tun.Device, error) {
		dev := newFakeTUN(opts.Name)
		cliTUNs <- dev
		return dev, nil
	}))
	if err != nil {
		t.Fatalf("NewNode client: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _ = srvNode.Run(ctx) }()
	go func() { defer wg.Done(); _ = cliNode.Run(ctx) }()

	select {
	case <-srvTUNs:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for server TUN after initial openTUN failure")
	}
	if attempts.Load() < 2 {
		t.Fatalf("expected at least 2 openTUN attempts, got %d", attempts.Load())
	}

	cancel()
	wg.Wait()
}

func TestNodeServerRestartStatelessReset(t *testing.T) {
	srv := newTestIdentity(t, "node-a", 0x1001)
	cli := newTestIdentity(t, "node-b", 0x1002)
	discardLog := slog.New(slog.NewTextHandler(io.Discard, nil))

	newServer := func(listenAddr string, tuns chan *fakeTUN) *Node {
		t.Helper()
		node, err := NewNode(&Config{
			Node:               srv.name,
			Listen:             listenAddr,
			Identity:           IdentityConfig{PrivateKeyPath: srv.keyPath},
			RouteAdvertisement: []string{"::/0"},
		}, WithLogger(discardLog), WithRegistry([]RegistryNode{
			regNode(srv, RegistryEndpoint{ID: 0, Address: "127.0.0.1:1"}),
			regNode(cli),
		}), WithTUNOpener(func(opts tun.Options) (tun.Device, error) {
			dev := newFakeTUN(opts.Name)
			tuns <- dev
			return dev, nil
		}))
		if err != nil {
			t.Fatalf("NewNode server: %v", err)
		}
		return node
	}

	srvTUNs1 := make(chan *fakeTUN, 2)
	srv1 := newServer("127.0.0.1:0", srvTUNs1)
	srvAddr := srv1.Addr().String()

	cliTUNs := make(chan *fakeTUN, 4)
	cliNode, err := NewNode(&Config{
		Node:               cli.name,
		Listen:             "127.0.0.1:0",
		Identity:           IdentityConfig{PrivateKeyPath: cli.keyPath},
		RouteAdvertisement: []string{"::/0"},
	}, WithLogger(discardLog), WithRegistry([]RegistryNode{
		regNode(srv, RegistryEndpoint{ID: 0, Address: srvAddr}),
		regNode(cli),
	}), WithTUNOpener(func(opts tun.Options) (tun.Device, error) {
		dev := newFakeTUN(opts.Name)
		cliTUNs <- dev
		return dev, nil
	}))
	if err != nil {
		t.Fatalf("NewNode client: %v", err)
	}

	srv1Ctx, srv1Cancel := context.WithCancel(context.Background())
	cliCtx, cliCancel := context.WithCancel(context.Background())
	defer cliCancel()

	var srv1WG, cliWG sync.WaitGroup
	srv1WG.Add(1)
	go func() { defer srv1WG.Done(); _ = srv1.Run(srv1Ctx) }()
	cliWG.Add(1)
	go func() { defer cliWG.Done(); _ = cliNode.Run(cliCtx) }()

	var cliTUN1 *fakeTUN
	select {
	case <-srvTUNs1:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for srv1 TUN")
	}
	select {
	case cliTUN1 = <-cliTUNs:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for cli TUN 1")
	}

	_ = srv1.endpoint.packetConn.Close()
	srv1Cancel()
	srv1WG.Wait()

	srvTUNs2 := make(chan *fakeTUN, 2)
	srv2 := newServer(srvAddr, srvTUNs2)
	srv2Ctx, srv2Cancel := context.WithCancel(context.Background())
	defer srv2Cancel()
	var srv2WG sync.WaitGroup
	srv2WG.Add(1)
	go func() { defer srv2WG.Done(); _ = srv2.Run(srv2Ctx) }()

	cliTUN1.toTun <- buildIPv6Packet(netip.MustParseAddr("fd00::2"), netip.MustParseAddr("fd00::1"), 64, []byte("probe"))

	select {
	case <-srvTUNs2:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for fast reconnect via QUIC Stateless Reset")
	}

	cliCancel()
	srv2Cancel()
	cliWG.Wait()
	srv2WG.Wait()
}

func TestEndpointMixedECDSAAndRSA4096(t *testing.T) {
	srv := newTestIdentityWithAlg(t, "srv-rsa", 0x1001, identity.AlgMLDSA87RSA4096PSS)
	cli := newTestIdentityWithAlg(t, "cli-ecdsa", 0x1002, identity.AlgMLDSA87ECDSAP384)

	srvEp := startTestEndpoint(t, srv, cli)
	cliEp := startTestEndpoint(t, cli, srv)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	out, err := cliEp.Dial(ctx, srv.name, 0, srvEp.Addr().String())
	if err != nil {
		t.Fatalf("Dial RSA-4096 server from ECDSA client: %v", err)
	}
	defer out.Close()

	select {
	case in := <-srvEp.Accepted():
		defer in.Close()
		if in.Peer.Name != cli.name {
			t.Fatalf("inbound peer = %q, want %q", in.Peer.Name, cli.name)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for mixed-algorithm inbound session")
	}
}

func writeTestTLSPair(t *testing.T, certPath, keyPath string, serial int64) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "test.example.com"},
		DNSNames:     []string{"test.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
}

func TestCertReloaderHotReloadAndFallback(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "fullchain.pem")
	keyPath := filepath.Join(dir, "privkey.pem")
	writeTestTLSPair(t, certPath, keyPath, 1)

	reloader, err := newCertReloader(certPath, keyPath, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("newCertReloader: %v", err)
	}
	t.Cleanup(reloader.Close)

	getSerial := func() int64 {
		t.Helper()
		c, err := reloader.GetCertificate(nil)
		if err != nil {
			t.Fatalf("GetCertificate: %v", err)
		}
		leaf, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			t.Fatalf("ParseCertificate: %v", err)
		}
		return leaf.SerialNumber.Int64()
	}

	if got := getSerial(); got != 1 {
		t.Fatalf("initial serial = %d, want 1", got)
	}

	// Atomically replace cert+key twice in a row to verify fsnotify debounce
	// fires reliably on subsequent updates, not just the first one.
	for _, wantSerial := range []int64{2, 3} {
		writeTestTLSPair(t, certPath, keyPath, wantSerial)
		deadline := time.Now().Add(3 * time.Second)
		for getSerial() != wantSerial {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for fsnotify cert reload to serial %d, still %d", wantSerial, getSerial())
			}
			time.Sleep(25 * time.Millisecond)
		}
	}

	// Corrupt key on disk and wait past debounce: must keep serving serial 3.
	if err := os.WriteFile(keyPath, []byte("truncated"), 0o600); err != nil {
		t.Fatalf("corrupt key: %v", err)
	}
	time.Sleep(300 * time.Millisecond)

	if got := getSerial(); got != 3 {
		t.Fatalf("fallback serial = %d, want 3", got)
	}
}

func TestEndpointWithExternalTLSCert(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "fullchain.pem")
	keyPath := filepath.Join(dir, "privkey.pem")
	writeTestTLSPair(t, certPath, keyPath, 42)

	srv := newTestIdentity(t, "srv-ext", 0x1001)
	cli := newTestIdentity(t, "cli-ext", 0x1002)
	discardLog := slog.New(slog.NewTextHandler(io.Discard, nil))

	srvEp, err := ListenEndpoint(EndpointConfig{
		Name:          srv.name,
		ListenAddress: "127.0.0.1:0",
		Key:           srv.key,
		TLSCertPath:   certPath,
		TLSKeyPath:    keyPath,
		Peers:         []Peer{{Name: cli.name, ID: cli.id, PublicKey: cli.key.Public}},
		RateLimit:     RateLimitConfig{Rate: 1000, Burst: 1000},
		Logger:        discardLog,
	})
	if err != nil {
		t.Fatalf("ListenEndpoint with external TLS cert: %v", err)
	}
	t.Cleanup(func() { _ = srvEp.Close() })

	cliEp := startTestEndpoint(t, cli, srv)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	out, err := cliEp.Dial(ctx, srv.name, 0, srvEp.Addr().String())
	if err != nil {
		t.Fatalf("Dial server with external TLS cert: %v", err)
	}
	defer out.Close()

	select {
	case in := <-srvEp.Accepted():
		defer in.Close()
		if in.Peer.Name != cli.name {
			t.Fatalf("inbound peer = %q, want %q", in.Peer.Name, cli.name)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for inbound session")
	}
}

func TestNodeRegistryHotReloadDiff(t *testing.T) {
	a := newTestIdentity(t, "node-a", 0x1001)
	b := newTestIdentity(t, "node-b", 0x1002)
	c := newTestIdentity(t, "node-c", 0x1003)
	discardLog := slog.New(slog.NewTextHandler(io.Discard, nil))

	aTUNs := make(chan *fakeTUN, 8)
	aNode, err := NewNode(&Config{
		Node:               a.name,
		Listen:             "127.0.0.1:0",
		Identity:           IdentityConfig{PrivateKeyPath: a.keyPath},
		RouteAdvertisement: []string{"::/0"},
	}, WithLogger(discardLog), WithRegistry([]RegistryNode{
		regNode(a, RegistryEndpoint{ID: 0, Address: "127.0.0.1:1"}),
		regNode(b),
	}), WithTUNOpener(func(opts tun.Options) (tun.Device, error) {
		dev := newFakeTUN(opts.Name)
		aTUNs <- dev
		return dev, nil
	}))
	if err != nil {
		t.Fatalf("NewNode A: %v", err)
	}
	aAddr := aNode.Addr().String()

	bTUNs := make(chan *fakeTUN, 4)
	bNode, err := NewNode(&Config{
		Node:               b.name,
		Listen:             "127.0.0.1:0",
		Identity:           IdentityConfig{PrivateKeyPath: b.keyPath},
		RouteAdvertisement: []string{"::/0"},
	}, WithLogger(discardLog), WithRegistry([]RegistryNode{
		regNode(a, RegistryEndpoint{ID: 0, Address: aAddr}),
		regNode(b),
	}), WithTUNOpener(func(opts tun.Options) (tun.Device, error) {
		dev := newFakeTUN(opts.Name)
		bTUNs <- dev
		return dev, nil
	}))
	if err != nil {
		t.Fatalf("NewNode B: %v", err)
	}

	cTUNs := make(chan *fakeTUN, 4)
	cNode, err := NewNode(&Config{
		Node:               c.name,
		Listen:             "127.0.0.1:0",
		Identity:           IdentityConfig{PrivateKeyPath: c.keyPath},
		RouteAdvertisement: []string{"::/0"},
	}, WithLogger(discardLog), WithRegistry([]RegistryNode{
		regNode(a, RegistryEndpoint{ID: 0, Address: aAddr}),
		regNode(c),
	}), WithTUNOpener(func(opts tun.Options) (tun.Device, error) {
		dev := newFakeTUN(opts.Name)
		cTUNs <- dev
		return dev, nil
	}))
	if err != nil {
		t.Fatalf("NewNode C: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); _ = aNode.Run(ctx) }()
	go func() { defer wg.Done(); _ = bNode.Run(ctx) }()
	go func() { defer wg.Done(); _ = cNode.Run(ctx) }()

	// 1. Initially only B connects to A.
	var aTunB *fakeTUN
	select {
	case aTunB = <-aTUNs:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for A->B TUN")
	}
	if aTunB.Name() != "masq1002x0" {
		t.Fatalf("unexpected initial TUN %q", aTunB.Name())
	}

	// 2. Hot-add C to A's registry: C connects, while B's TUN stays open undisturbed.
	if err := aNode.ApplyRegistry([]RegistryNode{
		regNode(a, RegistryEndpoint{ID: 0, Address: aAddr}),
		regNode(b),
		regNode(c),
	}); err != nil {
		t.Fatalf("ApplyRegistry add C: %v", err)
	}
	var aTunC *fakeTUN
	select {
	case aTunC = <-aTUNs:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for A->C TUN after hot reload")
	}
	if aTunC.Name() != "masq1003x0" {
		t.Fatalf("unexpected C TUN %q", aTunC.Name())
	}
	select {
	case <-aTunB.closed:
		t.Fatal("B's TUN was disturbed when adding C")
	default:
	}

	// 3. Hot-remove B from A's registry: B's TUN closes immediately, C's TUN stays open.
	if err := aNode.ApplyRegistry([]RegistryNode{
		regNode(a, RegistryEndpoint{ID: 0, Address: aAddr}),
		regNode(c),
	}); err != nil {
		t.Fatalf("ApplyRegistry remove B: %v", err)
	}
	select {
	case <-aTunB.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("B's TUN was not closed after removing B from registry")
	}
	select {
	case <-aTunC.closed:
		t.Fatal("C's TUN was disturbed when removing B")
	default:
	}

	cancel()
	wg.Wait()
}
