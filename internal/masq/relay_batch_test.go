package masq

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/rebmit/masq/internal/tun"
)

type mockBatchTUN struct {
	name      string
	batchSize int
	txCh      chan [][]byte
	rxCh      chan []byte
	closed    chan struct{}
	closeOnce sync.Once
	writeErr  error
	mu        sync.Mutex
}

func newMockBatchTUN(name string, batchSize int) *mockBatchTUN {
	return &mockBatchTUN{
		name:      name,
		batchSize: batchSize,
		txCh:      make(chan [][]byte, 32),
		rxCh:      make(chan []byte, 256),
		closed:    make(chan struct{}),
	}
}

func (m *mockBatchTUN) Name() string   { return m.name }
func (m *mockBatchTUN) BatchSize() int { return m.batchSize }
func (m *mockBatchTUN) Close() error {
	m.closeOnce.Do(func() { close(m.closed) })
	return nil
}

func (m *mockBatchTUN) Read([]byte) (int, error)  { return 0, io.EOF }
func (m *mockBatchTUN) Write([]byte) (int, error) { return 0, io.EOF }

func (m *mockBatchTUN) ReadBatch(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case batch := <-m.txCh:
		n := min(len(batch), len(bufs))
		for i := range n {
			sizes[i] = copy(bufs[i][offset:], batch[i])
		}
		return n, nil
	case <-m.closed:
		return 0, io.EOF
	}
}

func (m *mockBatchTUN) WriteBatch(bufs [][]byte, offset int) (int, error) {
	m.mu.Lock()
	werr := m.writeErr
	m.mu.Unlock()
	if werr != nil {
		return 0, werr
	}
	for _, b := range bufs {
		pkt := append([]byte(nil), b[offset:]...)
		select {
		case m.rxCh <- pkt:
		case <-m.closed:
			return 0, io.EOF
		}
	}
	return len(bufs), nil
}

func TestRelayBatchEndToEndAndErrorShutdown(t *testing.T) {
	srv := newTestIdentity(t, "node-a", 0x2001)
	cli := newTestIdentity(t, "node-b", 0x2002)
	discardLog := slog.New(slog.NewTextHandler(io.Discard, nil))

	srvTUNs := make(chan *mockBatchTUN, 4)
	placeholderReg := []RegistryNode{
		regNode(srv, RegistryEndpoint{ID: 0, Address: "127.0.0.1:1"}),
		regNode(cli),
	}
	srvNode, err := NewNode(&Config{
		Node:               srv.name,
		Listen:             "127.0.0.1:0",
		Identity:           IdentityConfig{PrivateKeyPath: srv.keyPath},
		Tunnel:             TunnelConfig{MTU: 1400},
		RouteAdvertisement: []string{"::/0"},
	}, WithLogger(discardLog), WithRegistry(placeholderReg), WithTUNOpener(func(opts tun.Options) (tun.Device, error) {
		dev := newMockBatchTUN(opts.Name, 16)
		srvTUNs <- dev
		return dev, nil
	}))
	if err != nil {
		t.Fatalf("NewNode(srv): %v", err)
	}

	sharedReg := []RegistryNode{
		regNode(srv, RegistryEndpoint{ID: 0, Address: srvNode.Addr().String()}),
		regNode(cli),
	}
	cliTUNs := make(chan *mockBatchTUN, 4)
	cliNode, err := NewNode(&Config{
		Node:               cli.name,
		Listen:             "127.0.0.1:0",
		Identity:           IdentityConfig{PrivateKeyPath: cli.keyPath},
		Tunnel:             TunnelConfig{MTU: 1400},
		RouteAdvertisement: []string{"::/0"},
	}, WithLogger(discardLog), WithRegistry(sharedReg), WithTUNOpener(func(opts tun.Options) (tun.Device, error) {
		dev := newMockBatchTUN(opts.Name, 16)
		cliTUNs <- dev
		return dev, nil
	}))
	if err != nil {
		t.Fatalf("NewNode(cli): %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srvErrCh := make(chan error, 1)
	cliErrCh := make(chan error, 1)
	go func() { srvErrCh <- srvNode.Run(ctx) }()
	go func() { cliErrCh <- cliNode.Run(ctx) }()

	var srvTUN, cliTUN *mockBatchTUN
	select {
	case srvTUN = <-srvTUNs:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for server batch TUN")
	}
	select {
	case cliTUN = <-cliTUNs:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for client batch TUN")
	}

	// Send a batch of 8 IPv6 packets with Hop Limit 64; verify hop limit is
	// preserved (compensated for connect-ip-go decrement) and all 8 arrive.
	src := netip.MustParseAddr("fd00::1")
	dst := netip.MustParseAddr("fd00::2")
	const count = 8
	batch := make([][]byte, count)
	for i := range count {
		batch[i] = buildIPv6Packet(src, dst, 64, []byte{byte(i), 0xaa, 0xbb})
	}
	cliTUN.txCh <- batch

	seen := make(map[byte]bool, count)
	deadline := time.After(5 * time.Second)
	for len(seen) < count {
		select {
		case pkt := <-srvTUN.rxCh:
			if len(pkt) != 43 {
				t.Fatalf("unexpected packet len %d", len(pkt))
			}
			if pkt[7] != 64 {
				t.Fatalf("hop limit = %d, want 64", pkt[7])
			}
			seen[pkt[40]] = true
		case <-deadline:
			t.Fatalf("timed out waiting for batched packets; got %d/%d", len(seen), count)
		}
	}

	// Inject a WriteBatch error on server TUN and verify clean shutdown without hang.
	srvTUN.mu.Lock()
	srvTUN.writeErr = errors.New("injected write error")
	srvTUN.mu.Unlock()
	cliTUN.txCh <- [][]byte{buildIPv6Packet(src, dst, 64, []byte{0xff})}

	select {
	case <-srvTUN.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("server batch TUN did not close after WriteBatch error")
	}

	cancel()
	<-srvErrCh
	<-cliErrCh
}
