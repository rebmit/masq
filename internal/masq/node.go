package masq

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	connectip "github.com/quic-go/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/rebmit/masq/internal/identity"
	"github.com/rebmit/masq/internal/tun"
)

const (
	dialTimeout        = 15 * time.Second
	minRetryBackoff    = time.Second
	maxRetryBackoff    = 30 * time.Second
	minHealthySession  = 5 * time.Second
	dualDialRaceWindow = 5 * time.Second
	maxPacketBufSize   = 65535
)

// Node runs a MASQUE CONNECT-IP endpoint and maintains one TUN interface per
// active (peer, endpointID) link.
type Node struct {
	cfg      *Config
	key      *identity.Key
	registry []RegistryNode // non-nil only when injected via WithRegistry
	log      *slog.Logger
	endpoint *Endpoint
	openTUN  tun.OpenFunc

	reloadMu sync.Mutex
	topoMu   sync.Mutex
	local    Peer
	peers    map[string]Peer
	dialers  map[sessionKey]*dialHandle
	runCtx   context.Context
	dialWG   sync.WaitGroup

	sessionMu sync.Mutex
	active    map[sessionKey]*activeSession
	attachWG  sync.WaitGroup
	sessionWG sync.WaitGroup
}

type dialHandle struct {
	address string
	cancel  context.CancelFunc
}

type sessionKey struct {
	peer       string
	endpointID uint16
}

type activeSession struct {
	session   *Session
	createdAt time.Time
	cancel    context.CancelFunc
	done      chan struct{}
}

// NodeOption customizes a Node (primarily for testing).
type NodeOption func(*Node)

// WithTUNOpener overrides the TUN opener (defaults to tun.Open).
func WithTUNOpener(fn tun.OpenFunc) NodeOption {
	return func(n *Node) { n.openTUN = fn }
}

// WithLogger sets the structured logger (defaults to slog.Default()).
func WithLogger(log *slog.Logger) NodeOption {
	return func(n *Node) { n.log = log }
}

// WithRegistry supplies an in-memory registry instead of reading cfg.RegistryPath.
func WithRegistry(nodes []RegistryNode) NodeOption {
	return func(n *Node) { n.registry = nodes }
}

// NewNode constructs a Node from cfg (applying defaults to a copy before
// validating), resolves its mesh topology from the shared registry, and starts
// listening on its UDP socket.
func NewNode(cfg *Config, opts ...NodeOption) (*Node, error) {
	if cfg == nil {
		return nil, errors.New("masq: config is required")
	}
	cfgCopy := *cfg
	cfgCopy.ApplyDefaults()
	n := &Node{
		cfg:     &cfgCopy,
		log:     slog.Default(),
		openTUN: tun.Open,
		peers:   make(map[string]Peer),
		dialers: make(map[sessionKey]*dialHandle),
		active:  make(map[sessionKey]*activeSession),
	}
	for _, opt := range opts {
		opt(n)
	}
	if err := n.cfg.Validate(); err != nil {
		return nil, err
	}
	if n.registry == nil && n.cfg.RegistryPath == "" {
		return nil, errors.New("config: registryPath is required")
	}

	key, err := identity.Load(n.cfg.Identity.PrivateKeyPath)
	if err != nil {
		return nil, err
	}
	n.key = key

	reg := n.registry
	if reg == nil {
		reg, err = LoadRegistry(n.cfg.RegistryPath)
		if err != nil {
			return nil, err
		}
	}
	topo, err := ResolveTopology(n.cfg, reg, key.Public)
	if err != nil {
		return nil, err
	}
	n.local = topo.Local
	for _, p := range topo.Peers {
		n.peers[p.Name] = p
	}

	localEndpoints := n.local.Endpoints
	if localEndpoints == nil {
		localEndpoints = []RegistryEndpoint{}
	}
	endpoint, err := ListenEndpoint(EndpointConfig{
		Name:           n.local.Name,
		ListenAddress:  n.cfg.Listen,
		Path:           n.cfg.Path,
		Key:            key,
		TLSCertPath:    n.cfg.TLS.CertPath,
		TLSKeyPath:     n.cfg.TLS.KeyPath,
		LocalEndpoints: localEndpoints,
		Peers:          topo.Peers,
		KeepAlive:      time.Duration(n.cfg.QUIC.KeepAlive),
		MaxIdleTimeout: time.Duration(n.cfg.QUIC.MaxIdleTimeout),
		Logger:         n.log,
	})
	if err != nil {
		return nil, err
	}
	n.endpoint = endpoint
	return n, nil
}

// Addr returns the local UDP address of the node's endpoint.
func (n *Node) Addr() net.Addr { return n.endpoint.Addr() }

// Run accepts inbound sessions, dials peer endpoints, and watches the registry
// file for hot reloads until ctx is canceled.
func (n *Node) Run(ctx context.Context) error {
	var wg sync.WaitGroup

	n.topoMu.Lock()
	n.runCtx = ctx
	for _, peer := range n.peers {
		for _, ep := range peer.Endpoints {
			n.startDialerLocked(peer, ep)
		}
	}
	n.topoMu.Unlock()

	wg.Add(1)
	go func() {
		defer wg.Done()
		n.acceptLoop(ctx)
	}()

	if n.registry == nil && n.cfg.RegistryPath != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n.watchRegistryLoop(ctx)
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		<-ctx.Done()
		if err := n.endpoint.Close(); err != nil {
			n.log.Warn("closing endpoint", "error", err)
		}
	}()

	wg.Wait()
	n.dialWG.Wait()
	n.attachWG.Wait()
	n.sessionWG.Wait()
	return nil
}

// ReloadRegistry reloads cfg.RegistryPath and applies a live diff to peer
// authentication, dial loops, and active sessions without disturbing unchanged
// peers or endpoints.
func (n *Node) ReloadRegistry() error {
	if n.cfg.RegistryPath == "" {
		return errors.New("masq: no registryPath configured")
	}
	reg, err := LoadRegistry(n.cfg.RegistryPath)
	if err != nil {
		return err
	}
	return n.ApplyRegistry(reg)
}

// ApplyRegistry validates nodes and applies a live diff to the running Node.
// Concurrent callers (e.g. SIGHUP and fsnotify) are serialized. Unchanged
// peers and endpoints keep their existing QUIC sessions and TUNs undisturbed.
func (n *Node) ApplyRegistry(nodes []RegistryNode) error {
	n.reloadMu.Lock()
	defer n.reloadMu.Unlock()

	topo, err := ResolveTopology(n.cfg, nodes, n.key.Public)
	if err != nil {
		return err
	}
	localEndpoints := topo.Local.Endpoints
	if localEndpoints == nil {
		localEndpoints = []RegistryEndpoint{}
	}
	if err := n.endpoint.SetPeers(topo.Peers, localEndpoints); err != nil {
		return err
	}

	newPeers := make(map[string]Peer, len(topo.Peers))
	for _, p := range topo.Peers {
		newPeers[p.Name] = p
	}
	newLocalEpIDs := buildEndpointIDSet(localEndpoints)

	var toClose []*activeSession

	n.topoMu.Lock()
	oldPeers := n.peers
	n.local = topo.Local
	n.peers = newPeers

	// 1. Identify peers removed, rotated, or whose node ID changed.
	dropPeerSessions := make(map[string]bool)
	for name, oldPeer := range oldPeers {
		newPeer, exists := newPeers[name]
		if !exists || oldPeer.ID != newPeer.ID || !oldPeer.PublicKey.Equal(newPeer.PublicKey) {
			dropPeerSessions[name] = true
		}
	}

	// 2. Stop dialers for removed/rotated/re-ID'd peers, removed endpoints, or changed addresses.
	desiredDialers := make(map[sessionKey]struct {
		peer Peer
		ep   RegistryEndpoint
	})
	for _, peer := range topo.Peers {
		for _, ep := range peer.Endpoints {
			desiredDialers[sessionKey{peer: peer.Name, endpointID: ep.ID}] = struct {
				peer Peer
				ep   RegistryEndpoint
			}{peer: peer, ep: ep}
		}
	}

	changedAddr := make(map[sessionKey]bool)
	for key, handle := range n.dialers {
		want, ok := desiredDialers[key]
		if !ok || dropPeerSessions[key.peer] || handle.address != want.ep.Address {
			handle.cancel()
			delete(n.dialers, key)
			if ok && handle.address != want.ep.Address {
				changedAddr[key] = true
			}
		}
	}

	// 3. Start dialers for newly added or address-changed endpoints.
	if n.runCtx != nil && n.runCtx.Err() == nil {
		for key, want := range desiredDialers {
			if _, exists := n.dialers[key]; !exists {
				n.startDialerLocked(want.peer, want.ep)
			}
		}
	}
	n.topoMu.Unlock()

	// 4. Close active sessions for removed/rotated/re-ID'd peers, removed local
	// endpoints (inbound), or address-changed outbound links.
	n.sessionMu.Lock()
	for key, act := range n.active {
		_, localEpValid := newLocalEpIDs[key.endpointID]
		if dropPeerSessions[key.peer] ||
			(act.session.Inbound && !localEpValid) ||
			(!act.session.Inbound && changedAddr[key]) {
			act.cancel()
			toClose = append(toClose, act)
		}
	}
	n.sessionMu.Unlock()

	for _, act := range toClose {
		_ = act.session.Close()
	}

	n.log.Info("reloaded registry", "peers", len(topo.Peers))
	return nil
}

func (n *Node) startDialerLocked(peer Peer, ep RegistryEndpoint) {
	key := sessionKey{peer: peer.Name, endpointID: ep.ID}
	dialCtx, cancel := context.WithCancel(n.runCtx)
	n.dialers[key] = &dialHandle{address: ep.Address, cancel: cancel}
	n.dialWG.Add(1)
	go func() {
		defer n.dialWG.Done()
		n.dialLoop(dialCtx, peer, ep)
	}()
}

func (n *Node) watchRegistryLoop(ctx context.Context) {
	if err := watchFiles(ctx, []string{n.cfg.RegistryPath}, n.log, func() {
		if err := n.ReloadRegistry(); err != nil {
			n.log.Warn("reload registry failed; keeping previous topology", "path", n.cfg.RegistryPath, "error", err)
		}
	}); err != nil {
		n.log.Warn("registry watcher stopped", "path", n.cfg.RegistryPath, "error", err)
	}
}

func (n *Node) acceptLoop(ctx context.Context) {
	for session := range n.endpoint.Accepted() {
		if ctx.Err() != nil {
			_ = session.Close()
			continue
		}
		n.attachWG.Add(1)
		go func(session *Session) {
			defer n.attachWG.Done()
			n.attach(ctx, session)
		}(session)
	}
}

func (n *Node) dialLoop(ctx context.Context, peer Peer, ep RegistryEndpoint) {
	key := sessionKey{peer: peer.Name, endpointID: ep.ID}
	backoff := minRetryBackoff
	for ctx.Err() == nil {
		if existing := n.currentSession(key); existing != nil {
			select {
			case <-existing.done:
			case <-ctx.Done():
				return
			}
			backoff = minRetryBackoff
			if !sleepCtx(ctx, minRetryBackoff) {
				return
			}
			continue
		}

		dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
		session, err := n.endpoint.Dial(dialCtx, peer.Name, ep.ID, ep.Address)
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			n.log.Debug("dial failed", "peer", peer.Name, "endpoint_id", ep.ID, "endpoint", ep.Address, "error", err)
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff = nextBackoff(backoff)
			continue
		}

		n.log.Info("session established", "peer", peer.Name, "endpoint_id", ep.ID, "endpoint", ep.Address, "inbound", false)
		started := time.Now()
		active := n.attach(ctx, session)
		if active == nil {
			if ctx.Err() != nil {
				return
			}
			if !sleepCtx(ctx, minRetryBackoff) {
				return
			}
			continue
		}
		select {
		case <-active.done:
		case <-ctx.Done():
			return
		}

		if time.Since(started) >= minHealthySession {
			backoff = minRetryBackoff
		}
		if !sleepCtx(ctx, backoff) {
			return
		}
		if time.Since(started) < minHealthySession {
			backoff = nextBackoff(backoff)
		}
	}
}

func (n *Node) currentSession(key sessionKey) *activeSession {
	n.sessionMu.Lock()
	defer n.sessionMu.Unlock()
	return n.active[key]
}

func (n *Node) isSessionStillAuthorized(session *Session) bool {
	n.topoMu.Lock()
	defer n.topoMu.Unlock()
	peer, ok := n.peers[session.Peer.Name]
	if !ok || peer.ID != session.Peer.ID || !peer.PublicKey.Equal(session.Peer.PublicKey) {
		return false
	}
	if session.Inbound {
		for _, ep := range n.local.Endpoints {
			if ep.ID == session.EndpointID {
				return true
			}
		}
		return false
	}
	return true
}

// attach installs session as the active session for its (peer, endpointID)
// link, preempting any previous session on that link and waiting for its TUN
// device to be released first.
func (n *Node) attach(parent context.Context, session *Session) *activeSession {
	key := sessionKey{peer: session.Peer.Name, endpointID: session.EndpointID}
	for {
		if parent.Err() != nil || !n.isSessionStillAuthorized(session) {
			_ = session.Close()
			return nil
		}
		n.sessionMu.Lock()
		old := n.active[key]
		if old == nil {
			ctx, cancel := context.WithCancel(parent)
			active := &activeSession{
				session:   session,
				createdAt: time.Now(),
				cancel:    cancel,
				done:      make(chan struct{}),
			}
			n.active[key] = active
			n.sessionWG.Add(1)
			n.sessionMu.Unlock()
			go func() {
				defer n.sessionWG.Done()
				n.runSession(ctx, active)
			}()
			return active
		}

		// Simultaneous dial tie-breaker: higher node ID prefers outbound.
		if old.session.Inbound != session.Inbound && time.Since(old.createdAt) < dualDialRaceWindow {
			n.topoMu.Lock()
			localID := n.local.ID
			n.topoMu.Unlock()
			preferOutbound := localID > session.Peer.ID
			oldIsPreferred := (!old.session.Inbound) == preferOutbound
			if oldIsPreferred {
				n.sessionMu.Unlock()
				n.log.Debug("dropping duplicate simultaneous session", "peer", key.peer, "endpoint_id", key.endpointID, "inbound", session.Inbound)
				_ = session.Close()
				return nil
			}
		}

		n.log.Info("replacing existing session", "peer", key.peer, "endpoint_id", key.endpointID, "new_inbound", session.Inbound)
		old.cancel()
		n.sessionMu.Unlock()

		// Close outside sessionMu to avoid blocking other links.
		_ = old.session.Close()
		select {
		case <-old.done:
		case <-parent.Done():
			_ = session.Close()
			return nil
		}
	}
}

func (n *Node) runSession(ctx context.Context, active *activeSession) {
	key := sessionKey{peer: active.session.Peer.Name, endpointID: active.session.EndpointID}
	defer func() {
		n.sessionMu.Lock()
		if n.active[key] == active {
			delete(n.active, key)
		}
		n.sessionMu.Unlock()
		active.cancel()
		close(active.done)
	}()
	n.handleSession(ctx, active.session)
}

func (n *Node) handleSession(ctx context.Context, session *Session) {
	log := n.log.With("peer", session.Peer.Name, "endpoint_id", session.EndpointID, "inbound", session.Inbound)
	defer session.Close()

	// Ensure context cancellation unblocks AdvertiseRoute as well as relay.
	stopSession := context.AfterFunc(ctx, func() {
		_ = session.Close()
	})
	defer stopSession()

	name := n.cfg.TunnelName(session.Peer.ID, session.EndpointID)
	if name == "" {
		log.Error("cannot derive tunnel name", "peer_id", session.Peer.ID, "endpoint_id", session.EndpointID)
		return
	}

	if err := session.Conn.AdvertiseRoute(routesFromPrefixes(n.cfg.Routes())); err != nil {
		log.Warn("failed to advertise routes", "error", err)
		return
	}

	dev, err := n.openTUN(tun.Options{
		Name: name,
		MTU:  n.cfg.Tunnel.MTU,
		VRF:  n.cfg.Tunnel.VRF,
	})
	if err != nil {
		log.Error("failed to open tunnel", "name", name, "error", err)
		return
	}
	defer dev.Close()

	stopDev := context.AfterFunc(ctx, func() {
		_ = dev.Close()
	})
	defer stopDev()

	log.Info("tunnel up", "name", name, "mtu", n.cfg.Tunnel.MTU, "vrf", n.cfg.Tunnel.VRF)

	if err := relay(dev, session.Conn, n.cfg.Tunnel.MTU, log); err != nil && !isNormalCloseError(err) && ctx.Err() == nil {
		log.Info("session ended", "error", err)
	} else {
		log.Info("session ended")
	}
}

var packetBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, tun.BatchOffset+maxPacketBufSize)
		return &b
	},
}

func getPacketBuf() *[]byte {
	bp := packetBufPool.Get().(*[]byte)
	*bp = (*bp)[:cap(*bp)]
	return bp
}

func putPacketBuf(bp *[]byte) {
	packetBufPool.Put(bp)
}

func relay(dev tun.Device, conn *connectip.Conn, mtu int, log *slog.Logger) error {
	if bdev, ok := dev.(tun.BatchDevice); ok && bdev.BatchSize() > 1 {
		return relayBatch(bdev, conn, mtu, log)
	}
	errCh := make(chan error, 2)

	// Outbound: TUN -> CONNECT-IP.
	go func() {
		buf := make([]byte, maxPacketBufSize)
		for {
			n, err := dev.Read(buf)
			if err != nil {
				errCh <- err
				return
			}
			pkt := buf[:n]
			compensateHopLimit(pkt)
			icmp, err := conn.WritePacket(pkt)
			if err != nil {
				// Treat fatal closed/transport errors as session termination;
				// log and drop single malformed packets if the conn is still open.
				if isFatalRelayError(err) {
					errCh <- err
					return
				}
				log.Debug("dropping outbound packet", "error", err)
				continue
			}
			if len(icmp) > 0 {
				if _, err := dev.Write(icmp); err != nil {
					errCh <- err
					return
				}
			}
		}
	}()

	// Inbound: CONNECT-IP -> TUN.
	go func() {
		buf := make([]byte, maxPacketBufSize)
		for {
			n, err := conn.ReadPacket(buf)
			if err != nil {
				errCh <- err
				return
			}
			if _, err := dev.Write(buf[:n]); err != nil {
				errCh <- err
				return
			}
		}
	}()

	err := <-errCh
	_ = dev.Close()
	_ = conn.Close()
	select {
	case <-errCh:
	case <-time.After(2 * time.Second):
	}
	return err
}

func relayBatch(dev tun.BatchDevice, conn *connectip.Conn, mtu int, log *slog.Logger) error {
	errCh := make(chan error, 3)
	done := make(chan struct{})
	var closeOnce sync.Once
	stop := func() {
		closeOnce.Do(func() {
			close(done)
			_ = dev.Close()
			_ = conn.Close()
		})
	}

	// Size TX buffers to the configured MTU (minimum 2048 B) rather than 64 KiB:
	// post-GSO segments from TUN never exceed MTU, avoiding ~8 MiB per session.
	txBufSize := min(max(mtu+64, 2048), maxPacketBufSize)

	var wg sync.WaitGroup

	// Outbound: TUN -> CONNECT-IP (batched for kernel GSO).
	wg.Add(1)
	go func() {
		defer wg.Done()
		txBatch := dev.BatchSize()
		bufs := make([][]byte, txBatch)
		sizes := make([]int, txBatch)
		for i := range bufs {
			bufs[i] = make([]byte, tun.BatchOffset+txBufSize)
		}
		icmpBuf := [][]byte{make([]byte, tun.BatchOffset+txBufSize)}
		for {
			n, err := dev.ReadBatch(bufs, sizes, tun.BatchOffset)
			if err != nil {
				errCh <- err
				stop()
				return
			}
			for i := range n {
				pkt := bufs[i][tun.BatchOffset : tun.BatchOffset+sizes[i]]
				compensateHopLimit(pkt)
				icmp, err := conn.WritePacket(pkt)
				if err != nil {
					if isFatalRelayError(err) {
						errCh <- err
						stop()
						return
					}
					log.Debug("dropping outbound packet", "error", err)
					continue
				}
				if len(icmp) > 0 {
					if needed := tun.BatchOffset + len(icmp); cap(icmpBuf[0]) < needed {
						icmpBuf[0] = make([]byte, needed)
					}
					copy(icmpBuf[0][tun.BatchOffset:], icmp)
					icmpBuf[0] = icmpBuf[0][:tun.BatchOffset+len(icmp)]
					_, err := dev.WriteBatch(icmpBuf, tun.BatchOffset)
					icmpBuf[0] = icmpBuf[0][:cap(icmpBuf[0])]
					if err != nil {
						errCh <- err
						stop()
						return
					}
				}
			}
		}
	}()

	// Inbound: CONNECT-IP -> TUN (batched for kernel GRO).
	rxBatch := min(dev.BatchSize(), 64)
	type rxItem struct {
		bp  *[]byte
		len int
	}
	rxCh := make(chan rxItem, rxBatch)

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(rxCh)
		for {
			bp := getPacketBuf()
			n, err := conn.ReadPacket((*bp)[tun.BatchOffset:])
			if err != nil {
				putPacketBuf(bp)
				errCh <- err
				stop()
				return
			}
			select {
			case rxCh <- rxItem{bp: bp, len: tun.BatchOffset + n}:
			case <-done:
				putPacketBuf(bp)
				return
			}
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		ptrs := make([]*[]byte, 0, rxBatch)
		bufs := make([][]byte, 0, rxBatch)
		for item := range rxCh {
			ptrs = append(ptrs, item.bp)
			bufs = append(bufs, (*item.bp)[:item.len])
			for len(bufs) < rxBatch {
				select {
				case next, ok := <-rxCh:
					if !ok {
						goto flush
					}
					ptrs = append(ptrs, next.bp)
					bufs = append(bufs, (*next.bp)[:next.len])
				default:
					goto flush
				}
			}
		flush:
			_, err := dev.WriteBatch(bufs, tun.BatchOffset)
			for i, bp := range ptrs {
				putPacketBuf(bp)
				ptrs[i] = nil
				bufs[i] = nil
			}
			ptrs = ptrs[:0]
			bufs = bufs[:0]
			if err != nil {
				errCh <- err
				stop()
				for rem := range rxCh {
					putPacketBuf(rem.bp)
				}
				return
			}
		}
	}()

	err := <-errCh
	stop()
	wg.Wait()
	return err
}

func isNormalCloseError(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, os.ErrClosed) || errors.Is(err, context.Canceled) {
		return true
	}
	var appErr *quic.ApplicationError
	if errors.As(err, &appErr) && appErr.ErrorCode == quic.ApplicationErrorCode(http3.ErrCodeNoError) {
		return true
	}
	return false
}

func isFatalRelayError(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrClosed) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var appErr *quic.ApplicationError
	if errors.As(err, &appErr) {
		return true
	}
	var transportErr *quic.TransportError
	if errors.As(err, &transportErr) {
		return true
	}
	var idleErr *quic.IdleTimeoutError
	if errors.As(err, &idleErr) {
		return true
	}
	var resetErr *quic.StatelessResetError
	if errors.As(err, &resetErr) {
		return true
	}
	var verErr *quic.VersionNegotiationError
	if errors.As(err, &verErr) {
		return true
	}
	return false
}

// compensateHopLimit increments IPv4 TTL or IPv6 Hop Limit by 1 before passing
// the packet to connect-ip-go, which models the tunnel as a router hop and
// decrements TTL/Hop Limit (dropping packets with value <= 1).
//
// For IPv4, the header checksum is also updated incrementally (RFC 1624) so
// that the packet remains checksum-valid regardless of whether the underlying
// library updates the checksum incrementally or recomputes it from scratch.
func compensateHopLimit(pkt []byte) {
	if len(pkt) < 1 {
		return
	}
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < 20 {
			return
		}
		if ttl := pkt[8]; ttl > 0 && ttl < 255 {
			pkt[8] = ttl + 1
			// Byte 8 is the high byte of the 16-bit big-endian word pkt[8:10],
			// so incrementing TTL by 1 adds 0x0100 to the one's-complement sum.
			sum := uint32(^binary.BigEndian.Uint16(pkt[10:12])) + 0x0100
			sum = (sum & 0xffff) + (sum >> 16)
			binary.BigEndian.PutUint16(pkt[10:12], ^uint16(sum))
		}
	case 6:
		if len(pkt) < 40 {
			return
		}
		if hl := pkt[7]; hl > 0 && hl < 255 {
			pkt[7] = hl + 1
		}
	}
}

func routesFromPrefixes(prefixes []netip.Prefix) []connectip.IPRoute {
	routes := make([]connectip.IPRoute, 0, len(prefixes))
	for _, prefix := range prefixes {
		routes = append(routes, connectip.IPRoute{
			StartIP:    prefix.Addr(),
			EndIP:      lastAddr(prefix),
			IPProtocol: 0, // all protocols
		})
	}
	// RFC 9484 / connect-ip-go requires IPv4 routes before IPv6 routes.
	slices.SortFunc(routes, func(a, b connectip.IPRoute) int {
		if a.StartIP.Is4() != b.StartIP.Is4() {
			if a.StartIP.Is4() {
				return -1
			}
			return 1
		}
		if c := a.StartIP.Compare(b.StartIP); c != 0 {
			return c
		}
		return a.EndIP.Compare(b.EndIP)
	})
	return routes
}

func lastAddr(prefix netip.Prefix) netip.Addr {
	addr := prefix.Addr()
	raw := addr.AsSlice()
	hostBits := addr.BitLen() - prefix.Bits()
	for i := len(raw) - 1; i >= 0 && hostBits > 0; i-- {
		take := min(hostBits, 8)
		raw[i] |= byte((1 << take) - 1)
		hostBits -= take
	}
	if addr.Is4() {
		return netip.AddrFrom4([4]byte(raw))
	}
	return netip.AddrFrom16([16]byte(raw))
}

func nextBackoff(current time.Duration) time.Duration {
	if next := current * 2; next <= maxRetryBackoff {
		return next
	}
	return maxRetryBackoff
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
