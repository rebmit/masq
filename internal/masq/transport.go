package masq

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	connectip "github.com/quic-go/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"

	"github.com/rebmit/masq/internal/identity"
)

const (
	// InitialPacketSize matches connect-ip-go's default so 1400-byte inner IP
	// packets fit cleanly within 1492/1500 outer MTUs.
	InitialPacketSize = 1350

	maxIncomingStreams    = 16
	maxIncomingUniStreams = 16
)

// pqCurvePreferences enforces hybrid post-quantum key exchange for TLS 1.3
// connections, preventing downgrade to classical-only key exchange.
var pqCurvePreferences = []tls.CurveID{
	tls.SecP384r1MLKEM1024,
	tls.X25519MLKEM768,
	tls.SecP256r1MLKEM768,
}

// Session is an authenticated, established CONNECT-IP session with a peer on a
// specific endpoint ID.
type Session struct {
	Peer       Peer
	EndpointID uint16
	Conn       *connectip.Conn
	Inbound    bool

	closeOnce sync.Once
	closeFn   func() error
}

// Close terminates the CONNECT-IP stream and its underlying QUIC connection.
func (s *Session) Close() error {
	var err error
	s.closeOnce.Do(func() {
		err = s.Conn.Close()
		if s.closeFn != nil {
			if extra := s.closeFn(); extra != nil && err == nil {
				err = extra
			}
		}
	})
	return err
}

// EndpointConfig configures a single-socket MASQUE CONNECT-IP Endpoint.
type EndpointConfig struct {
	Name           string
	ListenAddress  string
	Path           string
	Key            *identity.Key
	TLSCertPath    string
	TLSKeyPath     string
	LocalEndpoints []RegistryEndpoint
	Peers          []Peer
	KeepAlive      time.Duration
	MaxIdleTimeout time.Duration
	RateLimit      RateLimitConfig
	Logger         *slog.Logger
}

// Endpoint owns one UDP socket and its shared quic.Transport, handling both
// incoming CONNECT-IP proxy requests and outgoing CONNECT-IP dials.
type Endpoint struct {
	log            *slog.Logger
	name           string
	path           string
	key            *identity.Key
	serverCert     tls.Certificate
	certReloader   *certReloader
	clientCert     tls.Certificate
	keepAlive      time.Duration
	maxIdleTimeout time.Duration

	peerMu           sync.RWMutex
	byName           map[string]Peer
	localEndpointIDs map[uint16]struct{}
	checkLocalEpIDs  bool

	accepted chan *Session

	packetConn net.PacketConn
	transport  *quic.Transport
	listener   *quic.Listener
	server     *http3.Server
	proxy      connectip.Proxy

	ctx       context.Context
	cancel    context.CancelFunc
	closeMu   sync.RWMutex
	closed    bool
	closeOnce sync.Once
	closeErr  error
	wg        sync.WaitGroup
}

type quicConnContextKey struct{}

// ListenEndpoint binds the UDP socket and starts serving incoming CONNECT-IP
// sessions.
func ListenEndpoint(cfg EndpointConfig) (*Endpoint, error) {
	if cfg.Key == nil {
		return nil, errors.New("masq: key is required")
	}
	if err := identity.ValidateNodeName(cfg.Name); err != nil {
		return nil, fmt.Errorf("masq: invalid local node name: %w", err)
	}
	path := cfg.Path
	if path == "" {
		path = DefaultPath
	}
	keepAlive := cfg.KeepAlive
	if keepAlive <= 0 {
		keepAlive = DefaultKeepAlive
	}
	maxIdle := cfg.MaxIdleTimeout
	if maxIdle <= 0 {
		maxIdle = DefaultMaxIdleTimeout
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}

	byName, err := buildPeerMap(cfg.Peers)
	if err != nil {
		return nil, err
	}

	if (cfg.TLSCertPath == "") != (cfg.TLSKeyPath == "") {
		return nil, errors.New("masq: TLSCertPath and TLSKeyPath must both be set or both be empty")
	}

	var serverTLS *tls.Config
	var serverCert tls.Certificate
	var reloader *certReloader
	if cfg.TLSCertPath != "" {
		var err error
		reloader, err = newCertReloader(cfg.TLSCertPath, cfg.TLSKeyPath, log)
		if err != nil {
			return nil, err
		}
		serverTLS = &tls.Config{
			GetCertificate:         reloader.GetCertificate,
			ClientAuth:             tls.RequireAnyClientCert,
			MinVersion:             tls.VersionTLS13,
			SessionTicketsDisabled: true,
			CurvePreferences:       pqCurvePreferences,
		}
	} else {
		var err error
		serverCert, err = identity.NewServerCertificate()
		if err != nil {
			return nil, fmt.Errorf("masq: create server TLS certificate: %w", err)
		}
		serverTLS = &tls.Config{
			Certificates:           []tls.Certificate{serverCert},
			ClientAuth:             tls.RequireAnyClientCert,
			MinVersion:             tls.VersionTLS13,
			SessionTicketsDisabled: true,
			CurvePreferences:       pqCurvePreferences,
		}
	}
	clientCert, err := cfg.Key.NewClientCertificate(cfg.Name)
	if err != nil {
		if reloader != nil {
			reloader.Close()
		}
		return nil, fmt.Errorf("masq: create client TLS certificate: %w", err)
	}

	packetConn, err := net.ListenPacket("udp", cfg.ListenAddress)
	if err != nil {
		if reloader != nil {
			reloader.Close()
		}
		return nil, fmt.Errorf("masq: listen %s: %w", cfg.ListenAddress, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	limiter := newHandshakeLimiter(cfg.RateLimit)
	e := &Endpoint{
		log:              log,
		name:             cfg.Name,
		path:             path,
		key:              cfg.Key,
		serverCert:       serverCert,
		certReloader:     reloader,
		clientCert:       clientCert,
		keepAlive:        keepAlive,
		maxIdleTimeout:   maxIdle,
		byName:           byName,
		localEndpointIDs: buildEndpointIDSet(cfg.LocalEndpoints),
		checkLocalEpIDs:  cfg.LocalEndpoints != nil,
		accepted:         make(chan *Session, 16),
		packetConn:       packetConn,
		ctx:              ctx,
		cancel:           cancel,
	}
	resetKey := quic.StatelessResetKey(cfg.Key.Private.DeriveStatelessResetKey())
	e.transport = &quic.Transport{
		Conn:                packetConn,
		StatelessResetKey:   &resetKey,
		VerifySourceAddress: limiter.RequireValidation,
	}

	serverTLS.VerifyPeerCertificate = e.verifyClientCert
	listener, err := e.transport.Listen(http3.ConfigureTLSConfig(serverTLS), e.quicConfig())
	if err != nil {
		cancel()
		if reloader != nil {
			reloader.Close()
		}
		_ = e.transport.Close()
		_ = packetConn.Close()
		return nil, fmt.Errorf("masq: listen QUIC: %w", err)
	}
	e.listener = listener

	mux := http.NewServeMux()
	mux.HandleFunc(path, e.handleConnectIP)
	e.server = &http3.Server{
		Handler:         mux,
		EnableDatagrams: true,
		ConnContext: func(ctx context.Context, conn *quic.Conn) context.Context {
			return context.WithValue(ctx, quicConnContextKey{}, conn)
		},
	}

	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		if err := e.server.ServeListener(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("HTTP/3 server stopped", "error", err)
		}
	}()

	log.Info("listening", "address", packetConn.LocalAddr().String(), "path", path)
	return e, nil
}

// Accepted returns the channel delivering authenticated inbound sessions.
func (e *Endpoint) Accepted() <-chan *Session { return e.accepted }

// Addr returns the local UDP address of the endpoint.
func (e *Endpoint) Addr() net.Addr { return e.packetConn.LocalAddr() }

// SetPeers atomically replaces the authenticated peer table and allowed local
// endpoint IDs (for hot reloads).
func (e *Endpoint) SetPeers(peers []Peer, localEndpoints []RegistryEndpoint) error {
	byName, err := buildPeerMap(peers)
	if err != nil {
		return err
	}
	epIDs := buildEndpointIDSet(localEndpoints)
	e.peerMu.Lock()
	e.byName = byName
	e.localEndpointIDs = epIDs
	e.checkLocalEpIDs = localEndpoints != nil
	e.peerMu.Unlock()
	return nil
}

func buildEndpointIDSet(endpoints []RegistryEndpoint) map[uint16]struct{} {
	set := make(map[uint16]struct{}, len(endpoints))
	for _, ep := range endpoints {
		set[ep.ID] = struct{}{}
	}
	return set
}

func (e *Endpoint) isAllowedLocalEndpoint(epID uint16) bool {
	e.peerMu.RLock()
	defer e.peerMu.RUnlock()
	if !e.checkLocalEpIDs {
		return true
	}
	_, ok := e.localEndpointIDs[epID]
	return ok
}

func (e *Endpoint) lookupPeer(name string) (Peer, bool) {
	e.peerMu.RLock()
	peer, ok := e.byName[name]
	e.peerMu.RUnlock()
	return peer, ok
}

func buildPeerMap(peers []Peer) (map[string]Peer, error) {
	byName := make(map[string]Peer, len(peers))
	byMLDSA := make(map[string]struct{}, len(peers))
	for _, peer := range peers {
		if err := identity.ValidateNodeName(peer.Name); err != nil {
			return nil, fmt.Errorf("masq: invalid peer name: %w", err)
		}
		if peer.PublicKey == nil {
			return nil, fmt.Errorf("masq: peer %q has no public key", peer.Name)
		}
		if _, dup := byName[peer.Name]; dup {
			return nil, fmt.Errorf("masq: duplicate peer name %q", peer.Name)
		}
		mldsaID := string(peer.PublicKey.MLDSA.Bytes())
		if _, dup := byMLDSA[mldsaID]; dup {
			return nil, fmt.Errorf("masq: duplicate ML-DSA key for peer %q", peer.Name)
		}
		byName[peer.Name] = peer
		byMLDSA[mldsaID] = struct{}{}
	}
	return byName, nil
}

// Close shuts down the HTTP/3 server, QUIC listener, transport, and UDP socket.
// Concurrent and repeated callers block until shutdown completes and receive
// the same error.
func (e *Endpoint) Close() error {
	e.closeOnce.Do(func() {
		e.closeMu.Lock()
		e.closed = true
		e.closeMu.Unlock()

		e.cancel()
		var errs []error
		if e.server != nil {
			if err := e.server.Close(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errs = append(errs, err)
			}
		}
		if e.listener != nil {
			if err := e.listener.Close(); err != nil && !errors.Is(err, quic.ErrServerClosed) {
				errs = append(errs, err)
			}
		}
		if err := e.transport.Close(); err != nil {
			errs = append(errs, err)
		}
		if err := e.packetConn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}

		if e.certReloader != nil {
			e.certReloader.Close()
		}
		// Wait for ServeListener and all active handleConnectIP handlers before
		// closing e.accepted so no handler can send on a closed channel.
		e.wg.Wait()
		close(e.accepted)
		e.closeErr = errors.Join(errs...)
	})
	return e.closeErr
}

// Dial establishes an authenticated CONNECT-IP session to peerName's endpointID
// at address.
func (e *Endpoint) Dial(ctx context.Context, peerName string, endpointID uint16, endpoint string) (*Session, error) {
	peer, ok := e.lookupPeer(peerName)
	if !ok {
		return nil, fmt.Errorf("masq: unknown peer %q", peerName)
	}
	if endpoint == "" {
		return nil, fmt.Errorf("masq: empty endpoint for peer %q", peerName)
	}
	udpAddr, err := net.ResolveUDPAddr("udp", endpoint)
	if err != nil {
		return nil, fmt.Errorf("masq: resolve endpoint %q: %w", endpoint, err)
	}

	serverName := ""
	if host, _, err := net.SplitHostPort(endpoint); err == nil && net.ParseIP(host) == nil {
		serverName = host
	}
	qconn, err := e.transport.Dial(ctx, udpAddr, e.clientTLSConfig(serverName), e.quicConfig())
	if err != nil {
		return nil, fmt.Errorf("masq: dial %q (%s): %w", peer.Name, endpoint, err)
	}
	closeQUIC := func() error {
		return qconn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
	}
	fail := func(err error) (*Session, error) {
		_ = closeQUIC()
		return nil, err
	}

	exporter, err := identity.Exporter(qconn.ConnectionState().TLS)
	if err != nil {
		return fail(err)
	}
	sig, err := e.key.SignTranscript(identity.RoleClient, e.name, endpointID, exporter)
	if err != nil {
		return fail(fmt.Errorf("masq: sign client identity transcript: %w", err))
	}

	template, err := uritemplate.New("https://" + endpoint + e.path)
	if err != nil {
		return fail(fmt.Errorf("masq: build URI template for %q: %w", endpoint, err))
	}
	req, err := connectip.NewRequest(ctx, template)
	if err != nil {
		return fail(fmt.Errorf("masq: create CONNECT-IP request: %w", err))
	}
	req.Header().Set(identity.Header, identity.EncodeHeader(e.name, endpointID, sig))

	tr := &connectip.Transport{}
	clientConn, err := tr.NewClientConn(qconn)
	if err != nil {
		return fail(fmt.Errorf("masq: create CONNECT-IP client: %w", err))
	}
	ipConn, rsp, err := clientConn.Dial(req)
	if err != nil {
		if rsp != nil {
			return fail(fmt.Errorf("masq: peer %q rejected CONNECT-IP: %s", peer.Name, rsp.Status))
		}
		return fail(fmt.Errorf("masq: CONNECT-IP dial %q: %w", peer.Name, err))
	}

	if err := e.verifyServerResponse(peer, endpointID, qconn, rsp); err != nil {
		_ = ipConn.Close()
		return fail(err)
	}
	return &Session{
		Peer:       peer,
		EndpointID: endpointID,
		Conn:       ipConn,
		Inbound:    false,
		closeFn:    closeQUIC,
	}, nil
}

func (e *Endpoint) verifyServerResponse(peer Peer, expectedEndpointID uint16, qconn *quic.Conn, rsp *http.Response) error {
	header := rsp.Header.Get(identity.Header)
	if header == "" {
		return errors.New("masq: server omitted identity header")
	}
	name, epID, sig, err := identity.DecodeHeader(header)
	if err != nil {
		return fmt.Errorf("masq: invalid server identity header: %w", err)
	}
	if name != peer.Name {
		return fmt.Errorf("masq: server claimed name %q, expected %q", name, peer.Name)
	}
	if epID != expectedEndpointID {
		return fmt.Errorf("masq: server claimed endpoint id %d, expected %d", epID, expectedEndpointID)
	}
	exporter, err := identity.Exporter(qconn.ConnectionState().TLS)
	if err != nil {
		return err
	}
	if err := peer.PublicKey.VerifyTranscript(identity.RoleServer, peer.Name, epID, exporter, sig); err != nil {
		return fmt.Errorf("masq: server %q failed composite verification: %w", peer.Name, err)
	}
	return nil
}

func (e *Endpoint) clientTLSConfig(serverName string) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{e.clientCert},
		ServerName:   serverName,
		// Server identity is authenticated via verifyServerResponse over the
		// TLS exporter channel binding (regardless of whether the server uses
		// an ephemeral self-signed cert or an external CA/Let's Encrypt cert).
		InsecureSkipVerify:     true, //nolint:gosec
		NextProtos:             []string{http3.NextProtoH3},
		MinVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		CurvePreferences:       pqCurvePreferences,
	}
}

func (e *Endpoint) peerPublicKey(name string) (*identity.CompositePublicKey, bool) {
	peer, ok := e.lookupPeer(name)
	if !ok {
		return nil, false
	}
	return peer.PublicKey, true
}

func (e *Endpoint) verifyClientCert(rawCerts [][]byte, _ [][]*x509.Certificate) error {
	if len(rawCerts) == 0 {
		return errors.New("masq: client did not present a certificate")
	}
	cert, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return fmt.Errorf("masq: parse client certificate: %w", err)
	}
	_, err = identity.VerifyClientCertificate(cert, e.peerPublicKey)
	return err
}

func (e *Endpoint) verifyClientRequest(conn *quic.Conn, header string) (Peer, uint16, []byte, error) {
	certs := conn.ConnectionState().TLS.PeerCertificates
	if len(certs) == 0 {
		return Peer{}, 0, nil, errors.New("masq: client did not present a certificate")
	}
	certPeerName, err := identity.VerifyClientCertificate(certs[0], e.peerPublicKey)
	if err != nil {
		return Peer{}, 0, nil, err
	}
	name, epID, sig, err := identity.DecodeHeader(header)
	if err != nil {
		return Peer{}, 0, nil, fmt.Errorf("masq: invalid client identity header: %w", err)
	}
	if name != certPeerName {
		return Peer{}, 0, nil, fmt.Errorf("masq: identity header peer %q does not match mTLS peer %q", name, certPeerName)
	}
	peer, ok := e.lookupPeer(name)
	if !ok {
		return Peer{}, 0, nil, fmt.Errorf("masq: unknown peer %q", name)
	}
	if !e.isAllowedLocalEndpoint(epID) {
		return Peer{}, 0, nil, fmt.Errorf("masq: peer %q requested unknown local endpoint id %d", name, epID)
	}
	exporter, err := identity.Exporter(conn.ConnectionState().TLS)
	if err != nil {
		return Peer{}, 0, nil, err
	}
	if err := peer.PublicKey.VerifyTranscript(identity.RoleClient, peer.Name, epID, exporter, sig); err != nil {
		return Peer{}, 0, nil, fmt.Errorf("masq: peer %q failed composite verification: %w", peer.Name, err)
	}
	return peer, epID, exporter, nil
}

func (e *Endpoint) handleConnectIP(w http.ResponseWriter, r *http.Request) {
	e.closeMu.RLock()
	if e.closed {
		e.closeMu.RUnlock()
		http.Error(w, "server closing", http.StatusServiceUnavailable)
		return
	}
	e.wg.Add(1)
	e.closeMu.RUnlock()
	defer e.wg.Done()

	conn, ok := r.Context().Value(quicConnContextKey{}).(*quic.Conn)
	if !ok || conn == nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	peer, epID, exporter, err := e.verifyClientRequest(conn, r.Header.Get(identity.Header))
	if err != nil {
		e.log.Warn("rejecting CONNECT-IP request", "remote", conn.RemoteAddr().String(), "error", err)
		http.NotFound(w, r)
		return
	}

	template, err := uritemplate.New("https://" + r.Host + r.URL.Path)
	if err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	req, err := connectip.ParseProxyRequest(r, template)
	if err != nil {
		var parseErr *connectip.ProxyRequestParseError
		if errors.As(err, &parseErr) {
			http.Error(w, parseErr.Err.Error(), parseErr.HTTPStatus)
			return
		}
		e.log.Warn("invalid CONNECT-IP request", "peer", peer.Name, "endpoint_id", epID, "error", err)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	sig, err := e.key.SignTranscript(identity.RoleServer, e.name, epID, exporter)
	if err != nil {
		e.log.Warn("failed to sign server identity transcript", "peer", peer.Name, "endpoint_id", epID, "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set(identity.Header, identity.EncodeHeader(e.name, epID, sig))

	ipConn, err := e.proxy.Proxy(w, req)
	if err != nil {
		e.log.Warn("failed to establish CONNECT-IP session", "peer", peer.Name, "endpoint_id", epID, "error", err)
		return
	}

	session := &Session{
		Peer:       peer,
		EndpointID: epID,
		Conn:       ipConn,
		Inbound:    true,
		closeFn: func() error {
			return conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
		},
	}

	select {
	case e.accepted <- session:
	case <-e.ctx.Done():
		_ = session.Close()
	default:
		e.log.Warn("dropping inbound session: accept queue full", "peer", peer.Name, "endpoint_id", epID)
		_ = session.Close()
	}
}

func (e *Endpoint) quicConfig() *quic.Config {
	return &quic.Config{
		EnableDatagrams:       true,
		InitialPacketSize:     InitialPacketSize,
		KeepAlivePeriod:       e.keepAlive,
		MaxIdleTimeout:        e.maxIdleTimeout,
		MaxIncomingStreams:    maxIncomingStreams,
		MaxIncomingUniStreams: maxIncomingUniStreams,
		CongestionControl:     quic.CongestionControlNone,
	}
}
