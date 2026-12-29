// Package masq implements the MASQUE CONNECT-IP (RFC 9484) endpoint node,
// including shared registry configuration, single-socket QUIC/HTTP3
// transport, mutual composite authentication, and per-endpoint Linux TUN
// session management.
package masq

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/rebmit/masq/internal/identity"
	"github.com/rebmit/masq/internal/tun"
)

const (
	DefaultListen         = "[::]:443"
	DefaultPath           = "/connect-ip"
	DefaultTunnelPattern  = "masq%04xx%x"
	DefaultTunnelMTU      = 1400
	DefaultKeepAlive      = 10 * time.Second
	DefaultMaxIdleTimeout = 30 * time.Second
)

// Duration is a time.Duration encoded as a Go duration string in JSON (e.g. "10s").
type Duration time.Duration

// UnmarshalText parses a Go duration string.
func (d *Duration) UnmarshalText(text []byte) error {
	parsed, err := time.ParseDuration(string(text))
	if err != nil {
		return err
	}
	*d = Duration(parsed)
	return nil
}

// MarshalText formats the duration as a Go duration string.
func (d Duration) MarshalText() ([]byte, error) {
	return []byte(time.Duration(d).String()), nil
}

// Config is the per-node local JSON configuration for masq.
// Peer identities and endpoints are loaded from the shared registry file.
type Config struct {
	Node               string         `json:"node"`
	Listen             string         `json:"listen"`
	Path               string         `json:"path,omitempty"`
	Identity           IdentityConfig `json:"identity"`
	RegistryPath       string         `json:"registryPath"`
	TLS                TLSConfig      `json:"tls,omitempty"`
	Tunnel             TunnelConfig   `json:"tunnel"`
	QUIC               QUICConfig     `json:"quic,omitempty"`
	RouteAdvertisement []string       `json:"routeAdvertisement"`
}

// IdentityConfig locates the local node's RFC 10073 composite private key.
type IdentityConfig struct {
	PrivateKeyPath string `json:"privateKeyPath"`
}

// TLSConfig optionally configures an external server TLS certificate and
// private key with automatic hot-reloading. When omitted, an ephemeral
// self-signed P-384 certificate is generated at startup.
type TLSConfig struct {
	CertPath string `json:"certPath,omitempty"`
	KeyPath  string `json:"keyPath,omitempty"`
}

// TunnelConfig configures per-endpoint Linux TUN interfaces.
type TunnelConfig struct {
	// Pattern is a fmt format string taking (peerID uint32, endpointID uint16).
	Pattern string `json:"pattern"`
	MTU     int    `json:"mtu"`
	VRF     string `json:"vrf"`
}

// QUICConfig optionally overrides QUIC keep-alive and idle timeout durations.
type QUICConfig struct {
	KeepAlive      Duration `json:"keepAlive,omitempty"`
	MaxIdleTimeout Duration `json:"maxIdleTimeout,omitempty"`
}

// RegistryNode describes one participant in the shared mesh registry.json.
type RegistryNode struct {
	Name         string             `json:"name"`
	ID           uint32             `json:"id"`
	PublicKeyPEM string             `json:"publicKeyPem"`
	Endpoints    []RegistryEndpoint `json:"endpoints"`
}

// RegistryEndpoint describes a single dialable UDP endpoint (e.g. IPv4 or IPv6)
// of a node in the shared registry. Each endpoint gets its own TUN interface so
// upper-layer routing protocols (such as Babel) can measure RTT per underlay.
type RegistryEndpoint struct {
	ID      uint16 `json:"id"`
	Address string `json:"address"`
}

// Peer is a validated node parsed from the shared registry.
type Peer struct {
	Name      string
	ID        uint32
	PublicKey *identity.CompositePublicKey
	Endpoints []RegistryEndpoint
}

// Topology is the resolved mesh view for a specific local node.
type Topology struct {
	Local Peer
	Peers []Peer
}

// LoadConfig reads, decodes, applies defaults to, and validates a local JSON config.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: read: %w", err)
	}
	return ParseConfig(data)
}

// ParseConfig decodes, applies defaults to, and validates a local JSON config.
func ParseConfig(data []byte) (*Config, error) {
	var cfg Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("config: decode: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("config: unexpected trailing data after JSON object")
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// LoadRegistry reads, decodes, and validates a shared registry.json file.
func LoadRegistry(path string) ([]RegistryNode, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("registry: read: %w", err)
	}
	return ParseRegistry(data)
}

// ParseRegistry decodes and validates a shared registry JSON array.
func ParseRegistry(data []byte) ([]RegistryNode, error) {
	var nodes []RegistryNode
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&nodes); err != nil {
		return nil, fmt.Errorf("registry: decode: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("registry: unexpected trailing data after JSON array")
	}
	if err := ValidateRegistry(nodes); err != nil {
		return nil, err
	}
	return nodes, nil
}

// ApplyDefaults populates omitted optional fields with defaults.
func (c *Config) ApplyDefaults() {
	if c.Listen == "" {
		c.Listen = DefaultListen
	}
	if c.Path == "" {
		c.Path = DefaultPath
	}
	if c.Tunnel.Pattern == "" {
		c.Tunnel.Pattern = DefaultTunnelPattern
	}
	if c.Tunnel.MTU == 0 {
		c.Tunnel.MTU = DefaultTunnelMTU
	}
	if c.QUIC.KeepAlive == 0 {
		c.QUIC.KeepAlive = Duration(DefaultKeepAlive)
	}
	if c.QUIC.MaxIdleTimeout == 0 {
		c.QUIC.MaxIdleTimeout = Duration(DefaultMaxIdleTimeout)
	}
}

// Validate checks all local configuration fields.
func (c *Config) Validate() error {
	if err := identity.ValidateNodeName(c.Node); err != nil {
		return fmt.Errorf("config: node: %w", err)
	}
	if _, err := net.ResolveUDPAddr("udp", c.Listen); err != nil {
		return fmt.Errorf("config: invalid listen address %q: %w", c.Listen, err)
	}
	if !strings.HasPrefix(c.Path, "/") || strings.ContainsAny(c.Path, " \t\r\n{}") {
		return fmt.Errorf("config: invalid path %q", c.Path)
	}
	if c.Identity.PrivateKeyPath == "" {
		return errors.New("config: identity.privateKeyPath is required")
	}
	if (c.TLS.CertPath == "") != (c.TLS.KeyPath == "") {
		return errors.New("config: tls.certPath and tls.keyPath must either both be set or both be omitted")
	}
	if c.Tunnel.MTU < 1280 || c.Tunnel.MTU > 65535 {
		return fmt.Errorf("config: tunnel.mtu %d out of range [1280, 65535]", c.Tunnel.MTU)
	}
	if c.Tunnel.VRF != "" {
		if err := tun.ValidateName(c.Tunnel.VRF); err != nil {
			return fmt.Errorf("config: tunnel.vrf: %w", err)
		}
	}
	if c.TunnelName(0xffff, 0) == "" {
		return fmt.Errorf("config: tunnel.pattern %q does not produce a valid interface name", c.Tunnel.Pattern)
	}
	keepAlive := time.Duration(c.QUIC.KeepAlive)
	maxIdle := time.Duration(c.QUIC.MaxIdleTimeout)
	if keepAlive <= 0 {
		return fmt.Errorf("config: quic.keepAlive must be positive, got %s", keepAlive)
	}
	if maxIdle <= 0 {
		return fmt.Errorf("config: quic.maxIdleTimeout must be positive, got %s", maxIdle)
	}
	if keepAlive >= maxIdle {
		return fmt.Errorf("config: quic.keepAlive (%s) must be less than quic.maxIdleTimeout (%s)", keepAlive, maxIdle)
	}
	if len(c.RouteAdvertisement) == 0 {
		return errors.New("config: routeAdvertisement must contain at least one prefix")
	}
	for _, raw := range c.RouteAdvertisement {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			return fmt.Errorf("config: invalid route advertisement %q: %w", raw, err)
		}
		if prefix != prefix.Masked() {
			return fmt.Errorf("config: route advertisement %q has host bits set", raw)
		}
	}
	return nil
}

// ValidateRegistry checks that all nodes in a shared registry are valid and
// mutually consistent.
func ValidateRegistry(nodes []RegistryNode) error {
	if len(nodes) == 0 {
		return errors.New("registry: must contain at least one node")
	}
	names := make(map[string]struct{}, len(nodes))
	ids := make(map[uint32]struct{}, len(nodes))
	spkiKeys := make(map[string]struct{}, len(nodes))
	mldsaKeys := make(map[string]struct{}, len(nodes))

	for i := range nodes {
		n := &nodes[i]
		field := fmt.Sprintf("nodes[%d]", i)
		if err := identity.ValidateNodeName(n.Name); err != nil {
			return fmt.Errorf("registry: %s.name: %w", field, err)
		}
		if _, dup := names[n.Name]; dup {
			return fmt.Errorf("registry: duplicate node name %q", n.Name)
		}
		names[n.Name] = struct{}{}

		if _, dup := ids[n.ID]; dup {
			return fmt.Errorf("registry: duplicate node id %#x", n.ID)
		}
		ids[n.ID] = struct{}{}

		pub, err := identity.ParsePublicKeyPEM([]byte(n.PublicKeyPEM))
		if err != nil {
			return fmt.Errorf("registry: %s.publicKeyPem: %w", field, err)
		}
		spkiDER, err := pub.MarshalSPKIDER()
		if err != nil {
			return fmt.Errorf("registry: %s.publicKeyPem: %w", field, err)
		}
		if _, dup := spkiKeys[string(spkiDER)]; dup {
			return fmt.Errorf("registry: duplicate public key in %s", field)
		}
		spkiKeys[string(spkiDER)] = struct{}{}

		mldsaID := string(pub.MLDSA.Bytes())
		if _, dup := mldsaKeys[mldsaID]; dup {
			return fmt.Errorf("registry: duplicate ML-DSA public key in %s", field)
		}
		mldsaKeys[mldsaID] = struct{}{}

		epIDs := make(map[uint16]struct{}, len(n.Endpoints))
		for j, ep := range n.Endpoints {
			if _, dup := epIDs[ep.ID]; dup {
				return fmt.Errorf("registry: %s.endpoints[%d]: duplicate endpoint id %d", field, j, ep.ID)
			}
			epIDs[ep.ID] = struct{}{}
			if err := validateEndpoint(ep.Address); err != nil {
				return fmt.Errorf("registry: %s.endpoints[%d]: %w", field, j, err)
			}
		}
	}
	return nil
}

// ResolveTopology extracts the local node and remote peers from a validated
// registry, verifies that localPub matches the registry entry for cfg.Node,
// and ensures all derived per-endpoint TUN names are valid and unique.
func ResolveTopology(cfg *Config, nodes []RegistryNode, localPub *identity.CompositePublicKey) (*Topology, error) {
	if err := ValidateRegistry(nodes); err != nil {
		return nil, err
	}
	var local Peer
	foundLocal := false
	peers := make([]Peer, 0, len(nodes))
	for _, n := range nodes {
		pub, err := identity.ParsePublicKeyPEM([]byte(n.PublicKeyPEM))
		if err != nil {
			return nil, fmt.Errorf("registry: node %q: %w", n.Name, err)
		}
		p := Peer{
			Name:      n.Name,
			ID:        n.ID,
			PublicKey: pub,
			Endpoints: append([]RegistryEndpoint(nil), n.Endpoints...),
		}
		if n.Name == cfg.Node {
			local = p
			foundLocal = true
		} else {
			peers = append(peers, p)
		}
	}
	if !foundLocal {
		return nil, fmt.Errorf("registry: local node %q not found in registry", cfg.Node)
	}
	if localPub != nil && !localPub.Equal(local.PublicKey) {
		return nil, fmt.Errorf("registry: local private key does not match publicKeyPem of %q in registry", cfg.Node)
	}

	// Verify all TUN interface names that can be created for every peer link
	// (both outbound dials to peer.Endpoints and inbound dials to local.Endpoints).
	tunNames := make(map[string]struct{})
	checkEndpoint := func(peer Peer, epID uint16) error {
		tname := cfg.TunnelName(peer.ID, epID)
		if tname == "" {
			return fmt.Errorf("config: peer %q (%#x) endpoint %d does not produce a valid tunnel name with pattern %q", peer.Name, peer.ID, epID, cfg.Tunnel.Pattern)
		}
		if _, dup := tunNames[tname]; dup {
			return fmt.Errorf("config: duplicate tunnel name %q for peer %q endpoint %d", tname, peer.Name, epID)
		}
		tunNames[tname] = struct{}{}
		return nil
	}
	for _, peer := range peers {
		seen := make(map[uint16]struct{})
		for _, ep := range peer.Endpoints {
			seen[ep.ID] = struct{}{}
			if err := checkEndpoint(peer, ep.ID); err != nil {
				return nil, err
			}
		}
		for _, ep := range local.Endpoints {
			if _, ok := seen[ep.ID]; ok {
				continue
			}
			if err := checkEndpoint(peer, ep.ID); err != nil {
				return nil, err
			}
		}
	}

	return &Topology{Local: local, Peers: peers}, nil
}

// TunnelName formats the Linux TUN interface name for (peerID, endpointID),
// returning "" if the result is not a valid Linux interface name.
func (c *Config) TunnelName(peerID uint32, endpointID uint16) string {
	name := fmt.Sprintf(c.Tunnel.Pattern, peerID, endpointID)
	if err := tun.ValidateName(name); err != nil {
		return ""
	}
	return name
}

// Routes returns the parsed RouteAdvertisement prefixes.
func (c *Config) Routes() []netip.Prefix {
	out := make([]netip.Prefix, 0, len(c.RouteAdvertisement))
	for _, raw := range c.RouteAdvertisement {
		out = append(out, netip.MustParsePrefix(raw))
	}
	return out
}

func validateEndpoint(endpoint string) error {
	host, portStr, err := net.SplitHostPort(endpoint)
	if err != nil {
		return fmt.Errorf("invalid endpoint %q: %w", endpoint, err)
	}
	if host == "" {
		return fmt.Errorf("invalid endpoint %q: missing host", endpoint)
	}
	if strings.ContainsAny(host, " \t\r\n{}") {
		return fmt.Errorf("invalid endpoint %q: invalid host", endpoint)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return fmt.Errorf("invalid endpoint %q: invalid port %q", endpoint, portStr)
	}
	return nil
}
