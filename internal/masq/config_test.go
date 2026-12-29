package masq

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/rebmit/masq/internal/identity"
)

func testPublicKeyPEM(t *testing.T) string {
	t.Helper()
	pemData, err := identity.GenerateKeyPEM()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	key, err := identity.ParsePrivateKeyPEM(pemData)
	if err != nil {
		t.Fatalf("parse key: %v", err)
	}
	encoded, err := identity.EncodePublicKeyPEM(key.Public)
	if err != nil {
		t.Fatalf("encode public key: %v", err)
	}
	return string(encoded)
}

func validConfigMap(t *testing.T) map[string]any {
	t.Helper()
	return map[string]any{
		"node":         "node-a",
		"identity":     map[string]any{"privateKeyPath": "/run/secrets/masq.pem"},
		"registryPath": "/etc/masq/registry.json",
		"tunnel": map[string]any{
			"pattern": "mesh%04x_%x",
			"mtu":     1400,
			"vrf":     "vrf0",
		},
		"routeAdvertisement": []string{"::/0", "0.0.0.0/0"},
	}
}

func validRegistrySlice(t *testing.T) []map[string]any {
	t.Helper()
	return []map[string]any{
		{
			"name":         "node-a",
			"id":           0x1010,
			"publicKeyPem": testPublicKeyPEM(t),
			"endpoints": []map[string]any{
				{"id": 0, "address": "192.0.2.1:41820"},
				{"id": 1, "address": "[2001:db8::1]:41820"},
			},
		},
		{
			"name":         "node-b",
			"id":           0x1020,
			"publicKeyPem": testPublicKeyPEM(t),
			"endpoints":    []map[string]any{},
		},
	}
}

func mustMarshalJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return data
}

func TestParseConfigValidAndDefaults(t *testing.T) {
	raw := validConfigMap(t)
	delete(raw, "tunnel")

	cfg, err := ParseConfig(mustMarshalJSON(t, raw))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if cfg.Listen != DefaultListen {
		t.Errorf("listen = %q, want %q", cfg.Listen, DefaultListen)
	}
	if cfg.Path != DefaultPath {
		t.Errorf("path = %q, want %q", cfg.Path, DefaultPath)
	}
	if cfg.Tunnel.Pattern != DefaultTunnelPattern {
		t.Errorf("tunnel.pattern = %q, want %q", cfg.Tunnel.Pattern, DefaultTunnelPattern)
	}
	if cfg.Tunnel.MTU != DefaultTunnelMTU {
		t.Errorf("tunnel.mtu = %d, want %d", cfg.Tunnel.MTU, DefaultTunnelMTU)
	}
	if time.Duration(cfg.QUIC.KeepAlive) != DefaultKeepAlive {
		t.Errorf("quic.keepAlive = %s, want %s", time.Duration(cfg.QUIC.KeepAlive), DefaultKeepAlive)
	}
	if time.Duration(cfg.QUIC.MaxIdleTimeout) != DefaultMaxIdleTimeout {
		t.Errorf("quic.maxIdleTimeout = %s, want %s", time.Duration(cfg.QUIC.MaxIdleTimeout), DefaultMaxIdleTimeout)
	}
	if got := cfg.TunnelName(0x1020, 1); got != "masq1020x1" {
		t.Errorf("TunnelName = %q, want masq1020x1", got)
	}
}

func TestParseConfigAllowsOmittedRegistryPathForCLIOverride(t *testing.T) {
	raw := validConfigMap(t)
	delete(raw, "registryPath")
	cfg, err := ParseConfig(mustMarshalJSON(t, raw))
	if err != nil {
		t.Fatalf("ParseConfig without registryPath: %v", err)
	}
	if cfg.RegistryPath != "" {
		t.Errorf("registryPath = %q, want empty", cfg.RegistryPath)
	}
}

func TestParseConfigCustomQUICAndTLS(t *testing.T) {
	raw := validConfigMap(t)
	raw["path"] = "/custom-ip"
	raw["tls"] = map[string]any{
		"certPath": "/etc/masq/fullchain.pem",
		"keyPath":  "/etc/masq/privkey.pem",
	}
	raw["quic"] = map[string]any{
		"keepAlive":      "5s",
		"maxIdleTimeout": "20s",
	}
	cfg, err := ParseConfig(mustMarshalJSON(t, raw))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if cfg.Path != "/custom-ip" || cfg.TLS.CertPath == "" || cfg.TLS.KeyPath == "" {
		t.Errorf("unexpected parsed config: %+v", cfg)
	}
	if time.Duration(cfg.QUIC.KeepAlive) != 5*time.Second || time.Duration(cfg.QUIC.MaxIdleTimeout) != 20*time.Second {
		t.Errorf("unexpected quic durations: %+v", cfg.QUIC)
	}
}

func TestParseConfigRejectsTrailingData(t *testing.T) {
	data := append(mustMarshalJSON(t, validConfigMap(t)), []byte(" {}")...)
	if _, err := ParseConfig(data); err == nil {
		t.Fatal("expected error for trailing JSON data")
	}
}

func TestParseConfigRejectsInvalid(t *testing.T) {
	tests := map[string]func(raw map[string]any){
		"unknown field": func(raw map[string]any) {
			raw["extra"] = 1
		},
		"missing node name": func(raw map[string]any) {
			raw["node"] = ""
		},
		"control char in node name": func(raw map[string]any) {
			raw["node"] = "bad\nname"
		},
		"invalid listen": func(raw map[string]any) {
			raw["listen"] = "not-an-addr"
		},
		"invalid path": func(raw map[string]any) {
			raw["path"] = "no-leading-slash"
		},
		"missing private key": func(raw map[string]any) {
			raw["identity"] = map[string]any{}
		},
		"tls cert without key": func(raw map[string]any) {
			raw["tls"] = map[string]any{"certPath": "/tmp/fullchain.pem"}
		},
		"tls key without cert": func(raw map[string]any) {
			raw["tls"] = map[string]any{"keyPath": "/tmp/privkey.pem"}
		},
		"mtu too small": func(raw map[string]any) {
			raw["tunnel"] = map[string]any{"mtu": 1000}
		},
		"invalid vrf": func(raw map[string]any) {
			raw["tunnel"] = map[string]any{"vrf": "bad/vrf"}
		},
		"tunnel pattern missing second verb": func(raw map[string]any) {
			raw["tunnel"] = map[string]any{"pattern": "masq%04x"}
		},
		"tunnel name too long": func(raw map[string]any) {
			raw["tunnel"] = map[string]any{"pattern": "very-long-prefix-%04x_%x"}
		},
		"keepAlive >= maxIdleTimeout": func(raw map[string]any) {
			raw["quic"] = map[string]any{"keepAlive": "30s", "maxIdleTimeout": "30s"}
		},
		"empty routes": func(raw map[string]any) {
			raw["routeAdvertisement"] = []string{}
		},
		"route with host bits": func(raw map[string]any) {
			raw["routeAdvertisement"] = []string{"fd00::1/64"}
		},
	}

	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			raw := validConfigMap(t)
			mutate(raw)
			_, err := ParseConfig(mustMarshalJSON(t, raw))
			if err == nil {
				t.Fatal("expected validation error, got nil")
			}
			if !strings.HasPrefix(err.Error(), "config:") {
				t.Errorf("error %q missing config: prefix", err)
			}
		})
	}
}

func TestParseRegistryAndResolveTopology(t *testing.T) {
	reg, err := ParseRegistry(mustMarshalJSON(t, validRegistrySlice(t)))
	if err != nil {
		t.Fatalf("ParseRegistry: %v", err)
	}
	if len(reg) != 2 {
		t.Fatalf("len(reg) = %d, want 2", len(reg))
	}

	cfg, err := ParseConfig(mustMarshalJSON(t, validConfigMap(t)))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	topoA, err := ResolveTopology(cfg, reg, nil)
	if err != nil {
		t.Fatalf("ResolveTopology(node-a): %v", err)
	}
	if topoA.Local.Name != "node-a" || len(topoA.Peers) != 1 || topoA.Peers[0].Name != "node-b" {
		t.Fatalf("unexpected topology: %+v", topoA)
	}

	// Mismatched local private key must be rejected.
	wrongKeyPEM, err := identity.GenerateKeyPEM()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	wrongKey, err := identity.ParsePrivateKeyPEM(wrongKeyPEM)
	if err != nil {
		t.Fatalf("parse key: %v", err)
	}
	if _, err := ResolveTopology(cfg, reg, wrongKey.Public); err == nil {
		t.Fatal("ResolveTopology accepted mismatched local public key")
	}
}

func TestParseRegistryRejectsInvalid(t *testing.T) {
	tests := map[string]func(t *testing.T, reg []map[string]any) []map[string]any{
		"empty registry": func(t *testing.T, _ []map[string]any) []map[string]any {
			return []map[string]any{}
		},
		"duplicate name": func(t *testing.T, reg []map[string]any) []map[string]any {
			reg[1]["name"] = reg[0]["name"]
			return reg
		},
		"duplicate id": func(t *testing.T, reg []map[string]any) []map[string]any {
			reg[1]["id"] = reg[0]["id"]
			return reg
		},
		"duplicate key": func(t *testing.T, reg []map[string]any) []map[string]any {
			reg[1]["publicKeyPem"] = reg[0]["publicKeyPem"]
			return reg
		},
		"invalid public key": func(t *testing.T, reg []map[string]any) []map[string]any {
			reg[0]["publicKeyPem"] = "nope"
			return reg
		},
		"duplicate endpoint id": func(t *testing.T, reg []map[string]any) []map[string]any {
			reg[0]["endpoints"] = []map[string]any{
				{"id": 0, "address": "192.0.2.1:41820"},
				{"id": 0, "address": "[2001:db8::1]:41820"},
			}
			return reg
		},
		"endpoint port 0": func(t *testing.T, reg []map[string]any) []map[string]any {
			reg[0]["endpoints"] = []map[string]any{{"id": 0, "address": "192.0.2.1:0"}}
			return reg
		},
	}

	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			reg := mutate(t, validRegistrySlice(t))
			_, err := ParseRegistry(mustMarshalJSON(t, reg))
			if err == nil {
				t.Fatal("expected registry validation error, got nil")
			}
			if !strings.HasPrefix(err.Error(), "registry:") {
				t.Errorf("error %q missing registry: prefix", err)
			}
		})
	}
}
