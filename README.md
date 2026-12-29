# masq

`masq` is a MASQUE CONNECT-IP ([RFC 9484]) daemon for Linux. It builds a
full-mesh IP overlay over HTTP/3 (QUIC) using a single UDP socket per node,
exposing each peer endpoint as an independent point-to-point TUN interface for
routing daemons such as BIRD/Babel.

## Features

- **Single UDP socket**: handles all inbound and outbound QUIC connections on
  one port, with per-IP Retry rate limiting and RFC 9000 Stateless Reset for
  fast restart recovery.
- **Shared registry & per-endpoint TUNs**: nodes read a `registry.json` (with
  automatic hot-reload on file change or `SIGHUP`); each peer endpoint (e.g.
  IPv4 and IPv6) gets its own Linux TUN interface (`masq%04xx%x` by default)
  with optional VRF enslavement, multicast support, and TTL/Hop Limit
  preservation (1–254) so Babel can select the best underlay by RTT.
- **Hybrid post-quantum auth**: authenticates peers with [RFC 10073] composite
  keys (`mldsa87+ecdsa384`, `mldsa65+ecdsa384`, `mldsa87+rsa4096`,
  `mldsa65+rsa4096`), hybrid ML-KEM TLS 1.3 key exchange, composite-endorsed
  ephemeral mTLS client certificates, and TLS exporter channel binding.
- **Optional external TLS cert**: serves a hot-reloaded TLS certificate when
  `tls` is configured, or an ephemeral self-signed certificate otherwise.

## Usage

```sh
# Generate a private key (default: mldsa87+ecdsa384)
masq keygen --out /run/secrets/masq.pem

# Derive the public key
masq pubkey --in /run/secrets/masq.pem > masq.pub.pem

# Run the daemon (requires CAP_NET_ADMIN)
masq serve --config /etc/masq/config.json [--registry /etc/masq/registry.json] [--debug]
```

## Configuration

Local node config (`config.json`):

```json
{
  "node": "node-a",
  "listen": "[::]:41820",
  "identity": { "privateKeyPath": "/run/secrets/masq.pem" },
  "registryPath": "/etc/masq/registry.json",
  "tls": {
    "certPath": "/etc/masq/fullchain.pem",
    "keyPath": "/etc/masq/privkey.pem"
  },
  "tunnel": { "pattern": "masq%04xx%x", "mtu": 1400, "vrf": "" },
  "routeAdvertisement": ["0.0.0.0/0", "::/0"]
}
```

Shared mesh registry (`registry.json`, identical on every node):

```json
[
  {
    "name": "node-a",
    "id": 4097,
    "publicKeyPem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n",
    "endpoints": [
      { "id": 0, "address": "192.0.2.1:41820" },
      { "id": 1, "address": "[2001:db8::1]:41820" }
    ]
  },
  {
    "name": "node-b",
    "id": 4098,
    "publicKeyPem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n",
    "endpoints": []
  }
]
```

- Nodes behind NAT leave `endpoints` empty (`[]`). Every node dials all
  reachable endpoints of its peers, and simultaneous connections on the same
  `(peer, endpointID)` converge deterministically without requiring globally
  synchronized registries.
- `registry.json` hot-reloads automatically on file change or `SIGHUP` via
  incremental diff (unchanged peers and TUNs stay up undisturbed).
- `tls` is optional; omit it to use an ephemeral self-signed certificate.
  Server identity is always verified via the composite `masq-identity`
  signature bound to the TLS exporter.
- `tunnel.vrf` enslaves TUN interfaces to an existing VRF (not created by `masq`).

## Build & Test

```sh
go build ./cmd/masq
go test -race ./...
```

[RFC 9484]: https://www.rfc-editor.org/rfc/rfc9484
[RFC 10073]: https://www.rfc-editor.org/rfc/rfc10073
