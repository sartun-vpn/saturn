# SATURN Architecture

## Workspace (`saturn` v1.0.0)

All protocol crates and v1.0 binaries live in one Rust Cargo workspace:

```text
┌──────────────────────────────────────────────────────────────────┐
│                    saturn (Cargo workspace)                      │
├───────────────────────────────┬──────────────────────────────────┤
│ saturn-core                   │ saturn-node                      │
│  • Wire codecs                │  • QUIC/HTTP3 (quinn + rustls)   │
│  • Ed25519 TLS 1.3 binding    │  • TCP/TLS H2 fallback mux       │
│  • One-use enrollment grants  │  • HTTP/1.1, H2 & H3 decoys      │
│  • Device policy & accounting │  • SOCKS5, HTTP CONNECT, UDP     │
│  • saturn://v1 URI codec      │  • smoltcp TUN (Wintun / tun_fd) │
│  • TCP/TLS mux frames         │  • Loopback admin API            │
│  • IPv4/IPv6 CIDR math        │  • saturn-server / saturn-client │
├───────────────────────────────┴──────────────────────────────────┤
│ saturn-ffi — C-ABI (saturn_ffi.h) + Android JNI bindings         │
└──────────────────────────────────────────────────────────────────┘
```

## Data and Control Flow

```text
 Saturn client app (Windows / macOS / Android / iOS)
   │  share link https://<host>/s/<token> or saturn://v1?...
   ▼
 saturn-client (CLI or embedded engine via saturn-ffi)
   │  local SOCKS5 / HTTP CONNECT / TUN
   ├── UDP:443  QUIC v1 + TLS 1.3 (ALPN h3, saturn/1) ──────┐
   └── TCP:443  TLS 1.3 + HTTP/2 mux (ALPN h2, http/1.1) ───┤
                                                             ▼
                                                   saturn-server
                                             auth • policy • egress ACL
                                             SOCKS5/TUN • decoy responder
                                                             │
                                                             ▼
                                                   Internet / upstream SOCKS5
```

- **Primary path:** QUIC v1 with TLS 1.3; Stream 0 carries authentication and control messages, additional streams carry proxied flows and datagrams relay UDP/DNS.
- **Fallback path:** TCP/TLS 1.3 with HTTP/2 framing uses the same endpoint and framed protocol when UDP is blocked.
- **Active probes:** clients that do not speak SATURN receive HTTP/1.1, HTTP/2, or HTTP/3 decoy responses from the same listening ports.
- **Admin plane:** a loopback-only HTTP API exposes `/health`, `/stats`, `/clients`, and `/reload`; `SIGHUP` reloads devices on Unix.

## Companion Ecosystem

SATURN v1.0 is the transport engine for the wider [Saturn ecosystem](https://sartun-vpn.github.io/):

- **[saturn-panel](https://github.com/sartun-vpn/saturn-panel)** — Python control panel and the independent compact Go panel (`saturn-server-panel`) that generate `server.toml`, `devices.toml`, and stable `https://<host>/s/<token>` share links.
- **[saturn-client-shared](https://github.com/sartun-vpn/saturn-client-shared)** — portable .NET 10 core with the `saturn://v1` codec, subscription client, routing rules, engine supervision, and shared ViewModels.
- **Native clients** — Windows (WPF + Wintun), macOS (Avalonia), Android (`VpnService` + `libsaturn_android.so`), and iOS (`NEPacketTunnelProvider` + `SaturnCore.xcframework`) consume share links and the `saturn-ffi` engine and expose a single Connect action.

## Why Rust for the Protocol Engine?

- Memory safety for network-facing wire parsers and state machines.
- Mature QUIC v1 (`quinn`) and TLS 1.3 (`rustls` + `ring`) with no custom cryptography.
- Native builds for Linux, Windows, macOS, Android, and iOS, plus a C-ABI for client embedding.
- Straightforward fuzzing and property-testing of codecs through Cargo.
