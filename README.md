<p align="center">
  <img src="https://raw.githubusercontent.com/saturn-vpn/.github/main/assets/banners/saturn.svg" alt="SATURN Protocol & Node" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/saturn-vpn/saturn/actions/workflows/ci.yml"><img src="https://github.com/saturn-vpn/saturn/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/saturn-vpn/saturn/releases/latest"><img src="https://img.shields.io/github/v/release/saturn-vpn/saturn?color=5B8DEF&label=release" alt="Latest Release" /></a>
  <a href="https://saturn-vpn.github.io/protocol/"><img src="https://img.shields.io/badge/docs-saturn--vpn.github.io-8B5CF6" alt="Docs" /></a>
  <img src="https://img.shields.io/badge/rust-1.80%2B-F97316" alt="Rust 1.80+" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-10D99B" alt="MIT License" /></a>
</p>

<p align="center">
  <a href="https://saturn-vpn.github.io/">Website</a> ·
  <a href="https://saturn-vpn.github.io/protocol/">Docs</a> ·
  <a href="https://github.com/saturn-vpn/saturn-panel">Panel</a> ·
  <a href="https://github.com/saturn-vpn/saturn-client-windows">Windows</a> ·
  <a href="https://github.com/saturn-vpn/saturn-client-macos">macOS</a> ·
  <a href="https://github.com/saturn-vpn/saturn-client-android">Android</a> ·
  <a href="https://github.com/saturn-vpn/saturn-client-ios">iOS</a> ·
  <a href="https://github.com/saturn-vpn/saturn-client-shared">Shared Core</a>
</p>

# SATURN v1.0.1

SATURN is an independent, high-speed, censorship-resistant VPN transport protocol and node implementation written in Rust.

- **Dual transport:** QUIC/HTTP3 over UDP with a TCP/TLS 1.3 HTTP/2 fallback on the same endpoint.
- **Stealth by default:** browser-like ALPN, active-probe HTTP/1.1/H2/H3 decoy responders, and random handshake padding.
- **Per-device identity:** Ed25519 keys bound to the TLS 1.3 session; one-use enrollment grants, replay protection, device policy and accounting.
- **Client proxy surface:** SOCKS5 (TCP + UDP ASSOCIATE) and HTTP CONNECT, upstream SOCKS5 forwarding, and a user-space `smoltcp` TUN stack (Wintun on Windows, `tun_fd` on Unix).
- **Control plane:** loopback HTTP admin API (`/health`, `/stats`, `/clients`, `/reload`) and the canonical `saturn://v1` share URI.

Full documentation is at **[https://saturn-vpn.github.io/](https://saturn-vpn.github.io/)** and in [`docs/`](docs/SPEC.md).

## Architecture

```mermaid
flowchart LR
  App["App / Browser / OS TUN"] -->|"SOCKS5 · HTTP CONNECT · TUN"| Client["saturn-client"]
  Client -->|"QUIC/H3 (UDP) or TCP/TLS 1.3 H2"| Server["saturn-server"]
  Server -->|"Unauthenticated probe"| Decoy["HTTP/1.1 · H2 · H3 Decoy"]
  Server -->|"SSRF-filtered egress / upstream SOCKS5"| Net["Internet"]
  Admin["saturn-panel / curl"] -->|"Loopback HTTP /health · /clients · /reload"| Server
```

## Workspace crates

| Crate | Responsibility |
| --- | --- |
| `crates/saturn-core` | Wire codecs, Ed25519 TLS 1.3 channel-bound authentication, one-use `EnrollmentGrant`, device policy and accounting, `saturn://v1` URI codec, TCP/TLS mux frames, IPv4/IPv6 CIDR math |
| `crates/saturn-node` | QUIC/H3 and TCP/TLS H2 server and client, active-probe decoy responders, handshake padding, BBR congestion control, SOCKS5/HTTP CONNECT proxy, TUN stack, admin API, `saturn-server` and `saturn-client` binaries |
| `crates/saturn-ffi` | C-ABI (`saturn_ffi.h`) and Android JNI bindings (`org.saturn.core.SaturnClient`) for embedding the engine in mobile and desktop clients |

## Build and test

Rust stable is required.

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
cargo build --release --workspace
```

Release archives are published on the [saturn Releases page](https://github.com/saturn-vpn/saturn/releases) as `saturn-<slug>-<tag>.tar.gz` (slugs: `linux-x86_64`, `linux-aarch64`, `windows-x86_64`, `macos-universal`) together with `SHA256SUMS.txt`. The `linux-aarch64` archive is cross-compiled for ARM64 Linux. Verify the checksum before running a downloaded binary.

## CLI quick start

The example below runs `saturn-server` and `saturn-client` on one host. A device must exist in `devices.toml` before it can connect; `saturn-server export --device <name>` only labels the exported link and does not enroll a device.

### 1. Generate keys

```bash
./saturn-server keygen --out server.key
./saturn-client --generate-device
```

`saturn-server keygen` writes a 32-byte hex server secret key (mode `0600` on Unix) and prints the server public key. `saturn-client --generate-device` prints two lines:

```text
device-key: <64-hex private key>
device-pub: <64-hex public key>
```

Save the private key in `device.key` (`chmod 600 device.key` on Unix). The `saturn-server keygen` output is a server key; do not use it as a device key.

### 2. Enroll the device and write configs

Create `devices.toml` with the **public** key printed by `--generate-device`:

```toml
# devices.toml
[[devices]]
name = "alice"
public_key = "<device-pub from saturn-client --generate-device>"
enabled = true
```

Create `server.toml`:

```toml
# server.toml
listen_udp = "0.0.0.0:4433"
listen_tcp = "0.0.0.0:4433"   # optional; defaults to the listen_udp address
stealth = true
devices_file = "devices.toml"

[tls]
server_key_file = "server.key"
sni = "vpn.example.com"
cert_out = "server-cert.der"

[metrics]
listen = "127.0.0.1:1987"     # optional loopback admin API
# auth_token = "<long-random-token>"  # require Bearer auth for /stats, /clients, /reload
```

Relative paths in `server.toml` are resolved from the directory containing `server.toml`.

### 3. Validate and start the server

```bash
./saturn-server check-config --config server.toml
# ok: 1 device(s), stealth=true

./saturn-server --config server.toml
```

The server prints its public key, TLS certificate SHA-256, enrolled device count, QUIC and TCP/TLS listen addresses, and the admin API address when `[metrics] listen` is set. Open both **TCP and UDP** on the VPN port in the firewall; for the example above, allow TCP/UDP `4433`.

### 4. Export a link for the enrolled device

```bash
./saturn-server export \
  --config server.toml \
  --device alice \
  --address vpn.example.com:4433
```

The command prints a `saturn://v1?...` link containing the server address, SNI, certificate pin, transport and stealth settings. Because `alice` is already listed in `devices.toml`, the device can authenticate. Without a `devices.toml` entry (or `[[devices]]` block in `server.toml`), the link is not usable against this server.

`export --format toml` prints a client TOML template instead of a URI. To embed the device private key in an exported URI, pass `--device-key <64-hex>`; use that only for one-string test imports, because command-line arguments can remain in shell history. The default export omits the key; supply it to the client with `--device-key-file`.

### 5. Start the client

```bash
./saturn-client \
  --uri '<saturn://v1?... output of export>' \
  --device-key-file device.key \
  --listen 127.0.0.1:1080
```

Test the local SOCKS5 listener:

```bash
curl --socks5-hostname 127.0.0.1:1080 https://ifconfig.me
```

For production, put the URI in a `client.toml` (or write one with `export --format toml`) and use `saturn-client --config client.toml --events json`. Client configs accept TOML or JSON; `--transport auto|quic|tcp` overrides the link setting, and `--events json --stdin-shutdown` is intended for supervision by desktop and mobile clients.

## `saturn://v1` URI

Canonical form: `saturn://v1?<query>#<name>` (`saturn://?<query>#<name>` is also accepted by the CLIs).

| Parameter | Meaning |
| --- | --- |
| `addr` (alias `address`, `server`) | Comma-separated `host:port` endpoints |
| `sni` | TLS SNI / hostname |
| `pin` | 64-hex SHA-256 pin of the server TLS certificate |
| `key` | 64-hex Ed25519 device private key (optional; sensitive) |
| `enroll` | Base64url one-use enrollment grant (optional) |
| `transport` | `auto`, `quic`, or `tcp` |
| `stealth` | `1` / `0` — browser-like ALPN and decoy responder |
| `pad` (alias `padding`) | `1` / `0` — random handshake padding |
| `dns` | Comma-separated DNS servers |
| `sub` | HTTPS subscription URL; a link with `sub` may omit `addr` |
| `#name` (or `name=`) | Display name, URL-encoded |

Ecosystem panels use a stable HTTPS share link `https://<host>/s/<token>`. Opening it in a browser shows an invitation page, while a Saturn client sending `Accept: application/json` receives a JSON subscription (v1). The client turns that into a profile and refreshes it in place, so changing the server address, keys, or certificate does not require re-issuing the link. See the [documentation](https://saturn-vpn.github.io/guide/getting-started) for the end-to-end flow.

## Admin API

Enable it with `[metrics] listen = "127.0.0.1:1987"` in `server.toml` or `--metrics 127.0.0.1:1987` on the command line. Keep it on loopback; use an SSH tunnel or a local reverse proxy for remote access.

| Method and path | Purpose |
| --- | --- |
| `GET /health` | Always unauthenticated. Returns `status`, `version`, `uptime_secs`, `transports` |
| `GET /stats` | Aggregate sessions, devices, inbound/outbound bytes, uptime |
| `GET /clients` | Per-device snapshot: name, public key, enabled, sessions, traffic, last seen, IP, quota, expiry |
| `POST /reload` | Re-read `server.toml` and its devices file; `501` when the server was started without `--config` |

If `[metrics] auth_token` is set, every route except `/health` requires `Authorization: Bearer <token>`. On Unix, `SIGHUP` also reloads devices for servers started with `--config`.

## Operational notes

- `--allow-private` disables the default SSRF egress ACL and allows proxying to loopback, private, link-local, CGNAT and ULA targets. Use it only for local testing.
- `--no-stealth` disables the stealth ALPN and decoy responder; prefer the default `stealth = true`.
- On Unix, `SIGTERM`/`SIGINT` trigger a graceful shutdown.
- Private keys and `devices.toml` should be readable only by the service user (`0600` / `0640`).

## License

MIT. See [LICENSE](LICENSE).
