# SATURN Protocol Specification (v1.0.0)

## 0. Scope

SATURN is a tunnel protocol carrying IPv4/IPv6 traffic and control messages between a client and an exit node. It is a **VPN transport protocol**, not an anonymity network.

This document describes the v1.0.0 wire protocol implemented by `crates/saturn-core` and `crates/saturn-node`. The v1.0.0 release includes the dual transport, decoy responder, TUN stack, admin API, and `saturn://v1` link format; see [ROADMAP.md](ROADMAP.md) for the milestone history.

## 1. Transport

- **Primary transport:** QUIC v1 (RFC 9000) with TLS 1.3 (RFC 8446) over UDP using `quinn` + `rustls` (`ring`).
- **Fallback transport (implemented):** TCP/TLS 1.3 with an 8-byte `TCP_AUTH_PREFACE` (`SAT1\x00\x01\r\n`) followed by control framing and post-`AuthOk` binary `MuxFrame` (`0x01`..`0x09`) multiplexing, sharing the same endpoint configuration; if `listen_tcp` is omitted, the node listens on the same address as `listen_udp`. Clients use `transport = auto|quic|tcp`.
- **ALPN:** QUIC offers `h3` and `saturn/1`; TCP/TLS offers `h2` and `http/1.1` in stealth mode. Non-SATURN TLS traffic is handled by the decoy responder (HTTP/1.1, HTTP/2, or HTTP/3 depending on the listener).
- **Stealth and padding:** browser-like ALPN and decoy responses are enabled by default (`stealth = true`); clients add random handshake padding by default (`padding = true`) and can disable either for debugging.
- **Keepalive and idle timeout:** 10 s keepalive ping, 60 s idle timeout, automatic client reconnect on disconnect.
- **Datagrams:** QUIC DATAGRAM extension (RFC 9221); the 8-byte core header is described in section 5.
- **Streams:** control messages use Stream 0; subsequent QUIC bidirectional streams (or multiplexed TCP/TLS streams in fallback mode) carry proxied flows.

## 2. Identity & Authentication

- **Server identity:** Ed25519 key pair wrapped in a deterministic self-signed X.509 certificate (`server-cert.der`), pinned by the client via `pin` / `--pin-sha256` or `--pin-file`. Operators can instead supply a PEM certificate/key pair in `[tls]`.
- **Device identity:** Per-device Ed25519 key pair. Public keys are enrolled in `devices.toml` (or `[[devices]]` in `server.toml`) or through a server-signed one-use `EnrollmentGrant`.
- **TLS 1.3 channel binding:** both peers derive a 32-byte value via RFC 8446 §7.5 `export_keying_material(label="EXPORTER-saturn-auth-v1", context="")`.
- **Signed auth transcript (`saturn-auth-v2`):**

  ```text
  b"saturn-auth-v2" || version:u8 || device_pubkey[32] || session_nonce[16]
                      || timestamp_ms:u64(BE) || channel_binding[32]
  ```

- **Replay and clock-skew protection:** the client generates a CSPRNG 16-byte `session_nonce` per handshake; the server rejects timestamps outside `max_skew_ms` (default 120 s), verifies the Ed25519 signature before inserting `(device_pubkey, session_nonce)` into its bounded replay cache, and retains consumed `EnrollmentGrant` nonces until expiry.
- **Policy and accounting:** every device entry can be disabled, limited by concurrent sessions, byte quota, or expiry. `AuthReject` reports the rejection reason and the connection closes with application error code `0x1001`; no datagrams or proxy streams are processed before `AuthOk`.

## 3. Control Stream Framing

Frame layout on Stream 0 (maximum payload 65,536 bytes):

```text
kind:u8 | length:u32(BE) | payload[length]
```

| Kind | Message | Payload |
| --- | --- | --- |
| `0x01` | `Ping` | `nonce:u64(BE)` |
| `0x02` | `Pong` | `nonce:u64(BE)` |
| `0x03` | `Pad` | `padding[length]` (`length <= 1024`) |
| `0x10` | `AuthRequest` | `version:u8 \| device_pubkey[32] \| session_nonce[16] \| timestamp_ms:u64(BE) \| signature[64]` |
| `0x11` | `AuthOk` | `session_id:u64(BE) \| config_hash[32] \| max_packet_size:u16(BE) \| idle_timeout_secs:u16(BE)` |
| `0x12` | `AuthReject` | `reason:u8 \| detail_len:u16(BE) \| detail_utf8[detail_len]` |
| `0x13` | `EnrollRequest` | `grant_len:u16(BE) \| grant[grant_len] \| AuthRequest` |
| `0x20` | `StatsReport` | `bytes_up:u64(BE) \| bytes_down:u64(BE) \| active_streams:u32(BE)` |

`RejectReason`: `1` `UnknownDevice`, `2` `BadSignature`, `3` `Expired`, `4` `QuotaExceeded`, `5` `UnsupportedVersion`, `6` `PolicyDenied`.

## 4. Proxy Transport

After `AuthOk`, each proxied flow is carried by its own QUIC bidirectional stream (or multiplexed `MuxFrame` stream over TCP/TLS fallback). TCP flows use RFC 1928 address types:

1. **Client → server target header:** `atyp:u8 | address | port:u16(BE)`
   - `atyp = 0x01`: IPv4 (4 bytes)
   - `atyp = 0x03`: domain (`len:u8` + UTF-8 bytes, `1..=255`)
   - `atyp = 0x04`: IPv6 (16 bytes)
2. **Server → client connect reply:** a single RFC 1928 status byte (`0x00` succeeded, `0x01` general failure, `0x02` not allowed, `0x03` network unreachable, `0x04` host unreachable, `0x05` connection refused).
3. **Full-duplex bytes:** half-close propagates independently in both directions.

Additional v1.0 proxy surfaces:

- **UDP:** SOCKS5 `UDP ASSOCIATE` over the tunnel, with DNS relay using configured upstream resolvers.
- **HTTP CONNECT:** local HTTP proxy listener for clients that do not speak SOCKS5.
- **Upstream SOCKS5:** optional forwarding to an upstream SOCKS5 endpoint (used by panel and Xray cascades).
- **TUN:** a user-space `smoltcp` stack forwards IPv4/IPv6 packets from Wintun (Windows) or `tun_fd` (Unix) through the tunnel, including DNS handling.
- **Egress SSRF policy:** before dialing, the server resolves the target and rejects loopback, RFC 1918 private, CGNAT (`100.64.0.0/10`), link-local (`169.254.0.0/16`, `fe80::/10`), ULA (`fc00::/7`), unspecified/`0.0.0.0/8`, broadcast, multicast, and IPv4-mapped restricted IPv6 addresses unless `--allow-private` is passed.

## 5. Datagram Framing

Core datagram header: 8-byte header + payload (maximum payload 1,350 bytes).

```text
version:u8 | flags:u8 | reserved:u16 | length:u16(BE) | af:u8 | hop:u8 | payload[length]
```

- `af`: `0` keepalive (empty payload), `4` IPv4 (non-empty), `6` IPv6 (non-empty).
- `flags`: `0x01` `DONT_FRAGMENT`, `0x02` `ECN_CAPABLE`; unknown bits are ignored for forward compatibility.

## 6. Control Plane and Share Links

- **Loopback admin API:** `GET /health`, `GET /stats`, `GET /clients`, `POST /reload`; optionally protected by a Bearer token, with `/health` always unauthenticated.
- **`saturn://v1` URI:** canonical profile/invitation URI carrying `addr`, `sni`, `pin`, optional `key`/`enroll`, `transport`, `stealth`, `pad`, `dns`, and optional HTTPS `sub`; the link name follows `#`. A link may contain `sub` instead of `addr`.
- **Ecosystem share link:** panels expose `https://<host>/s/<token>`. A browser receives an HTML invitation page; a Saturn client requesting `Accept: application/json` receives a versioned JSON subscription with server addresses, SNI, certificate pin or certificate, device key, transport settings, and IPv6/DNS hints. The URL stays stable across address, key, and certificate changes until the link is revoked.

## 7. Security Properties and Limitations

- Authentication binds each session to the TLS exporter value; device private keys never leave the client.
- The server defaults to fail-closed egress filtering and does not process proxy traffic before authentication.
- `--allow-private`, `--no-stealth`, and `stealth = false` weaken default protections and are intended for testing.
- The implementation has not been externally audited; review the code and threat model before relying on it in high-risk deployments.
