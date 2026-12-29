//! Local client proxies (`SOCKS5 TCP + UDP ASSOCIATE` and `HTTP CONNECT / plain HTTP`)
//! backed by `SessionPool`.

use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use saturn_core::stream::{TargetAddr, UdpPacket, MAX_UDP_PACKET, STREAM_TCP, STREAM_UDP};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;

use crate::events;
use crate::tunnel::SessionPool;

const REP_SUCCEEDED: u8 = 0x00;
const REP_GENERAL_FAILURE: u8 = 0x01;
const REP_COMMAND_NOT_SUPPORTED: u8 = 0x07;
const REP_ADDRESS_NOT_SUPPORTED: u8 = 0x08;

/// Running local SOCKS5 listener handle.
pub struct LocalListener {
    pub local_addr: SocketAddr,
    pub task: tokio::task::JoinHandle<()>,
}

/// Start a local RFC 1928 SOCKS5 proxy supporting TCP `CONNECT` and `UDP ASSOCIATE`.
pub async fn start_socks5_listener(
    listen_addr: SocketAddr,
    pool: Arc<SessionPool>,
    enable_udp: bool,
    max_connections: usize,
) -> Result<LocalListener, std::io::Error> {
    let listener = TcpListener::bind(listen_addr).await?;
    let local_addr = listener.local_addr()?;
    let limit = Arc::new(Semaphore::new(max_connections.max(1)));
    let task = tokio::spawn(async move {
        while let Ok((stream, _peer)) = listener.accept().await {
            let Ok(permit) = limit.clone().try_acquire_owned() else {
                continue;
            };
            let pool = pool.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = handle_socks5(stream, pool, enable_udp).await;
            });
        }
    });
    events::emit_listener("SOCKS5", &local_addr.to_string());
    Ok(LocalListener { local_addr, task })
}

/// Start a local HTTP/HTTPS CONNECT proxy backed by `SessionPool`.
pub async fn start_http_listener(
    listen_addr: SocketAddr,
    pool: Arc<SessionPool>,
    max_connections: usize,
) -> Result<LocalListener, std::io::Error> {
    let listener = TcpListener::bind(listen_addr).await?;
    let local_addr = listener.local_addr()?;
    let limit = Arc::new(Semaphore::new(max_connections.max(1)));
    let task = tokio::spawn(async move {
        while let Ok((stream, _peer)) = listener.accept().await {
            let Ok(permit) = limit.clone().try_acquire_owned() else {
                continue;
            };
            let pool = pool.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = handle_http_proxy(stream, pool).await;
            });
        }
    });
    events::emit_listener("HTTP", &local_addr.to_string());
    Ok(LocalListener { local_addr, task })
}

async fn handle_socks5(
    mut client: TcpStream,
    pool: Arc<SessionPool>,
    enable_udp: bool,
) -> std::io::Result<()> {
    let _ = client.set_nodelay(true);
    let handshake_res = tokio::time::timeout(Duration::from_secs(10), async {
        let mut hdr = [0u8; 2];
        client.read_exact(&mut hdr).await?;
        if hdr[0] != 0x05 {
            return Err(std::io::Error::new(ErrorKind::InvalidData, "not socks5"));
        }
        let mut methods = vec![0u8; hdr[1] as usize];
        client.read_exact(&mut methods).await?;
        if !methods.contains(&0x00) {
            client.write_all(&[0x05, 0xFF]).await?;
            return Ok(None);
        }
        client.write_all(&[0x05, 0x00]).await?;

        let mut req = [0u8; 4];
        client.read_exact(&mut req).await?;
        if req[0] != 0x05 {
            return Ok(None);
        }
        Ok(Some(req))
    })
    .await
    .map_err(|_| std::io::Error::new(ErrorKind::TimedOut, "socks5 handshake timeout"))??;

    let Some(req) = handshake_res else {
        return Ok(());
    };
    let cmd = req[1];
    let target = match tokio::time::timeout(
        Duration::from_secs(10),
        read_socks_addr(req[3], &mut client),
    )
    .await
    {
        Ok(Ok(t)) => t,
        _ => {
            let _ = send_socks_reply(
                &mut client,
                REP_ADDRESS_NOT_SUPPORTED,
                SocketAddr::from(([0, 0, 0, 0], 0)),
            )
            .await;
            return Ok(());
        }
    };

    match cmd {
        0x01 => {
            // CONNECT
            if target.port() == 0 {
                let _ = send_socks_reply(
                    &mut client,
                    REP_GENERAL_FAILURE,
                    SocketAddr::from(([0, 0, 0, 0], 0)),
                )
                .await;
                return Ok(());
            }
            let (mut tsend, mut trecv) = match pool.open_bi().await {
                Ok(pair) => pair,
                Err(err) => {
                    events::emit_log("warn", &format!("SOCKS5 connect failed: {err}"));
                    let _ = send_socks_reply(
                        &mut client,
                        REP_GENERAL_FAILURE,
                        SocketAddr::from(([0, 0, 0, 0], 0)),
                    )
                    .await;
                    return Ok(());
                }
            };
            let mut hdr_out = Vec::with_capacity(32);
            hdr_out.push(STREAM_TCP);
            if target.encode(&mut hdr_out).is_err() || tsend.write_all(&hdr_out).await.is_err() {
                let _ = send_socks_reply(
                    &mut client,
                    REP_GENERAL_FAILURE,
                    SocketAddr::from(([0, 0, 0, 0], 0)),
                )
                .await;
                return Ok(());
            }
            let status = match tokio::time::timeout(Duration::from_secs(15), trecv.read_u8()).await
            {
                Ok(Ok(s)) => s,
                _ => REP_GENERAL_FAILURE,
            };
            if status != REP_SUCCEEDED {
                events::emit_log(
                    "warn",
                    &format!("SOCKS5 relay rejected TCP target with status {status:#04x}"),
                );
                let _ = send_socks_reply(&mut client, status, SocketAddr::from(([0, 0, 0, 0], 0)))
                    .await;
                return Ok(());
            }
            send_socks_reply(
                &mut client,
                REP_SUCCEEDED,
                SocketAddr::from(([0, 0, 0, 0], 0)),
            )
            .await?;

            pool.active_streams.fetch_add(1, Ordering::Relaxed);
            let (mut cr, mut cw) = client.into_split();
            let pool_u = pool.clone();
            let up = async {
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    match cr.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            pool_u.bytes_up.fetch_add(n as u64, Ordering::Relaxed);
                            if tsend.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = tsend.finish().await;
            };
            let pool_d = pool.clone();
            let down = async {
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    match trecv.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            pool_d.bytes_down.fetch_add(n as u64, Ordering::Relaxed);
                            if cw.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = cw.shutdown().await;
            };
            tokio::join!(up, down);
            pool.active_streams.fetch_sub(1, Ordering::Relaxed);
        }
        0x03 if enable_udp => {
            // UDP ASSOCIATE relayed over Saturn STREAM_UDP
            let bind_ip = client.local_addr()?.ip();
            let udp = Arc::new(UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?);
            let udp_addr = udp.local_addr()?;

            let (mut tsend, mut trecv) = match pool.open_bi().await {
                Ok(pair) => pair,
                Err(_) => {
                    let _ = send_socks_reply(
                        &mut client,
                        REP_GENERAL_FAILURE,
                        SocketAddr::from(([0, 0, 0, 0], 0)),
                    )
                    .await;
                    return Ok(());
                }
            };
            if tsend.write_u8(STREAM_UDP).await.is_err() {
                let _ = send_socks_reply(
                    &mut client,
                    REP_GENERAL_FAILURE,
                    SocketAddr::from(([0, 0, 0, 0], 0)),
                )
                .await;
                return Ok(());
            }
            let status = match tokio::time::timeout(Duration::from_secs(10), trecv.read_u8()).await
            {
                Ok(Ok(s)) => s,
                _ => REP_GENERAL_FAILURE,
            };
            if status != REP_SUCCEEDED {
                let _ = send_socks_reply(&mut client, status, SocketAddr::from(([0, 0, 0, 0], 0)))
                    .await;
                return Ok(());
            }
            send_socks_reply(&mut client, REP_SUCCEEDED, udp_addr).await?;

            let client_udp = Arc::new(tokio::sync::Mutex::new(None::<SocketAddr>));
            let c_udp_up = client_udp.clone();
            let c_udp_dn = client_udp.clone();
            let udp_dn = udp.clone();
            let pool_u = pool.clone();
            let pool_d = pool.clone();
            let (mut cr, _cw) = client.into_split();

            let tcp_watch = async {
                let mut b = [0u8; 1];
                let _ = cr.read(&mut b).await;
            };
            let up = async {
                let mut buf = vec![0u8; 65_535];
                loop {
                    match udp.recv_from(&mut buf).await {
                        Ok((n, from)) => {
                            if n < 4 || buf[2] != 0 {
                                // Drop fragmented SOCKS5 UDP packets.
                                continue;
                            }
                            *c_udp_up.lock().await = Some(from);
                            let Ok((addr, consumed)) = TargetAddr::decode(&buf[3..n]) else {
                                continue;
                            };
                            let payload = buf[3 + consumed..n].to_vec();
                            let pkt = UdpPacket {
                                session_id: 1,
                                addr,
                                payload,
                            };
                            let mut wire = Vec::new();
                            if pkt.encode(&mut wire).is_err() || wire.len() > u16::MAX as usize {
                                continue;
                            }
                            pool_u
                                .bytes_up
                                .fetch_add(pkt.payload.len() as u64, Ordering::Relaxed);
                            let len = (wire.len() as u16).to_be_bytes();
                            if tsend.write_all(&len).await.is_err()
                                || tsend.write_all(&wire).await.is_err()
                            {
                                break;
                            }
                        }
                        Err(ref e)
                            if e.kind() == ErrorKind::ConnectionReset
                                || e.kind() == ErrorKind::WouldBlock
                                || e.kind() == ErrorKind::Interrupted
                                || e.raw_os_error() == Some(10054) =>
                        {
                            continue;
                        }
                        Err(_) => break,
                    }
                }
            };
            let down = async {
                let mut len_buf = [0u8; 2];
                loop {
                    if trecv.read_exact(&mut len_buf).await.is_err() {
                        break;
                    }
                    let plen = u16::from_be_bytes(len_buf) as usize;
                    if plen == 0 || plen > MAX_UDP_PACKET + 512 {
                        break;
                    }
                    let mut wire = vec![0u8; plen];
                    if trecv.read_exact(&mut wire).await.is_err() {
                        break;
                    }
                    let Ok(pkt) = UdpPacket::decode(&wire) else {
                        continue;
                    };
                    if let Some(peer) = *c_udp_dn.lock().await {
                        let mut out = vec![0x00, 0x00, 0x00];
                        if pkt.addr.encode(&mut out).is_err() {
                            continue;
                        }
                        out.extend_from_slice(&pkt.payload);
                        pool_d
                            .bytes_down
                            .fetch_add(pkt.payload.len() as u64, Ordering::Relaxed);
                        let _ = udp_dn.send_to(&out, peer).await;
                    }
                }
            };
            tokio::select! {
                _ = tcp_watch => {}
                _ = up => {}
                _ = down => {}
            }
            let _ = tsend.finish().await;
        }
        _ => {
            let _ = send_socks_reply(
                &mut client,
                REP_COMMAND_NOT_SUPPORTED,
                SocketAddr::from(([0, 0, 0, 0], 0)),
            )
            .await;
        }
    }
    Ok(())
}

async fn read_socks_addr(atyp: u8, s: &mut TcpStream) -> std::io::Result<TargetAddr> {
    match atyp {
        0x01 => {
            let mut ip = [0u8; 4];
            s.read_exact(&mut ip).await?;
            let port = s.read_u16().await?;
            Ok(TargetAddr::Ipv4(ip, port))
        }
        0x04 => {
            let mut ip = [0u8; 16];
            s.read_exact(&mut ip).await?;
            let port = s.read_u16().await?;
            Ok(TargetAddr::Ipv6(ip, port))
        }
        0x03 => {
            let len = s.read_u8().await? as usize;
            let mut buf = vec![0u8; len];
            s.read_exact(&mut buf).await?;
            let host = String::from_utf8(buf)
                .map_err(|_| std::io::Error::new(ErrorKind::InvalidData, "non-utf8 domain"))?;
            let port = s.read_u16().await?;
            Ok(TargetAddr::Domain(host, port))
        }
        _ => Err(std::io::Error::new(ErrorKind::InvalidData, "bad atyp")),
    }
}

async fn send_socks_reply(s: &mut TcpStream, rep: u8, bind: SocketAddr) -> std::io::Result<()> {
    let mut out = vec![0x05, rep, 0x00];
    match bind.ip() {
        IpAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(0x04);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&bind.port().to_be_bytes());
    s.write_all(&out).await
}

async fn handle_http_proxy(mut client: TcpStream, pool: Arc<SessionPool>) -> std::io::Result<()> {
    let _ = client.set_nodelay(true);
    const MAX_HTTP_HEADER: usize = 16 * 1024;
    let mut buf = vec![0u8; MAX_HTTP_HEADER];
    let mut filled = 0;
    let read_res = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let n = client.read(&mut buf[filled..]).await?;
            if n == 0 {
                break;
            }
            filled += n;
            if buf[..filled].windows(4).any(|w| w == b"\r\n\r\n") || filled >= buf.len() {
                break;
            }
        }
        Ok::<(), std::io::Error>(())
    })
    .await;
    if read_res.is_err() || read_res.as_ref().is_ok_and(|r| r.is_err()) || filled == 0 {
        return Ok(());
    }
    let Some(hdr_pos) = buf[..filled].windows(4).position(|w| w == b"\r\n\r\n") else {
        if filled >= buf.len() {
            let _ = client
                .write_all(
                    b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n",
                )
                .await;
        } else {
            let _ = client
                .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                .await;
        }
        let _ = client.flush().await;
        let _ = client.shutdown().await;
        return Ok(());
    };
    let header_end = hdr_pos + 4;
    let header_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let first_line = header_str.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("HTTP/1.1");

    let (target, is_connect, plain_request) = if method.eq_ignore_ascii_case("CONNECT") {
        let Ok((h, p)) = parse_host_port(raw_target, 443) else {
            let _ = client
                .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                .await;
            return Ok(());
        };
        if p == 0 {
            let _ = client
                .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                .await;
            return Ok(());
        }
        (to_target_addr(&h, p), true, None)
    } else if let Some((authority, origin_form)) = plain_http_origin_form(raw_target) {
        let Ok((h, p)) = parse_host_port(authority, 80) else {
            let _ = client
                .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                .await;
            return Ok(());
        };
        if p == 0 {
            let _ = client
                .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                .await;
            return Ok(());
        }
        let first_line_end = buf[..header_end]
            .windows(2)
            .position(|w| w == b"\r\n")
            .map(|p| p + 2)
            .unwrap_or(header_end);
        let request =
            rewrite_plain_http_request(method, &origin_form, version, &buf[first_line_end..filled]);
        (to_target_addr(&h, p), false, Some(request))
    } else {
        client
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await?;
        return Ok(());
    };

    let (mut tsend, mut trecv) = match pool.open_bi().await {
        Ok(pair) => pair,
        Err(_) => {
            let _ = client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                .await;
            return Ok(());
        }
    };
    let mut wire = vec![STREAM_TCP];
    target
        .encode(&mut wire)
        .map_err(|e| std::io::Error::new(ErrorKind::InvalidInput, e.to_string()))?;
    tsend.write_all(&wire).await?;
    let status = match tokio::time::timeout(Duration::from_secs(15), trecv.read_u8()).await {
        Ok(Ok(s)) => s,
        _ => REP_GENERAL_FAILURE,
    };
    if status != REP_SUCCEEDED {
        let _ = client
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
            .await;
        return Ok(());
    }

    if is_connect {
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        if filled > header_end {
            tsend.write_all(&buf[header_end..filled]).await?;
        }
    } else if let Some(request) = plain_request {
        // RFC 9110 §9.3.1: a proxy MUST convert absolute-form request targets to
        // origin-form before forwarding the request to the origin server.
        tsend.write_all(&request).await?;
    } else {
        tsend.write_all(&buf[..filled]).await?;
    }

    pool.active_streams.fetch_add(1, Ordering::Relaxed);
    let (mut cr, mut cw) = client.into_split();
    let pool_u = pool.clone();
    let up = async {
        let mut b = vec![0u8; 16 * 1024];
        loop {
            match cr.read(&mut b).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    pool_u.bytes_up.fetch_add(n as u64, Ordering::Relaxed);
                    if tsend.write_all(&b[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = tsend.finish().await;
    };
    let pool_d = pool.clone();
    let down = async {
        let mut b = vec![0u8; 16 * 1024];
        loop {
            match trecv.read(&mut b).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    pool_d.bytes_down.fetch_add(n as u64, Ordering::Relaxed);
                    if cw.write_all(&b[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = cw.shutdown().await;
    };
    tokio::join!(up, down);
    pool.active_streams.fetch_sub(1, Ordering::Relaxed);
    Ok(())
}

/// Split an absolute-form plain HTTP request target (`http://host[:port][/path][?query]`)
/// into its authority and the origin-form target that an origin server expects.
fn plain_http_origin_form(raw_target: &str) -> Option<(&str, String)> {
    let rest = raw_target
        .strip_prefix("http://")
        .or_else(|| raw_target.strip_prefix("HTTP://"))?;
    let split = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..split];
    if authority.is_empty() {
        return None;
    }
    let suffix = &rest[split..];
    let origin_form = if suffix.is_empty() {
        "/".to_string()
    } else if suffix.starts_with('/') {
        suffix.to_string()
    } else {
        format!("/{suffix}")
    };
    Some((authority, origin_form))
}

fn rewrite_plain_http_request(
    method: &str,
    origin_form: &str,
    version: &str,
    rest: &[u8],
) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(method.len() + origin_form.len() + version.len() + 4 + rest.len());
    out.extend_from_slice(method.as_bytes());
    out.push(b' ');
    out.extend_from_slice(origin_form.as_bytes());
    out.push(b' ');
    out.extend_from_slice(version.as_bytes());
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(rest);
    out
}

fn parse_host_port(authority: &str, default_port: u16) -> std::io::Result<(String, u16)> {
    if authority.is_empty() {
        return Err(std::io::Error::new(ErrorKind::InvalidInput, "empty host"));
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| std::io::Error::new(ErrorKind::InvalidInput, "bad ipv6 host"))?;
        if host.is_empty() {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                "empty ipv6 host",
            ));
        }
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| std::io::Error::new(ErrorKind::InvalidInput, "invalid port"))?
        } else if tail.is_empty() {
            default_port
        } else {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                "invalid ipv6 authority",
            ));
        };
        return Ok((host.to_string(), port));
    }
    if let Some((host, port_s)) = authority.rsplit_once(':') {
        if host.is_empty() {
            return Err(std::io::Error::new(ErrorKind::InvalidInput, "empty host"));
        }
        let port = port_s
            .parse::<u16>()
            .map_err(|_| std::io::Error::new(ErrorKind::InvalidInput, "invalid port"))?;
        return Ok((host.to_string(), port));
    }
    Ok((authority.to_string(), default_port))
}

fn to_target_addr(host: &str, port: u16) -> TargetAddr {
    if let Ok(v4) = host.parse::<Ipv4Addr>() {
        TargetAddr::Ipv4(v4.octets(), port)
    } else if let Ok(v6) = host.parse::<Ipv6Addr>() {
        TargetAddr::Ipv6(v6.octets(), port)
    } else {
        TargetAddr::Domain(host.to_string(), port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_http_absolute_form_targets() {
        assert_eq!(
            plain_http_origin_form("http://example.com/a/b?x=1"),
            Some(("example.com", "/a/b?x=1".to_string()))
        );
        assert_eq!(
            plain_http_origin_form("http://example.com:8080"),
            Some(("example.com:8080", "/".to_string()))
        );
        assert_eq!(
            plain_http_origin_form("HTTP://example.com?x=1"),
            Some(("example.com", "/?x=1".to_string()))
        );
        assert_eq!(plain_http_origin_form("http:///missing-host"), None);
        assert_eq!(plain_http_origin_form("/relative"), None);
        assert_eq!(plain_http_origin_form("https://example.com/"), None);
    }

    #[test]
    fn rewrites_first_line_and_preserves_headers_and_body() {
        let rewritten = rewrite_plain_http_request(
            "GET",
            "/a/b?x=1",
            "HTTP/1.1",
            b"Host: example.com\r\nProxy-Connection: keep-alive\r\n\r\nbody",
        );
        assert_eq!(
            rewritten,
            b"GET /a/b?x=1 HTTP/1.1\r\nHost: example.com\r\nProxy-Connection: keep-alive\r\n\r\nbody"
        );
    }

    #[tokio::test]
    async fn http_proxy_rejects_oversized_headers_with_431_and_port_zero_with_400() {
        let key = saturn_core::auth::generate_signing_key();
        let pool = SessionPool::new(crate::tunnel::SessionPoolConfig {
            addresses: vec!["127.0.0.1:1".into()],
            sni: "localhost".into(),
            cert_mode: crate::tls::ServerCertMode::WebPki,
            device_key: key,
            enroll_grant: None,
            transport: saturn_core::uri::TransportMode::Tcp,
            stealth: true,
            padding: false,
            keepalive: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(20),
            protect_socket: None,
        });
        let http = start_http_listener("127.0.0.1:0".parse().unwrap(), pool.clone(), 16)
            .await
            .unwrap();

        let mut s1 = TcpStream::connect(http.local_addr).await.unwrap();
        let big = format!(
            "CONNECT example.com:443 HTTP/1.1\r\nX-Pad: {}\r\n\r\n",
            "a".repeat(20_000)
        );
        let _ = s1.write_all(big.as_bytes()).await;
        let mut buf = [0u8; 256];
        let n = s1.read(&mut buf).await.unwrap();
        let r1 = String::from_utf8_lossy(&buf[..n]);
        assert!(r1.starts_with("HTTP/1.1 431"), "r1={r1}");

        let mut s2 = TcpStream::connect(http.local_addr).await.unwrap();
        s2.write_all(b"CONNECT example.com:0 HTTP/1.1\r\nHost: example.com:0\r\n\r\n")
            .await
            .unwrap();
        let mut r2 = String::new();
        s2.read_to_string(&mut r2).await.unwrap();
        assert!(r2.starts_with("HTTP/1.1 400"), "r2={r2}");

        http.task.abort();
        pool.close().await;
    }
}
