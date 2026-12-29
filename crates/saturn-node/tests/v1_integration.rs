//! End-to-end integration tests for SATURN v1.0:
//! - QUIC/H3 TCP & UDP proxy
//! - TCP/TLS H2 fallback TCP & UDP proxy
//! - Active-probe HTTP/1.1 decoy defense on TCP port
//! - Stealth non-leak on unauthorized QUIC probe
//! - One-use EnrollmentGrant self-enrollment over TLS
//! - Admin API (/health, /stats, /clients, /reload)
//! - Upstream SOCKS5 forwarding (for Xray/panel routing cascades)
//! - Policy quota enforcement

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use saturn_core::auth::{
    encode_hex_32, generate_signing_key, verifying_key_bytes, EnrollmentGrant,
};
use saturn_core::session::DevicePolicy;
use saturn_core::uri::TransportMode;
use saturn_core::{ALPN_H2, ALPN_H3};
use saturn_node::client_proxy::start_socks5_listener;
use saturn_node::config::ServerConfig;
use saturn_node::server::start_saturn_server;
use saturn_node::tls::{
    build_quic_client_config, build_rustls_client_config, ServerCertMode, TlsIdentity,
};
use saturn_node::tunnel::{SessionPool, SessionPoolConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio_rustls::TlsConnector;

async fn spawn_echo_tcp() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

async fn spawn_echo_udp() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, from)) = sock.recv_from(&mut buf).await {
            let _ = sock.send_to(&buf[..n], from).await;
        }
    });
    addr
}

async fn socks5_tcp_echo_once(
    proxy: SocketAddr,
    target: SocketAddr,
    msg: &[u8],
) -> Result<Vec<u8>, u8> {
    let mut s = tokio::net::TcpStream::connect(proxy).await.unwrap();
    s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut m = [0u8; 2];
    s.read_exact(&mut m).await.unwrap();
    assert_eq!(m, [0x05, 0x00]);

    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    match target {
        SocketAddr::V4(v4) => {
            req.extend_from_slice(&v4.ip().octets());
            req.extend_from_slice(&v4.port().to_be_bytes());
        }
        _ => panic!("expected v4"),
    }
    s.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.unwrap();
    if rep[1] != 0x00 {
        return Err(rep[1]);
    }

    s.write_all(msg).await.unwrap();
    let mut out = vec![0u8; msg.len()];
    s.read_exact(&mut out).await.unwrap();
    Ok(out)
}

async fn socks5_tcp_echo(proxy: SocketAddr, target: SocketAddr, msg: &[u8]) -> Vec<u8> {
    // The first relay attempt may race with the initial tunnel handshake on a
    // loaded CI runner; retry failed SOCKS replies until the session is ready.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut last_reply = None;
    loop {
        match socks5_tcp_echo_once(proxy, target, msg).await {
            Ok(reply) => return reply,
            Err(code) if tokio::time::Instant::now() < deadline => {
                last_reply = Some(code);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(code) => panic!("socks5 connect failed: {code:#04x} (last: {last_reply:?})"),
        }
    }
}

async fn socks5_udp_echo(proxy: SocketAddr, target: SocketAddr, msg: &[u8]) -> Vec<u8> {
    let mut ctrl = tokio::net::TcpStream::connect(proxy).await.unwrap();
    ctrl.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut m = [0u8; 2];
    ctrl.read_exact(&mut m).await.unwrap();
    assert_eq!(m, [0x05, 0x00]);

    // UDP ASSOCIATE
    ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut rep = [0u8; 10];
    ctrl.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0x00, "socks5 udp associate failed");
    let udp_port = u16::from_be_bytes([rep[8], rep[9]]);
    let relay_addr = SocketAddr::from(([127, 0, 0, 1], udp_port));

    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut pkt = vec![0x00, 0x00, 0x00, 0x01];
    match target {
        SocketAddr::V4(v4) => {
            pkt.extend_from_slice(&v4.ip().octets());
            pkt.extend_from_slice(&v4.port().to_be_bytes());
        }
        _ => panic!("expected v4"),
    }
    pkt.extend_from_slice(msg);
    udp.send_to(&pkt, relay_addr).await.unwrap();

    let mut rbuf = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    rbuf[10..n].to_vec()
}

async fn http_req(addr: SocketAddr, method: &str, path: &str, token: Option<&str>) -> String {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let auth_hdr = match token {
        Some(t) => format!("Authorization: Bearer {t}\r\n"),
        None => String::new(),
    };
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth_hdr}Connection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).await.unwrap();
    resp
}

async fn http_get(addr: SocketAddr, path: &str) -> String {
    http_req(addr, "GET", path, None).await
}

#[tokio::test]
async fn quic_h3_tcp_udp_and_admin_api_work() {
    let tcp_target = spawn_echo_tcp().await;
    let udp_target = spawn_echo_udp().await;
    let server_key = generate_signing_key();
    let device_key = generate_signing_key();
    let identity = TlsIdentity::from_signing_key(&server_key, "localhost").unwrap();
    let pin = identity.leaf_sha256;

    let mut cfg = ServerConfig {
        listen_udp: "127.0.0.1:0".into(),
        listen_tcp: None,
        stealth: true,
        ..Default::default()
    };
    cfg.egress.allow_private = true;
    cfg.metrics.listen = Some("127.0.0.1:0".into());

    let devices = vec![(
        verifying_key_bytes(&device_key),
        DevicePolicy {
            name: "alice".into(),
            enabled: true,
            ..Default::default()
        },
    )];
    let srv = start_saturn_server(cfg, identity, server_key, devices, None)
        .await
        .unwrap();
    let admin_addr = srv.admin_addr.unwrap();

    let pool = SessionPool::new(SessionPoolConfig {
        addresses: vec![srv.quic_addr.to_string()],
        sni: "localhost".into(),
        cert_mode: ServerCertMode::PinnedSha256(pin),
        device_key,
        enroll_grant: None,
        transport: TransportMode::Quic,
        stealth: true,
        padding: true,
        keepalive: Duration::from_secs(5),
        idle_timeout: Duration::from_secs(30),
        protect_socket: None,
    });
    let socks = start_socks5_listener("127.0.0.1:0".parse().unwrap(), pool.clone(), true, 64)
        .await
        .unwrap();

    let tcp_reply = socks5_tcp_echo(socks.local_addr, tcp_target, b"hello-quic-h3").await;
    assert_eq!(tcp_reply, b"hello-quic-h3");

    let udp_reply = socks5_udp_echo(socks.local_addr, udp_target, b"udp-over-saturn").await;
    assert_eq!(udp_reply, b"udp-over-saturn");

    let health = http_get(admin_addr, "/health").await;
    assert!(health.contains(r#""status":"ok""#), "health={health}");
    assert!(health.contains("quic") && health.contains("tcp"));

    let clients = http_get(admin_addr, "/clients").await;
    assert!(clients.contains(r#""name":"alice""#), "clients={clients}");
    assert!(clients.contains(r#""sessions":1"#), "clients={clients}");

    let stats = http_get(admin_addr, "/stats").await;
    assert!(stats.contains(r#""total_sessions":1"#), "stats={stats}");
    assert!(stats.contains(r#""devices":1"#), "stats={stats}");

    socks.task.abort();
    pool.close().await;
    srv.shutdown().await;
}

#[tokio::test]
async fn admin_reload_updates_devices_and_enforces_auth_token() {
    let tcp_target = spawn_echo_tcp().await;
    let server_key = generate_signing_key();
    let dev1 = generate_signing_key();
    let dev2 = generate_signing_key();
    let dev2_pub = verifying_key_bytes(&dev2);
    let identity = TlsIdentity::from_signing_key(&server_key, "localhost").unwrap();
    let pin = identity.leaf_sha256;

    let mut cfg = ServerConfig {
        listen_udp: "127.0.0.1:0".into(),
        stealth: false,
        ..Default::default()
    };
    cfg.egress.allow_private = true;
    cfg.metrics.listen = Some("127.0.0.1:0".into());
    cfg.metrics.auth_token = Some("adm-secret-123".into());

    let auth_slot: Arc<
        std::sync::Mutex<Option<Arc<tokio::sync::Mutex<saturn_core::session::AuthServer>>>>,
    > = Arc::new(std::sync::Mutex::new(None));
    let reload_slot = auth_slot.clone();
    let reload_cb: saturn_node::admin_api::ReloadCallback = Arc::new(move || {
        let arc = reload_slot.lock().unwrap().clone().unwrap();
        let mut a = arc.blocking_lock();
        a.sync_devices(vec![(
            dev2_pub,
            DevicePolicy {
                name: "dev2".into(),
                enabled: true,
                ..Default::default()
            },
        )])?;
        Ok("reloaded 1 device".into())
    });

    let srv = start_saturn_server(
        cfg,
        identity,
        server_key,
        vec![(
            verifying_key_bytes(&dev1),
            DevicePolicy {
                name: "dev1".into(),
                enabled: true,
                ..Default::default()
            },
        )],
        Some(reload_cb),
    )
    .await
    .unwrap();
    *auth_slot.lock().unwrap() = Some(srv.auth.clone());
    let admin_addr = srv.admin_addr.unwrap();

    // Unauthenticated /reload is rejected, authenticated /reload succeeds.
    let unauth = http_req(admin_addr, "POST", "/reload", None).await;
    assert!(unauth.starts_with("HTTP/1.1 401"), "unauth={unauth}");
    let reloaded = http_req(admin_addr, "POST", "/reload", Some("adm-secret-123")).await;
    assert!(reloaded.starts_with("HTTP/1.1 200"), "reloaded={reloaded}");

    // dev2 is now enrolled and can relay traffic; dev1 was removed.
    let pool2 = SessionPool::new(SessionPoolConfig {
        addresses: vec![srv.quic_addr.to_string()],
        sni: "localhost".into(),
        cert_mode: ServerCertMode::PinnedSha256(pin),
        device_key: dev2,
        enroll_grant: None,
        transport: TransportMode::Quic,
        stealth: false,
        padding: false,
        keepalive: Duration::from_secs(5),
        idle_timeout: Duration::from_secs(30),
        protect_socket: None,
    });
    let socks2 = start_socks5_listener("127.0.0.1:0".parse().unwrap(), pool2.clone(), false, 16)
        .await
        .unwrap();
    assert_eq!(
        socks5_tcp_echo(socks2.local_addr, tcp_target, b"after-reload").await,
        b"after-reload"
    );

    let pool1 = SessionPool::new(SessionPoolConfig {
        addresses: vec![srv.quic_addr.to_string()],
        sni: "localhost".into(),
        cert_mode: ServerCertMode::PinnedSha256(pin),
        device_key: dev1,
        enroll_grant: None,
        transport: TransportMode::Quic,
        stealth: false,
        padding: false,
        keepalive: Duration::from_secs(5),
        idle_timeout: Duration::from_secs(30),
        protect_socket: None,
    });
    assert!(pool1.get_or_connect().await.is_err());

    socks2.task.abort();
    pool2.close().await;
    pool1.close().await;
    srv.shutdown().await;
}

#[tokio::test]
async fn upstream_socks5_forwarding_and_ssrf_check_work() {
    let echo_target = spawn_echo_tcp().await;

    // Minimal mock upstream RFC 1928 SOCKS5 server forwarding to echo_target.
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = upstream_listener.accept().await {
            tokio::spawn(async move {
                let mut g = [0u8; 3];
                if s.read_exact(&mut g).await.is_err() {
                    return;
                }
                let _ = s.write_all(&[0x05, 0x00]).await;
                let mut req = [0u8; 10];
                if s.read_exact(&mut req).await.is_err() {
                    return;
                }
                let ip = std::net::Ipv4Addr::new(req[4], req[5], req[6], req[7]);
                let port = u16::from_be_bytes([req[8], req[9]]);
                let Ok(mut out) = tokio::net::TcpStream::connect((ip, port)).await else {
                    let _ = s.write_all(&[0x05, 0x05, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                    return;
                };
                let _ = s.write_all(&[0x05, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                let _ = tokio::io::copy_bidirectional(&mut s, &mut out).await;
            });
        }
    });

    let server_key = generate_signing_key();
    let device_key = generate_signing_key();
    let identity = TlsIdentity::from_signing_key(&server_key, "localhost").unwrap();
    let pin = identity.leaf_sha256;

    // 1. With allow_private = false, loopback target must be blocked even with socks5_upstream!
    let mut cfg_ssrf = ServerConfig {
        listen_udp: "127.0.0.1:0".into(),
        stealth: true,
        ..Default::default()
    };
    cfg_ssrf.egress.allow_private = false;
    cfg_ssrf.egress.socks5_upstream = Some(upstream_addr.to_string());
    let srv_ssrf = start_saturn_server(
        cfg_ssrf,
        identity.clone(),
        server_key.clone(),
        vec![(
            verifying_key_bytes(&device_key),
            DevicePolicy {
                name: "u".into(),
                enabled: true,
                ..Default::default()
            },
        )],
        None,
    )
    .await
    .unwrap();
    let pool_ssrf = SessionPool::new(SessionPoolConfig {
        addresses: vec![srv_ssrf.quic_addr.to_string()],
        sni: "localhost".into(),
        cert_mode: ServerCertMode::PinnedSha256(pin),
        device_key: device_key.clone(),
        enroll_grant: None,
        transport: TransportMode::Quic,
        stealth: true,
        padding: false,
        keepalive: Duration::from_secs(5),
        idle_timeout: Duration::from_secs(30),
        protect_socket: None,
    });
    let socks_ssrf =
        start_socks5_listener("127.0.0.1:0".parse().unwrap(), pool_ssrf.clone(), false, 16)
            .await
            .unwrap();
    let rep = socks5_tcp_echo_once(socks_ssrf.local_addr, echo_target, b"blocked").await;
    assert_eq!(rep, Err(0x02));
    socks_ssrf.task.abort();
    pool_ssrf.close().await;
    srv_ssrf.shutdown().await;

    // 2. With allow_private = true, traffic cascades through upstream SOCKS5 cleanly.
    let mut cfg_ok = ServerConfig {
        listen_udp: "127.0.0.1:0".into(),
        stealth: true,
        ..Default::default()
    };
    cfg_ok.egress.allow_private = true;
    cfg_ok.egress.socks5_upstream = Some(upstream_addr.to_string());
    let srv_ok = start_saturn_server(
        cfg_ok,
        identity,
        server_key,
        vec![(
            verifying_key_bytes(&device_key),
            DevicePolicy {
                name: "u".into(),
                enabled: true,
                ..Default::default()
            },
        )],
        None,
    )
    .await
    .unwrap();
    let pool_ok = SessionPool::new(SessionPoolConfig {
        addresses: vec![srv_ok.quic_addr.to_string()],
        sni: "localhost".into(),
        cert_mode: ServerCertMode::PinnedSha256(pin),
        device_key,
        enroll_grant: None,
        transport: TransportMode::Quic,
        stealth: true,
        padding: false,
        keepalive: Duration::from_secs(5),
        idle_timeout: Duration::from_secs(30),
        protect_socket: None,
    });
    let socks_ok =
        start_socks5_listener("127.0.0.1:0".parse().unwrap(), pool_ok.clone(), false, 16)
            .await
            .unwrap();
    assert_eq!(
        socks5_tcp_echo(socks_ok.local_addr, echo_target, b"via-upstream").await,
        b"via-upstream"
    );

    socks_ok.task.abort();
    pool_ok.close().await;
    srv_ok.shutdown().await;
    upstream_task.abort();
}

#[tokio::test]
async fn policy_quota_enforcement_rejects_after_limit() {
    let tcp_target = spawn_echo_tcp().await;
    let server_key = generate_signing_key();
    let device_key = generate_signing_key();
    let identity = TlsIdentity::from_signing_key(&server_key, "localhost").unwrap();
    let pin = identity.leaf_sha256;

    let mut cfg = ServerConfig {
        listen_udp: "127.0.0.1:0".into(),
        stealth: false,
        ..Default::default()
    };
    cfg.egress.allow_private = true;
    let srv = start_saturn_server(
        cfg,
        identity,
        server_key,
        vec![(
            verifying_key_bytes(&device_key),
            DevicePolicy {
                name: "capped".into(),
                enabled: true,
                quota_bytes: Some(20),
                ..Default::default()
            },
        )],
        None,
    )
    .await
    .unwrap();

    let pool1 = SessionPool::new(SessionPoolConfig {
        addresses: vec![srv.quic_addr.to_string()],
        sni: "localhost".into(),
        cert_mode: ServerCertMode::PinnedSha256(pin),
        device_key: device_key.clone(),
        enroll_grant: None,
        transport: TransportMode::Quic,
        stealth: false,
        padding: false,
        keepalive: Duration::from_secs(5),
        idle_timeout: Duration::from_secs(30),
        protect_socket: None,
    });
    let socks = start_socks5_listener("127.0.0.1:0".parse().unwrap(), pool1.clone(), false, 16)
        .await
        .unwrap();
    // Send 15 bytes in + 15 bytes out = 30 bytes >= 20 byte quota.
    let reply = socks5_tcp_echo(socks.local_addr, tcp_target, b"0123456789abcde").await;
    assert_eq!(reply, b"0123456789abcde");
    socks.task.abort();
    pool1.close().await;

    // Next session must be rejected due to QuotaExceeded.
    let pool2 = SessionPool::new(SessionPoolConfig {
        addresses: vec![srv.quic_addr.to_string()],
        sni: "localhost".into(),
        cert_mode: ServerCertMode::PinnedSha256(pin),
        device_key,
        enroll_grant: None,
        transport: TransportMode::Quic,
        stealth: false,
        padding: false,
        keepalive: Duration::from_secs(5),
        idle_timeout: Duration::from_secs(30),
        protect_socket: None,
    });
    let err = pool2.get_or_connect().await.err().unwrap();
    assert!(err.to_string().contains("QuotaExceeded"), "err={err}");

    pool2.close().await;
    srv.shutdown().await;
}

#[tokio::test]
async fn short_tcp_probe_gets_immediate_decoy_response() {
    let server_key = generate_signing_key();
    let identity = TlsIdentity::from_signing_key(&server_key, "localhost").unwrap();
    let pin = identity.leaf_sha256;

    let mut cfg = ServerConfig {
        listen_udp: "127.0.0.1:0".into(),
        stealth: true,
        ..Default::default()
    };
    cfg.decoy.body = Some("short-probe-decoy".into());
    let srv = start_saturn_server(cfg, identity, server_key, vec![], None)
        .await
        .unwrap();
    let tcp_addr = srv.tcp_addr.unwrap();

    let tls_cfg =
        build_rustls_client_config(&ServerCertMode::PinnedSha256(pin), vec![ALPN_H2.to_vec()])
            .unwrap();
    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let raw_tcp = tokio::net::TcpStream::connect(tcp_addr).await.unwrap();
    let mut probe_tls = connector
        .connect(
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
            raw_tcp,
        )
        .await
        .unwrap();
    // 6-byte probe (<8 bytes): must NOT stall 10s on read_exact.
    probe_tls.write_all(b"GET /\n").await.unwrap();
    let mut probe_resp = String::new();
    tokio::time::timeout(
        Duration::from_secs(2),
        probe_tls.read_to_string(&mut probe_resp),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        probe_resp.contains("short-probe-decoy"),
        "resp={probe_resp}"
    );

    srv.shutdown().await;
}

#[tokio::test]
async fn tcp_tls_h2_fallback_and_active_probe_decoy_work() {
    let tcp_target = spawn_echo_tcp().await;
    let udp_target = spawn_echo_udp().await;
    let server_key = generate_signing_key();
    let device_key = generate_signing_key();
    let identity = TlsIdentity::from_signing_key(&server_key, "localhost").unwrap();
    let pin = identity.leaf_sha256;

    let mut cfg = ServerConfig {
        listen_udp: "127.0.0.1:0".into(),
        listen_tcp: None,
        stealth: true,
        ..Default::default()
    };
    cfg.egress.allow_private = true;
    cfg.decoy.server_header = "cloudflare".into();
    cfg.decoy.body = Some("<html>decoy-ok</html>".into());

    let devices = vec![(
        verifying_key_bytes(&device_key),
        DevicePolicy {
            name: "bob".into(),
            enabled: true,
            ..Default::default()
        },
    )];
    let srv = start_saturn_server(cfg, identity, server_key, devices, None)
        .await
        .unwrap();
    let tcp_addr = srv.tcp_addr.unwrap();

    // 1. Active probe sending plain HTTP/1.1 over TLS gets realistic decoy page.
    let tls_cfg =
        build_rustls_client_config(&ServerCertMode::PinnedSha256(pin), vec![ALPN_H2.to_vec()])
            .unwrap();
    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let raw_tcp = tokio::net::TcpStream::connect(tcp_addr).await.unwrap();
    let mut probe_tls = connector
        .connect(
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
            raw_tcp,
        )
        .await
        .unwrap();
    probe_tls
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut probe_resp = String::new();
    probe_tls.read_to_string(&mut probe_resp).await.unwrap();
    assert!(
        probe_resp.starts_with("HTTP/1.1 200 OK"),
        "probe={probe_resp}"
    );
    assert!(probe_resp.contains("Server: cloudflare"));
    assert!(probe_resp.contains("decoy-ok"));

    // 2. Real Saturn client forced to TCP/TLS H2 fallback relays TCP & UDP cleanly.
    let pool = SessionPool::new(SessionPoolConfig {
        addresses: vec![tcp_addr.to_string()],
        sni: "localhost".into(),
        cert_mode: ServerCertMode::PinnedSha256(pin),
        device_key,
        enroll_grant: None,
        transport: TransportMode::Tcp,
        stealth: true,
        padding: true,
        keepalive: Duration::from_secs(5),
        idle_timeout: Duration::from_secs(30),
        protect_socket: None,
    });
    let socks = start_socks5_listener("127.0.0.1:0".parse().unwrap(), pool.clone(), true, 64)
        .await
        .unwrap();

    let tcp_reply = socks5_tcp_echo(socks.local_addr, tcp_target, b"hello-tcp-tls-h2").await;
    assert_eq!(tcp_reply, b"hello-tcp-tls-h2");
    let udp_reply = socks5_udp_echo(socks.local_addr, udp_target, b"udp-over-tcp-mux").await;
    assert_eq!(udp_reply, b"udp-over-tcp-mux");
    assert_eq!(pool.current_transport().await, Some("tcp"));

    socks.task.abort();
    pool.close().await;
    srv.shutdown().await;
}

#[tokio::test]
async fn stealth_quic_probe_does_not_leak_auth_reject_code() {
    let server_key = generate_signing_key();
    let identity = TlsIdentity::from_signing_key(&server_key, "localhost").unwrap();
    let pin = identity.leaf_sha256;
    let cfg = ServerConfig {
        listen_udp: "127.0.0.1:0".into(),
        stealth: true,
        ..Default::default()
    };
    let srv = start_saturn_server(cfg, identity, server_key, vec![], None)
        .await
        .unwrap();

    let quic_cfg = build_quic_client_config(
        &ServerCertMode::PinnedSha256(pin),
        vec![ALPN_H3.to_vec()],
        Duration::from_secs(5),
        Duration::from_secs(10),
    )
    .unwrap();
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(quic_cfg);
    let conn = ep
        .connect(srv.quic_addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let (mut send, _recv) = conn.open_bi().await.unwrap();
    send.write_all(b"GET / HTTP/3").await.unwrap();
    let _ = send.finish();

    let close = tokio::time::timeout(Duration::from_secs(2), conn.closed())
        .await
        .unwrap();
    let close_str = format!("{close:?}");
    // Must close with H3_NO_ERROR (0x100 = 256), never Saturn reject code 0x1001.
    assert!(
        !close_str.contains("4097") && !close_str.contains("1001"),
        "stealth mode leaked Saturn reject code: {close_str}"
    );
    srv.shutdown().await;
}

#[tokio::test]
async fn enroll_grant_self_enrollment_works() {
    let tcp_target = spawn_echo_tcp().await;
    let server_key = generate_signing_key();
    let device_key = generate_signing_key();
    let device_pub = verifying_key_bytes(&device_key);
    let grant = EnrollmentGrant::issue(
        &server_key,
        device_pub,
        saturn_node::now_ms() + 60_000,
        [0x42; 16],
    );

    let identity = TlsIdentity::from_signing_key(&server_key, "localhost").unwrap();
    let pin = identity.leaf_sha256;
    let mut cfg = ServerConfig {
        listen_udp: "127.0.0.1:0".into(),
        stealth: true,
        ..Default::default()
    };
    cfg.egress.allow_private = true;
    // Start with ZERO pre-enrolled devices!
    let srv = start_saturn_server(cfg, identity, server_key, vec![], None)
        .await
        .unwrap();

    let pool = SessionPool::new(SessionPoolConfig {
        addresses: vec![srv.quic_addr.to_string()],
        sni: "localhost".into(),
        cert_mode: ServerCertMode::PinnedSha256(pin),
        device_key,
        enroll_grant: Some(grant.encode()),
        transport: TransportMode::Quic,
        stealth: true,
        padding: true,
        keepalive: Duration::from_secs(5),
        idle_timeout: Duration::from_secs(30),
        protect_socket: None,
    });
    let socks = start_socks5_listener("127.0.0.1:0".parse().unwrap(), pool.clone(), true, 64)
        .await
        .unwrap();
    let reply = socks5_tcp_echo(socks.local_addr, tcp_target, b"enrolled-ok").await;
    assert_eq!(reply, b"enrolled-ok");
    assert_eq!(encode_hex_32(&pin).len(), 64);

    socks.task.abort();
    pool.close().await;
    srv.shutdown().await;
}
