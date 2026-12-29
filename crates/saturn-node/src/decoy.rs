//! Active-probing defense: decoy HTTP/1.1, HTTP/2 & HTTP/3 responders.

use std::time::Duration;

use quinn::Connection;
use saturn_core::H3_NO_ERROR;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::config::DecoyConfig;

const DEFAULT_HTML: &str = "<!DOCTYPE html><html><head><title>Welcome</title></head><body><h1>Service Ready</h1></body></html>\n";
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Respond to an unauthenticated TCP/TLS probe as a normal web server (or reverse-proxy to an
/// upstream decoy site).
pub async fn serve_decoy_tcp<S>(mut stream: S, initial_bytes: &[u8], decoy: &DecoyConfig)
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    if decoy.mode.eq_ignore_ascii_case("proxy") {
        if let Some(ref upstream) = decoy.upstream {
            if let Ok(Ok(mut target)) =
                tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(upstream)).await
            {
                if target.write_all(initial_bytes).await.is_ok() {
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut target).await;
                    return;
                }
            }
        }
    }

    // If the prober spoke HTTP/2 preface, answer with an empty H2 SETTINGS frame + GOAWAY so
    // it looks like a real HTTP/2 endpoint.
    if H2_PREFACE.starts_with(initial_bytes) || initial_bytes.starts_with(b"PRI ") {
        let mut buf = [0u8; 64];
        let _ = tokio::time::timeout(Duration::from_millis(500), stream.read(&mut buf)).await;
        // Empty SETTINGS frame (len=0, type=0x04, flags=0, stream=0)
        // followed by GOAWAY frame (len=8, type=0x07, flags=0, stream=0, last_stream=0, NO_ERROR=0)
        let h2_reply = [
            0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, // SETTINGS
            0x00, 0x00, 0x08, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, // GOAWAY header
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // last_stream_id=0, error=0
        ];
        let _ = stream.write_all(&h2_reply).await;
        let _ = stream.flush().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = stream.shutdown().await;
        return;
    }

    // Drain remainder of HTTP/1.1 request headers briefly.
    let mut header_buf = initial_bytes.to_vec();
    if !header_buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let mut chunk = [0u8; 1024];
        for _ in 0..4 {
            match tokio::time::timeout(Duration::from_millis(400), stream.read(&mut chunk)).await {
                Ok(Ok(n)) if n > 0 => {
                    header_buf.extend_from_slice(&chunk[..n]);
                    if header_buf.len() > 8192 || header_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                _ => break,
            }
        }
    }

    let body = decoy.body.as_deref().unwrap_or(DEFAULT_HTML);
    let reason = match decoy.status_code {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        418 => "I'm a teapot",
        429 => "Too Many Requests",
        451 => "Unavailable For Legal Reasons",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Unknown",
    };
    let response = format!(
        "HTTP/1.1 {} {}\r\nServer: {}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        decoy.status_code,
        reason,
        decoy.server_header,
        body.len(),
        body
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

/// Gracefully deflect an unauthenticated/probing QUIC connection using HTTP/3 `H3_NO_ERROR`
/// without leaking any Saturn-specific error frame or code.
pub async fn serve_decoy_quic(conn: Connection, _decoy: &DecoyConfig) {
    tokio::time::sleep(Duration::from_millis(120)).await;
    conn.close(H3_NO_ERROR.into(), b"");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn decoy_http1_returns_mapped_and_unmapped_status_reasons() {
        let (mut client, server) = tokio::io::duplex(4096);
        let cfg = DecoyConfig {
            status_code: 404,
            server_header: "nginx".into(),
            body: Some("nope".into()),
            ..Default::default()
        };
        tokio::spawn(async move {
            serve_decoy_tcp(server, b"GET / HTTP/1.1\r\n\r\n", &cfg).await;
        });
        let mut out = String::new();
        client.read_to_string(&mut out).await.unwrap();
        assert!(out.starts_with("HTTP/1.1 404 Not Found\r\n"));
        assert!(out.ends_with("\r\n\r\nnope"));

        let (mut client2, server2) = tokio::io::duplex(4096);
        let cfg2 = DecoyConfig {
            status_code: 499,
            body: Some("x".into()),
            ..Default::default()
        };
        tokio::spawn(async move {
            serve_decoy_tcp(server2, b"GET /\n", &cfg2).await;
        });
        let mut out2 = String::new();
        client2.read_to_string(&mut out2).await.unwrap();
        assert!(out2.starts_with("HTTP/1.1 499 Unknown\r\n"));
    }

    #[tokio::test]
    async fn decoy_h2_returns_settings_and_goaway() {
        let (mut client, server) = tokio::io::duplex(4096);
        let cfg = DecoyConfig::default();
        tokio::spawn(async move {
            serve_decoy_tcp(server, b"PRI * HTTP", &cfg).await;
        });
        let mut buf = Vec::new();
        client.read_to_end(&mut buf).await.unwrap();
        assert!(buf.len() >= 26, "len={}", buf.len());
        // SETTINGS frame type 0x04 at index 3, GOAWAY frame type 0x07 at index 12
        assert_eq!(buf[3], 0x04);
        assert_eq!(buf[12], 0x07);
    }
}
