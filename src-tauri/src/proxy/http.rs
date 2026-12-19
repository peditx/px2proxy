//! HTTP proxy path: CONNECT tunneling + plain (absolute-URI) forwarding.
use super::{ProxyConfig, Upstream, UpstreamRef};
use anyhow::{bail, Context, Result};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Serve one HTTP-proxy client connection (first byte already peeked).
pub async fn serve(
    mut stream: TcpStream,
    first: u8,
    _peer: SocketAddr,
    upstream: UpstreamRef,
    _cfg: ProxyConfig,
    _shutdown: Arc<AtomicBool>,
) -> Result<()> {
    // Read the request head.
    let mut head = Vec::with_capacity(1024);
    head.push(first);
    let mut byte = [0u8; 1];
    loop {
        if head.ends_with(b"\r\n\r\n") || head.ends_with(b"\n\n") {
            break;
        }
        if head.len() > 65_536 {
            bail!("request head too large");
        }
        stream.read_exact(&mut byte).await?;
        head.push(byte[0]);
    }
    let head_str = String::from_utf8_lossy(&head).to_string();
    let mut lines = head_str.lines();
    let request_line = lines.next().context("empty request line")?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_ascii_uppercase();
    let target = parts.next().unwrap_or("").to_string();

    // Collect headers (for Proxy-Authorization).
    let mut proxy_auth: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("proxy-authorization") {
                proxy_auth = Some(v.trim().to_string());
            }
        }
    }

    match method.as_str() {
        "CONNECT" => handle_connect(stream, &target, proxy_auth, &upstream).await,
        "GET" | "POST" | "HEAD" | "PUT" | "DELETE" | "OPTIONS" | "PATCH" => {
            handle_plain(stream, head, &method, &target, proxy_auth, &upstream).await
        }
        other => bail!("unsupported HTTP method {other}"),
    }
}

/// Parse `user:pass` out of a Basic auth header value.
fn basic_user_pass(auth: Option<&String>) -> (Option<String>, Option<String>) {
    use base64::Engine;
    let Some(v) = auth else { return (None, None) };
    let Some(v) = v.strip_prefix("Basic ") else {
        return (None, None);
    };
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(v.trim()) else {
        return (None, None);
    };
    let s = String::from_utf8_lossy(&decoded).to_string();
    match s.split_once(':') {
        Some((u, p)) => (Some(u.to_string()), Some(p.to_string())),
        None => (Some(s), None),
    }
}

async fn handle_connect(
    mut stream: TcpStream,
    target: &str,
    proxy_auth: Option<String>,
    upstream: &UpstreamRef,
) -> Result<()> {
    let (host, port) = split_host_port(target)?;
    let port = port.unwrap_or(443);
    let up = upstream.read().await.clone();

    // CONNECT through a non-HTTP upstream: tunnel the raw bytes via it.
    if !matches!(up, Upstream::Http { .. }) {
        let mut out = super::socks5::dial_upstream(&up, &(host, port)).await?;
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        let _ = tokio::io::copy_bidirectional(&mut stream, &mut out).await;
        return Ok(());
    }

    let (hh, hp, nu, np) = match &up {
        Upstream::Http {
            host,
            port,
            username,
            password,
        } => (host.clone(), *port, username.clone(), password.clone()),
        _ => unreachable!(),
    };
    // Prefer client-supplied Proxy-Authorization; fall back to node credentials.
    let (u, p) = {
        let parsed = basic_user_pass(proxy_auth.as_ref());
        if parsed.0.is_some() || parsed.1.is_some() {
            parsed
        } else {
            (nu, np)
        }
    };
    let mut out =
        super::socks5::http_connect_dial(&hh, hp, u.as_deref(), p.as_deref(), &(host, port))
            .await?;

    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut out).await;
    Ok(())
}

/// Plain HTTP proxying: forward the request (absolute URI) to the target.
async fn handle_plain(
    mut stream: TcpStream,
    head: Vec<u8>,
    method: &str,
    target: &str,
    _proxy_auth: Option<String>,
    upstream: &UpstreamRef,
) -> Result<()> {
    // target looks like http://host:port/path
    let rest = target
        .strip_prefix("http://")
        .context("plain proxy expects http:// absolute URI")?;
    let (origin, path) = match rest.split_once('/') {
        Some((o, p)) => (o, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    let (host, port) = split_host_port(origin)?;
    let port = port.unwrap_or(80);

    let up = upstream.read().await.clone();
    let mut out = match &up {
        Upstream::Direct => TcpStream::connect((host.as_str(), port)).await?,
        other => super::socks5::dial_upstream(other, &(host, port)).await?,
    };

    // Rewrite request line to origin-form and strip proxy-only headers.
    let head_str = String::from_utf8_lossy(&head).to_string();
    let mut out_head = String::new();
    for (i, line) in head_str.lines().enumerate() {
        if i == 0 {
            out_head.push_str(&format!("{method} {path} HTTP/1.1\r\n"));
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("proxy-connection") || lower.starts_with("proxy-authorization") {
            continue;
        }
        out_head.push_str(line);
        out_head.push_str("\r\n");
    }
    out_head.push_str("\r\n");
    out.write_all(out_head.as_bytes()).await?;

    let _ = tokio::io::copy_bidirectional(&mut stream, &mut out).await;
    Ok(())
}

fn split_host_port(s: &str) -> Result<(String, Option<u16>)> {
    if let Some(rest) = s.strip_prefix('[') {
        // IPv6 literal [::1]:port
        let (ip, port) = rest
            .split_once(']')
            .context("bad IPv6 literal")?;
        let port = if let Some((_, p)) = port.split_once(':') {
            Some(p.parse().context("bad port")?)
        } else {
            None
        };
        return Ok((format!("[{ip}]"), port));
    }
    match s.rsplit_once(':') {
        Some((host, port)) => Ok((host.to_string(), Some(port.parse().context("bad port")?))),
        None => Ok((s.to_string(), None)),
    }
}