//! Connectivity health check, exit-IP detection and geo lookup through the tunnel.
use crate::models::HealthSnapshot;
use crate::proxy::{socks5, Upstream};
use anyhow::{Context, Result};
use serde_json::Value;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Direct TCP connect latency (ms).
pub async fn tcp_probe(host: &str, port: u16, timeout: Duration) -> Result<f64> {
    let start = Instant::now();
    tokio::time::timeout(timeout, TcpStream::connect((host, port)))
        .await
        .context("tcp probe timeout")?
        .context("tcp probe failed")?;
    Ok(start.elapsed().as_secs_f64() * 1000.0)
}

/// Latency (ms) to `host:port` measured *through* the given upstream.
pub async fn probe_via(
    upstream: &Upstream,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<f64> {
    let start = Instant::now();
    let _stream = tokio::time::timeout(
        timeout,
        socks5::dial_upstream(upstream, &(host.to_string(), port)),
    )
    .await
    .context("probe timeout")?
    .context("probe dial failed")?;
    Ok(start.elapsed().as_secs_f64() * 1000.0)
}

/// Plain HTTP GET through the upstream tunnel (no TLS needed for IP echo).
async fn http_get_via(
    upstream: &Upstream,
    host: &str,
    port: u16,
    path: &str,
    host_header: &str,
) -> Result<String> {
    let mut stream = socks5::dial_upstream(upstream, &(host.to_string(), port)).await?;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: px2proxy\r\nConnection: close\r\nAccept: */*\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await?;
    let text = String::from_utf8_lossy(&resp).to_string();
    Ok(text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or(text))
}

/// Resolve the public exit IP + country through the tunnel.
pub async fn exit_info(upstream: &Upstream) -> Result<(String, Option<String>)> {
    let ip_body = http_get_via(upstream, "api.ipify.org", 80, "/?format=json", "api.ipify.org")
        .await
        .context("exit ip fetch failed")?;
    let ip: Value = serde_json::from_str(&ip_body).context("exit ip not JSON")?;
    let ip = ip
        .get("ip")
        .and_then(|v| v.as_str())
        .context("no ip field")?
        .to_string();

    let mut country = None;
    if let Ok(geo) = http_get_via(
        upstream,
        "ip-api.com",
        80,
        &format!("/json/{ip}?fields=status,country"),
        "ip-api.com",
    )
    .await
    {
        if let Ok(v) = serde_json::from_str::<Value>(&geo) {
            if v.get("status").and_then(|s| s.as_str()) == Some("success") {
                country = v.get("country").and_then(|c| c.as_str()).map(String::from);
            }
        }
    }
    Ok((ip, country))
}

fn parse_host_port(s: &str, default_port: u16) -> (String, u16) {
    let s = s.trim();
    if s.is_empty() {
        return (String::new(), default_port);
    }
    match s.rsplit_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(port) => (h.to_string(), port),
            Err(_) => (s.to_string(), default_port),
        },
        None => (s.to_string(), default_port),
    }
}

/// Run the configured health checks through the current upstream.
pub async fn run_health_check(
    upstream: &Upstream,
    check_host: &str,
    timeout_secs: u64,
) -> HealthSnapshot {
    let timeout = Duration::from_secs(timeout_secs.max(3));
    let mut snap = HealthSnapshot::default();
    snap.checking = true;

    let (g_host, g_port) = parse_host_port("google.com:443", 443);
    snap.google_ms = probe_via(upstream, &g_host, g_port, timeout).await.ok();

    let (c_host, c_port) = parse_host_port(check_host, 443);
    if !c_host.is_empty() {
        snap.cloudflare_ms = probe_via(upstream, &c_host, c_port, timeout).await.ok();
    }

    // Custom targets from settings.health_check_host can be a comma list.
    for extra in check_host.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
        if extra == check_host {
            continue;
        }
        let (h, p) = parse_host_port(extra, 443);
        let ms = probe_via(upstream, &h, p, timeout).await.ok();
        snap.custom.push((extra.to_string(), ms));
    }

    if let Ok((ip, country)) = exit_info(upstream).await {
        snap.exit_ip = Some(ip);
        snap.exit_country = country;
    }

    snap.checking = false;
    snap.checked_at_ms = Some(crate::models::now_ms());
    snap
}