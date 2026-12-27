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

/// Honest tunnel latency (ms): a real HTTPS request through the mixed proxy at
/// `proxy` (e.g. `http://127.0.0.1:2080`), measured to the first response byte.
/// This exercises the full path — proxy → core → tunnel → target → back — so a
/// dead tunnel fails/times out instead of reporting a fake optimistic ping.
pub async fn probe_real(proxy: &str, url: &str, timeout: Duration) -> Result<f64> {
    let client = reqwest::Client::builder()
        .timeout(timeout)
        .proxy(reqwest::Proxy::all(proxy).context("invalid proxy url")?)
        .build()
        .context("proxy client build failed")?;
    let start = Instant::now();
    let resp = client
        .get(url)
        .send()
        .await
        .context("tunnel probe failed")?;
    let status = resp.status();
    if status.as_u16() >= 400 {
        anyhow::bail!("tunnel probe got HTTP {status}");
    }
    let ms = start.elapsed().as_secs_f64() * 1000.0;
    drop(resp);
    Ok(ms)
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
    let ip_body = http_get_via(
        upstream,
        "api.ipify.org",
        80,
        "/?format=json",
        "api.ipify.org",
    )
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

/// Run the configured health checks through the current upstream. Latency is
/// measured honestly with [`probe_real`] (real HTTPS through the mixed proxy at
/// `proxy`); `upstream` is still used for the exit-IP echo.
pub async fn run_health_check(
    upstream: &Upstream,
    proxy: &str,
    check_host: &str,
    timeout_secs: u64,
) -> HealthSnapshot {
    let timeout = Duration::from_secs(timeout_secs.max(3));
    let mut snap = HealthSnapshot::default();
    snap.checking = true;

    // google.com/generate_204 is the most reliable low-overhead latency target.
    snap.google_ms = probe_real(proxy, "https://www.google.com/generate_204", timeout)
        .await
        .ok();

    let (c_host, c_port) = parse_host_port(check_host, 443);
    if !c_host.is_empty() {
        snap.cloudflare_ms = probe_real(proxy, &health_url(&c_host, c_port), timeout)
            .await
            .ok();
    }

    // Custom targets from settings.health_check_host can be a comma list.
    for extra in check_host
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        if extra == check_host {
            continue;
        }
        let (h, p) = parse_host_port(extra, 443);
        let ms = probe_real(proxy, &health_url(&h, p), timeout).await.ok();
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

/// Build the probe URL for a health-check host:port.
pub(crate) fn health_url(host: &str, port: u16) -> String {
    let scheme = if port == 80 { "http" } else { "https" };
    format!("{scheme}://{host}/")
}
/// End-to-end probe through one node's own SOCKS5 port: SOCKS CONNECT to
/// www.google.com:80, plain-HTTP GET /generate_204, require HTTP 204.
/// This is the gate that decides "Connected" — a core (notably Aether,
/// which binds its SOCKS port before WARP registration finishes) is not
/// connected just because its port accepts a handshake.
pub async fn probe_via_socks(socks_port: u16, timeout: Duration) -> Result<f64> {
    let upstream = Upstream::Core {
        host: "127.0.0.1".into(),
        port: socks_port,
    };
    let start = Instant::now();
    let fut = async {
        let mut stream =
            socks5::dial_upstream(&upstream, &("www.google.com".to_string(), 80)).await?;
        stream
            .write_all(
                b"GET /generate_204 HTTP/1.1\r\nHost: www.google.com\r\nConnection: close\r\n\r\n",
            )
            .await?;
        let mut buf = [0u8; 256];
        let n = stream.read(&mut buf).await?;
        let head = String::from_utf8_lossy(&buf[..n]).to_string();
        let code: u16 = head
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .context("probe response had no HTTP status")?;
        if code != 204 {
            anyhow::bail!("probe through SOCKS got HTTP {code}, expected 204");
        }
        Ok::<f64, anyhow::Error>(start.elapsed().as_secs_f64() * 1000.0)
    };
    tokio::time::timeout(timeout, fut)
        .await
        .context("probe through SOCKS timed out")?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn probe_via_socks_fails_on_dead_port() {
        // Nothing listens here: must error, never report a fake latency.
        let r = probe_via_socks(9, Duration::from_secs(2)).await;
        assert!(r.is_err());
    }
}
