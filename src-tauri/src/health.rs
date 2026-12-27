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

/// Default bound for one plain-HTTP echo request. These used to have no
/// timeout at all, so a black-holed tunnel could hang a health check (and
/// diagnostics) forever on `read_to_end`.
const HTTP_GET_TIMEOUT: Duration = Duration::from_secs(8);

/// Decode an HTTP/1.1 chunked body. Echo services normally answer with a
/// Content-Length, but a CDN in front of one may chunk; without this the
/// JSON parse fails on the chunk-size lines. Non-chunked bodies pass
/// through unchanged (first line is not a bare hex size followed by CRLF
/// framing that parses cleanly to the end).
fn maybe_dechunk(body: &str) -> String {
    let mut out = String::new();
    let mut rest = body;
    loop {
        let Some((size_line, after)) = rest.split_once("\r\n") else {
            return body.to_string();
        };
        let Ok(size) = usize::from_str_radix(size_line.trim(), 16) else {
            return body.to_string();
        };
        if size == 0 {
            return out;
        }
        if after.len() < size {
            return body.to_string();
        }
        out.push_str(&after[..size]);
        rest = after[size..].strip_prefix("\r\n").unwrap_or(&after[size..]);
    }
}

/// Body of a raw HTTP response (headers stripped, chunking undone).
fn http_body(raw: &str) -> String {
    let body = raw.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or(raw);
    if raw
        .split("\r\n\r\n")
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        maybe_dechunk(body)
    } else {
        body.to_string()
    }
}

async fn http_get_on_stream(
    stream: &mut TcpStream,
    path: &str,
    host_header: &str,
) -> Result<String> {
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: px2proxy\r\nConnection: close\r\nAccept: */*\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await?;
    Ok(http_body(&String::from_utf8_lossy(&resp)))
}

/// Plain HTTP GET through the upstream tunnel (no TLS needed for IP echo),
/// bounded by `timeout` end to end (dial + write + read).
async fn http_get_via_timeout(
    upstream: &Upstream,
    host: &str,
    port: u16,
    path: &str,
    host_header: &str,
    timeout: Duration,
) -> Result<String> {
    let fut = async {
        let mut stream = socks5::dial_upstream(upstream, &(host.to_string(), port)).await?;
        http_get_on_stream(&mut stream, path, host_header).await
    };
    tokio::time::timeout(timeout, fut)
        .await
        .with_context(|| format!("http get {host_header}{path} timed out after {timeout:?}"))?
}

/// Plain HTTP GET on a direct TCP connection — no proxy, no tunnel. The
/// hostname resolves through the system resolver, which is exactly the
/// direct path diagnostics wants to compare against. (In TUN mode the OS
/// may still route this into the tunnel; callers must not over-claim.)
async fn http_get_direct(
    host: &str,
    port: u16,
    path: &str,
    host_header: &str,
    timeout: Duration,
) -> Result<String> {
    let fut = async {
        let mut stream = TcpStream::connect((host, port))
            .await
            .with_context(|| format!("direct connect {host}:{port} failed"))?;
        http_get_on_stream(&mut stream, path, host_header).await
    };
    tokio::time::timeout(timeout, fut).await.with_context(|| {
        format!("direct http get {host_header}{path} timed out after {timeout:?}")
    })?
}

/// `{"ip":"1.2.3.4"}` (api.ipify.org) -> the ip, validated as an address.
fn parse_ipify(body: &str) -> Option<String> {
    let v: Value = serde_json::from_str(body.trim()).ok()?;
    let ip = v.get("ip")?.as_str()?.trim();
    ip.parse::<std::net::IpAddr>().ok().map(|_| ip.to_string())
}

/// ip-api.com `/json[/<ip>]?fields=status,country,query` ->
/// (exit ip from `query`, country). Either may be absent on failure.
fn parse_ip_api(body: &str) -> (Option<String>, Option<String>) {
    let Ok(v) = serde_json::from_str::<Value>(body.trim()) else {
        return (None, None);
    };
    if v.get("status").and_then(|s| s.as_str()) != Some("success") {
        return (None, None);
    }
    let ip = v
        .get("query")
        .and_then(|q| q.as_str())
        .map(str::trim)
        .filter(|q| q.parse::<std::net::IpAddr>().is_ok())
        .map(String::from);
    let country = v
        .get("country")
        .and_then(|c| c.as_str())
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .map(String::from);
    (ip, country)
}

/// Exit IP + country given a fetcher for plain-HTTP echo endpoints.
/// ipify first (ip only), ip-api for the country; when ipify fails,
/// ip-api alone supplies both (`query` is the caller's exit ip). Each
/// request gets `timeout`; the whole lookup is at most ~2x that.
async fn exit_info_with<F, Fut>(fetch: F, timeout: Duration) -> Result<(String, Option<String>)>
where
    F: Fn(&'static str, &'static str, Duration) -> Fut,
    Fut: std::future::Future<Output = Result<String>>,
{
    let mut errors: Vec<String> = Vec::new();
    match fetch("api.ipify.org", "/?format=json", timeout).await {
        Ok(body) => {
            if let Some(ip) = parse_ipify(&body) {
                // Country is filled in by the caller (per-ip ip-api
                // query); a geo failure must not lose a known exit ip.
                return Ok((ip, None));
            }
            errors.push("api.ipify.org: no ip field in response".into());
        }
        Err(e) => errors.push(format!("api.ipify.org: {e:#}")),
    }
    match fetch("ip-api.com", "/json/?fields=status,country,query", timeout).await {
        Ok(body) => {
            let (ip, country) = parse_ip_api(&body);
            if let Some(ip) = ip {
                return Ok((ip, country));
            }
            errors.push("ip-api.com: no query ip in response".into());
        }
        Err(e) => errors.push(format!("ip-api.com: {e:#}")),
    }
    anyhow::bail!("exit ip lookup failed ({})", errors.join("; "))
}

/// Resolve the public exit IP + country through the tunnel.
pub async fn exit_info(upstream: &Upstream) -> Result<(String, Option<String>)> {
    exit_info_timeout(upstream, HTTP_GET_TIMEOUT).await
}

/// [`exit_info`] with a per-endpoint timeout. Country comes from ip-api
/// (queried for the ipify ip when ipify answered, so the country matches
/// the reported exit even if the two services saw different exits).
pub async fn exit_info_timeout(
    upstream: &Upstream,
    timeout: Duration,
) -> Result<(String, Option<String>)> {
    let upstream = upstream.clone();
    let (ip, country) = exit_info_with(
        |host, path, t| {
            let upstream = upstream.clone();
            async move { http_get_via_timeout(&upstream, host, 80, path, host, t).await }
        },
        timeout,
    )
    .await?;
    if country.is_some() {
        return Ok((ip, country));
    }
    let geo = http_get_via_timeout(
        &upstream,
        "ip-api.com",
        80,
        &format!("/json/{ip}?fields=status,country,query"),
        "ip-api.com",
        timeout,
    )
    .await;
    let country = geo.ok().and_then(|b| parse_ip_api(&b).1);
    Ok((ip, country))
}

/// Exit IP + country through one node's own SOCKS5 port (diagnostics).
pub async fn exit_info_via_socks(
    socks_port: u16,
    timeout: Duration,
) -> Result<(String, Option<String>)> {
    let upstream = Upstream::Core {
        host: "127.0.0.1".into(),
        port: socks_port,
    };
    exit_info_timeout(&upstream, timeout).await
}

/// Direct (no-proxy) exit IP + country, for comparison with the tunnel
/// exits. See [`http_get_direct`] for the TUN-mode caveat.
pub async fn direct_exit_info(timeout: Duration) -> Result<(String, Option<String>)> {
    let (ip, country) = exit_info_with(
        |host, path, t| async move { http_get_direct(host, 80, path, host, t).await },
        timeout,
    )
    .await?;
    if country.is_some() {
        return Ok((ip, country));
    }
    let geo = http_get_direct(
        "ip-api.com",
        80,
        &format!("/json/{ip}?fields=status,country,query"),
        "ip-api.com",
        timeout,
    )
    .await;
    let country = geo.ok().and_then(|b| parse_ip_api(&b).1);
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

    #[test]
    fn exit_echo_parsers() {
        assert_eq!(
            parse_ipify(r#"{"ip":"203.0.113.7"}"#).as_deref(),
            Some("203.0.113.7")
        );
        assert_eq!(parse_ipify(r#"{"ip":"not-an-ip"}"#), None);
        assert_eq!(parse_ipify("<html>blocked</html>"), None);
        assert_eq!(
            parse_ip_api(r#"{"status":"success","country":"Germany","query":"203.0.113.7"}"#),
            (Some("203.0.113.7".into()), Some("Germany".into()))
        );
        assert_eq!(
            parse_ip_api(r#"{"status":"fail","message":"reserved range"}"#),
            (None, None)
        );
    }

    #[test]
    fn chunked_body_is_decoded() {
        let raw = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                   10\r\n{\"ip\":\"203.0.113\r\n4\r\n.7\"}\r\n0\r\n\r\n";
        assert_eq!(http_body(raw), r#"{"ip":"203.0.113.7"}"#);
        let plain = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(http_body(plain), "{}");
    }
}
