//! Connectivity health check, exit-IP detection and geo lookup through the tunnel.
use crate::models::HealthSnapshot;
use crate::proxy::{socks5, Upstream};
use anyhow::{Context, Result};
use serde_json::Value;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Samples per latency measurement. One cold sample is not a ping: it
/// absorbs connection setup, TLS, retransmits and scheduler noise, which
/// is how the dashboard used to show 423/1894 ms for a ~100 ms tunnel.
pub const RTT_SAMPLES: usize = 3;

/// Median of latency samples (ms); None when empty. Median, not mean/min:
/// a single retransmit spike must not become the displayed ping, and the
/// fastest sample must not flatter it either.
pub fn median_ms(samples: &[f64]) -> Option<f64> {
    if samples.is_empty() {
        return None;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        Some(sorted[mid])
    } else {
        Some((sorted[mid - 1] + sorted[mid]) / 2.0)
    }
}

/// Result of a multi-sample RTT measurement.
#[derive(Debug, Clone, Copy)]
pub struct RttStats {
    /// Median round-trip time in ms.
    pub median_ms: f64,
    /// Failed samples / total samples, percent.
    pub loss_percent: f64,
}

fn rtt_stats(samples: &[f64], total: usize) -> Option<RttStats> {
    // Require a majority: 1 lucky reply out of 3 is loss, not a ping.
    if samples.len() * 2 <= total {
        return None;
    }
    median_ms(samples).map(|median_ms| RttStats {
        median_ms,
        loss_percent: (total - samples.len()) as f64 * 100.0 / total as f64,
    })
}

/// Direct TCP connect RTT (ms): DNS resolved once (excluded), then
/// [`RTT_SAMPLES`] connects to the resolved address; median reported.
/// Each connect is one SYN/SYN-ACK round trip — a real RTT, unlike a
/// cold HTTPS request which stacks several round trips into one number.
pub async fn tcp_probe_stats(host: &str, port: u16, timeout: Duration) -> Result<RttStats> {
    let addrs: Vec<std::net::SocketAddr> =
        tokio::time::timeout(timeout, tokio::net::lookup_host((host, port)))
            .await
            .context("tcp probe dns timeout")?
            .context("tcp probe dns failed")?
            .collect();
    // Prefer IPv4: many filtered networks black-hole IPv6 and would
    // otherwise inflate/fail every sample.
    let addr = addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first())
        .copied()
        .context("tcp probe: host resolved to no addresses")?;
    let mut samples = Vec::new();
    let mut last_err = String::new();
    for _ in 0..RTT_SAMPLES {
        let start = Instant::now();
        match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
            Ok(Ok(_stream)) => samples.push(start.elapsed().as_secs_f64() * 1000.0),
            Ok(Err(e)) => last_err = e.to_string(),
            Err(_) => last_err = "timeout".into(),
        }
    }
    rtt_stats(&samples, RTT_SAMPLES).with_context(|| {
        format!(
            "tcp probe: {}/{RTT_SAMPLES} connects failed ({last_err})",
            RTT_SAMPLES - samples.len()
        )
    })
}

/// Direct TCP connect RTT median (ms). See [`tcp_probe_stats`].
pub async fn tcp_probe(host: &str, port: u16, timeout: Duration) -> Result<f64> {
    Ok(tcp_probe_stats(host, port, timeout).await?.median_ms)
}

/// Read one HTTP response from a keep-alive stream, consuming exactly
/// headers + body so the next request can reuse the connection.
/// `buf` carries any bytes already read past the previous response.
async fn read_http_response(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Result<u16> {
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            anyhow::bail!("http response headers too large");
        }
        let mut chunk = [0u8; 4096];
        let n = stream.read(&mut chunk).await.context("http read failed")?;
        if n == 0 {
            anyhow::bail!("http connection closed before response");
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_ascii_lowercase();
    let code: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .context("http response had no status")?;
    if code == 204 || code == 304 || (100..200).contains(&code) {
        buf.drain(..header_end);
        return Ok(code);
    }
    if head.contains("transfer-encoding: chunked") {
        // Consume chunks until the terminal 0 chunk (+ trailers).
        let mut pos = header_end;
        loop {
            // Ensure a full chunk-size line is buffered.
            let line_end = loop {
                if let Some(p) = buf[pos..].windows(2).position(|w| w == b"\r\n") {
                    break pos + p;
                }
                let mut chunk = [0u8; 4096];
                let n = stream.read(&mut chunk).await.context("http read failed")?;
                if n == 0 {
                    anyhow::bail!("http connection closed mid-body");
                }
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > 1024 * 1024 {
                    anyhow::bail!("http response body too large");
                }
            };
            let size_str = String::from_utf8_lossy(&buf[pos..line_end]);
            let size = usize::from_str_radix(size_str.trim().split(';').next().unwrap_or(""), 16)
                .context("bad chunk size")?;
            pos = line_end + 2;
            if size == 0 {
                // Trailer part ends with an empty line.
                loop {
                    if buf.len() >= pos + 2 && &buf[pos..pos + 2] == b"\r\n" {
                        pos += 2;
                        break;
                    }
                    if let Some(p) = buf[pos..].windows(4).position(|w| w == b"\r\n\r\n") {
                        pos += p + 4;
                        break;
                    }
                    let mut chunk = [0u8; 4096];
                    let n = stream.read(&mut chunk).await.context("http read failed")?;
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                break;
            }
            while buf.len() < pos + size + 2 {
                let mut chunk = [0u8; 4096];
                let n = stream.read(&mut chunk).await.context("http read failed")?;
                if n == 0 {
                    anyhow::bail!("http connection closed mid-body");
                }
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > 1024 * 1024 {
                    anyhow::bail!("http response body too large");
                }
            }
            pos += size + 2; // chunk data + CRLF
        }
        buf.drain(..pos);
        return Ok(code);
    }
    let len: usize = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    while buf.len() < header_end + len {
        let mut chunk = [0u8; 4096];
        let n = stream.read(&mut chunk).await.context("http read failed")?;
        if n == 0 {
            anyhow::bail!("http connection closed mid-body");
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > 1024 * 1024 {
            anyhow::bail!("http response body too large");
        }
    }
    buf.drain(..header_end + len);
    Ok(code)
}

/// Warm-connection HTTP RTT through `upstream`: dial once (excluded from
/// timing), then [`RTT_SAMPLES`] keep-alive requests on that connection;
/// each sample is one request→response round trip and the median is
/// reported. This is the one latency definition used by the dashboard,
/// diagnostics, node list and connect gate, so the numbers agree.
///
/// The old dashboard ping was a single cold HTTPS request through the
/// mixed proxy: proxy CONNECT + TCP + TLS handshake + HTTP stacked
/// 3-4 round trips (plus retransmits) into one "ping" — hence 423 ms
/// and 1894 ms on a tunnel whose real RTT was a fraction of that.
pub async fn probe_warm_rtt(
    upstream: &Upstream,
    host: &str,
    port: u16,
    path: &str,
    host_header: &str,
    expected_status: Option<u16>,
    timeout: Duration,
) -> Result<RttStats> {
    let target = (host.to_string(), port);
    let dial = |up: Upstream, t: (String, u16)| async move {
        tokio::time::timeout(timeout, socks5::dial_upstream(&up, &t))
            .await
            .context("rtt probe dial timed out")?
            .context("rtt probe dial failed")
    };
    let mut stream = dial(upstream.clone(), target.clone()).await?;
    let mut buf: Vec<u8> = Vec::new();
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: px2proxy\r\nConnection: keep-alive\r\nAccept: */*\r\n\r\n"
    );
    let mut samples = Vec::new();
    let mut last_err = String::new();
    for i in 0..RTT_SAMPLES {
        let start = Instant::now();
        let sample = async {
            stream
                .write_all(req.as_bytes())
                .await
                .context("rtt write failed")?;
            read_http_response(&mut stream, &mut buf).await
        };
        match tokio::time::timeout(timeout, sample).await {
            Ok(Ok(code)) => {
                if let Some(expected) = expected_status {
                    if code != expected {
                        anyhow::bail!("rtt probe got HTTP {code}, expected {expected}");
                    }
                }
                if code >= 400 {
                    anyhow::bail!("rtt probe got HTTP {code}");
                }
                samples.push(start.elapsed().as_secs_f64() * 1000.0);
            }
            Ok(Err(e)) => {
                last_err = format!("{e:#}");
                // Stream may be broken; redial (untimed) for the next sample.
                if i + 1 < RTT_SAMPLES {
                    match dial(upstream.clone(), target.clone()).await {
                        Ok(s) => {
                            stream = s;
                            buf.clear();
                        }
                        Err(e) => {
                            last_err = format!("{e:#}");
                            break;
                        }
                    }
                }
            }
            Err(_) => {
                last_err = "timeout".into();
                if i + 1 < RTT_SAMPLES {
                    match dial(upstream.clone(), target.clone()).await {
                        Ok(s) => {
                            stream = s;
                            buf.clear();
                        }
                        Err(e) => {
                            last_err = format!("{e:#}");
                            break;
                        }
                    }
                }
            }
        }
    }
    rtt_stats(&samples, RTT_SAMPLES).with_context(|| {
        format!(
            "rtt probe: {}/{RTT_SAMPLES} samples failed ({last_err})",
            RTT_SAMPLES - samples.len()
        )
    })
}

/// Connect RTT through `upstream` to host:port: median of
/// [`RTT_SAMPLES`] dials. Each dial completes only when the far end
/// accepts, so it is ~one round trip (plus core processing) — used for
/// TLS targets where a plain-HTTP warm probe is not possible.
pub async fn probe_connect_rtt(
    upstream: &Upstream,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<RttStats> {
    let target = (host.to_string(), port);
    let mut samples = Vec::new();
    let mut last_err = String::new();
    for _ in 0..RTT_SAMPLES {
        let start = Instant::now();
        match tokio::time::timeout(timeout, socks5::dial_upstream(upstream, &target)).await {
            Ok(Ok(_stream)) => samples.push(start.elapsed().as_secs_f64() * 1000.0),
            Ok(Err(e)) => last_err = format!("{e:#}"),
            Err(_) => last_err = "timeout".into(),
        }
    }
    rtt_stats(&samples, RTT_SAMPLES).with_context(|| {
        format!(
            "connect probe: {}/{RTT_SAMPLES} dials failed ({last_err})",
            RTT_SAMPLES - samples.len()
        )
    })
}

/// The canonical tunnel RTT: warm HTTP round trip to
/// www.google.com/generate_204 through `upstream` (median of
/// [`RTT_SAMPLES`], dial/TLS excluded — there is no TLS).
pub async fn probe_upstream_rtt(upstream: &Upstream, timeout: Duration) -> Result<RttStats> {
    probe_warm_rtt(
        upstream,
        "www.google.com",
        80,
        "/generate_204",
        "www.google.com",
        Some(204),
        timeout,
    )
    .await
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

/// ip-api.com `/json[/<ip>]?fields=status,country,countryCode,query` ->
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
        .map(|c| if c.eq_ignore_ascii_case("Iran (Islamic Republic of)") { "Iran".to_string() } else { c.to_string() })
        .or_else(|| v.get("countryCode").and_then(|c| c.as_str()).map(str::trim).filter(|c| !c.is_empty()).map(String::from));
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
    match fetch("ip-api.com", "/json/?fields=status,country,countryCode,query", timeout).await {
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
        &format!("/json/{ip}?fields=status,country,countryCode,query"),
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
        &format!("/json/{ip}?fields=status,country,countryCode,query"),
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

/// Run the configured health checks through the current upstream.
/// Latencies are honest RTTs (see [`probe_warm_rtt`] /
/// [`probe_connect_rtt`]): google is the canonical warm generate_204
/// round trip — the same number the dashboard ping shows — and the
/// configured host is a median connect RTT. A cold HTTPS page load is
/// never reported as a ping. `upstream` is also used for exit-IP echo.
pub async fn run_health_check(
    upstream: &Upstream,
    check_host: &str,
    timeout_secs: u64,
) -> HealthSnapshot {
    let timeout = Duration::from_secs(timeout_secs.max(3));
    let mut snap = HealthSnapshot::default();
    snap.checking = true;

    snap.google_ms = probe_upstream_rtt(upstream, timeout)
        .await
        .ok()
        .map(|s| s.median_ms);

    let (c_host, c_port) = parse_host_port(check_host, 443);
    if !c_host.is_empty() {
        snap.cloudflare_ms = probe_connect_rtt(upstream, &c_host, c_port, timeout)
            .await
            .ok()
            .map(|s| s.median_ms);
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
        let ms = probe_connect_rtt(upstream, &h, p, timeout)
            .await
            .ok()
            .map(|s| s.median_ms);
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

/// End-to-end RTT through one node's own SOCKS5 port: warm keep-alive
/// HTTP round trips to www.google.com/generate_204 (dial excluded,
/// median of [`RTT_SAMPLES`]). This is also the gate that decides
/// "Connected" — a core (notably Aether, which binds its SOCKS port
/// before WARP registration finishes) is not connected just because
/// its port accepts a handshake; real 204 responses must round-trip.
pub async fn probe_via_socks_stats(socks_port: u16, timeout: Duration) -> Result<RttStats> {
    let upstream = Upstream::Core {
        host: "127.0.0.1".into(),
        port: socks_port,
    };
    probe_upstream_rtt(&upstream, timeout).await
}

/// Median RTT (ms) through one node's SOCKS port. See
/// [`probe_via_socks_stats`].
pub async fn probe_via_socks(socks_port: u16, timeout: Duration) -> Result<f64> {
    Ok(probe_via_socks_stats(socks_port, timeout).await?.median_ms)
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
            parse_ip_api(r#"{"status":"success","country":"Iran (Islamic Republic of)","countryCode":"IR","query":"203.0.113.7"}"#).1.as_deref(),
            Some("Iran")
        );
        assert_eq!(
            parse_ip_api(r#"{"status":"success","countryCode":"AU","query":"203.0.113.7"}"#).1.as_deref(),
            Some("AU")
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
    #[test]
    fn median_and_loss_stats() {
        assert_eq!(median_ms(&[]), None);
        assert_eq!(median_ms(&[100.0]), Some(100.0));
        // A retransmit spike must not become the ping.
        assert_eq!(median_ms(&[98.0, 102.0, 1894.0]), Some(102.0));
        assert_eq!(median_ms(&[80.0, 100.0]), Some(90.0));
        // Majority rule: 1/3 replies is loss, not a ping.
        assert!(rtt_stats(&[50.0], 3).is_none());
        let s = rtt_stats(&[98.0, 102.0], 3).unwrap();
        assert_eq!(s.median_ms, 100.0);
        assert!((s.loss_percent - 33.333).abs() < 0.01);
        let s = rtt_stats(&[90.0, 100.0, 110.0], 3).unwrap();
        assert_eq!(s.loss_percent, 0.0);
    }

    #[tokio::test]
    async fn warm_rtt_reuses_one_connection() {
        // Fake HTTP server: counts connections, answers 204 keep-alive.
        use std::sync::atomic::{AtomicUsize, Ordering};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let conns = std::sync::Arc::new(AtomicUsize::new(0));
        let conns2 = conns.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                conns2.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {
                                if stream
                                    .write_all(
                                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
                                    )
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        let stats = probe_warm_rtt(
            &Upstream::Direct,
            "127.0.0.1",
            port,
            "/generate_204",
            "127.0.0.1",
            Some(204),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert!(stats.median_ms < 1000.0);
        assert_eq!(stats.loss_percent, 0.0);
        assert_eq!(
            conns.load(Ordering::SeqCst),
            1,
            "dial must be excluded/warm"
        );
    }
}
