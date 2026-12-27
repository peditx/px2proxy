//! Diagnostics: per-node tunnel probes, direct-vs-tunnel exit comparison,
//! a conservative DNS-path check, and a redacted support bundle.
//!
//! Honesty rules (same as the connect gate): every number here comes from
//! a real request through the node's own SOCKS port; a failed probe is
//! reported as a failure with its error, never smoothed over. The DNS
//! check compares ONE domain's A answers from the configured remote
//! (through-tunnel DoH) and direct resolvers — it cannot observe what
//! the OS or an app actually resolves with, so it never claims
//! "leak-free"; at most it flags a suspected leak when the remote path
//! is broken while connected in a mode that expects it.

use crate::health;
use crate::logs;
use crate::models::{
    now_ms, AppRuleState, ConnStatus, ConnStatusPayload, DirectDnsStrategy, DnsMode, LogEntry,
    ProxyNode, RoutingAction, Store,
};
use crate::proxy::socks5;
use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

/// Domain resolved through both DNS paths. A fixed, popular name (no
/// unique subdomain): nothing here should look like tracking, and its
/// anycast answers are exactly why identical answer sets prove nothing.
const DNS_TEST_DOMAIN: &str = "www.google.com";

const LATENCY_TIMEOUT: Duration = Duration::from_secs(6);
const UDP_TIMEOUT: Duration = Duration::from_secs(6);
const EXIT_TIMEOUT: Duration = Duration::from_secs(5);
const DNS_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticsReport {
    pub checked_at_ms: i64,
    pub connected: bool,
    /// Public exit IP on a direct (no-proxy) TCP connection, for
    /// comparison with each node's tunnel exit. None when unreachable.
    pub direct_exit_ip: Option<String>,
    pub direct_country: Option<String>,
    pub dns: DnsDiag,
    pub nodes: Vec<NodeDiag>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsDiag {
    /// DNS mode in effect ("split-dns" | "remote-dns" | "direct-dns").
    pub mode: Option<String>,
    /// Configured remote (through-tunnel) resolver, e.g. the DoH URL.
    pub remote: Option<String>,
    /// Configured direct resolver (+ strategy), e.g. "1.1.1.1 (tcp-udp)".
    pub direct: Option<String>,
    /// Human-readable resolver path from the live status, when connected.
    pub path: Option<String>,
    /// A answers for the test domain from the remote resolver.
    pub remote_answers: Vec<String>,
    /// A answers for the test domain from the direct resolver.
    pub direct_answers: Vec<String>,
    pub remote_ok: bool,
    pub direct_ok: bool,
    /// Conservative: only when connected in a mode that expects the
    /// remote resolver AND the remote path failed. Identical answers
    /// alone never set this (anycast/CDN answers match legitimately).
    pub leak_suspected: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeDiag {
    pub node_id: String,
    pub name: String,
    pub running: bool,
    pub socks_port: Option<u16>,
    pub exit_ip: Option<String>,
    pub country: Option<String>,
    /// Median warm HTTP RTT through this node's SOCKS (google 204).
    pub latency_ms: Option<f64>,
    /// True only when a UDP datagram round-tripped through this node's
    /// SOCKS (DNS query to 1.1.1.1:53 — proves UDP forwarding, not that
    /// any particular game server is reachable).
    pub udp_ok: bool,
    pub udp_ms: Option<f64>,
    /// Why the node is not running (from status.node_errors), or which
    /// probes failed for a running node.
    pub error: Option<String>,
}

/// Probe every node + both DNS paths + the direct exit. `store`/`status`
/// are snapshots; nothing here mutates app state.
pub async fn run(store: &Store, status: &ConnStatusPayload) -> DiagnosticsReport {
    let connected = status.status == ConnStatus::Connected;
    let mut notes: Vec<String> = Vec::new();
    if !connected {
        notes.push(
            "Not connected: node probes are skipped and the DNS remote path is not tested.".into(),
        );
    }
    notes.push(
        "Latency is the median of 3 warm HTTP round trips through each node's \
         own SOCKS port (www.google.com/generate_204, connection setup excluded) \
         — the same RTT the dashboard ping shows; UDP is a DNS query to \
         1.1.1.1:53 through the same port. Neither proves a specific game \
         server is reachable."
            .into(),
    );
    notes.push(
        "Direct exit uses a plain TCP connection with no proxy. In TUN mode the OS \
         may still route it into the tunnel, so a direct exit equal to a node exit \
         is not by itself proof of a leak."
            .into(),
    );

    // Direct exit and DNS run alongside the per-node probes.
    let (direct_exit, dns, nodes) = tokio::join!(
        health::direct_exit_info(EXIT_TIMEOUT),
        dns_diag(store, status, connected),
        probe_nodes(store, status),
    );
    let (direct_exit_ip, direct_country) = match direct_exit {
        Ok((ip, country)) => (Some(ip), country),
        Err(e) => {
            notes.push(format!("Direct exit lookup failed: {e:#}"));
            (None, None)
        }
    };

    DiagnosticsReport {
        checked_at_ms: now_ms(),
        connected,
        direct_exit_ip,
        direct_country,
        dns,
        nodes,
        notes,
    }
}

/// Every configured node, in store order. Running nodes are probed in
/// parallel (latency + UDP + exit concurrently per node); non-running
/// nodes carry their `node_errors` reason when the status has one.
async fn probe_nodes(store: &Store, status: &ConnStatusPayload) -> Vec<NodeDiag> {
    let mut set = tokio::task::JoinSet::new();
    for (idx, node) in store.nodes.iter().enumerate() {
        let socks_port = status.node_socks.get(&node.id).copied();
        let not_running_error = status.node_errors.get(&node.id).cloned();
        let node_id = node.id.clone();
        let name = node.name.clone();
        set.spawn(async move {
            let diag = match socks_port {
                Some(port) => probe_running_node(node_id, name, port).await,
                None => NodeDiag {
                    node_id,
                    name,
                    running: false,
                    socks_port: None,
                    exit_ip: None,
                    country: None,
                    latency_ms: None,
                    udp_ok: false,
                    udp_ms: None,
                    error: not_running_error,
                },
            };
            (idx, diag)
        });
    }
    let mut out: Vec<(usize, NodeDiag)> = Vec::new();
    while let Some(joined) = set.join_next().await {
        if let Ok(pair) = joined {
            out.push(pair);
        }
    }
    out.sort_by_key(|(idx, _)| *idx);
    out.into_iter().map(|(_, diag)| diag).collect()
}

async fn probe_running_node(node_id: String, name: String, socks_port: u16) -> NodeDiag {
    let (latency, udp, exit) = tokio::join!(
        health::probe_via_socks(socks_port, LATENCY_TIMEOUT),
        socks5::udp_probe(socks_port, UDP_TIMEOUT),
        health::exit_info_via_socks(socks_port, EXIT_TIMEOUT),
    );
    let mut errors: Vec<String> = Vec::new();
    let latency_ms = match latency {
        Ok(ms) => Some(ms),
        Err(e) => {
            errors.push(format!("latency probe failed: {e:#}"));
            None
        }
    };
    let (udp_ok, udp_ms) = match udp {
        Ok(elapsed) => (true, Some(elapsed.as_secs_f64() * 1000.0)),
        Err(e) => {
            errors.push(format!("UDP probe failed: {e:#}"));
            (false, None)
        }
    };
    let (exit_ip, country) = match exit {
        Ok((ip, country)) => (Some(ip), country),
        Err(e) => {
            errors.push(format!("exit IP lookup failed: {e:#}"));
            (None, None)
        }
    };
    NodeDiag {
        node_id,
        name,
        running: true,
        socks_port: Some(socks_port),
        exit_ip,
        country,
        latency_ms,
        udp_ok,
        udp_ms,
        error: if errors.is_empty() {
            None
        } else {
            Some(errors.join("; "))
        },
    }
}

// ---------------------------------------------------------------------------
// DNS path check
// ---------------------------------------------------------------------------

async fn dns_diag(store: &Store, status: &ConnStatusPayload, connected: bool) -> DnsDiag {
    let settings = &store.settings;
    let mode = status
        .dns_mode
        .clone()
        .unwrap_or_else(|| settings.dns_mode.as_str().to_string());
    let remote = status
        .dns_remote
        .clone()
        .unwrap_or_else(|| settings.remote_dns.clone());
    let direct = status.dns_direct.clone().unwrap_or_else(|| {
        format!(
            "{} ({})",
            settings.direct_dns,
            settings.direct_dns_strategy.as_str()
        )
    });
    let path = status.dns_path.clone();

    // Remote path only exists while connected (the mixed proxy's upstream
    // is the active node); querying it disconnected would go direct and
    // masquerade as a tunnel answer.
    let remote_fut = async {
        if connected {
            resolve_remote_doh(store, DNS_TEST_DOMAIN).await
        } else {
            Err(anyhow::anyhow!("not connected"))
        }
    };
    let (remote_res, direct_res) = tokio::join!(
        remote_fut,
        resolve_direct(
            &settings.direct_dns,
            settings.direct_dns_strategy,
            DNS_TEST_DOMAIN,
        ),
    );
    let (remote_answers, remote_err) = split_answers(remote_res);
    let (direct_answers, direct_err) = split_answers(direct_res);
    let remote_ok = remote_err.is_none() && !remote_answers.is_empty();
    let direct_ok = direct_err.is_none() && !direct_answers.is_empty();

    let expects_remote = settings.dns_mode != DnsMode::DirectDns;
    let leak_suspected = connected && expects_remote && !remote_ok;

    let mut detail = String::new();
    if !connected {
        detail.push_str(
            "Not connected, so the remote (through-tunnel) resolver was not tested; \
             only the direct resolver was queried. ",
        );
    } else if !expects_remote {
        detail.push_str(
            "DNS mode is direct-dns: names resolve through the direct resolver by \
             configuration, so direct answers are expected, not a leak. ",
        );
    } else if leak_suspected {
        detail.push_str(
            "The remote (through-tunnel) resolver failed while connected in a mode \
             that expects it. Apps/OS may fall back to a direct/system resolver, \
             which would leak queries — check the tunnel and the remote DNS setting. ",
        );
    } else if remote_ok && direct_ok {
        let remote_set: HashSet<&String> = remote_answers.iter().collect();
        let direct_set: HashSet<&String> = direct_answers.iter().collect();
        if remote_set == direct_set {
            detail.push_str(
                "Both resolvers returned the same A answers. That is normal for \
                 anycast/CDN names like this one and proves nothing either way. ",
            );
        } else {
            detail.push_str(
                "Remote and direct resolvers returned different A answers, as \
                 expected when the remote path exits elsewhere. ",
            );
        }
    }
    if let Some(e) = &remote_err {
        if connected {
            detail.push_str(&format!("Remote lookup error: {e}. "));
        }
    }
    if let Some(e) = &direct_err {
        detail.push_str(&format!("Direct lookup error: {e}. "));
    }
    detail.push_str(
        "Limits: one fixed domain, A records only, queried by px2proxy itself — \
         this does not observe what the OS or individual apps resolve with, and \
         a clean result here is not proof that no DNS leak exists.",
    );

    DnsDiag {
        mode: Some(mode),
        remote: Some(remote),
        direct: Some(direct),
        path,
        remote_answers,
        direct_answers,
        remote_ok,
        direct_ok,
        leak_suspected,
        detail,
    }
}

fn split_answers(res: Result<Vec<String>>) -> (Vec<String>, Option<String>) {
    match res {
        Ok(mut answers) => {
            answers.sort();
            answers.dedup();
            (answers, None)
        }
        Err(e) => (Vec::new(), Some(format!("{e:#}"))),
    }
}

/// A answers from the configured remote DoH resolver, queried through the
/// local mixed proxy — the same path `doh.rs` uses for domain routing
/// (reqwest has no SOCKS support in this build, and the mixed proxy's
/// upstream is the active node, so this exercises the real tunnel path).
async fn resolve_remote_doh(store: &Store, domain: &str) -> Result<Vec<String>> {
    let settings = &store.settings;
    let proxy_url = format!("http://{}:{}", settings.local_host, settings.local_port);
    let client = reqwest::Client::builder()
        .timeout(DNS_TIMEOUT)
        .proxy(reqwest::Proxy::all(&proxy_url).context("invalid local proxy url")?)
        .build()
        .context("DoH client build failed")?;
    let sep = if settings.remote_dns.contains('?') {
        '&'
    } else {
        '?'
    };
    // JSON DoH (dns.google / Cloudflare style). `domain` is our fixed
    // test name, never user input, so interpolation is safe.
    let url = format!(
        "{}{sep}name={domain}&type=A",
        settings.remote_dns.trim_end_matches(['?', '&'])
    );
    let body: Value = client
        .get(&url)
        .header("accept", "application/dns-json")
        .send()
        .await
        .context("remote DoH request failed")?
        .error_for_status()
        .context("remote DoH HTTP error")?
        .json()
        .await
        .context("remote DoH response was not JSON")?;
    parse_doh_answers(&body)
}

/// A records from a JSON DoH body ("Status"/"Answer", Google spelling;
/// lowercase aliases accepted like in doh.rs).
fn parse_doh_answers(body: &Value) -> Result<Vec<String>> {
    let status = body
        .get("Status")
        .or_else(|| body.get("status"))
        .and_then(|s| s.as_u64())
        .unwrap_or(0);
    if status != 0 {
        anyhow::bail!("remote resolver returned DNS status {status}");
    }
    let answers = body
        .get("Answer")
        .or_else(|| body.get("answer"))
        .and_then(|a| a.as_array())
        .cloned()
        .unwrap_or_default();
    let mut out = Vec::new();
    for answer in &answers {
        if answer.get("type").and_then(|t| t.as_u64()) != Some(1) {
            continue;
        }
        if let Some(ip) = answer
            .get("data")
            .and_then(|d| d.as_str())
            .map(str::trim)
            .filter(|d| d.parse::<Ipv4Addr>().is_ok())
        {
            out.push(ip.to_string());
        }
    }
    if out.is_empty() {
        anyhow::bail!("remote resolver returned no A answers");
    }
    Ok(out)
}

/// A answers from the configured direct resolver over plain DNS,
/// honouring the direct-dns strategy (UDP, TCP, or UDP with TCP
/// fallback on error/truncation — PassWall2-style).
async fn resolve_direct(
    direct_dns: &str,
    strategy: DirectDnsStrategy,
    domain: &str,
) -> Result<Vec<String>> {
    let server = parse_dns_server(direct_dns).await?;
    let query = build_dns_query(dns_txid(), domain);
    let answers = match strategy {
        DirectDnsStrategy::Udp => dns_query_udp(server, &query).await,
        DirectDnsStrategy::Tcp => dns_query_tcp(server, &query).await,
        DirectDnsStrategy::TcpUdp => match dns_query_udp(server, &query).await {
            Ok(a) => Ok(a),
            Err(udp_err) => dns_query_tcp(server, &query)
                .await
                .map_err(|tcp_err| anyhow::anyhow!("udp: {udp_err:#}; tcp: {tcp_err:#}")),
        },
    }?;
    if answers.is_empty() {
        anyhow::bail!("direct resolver {server} returned no A answers");
    }
    Ok(answers)
}

/// `1.1.1.1`, `1.1.1.1:5353`, `[::1]:53`, or a hostname (resolved via
/// the system resolver — it IS the direct path) -> socket address.
async fn parse_dns_server(raw: &str) -> Result<SocketAddr> {
    let raw = raw.trim();
    if let Ok(addr) = raw.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, 53));
    }
    // Hostname with optional :port (a bare IPv6 was handled above).
    let (host, port) = match raw.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() => match p.parse::<u16>() {
            Ok(port) if port > 0 => (h, port),
            _ => (raw, 53),
        },
        _ => (raw, 53),
    };
    let mut addrs = tokio::time::timeout(DNS_TIMEOUT, tokio::net::lookup_host((host, port)))
        .await
        .context("direct DNS hostname lookup timed out")?
        .with_context(|| format!("direct DNS hostname {host} did not resolve"))?;
    addrs
        .next()
        .with_context(|| format!("direct DNS hostname {host} resolved to nothing"))
}

fn dns_txid() -> u16 {
    // Cheap entropy without a rand dependency (same trick as udp_probe).
    (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
        ^ (std::process::id() as u64).rotate_left(23)) as u16
}

fn build_dns_query(txid: u16, name: &str) -> Vec<u8> {
    let mut q = Vec::with_capacity(12 + name.len() + 6);
    q.extend_from_slice(&txid.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    q.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    q.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN/NS/AR counts
    for label in name.trim_end_matches('.').split('.') {
        q.push(label.len().min(63) as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0); // root label
    q.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
    q.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    q
}

async fn dns_query_udp(server: SocketAddr, query: &[u8]) -> Result<Vec<String>> {
    let bind: SocketAddr = if server.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let socket = UdpSocket::bind(bind).await.context("dns udp bind failed")?;
    socket
        .connect(server)
        .await
        .with_context(|| format!("dns udp connect {server} failed"))?;
    socket.send(query).await.context("dns udp send failed")?;
    let mut buf = vec![0u8; 2048];
    let n = tokio::time::timeout(DNS_TIMEOUT, socket.recv(&mut buf))
        .await
        .context("direct DNS UDP query timed out")?
        .context("direct DNS UDP recv failed")?;
    parse_dns_answers(&buf[..n], query)
}

async fn dns_query_tcp(server: SocketAddr, query: &[u8]) -> Result<Vec<String>> {
    let fut = async {
        let mut stream = TcpStream::connect(server)
            .await
            .with_context(|| format!("dns tcp connect {server} failed"))?;
        let len = u16::try_from(query.len()).context("dns query too long")?;
        stream.write_all(&len.to_be_bytes()).await?;
        stream.write_all(query).await?;
        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).await?;
        let resp_len = usize::from(u16::from_be_bytes(len_buf));
        let mut buf = vec![0u8; resp_len];
        stream.read_exact(&mut buf).await?;
        parse_dns_answers(&buf, query)
    };
    tokio::time::timeout(DNS_TIMEOUT, fut)
        .await
        .context("direct DNS TCP query timed out")?
}

/// A-record answers from a DNS response to `query` (txid/QR/RCODE/TC
/// validated; name compression pointers skipped, never followed into
/// loops — answer names are not needed, only type/class/rdata).
fn parse_dns_answers(data: &[u8], query: &[u8]) -> Result<Vec<String>> {
    if data.len() < 12 || query.len() < 2 {
        anyhow::bail!("dns response too short ({} bytes)", data.len());
    }
    let txid = u16::from_be_bytes([data[0], data[1]]);
    let want_txid = u16::from_be_bytes([query[0], query[1]]);
    if txid != want_txid {
        anyhow::bail!("dns txid mismatch ({txid:#06x} != {want_txid:#06x})");
    }
    let flags = u16::from_be_bytes([data[2], data[3]]);
    if flags & 0x8000 == 0 {
        anyhow::bail!("dns QR bit not set (not a response)");
    }
    if flags & 0x0200 != 0 {
        anyhow::bail!("dns response truncated (TC set)");
    }
    let rcode = flags & 0x000f;
    if rcode != 0 {
        anyhow::bail!("dns rcode {rcode}");
    }
    let qdcount = usize::from(u16::from_be_bytes([data[4], data[5]]));
    let ancount = usize::from(u16::from_be_bytes([data[6], data[7]]));
    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(data, pos)?;
        pos = pos
            .checked_add(4)
            .filter(|&p| p <= data.len())
            .context("dns question overruns response")?;
    }
    let mut out = Vec::new();
    for _ in 0..ancount {
        pos = skip_dns_name(data, pos)?;
        if pos + 10 > data.len() {
            anyhow::bail!("dns answer overruns response");
        }
        let rtype = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let rdlen = usize::from(u16::from_be_bytes([data[pos + 8], data[pos + 9]]));
        let rdata_start = pos + 10;
        let rdata_end = rdata_start
            .checked_add(rdlen)
            .filter(|&p| p <= data.len())
            .context("dns rdata overruns response")?;
        if rtype == 1 && rdlen == 4 {
            out.push(
                Ipv4Addr::new(
                    data[rdata_start],
                    data[rdata_start + 1],
                    data[rdata_start + 2],
                    data[rdata_start + 3],
                )
                .to_string(),
            );
        }
        pos = rdata_end;
    }
    Ok(out)
}

/// Offset just past the (possibly compressed) name at `pos`.
fn skip_dns_name(data: &[u8], mut pos: usize) -> Result<usize> {
    loop {
        let len = *data.get(pos).context("dns name overruns response")?;
        if len == 0 {
            return Ok(pos + 1);
        }
        if len & 0xc0 == 0xc0 {
            // Compression pointer: two bytes, name ends here.
            if pos + 2 > data.len() {
                anyhow::bail!("dns compression pointer overruns response");
            }
            return Ok(pos + 2);
        }
        if len & 0xc0 != 0 {
            anyhow::bail!("dns name has invalid label type {len:#04x}");
        }
        pos += 1 + usize::from(len);
        if pos > data.len() {
            anyhow::bail!("dns name overruns response");
        }
    }
}

// ---------------------------------------------------------------------------
// Redacted support bundle
// ---------------------------------------------------------------------------

/// JSON support bundle, safe to paste into an issue/chat: status and
/// settings with every string passed through [`logs::redact`], nodes as
/// name/protocol/host/port ONLY (never uri/rawConfig/manualFields/
/// aether options), app-rule summary, and redacted logs (log ids, which
/// embed UUIDs, dropped). Subscriptions and custom rules are omitted
/// entirely — their URLs/patterns can carry tokens.
pub fn bundle_json(store: &Store, status: &ConnStatusPayload, log_entries: &[LogEntry]) -> String {
    let bundle = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "generatedAtMs": now_ms(),
        "status": redacted_json(status),
        "settings": redacted_json(&store.settings),
        "nodes": store.nodes.iter().map(node_summary).collect::<Vec<_>>(),
        "appRules": app_rules_summary(&store.app_rules),
        "logs": log_entries.iter().map(|e| json!({
            "timestamp": e.timestamp,
            "level": e.level,
            "module": e.module,
            "message": logs::redact(&e.message),
        })).collect::<Vec<_>>(),
        "note": "Redacted diagnostics bundle: node URIs, passwords, UUIDs and keys \
                 are omitted and log text is scrubbed best-effort. Still review \
                 before sharing — hostnames/IPs of your nodes are included.",
    });
    serde_json::to_string_pretty(&bundle).unwrap_or_else(|_| "{}".to_string())
}

/// name/protocol/host/port only — the fields a supporter needs to see
/// which servers exist, none of the fields that authenticate to them.
fn node_summary(node: &ProxyNode) -> Value {
    json!({
        "name": logs::redact(&node.name),
        "protocol": node.protocol.to_string(),
        "host": node.host,
        "port": node.port,
    })
}

fn app_rules_summary(rules: &HashMap<String, AppRuleState>) -> Value {
    let mut by_action: BTreeMap<&str, usize> = BTreeMap::new();
    for rule in rules.values() {
        *by_action.entry(action_str(rule.action)).or_default() += 1;
    }
    // Sorted for a stable bundle (HashMap order would churn every export).
    let mut sorted: Vec<(&String, &AppRuleState)> = rules.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    json!({
        "total": rules.len(),
        "byAction": by_action,
        "rules": sorted.iter().map(|(service_id, rule)| json!({
            "serviceId": service_id,
            "action": action_str(rule.action),
            "routingMode": serde_json::to_value(rule.routing_mode).unwrap_or(Value::Null),
            "tcpRoute": serde_json::to_value(rule.tcp_route).unwrap_or(Value::Null),
            "udpRoute": serde_json::to_value(rule.udp_route).unwrap_or(Value::Null),
            // Node ids can be UUID-shaped; presence is the useful part.
            "hasNodeAssignment": rule.node_id.is_some()
                || rule.tcp_node_id.is_some()
                || rule.udp_node_id.is_some(),
        })).collect::<Vec<_>>(),
    })
}

fn action_str(action: RoutingAction) -> &'static str {
    match action {
        RoutingAction::Proxy => "proxy",
        RoutingAction::Direct => "direct",
        RoutingAction::Block => "block",
    }
}

/// Serialize, then scrub: drop secret-named keys outright and run every
/// remaining string through [`logs::redact`].
fn redacted_json<T: Serialize>(value: &T) -> Value {
    let mut v = serde_json::to_value(value).unwrap_or(Value::Null);
    scrub_value(&mut v);
    v
}

const SECRET_JSON_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "token",
    "secret",
    "apikey",
    "api_key",
    "privatekey",
    "private_key",
    "publickey",
    "public_key",
    "presharedkey",
    "preshared_key",
    "uuid",
    "uri",
    "rawconfig",
    "raw_config",
    "manualfields",
    "manual_fields",
    "aether",
    "authorization",
    "credentials",
];

fn scrub_value(v: &mut Value) {
    match v {
        Value::String(s) => *s = logs::redact(s),
        Value::Array(items) => items.iter_mut().for_each(scrub_value),
        Value::Object(map) => {
            map.retain(|k, _| !SECRET_JSON_KEYS.contains(&k.to_ascii_lowercase().as_str()));
            map.values_mut().for_each(scrub_value);
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{CoreEngine, ProtocolType, Region};

    #[test]
    fn doh_answers_parse_a_only() {
        let body = json!({
            "Status": 0,
            "Answer": [
                {"name": "www.google.com.", "type": 5, "TTL": 300, "data": "www.google.com."},
                {"name": "www.google.com.", "type": 1, "TTL": 300, "data": "142.250.1.1"},
                {"name": "www.google.com.", "type": 28, "TTL": 300, "data": "2607:f8b0::1"},
                {"name": "www.google.com.", "type": 1, "TTL": 300, "data": "bogus"}
            ]
        });
        assert_eq!(parse_doh_answers(&body).unwrap(), vec!["142.250.1.1"]);
        assert!(parse_doh_answers(&json!({"Status": 3, "Answer": []})).is_err());
        assert!(parse_doh_answers(&json!({"Status": 0, "Answer": []})).is_err());
    }

    #[test]
    fn dns_response_parses_compressed_answers() {
        let query = build_dns_query(0x1234, "www.google.com");
        let mut resp = Vec::new();
        resp.extend_from_slice(&0x1234u16.to_be_bytes());
        resp.extend_from_slice(&0x8180u16.to_be_bytes()); // QR+RD+RA, rcode 0
        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        resp.extend_from_slice(&2u16.to_be_bytes()); // ANCOUNT
        resp.extend_from_slice(&[0, 0, 0, 0]);
        resp.extend_from_slice(&query[12..]); // question echo
        for ip in [[142, 250, 1, 1], [142, 250, 1, 2]] {
            resp.extend_from_slice(&[0xc0, 0x0c]); // name pointer to question
            resp.extend_from_slice(&1u16.to_be_bytes()); // A
            resp.extend_from_slice(&1u16.to_be_bytes()); // IN
            resp.extend_from_slice(&300u32.to_be_bytes()); // TTL
            resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
            resp.extend_from_slice(&ip);
        }
        assert_eq!(
            parse_dns_answers(&resp, &query).unwrap(),
            vec!["142.250.1.1", "142.250.1.2"]
        );
        // Wrong txid / truncation are errors, not empty answers.
        let mut bad = resp.clone();
        bad[0] = 0xff;
        assert!(parse_dns_answers(&bad, &query).is_err());
        assert!(parse_dns_answers(&resp[..20], &query).is_err());
    }

    fn node_with_secrets() -> ProxyNode {
        let mut node: ProxyNode = serde_json::from_value(json!({
            "id": "11111111-2222-3333-4444-555555555555",
            "name": "Finland",
            "country": "Finland",
            "city": "Helsinki",
            "region": "Europe",
            "protocol": "VLESS",
            "core": "sing-box",
            "host": "fi.example.com",
            "port": 443,
            "latencyMs": 0.0,
            "lossPercent": 0.0,
            "loadPercent": 0.0,
            "gamingReady": false,
            "uri": "vless://11111111-2222-3333-4444-555555555555@fi.example.com:443?pbk=SECRETKEY#Finland",
            "manualFields": {"uuid": "11111111-2222-3333-4444-555555555555", "password": "hunter2"}
        }))
        .unwrap();
        node.core = CoreEngine::SingBox;
        node.protocol = ProtocolType::Vless;
        node.region = Region::Europe;
        node
    }

    #[test]
    fn bundle_never_contains_node_secrets() {
        let mut store = Store::default();
        store.nodes.push(node_with_secrets());
        store.app_rules.insert(
            "overwatch".into(),
            AppRuleState {
                action: RoutingAction::Proxy,
                node_id: Some("11111111-2222-3333-4444-555555555555".into()),
                ..Default::default()
            },
        );
        let status = ConnStatusPayload {
            status: ConnStatus::Connected,
            error: Some("last error vless://11111111-2222-3333-4444-555555555555@h:443".into()),
            ..Default::default()
        };
        let entries = vec![LogEntry {
            id: "log-1-11111111-2222-3333-4444-555555555555".into(),
            timestamp: "01:00:00".into(),
            level: crate::models::LogLevel::Info,
            module: "engine".into(),
            message: "started password=hunter2".into(),
        }];
        let bundle = bundle_json(&store, &status, &entries);
        for secret in [
            "hunter2",
            "SECRETKEY",
            "11111111-2222-3333-4444-555555555555",
            "vless://1111",
            "manualFields",
            "\"uri\"",
        ] {
            assert!(
                !bundle.contains(secret),
                "bundle leaked {secret}:\n{bundle}"
            );
        }
        // The useful, non-secret parts survive.
        for kept in ["Finland", "fi.example.com", "VLESS", "overwatch", "proxy"] {
            assert!(bundle.contains(kept), "bundle missing {kept}:\n{bundle}");
        }
        let parsed: Value = serde_json::from_str(&bundle).unwrap();
        assert_eq!(parsed["nodes"][0]["port"], 443);
        assert_eq!(parsed["appRules"]["byAction"]["proxy"], 1);
    }
}
