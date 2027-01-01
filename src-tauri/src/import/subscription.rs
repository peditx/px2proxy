//! Subscription link fetch + parse (base64 list, JSON URI array, sing-box/xray JSON).
use super::uri::parse_many;
use crate::models::{
    CoreEngine, ManualProtocolFields, ProxyNode, TlsKind, TransportKind, UserAgentKind,
};
use anyhow::{bail, Context, Result};
use base64::Engine;

const MAX_BODY: usize = 16 * 1024 * 1024; // 16 MB (large panels exceed 2 MB)
const FETCH_TIMEOUT_SECS: u64 = 15; // per UA, raced in parallel
const CONNECT_TIMEOUT_SECS: u64 = 8;
const READ_TIMEOUT_SECS: u64 = 10; // max gap between body chunks
const MAX_ATTEMPTS: u32 = 1; // parallel UA race replaces sequential retries

fn backoff(attempt: u32) -> std::time::Duration {
    std::time::Duration::from_secs(match attempt {
        1 => 1,
        2 => 3,
        _ => 8,
    })
}
fn is_transient_status(s: reqwest::StatusCode) -> bool {
    s.is_server_error() || s.as_u16() == 408 || s.as_u16() == 429
}
fn error_chain(e: &anyhow::Error) -> String {
    // Defence in depth: subscription URLs carry tokens; never let a
    // URL reach logs/UI even if some error embeds one.
    e.chain()
        .map(|c| {
            c.to_string()
                .split_whitespace()
                .map(|w| {
                    if w.contains("://") {
                        "<url-redacted>"
                    } else {
                        w
                    }
                })
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect::<Vec<_>>()
        .join(": ")
}

fn user_agent_for(kind: UserAgentKind) -> &'static str {
    match kind {
        UserAgentKind::SingBox => "sing-box",
        UserAgentKind::Xray => "v2rayN",
        UserAgentKind::Clash => "clash.meta",
    }
}

/// Panels sometimes stall or reject one client UA while serving the
/// same subscription fine to another (observed: sing-box UA hangs,
/// v2rayN/clash.meta answer immediately). Try the chosen UA first,
/// then fall back — v2rayN before clash because its base64 URI list
/// is the format parse_body handles most completely.
fn ua_candidates(kind: UserAgentKind) -> Vec<UserAgentKind> {
    let mut out = vec![kind];
    for k in [UserAgentKind::Xray, UserAgentKind::Clash, UserAgentKind::SingBox] {
        if !out.contains(&k) { out.push(k); }
    }
    out
}

pub struct FetchMeta {
    pub title: Option<String>,
    pub used_bytes: Option<u64>,
    pub total_bytes: Option<u64>,
    pub expire_epoch: Option<u64>,
}

/// Fetch a subscription URL and return (body, metadata from headers).
/// Robust against throttled/filtered links: direct connection (never via
/// env/system proxy — our own mixed proxy may be the dead upstream),
/// generous timeouts, streamed body with a hard cap, gzip/br/deflate
/// decompression (reqwest features), and retries with backoff on
/// transient failures. Errors carry the full cause chain.
pub async fn fetch(url: &str, ua: UserAgentKind) -> Result<(String, FetchMeta)> {
    let parsed = url::Url::parse(url).context("invalid subscription URL")?;
    if !matches!(parsed.scheme(), "http" | "https") {
        bail!("subscription URL must be http(s)");
    }
    let host = parsed.host_str().unwrap_or("?").to_string();
    // Race every UA in parallel: panels that hang one UA (sing-box)
    // or answer another slowly (v2rayN) must not serialise import
    // behind 35s timeouts. First successful body wins; losers abort.
    let (tx, mut rx) = tokio::sync::mpsc::channel(3);
    let mut handles = Vec::new();
    for kind in ua_candidates(ua) {
        let tx = tx.clone();
        let url = url.to_string();
        let host = host.clone();
        handles.push(tokio::spawn(async move {
            let client = reqwest::Client::builder()
                .no_proxy()
                .connect_timeout(std::time::Duration::from_secs(CONNECT_TIMEOUT_SECS))
                .read_timeout(std::time::Duration::from_secs(READ_TIMEOUT_SECS))
                .timeout(std::time::Duration::from_secs(FETCH_TIMEOUT_SECS))
                .redirect(reqwest::redirect::Policy::limited(20))
                .user_agent(user_agent_for(kind))
                .build();
            let result = match client {
                Ok(c) => fetch_once(&c, &url, &host).await.map_err(|(e, _, _)| e),
                Err(e) => Err(anyhow::Error::new(e).context("build subscription HTTP client")),
            };
            let _ = tx.send((kind, result)).await;
        }));
    }
    drop(tx);
    let mut last_err: Option<anyhow::Error> = None;
    while let Some((kind, result)) = rx.recv().await {
        match result {
            Ok(v) => {
                for h in &handles { h.abort(); }
                return Ok(v);
            }
            Err(e) => {
                log::warn!("subscription fetch ({}) failed: {}", user_agent_for(kind), error_chain(&e));
                last_err = Some(e);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("subscription fetch failed")))
        .map_err(|e| anyhow::anyhow!("subscription fetch from {host} failed: {}", error_chain(&e)))
}

async fn fetch_once(
    client: &reqwest::Client,
    url: &str,
    host: &str,
) -> std::result::Result<(String, FetchMeta), (anyhow::Error, bool, bool)> {
    let mut resp = client
        .get(url)
        .header(reqwest::header::ACCEPT, "*/*")
        .header(reqwest::header::ACCEPT_ENCODING, "gzip, br, deflate")
        .send()
        .await
        .map_err(|e| {
            let t = e.is_timeout() || e.is_connect() || e.is_request();
            let timed_out = e.is_timeout();
            (
                anyhow::Error::new(e.without_url()).context(format!("connect to {host}")),
                t,
                timed_out,
            )
        })?;
    let status = resp.status();
    if !status.is_success() {
        // 403/404/406 are classic UA-gating answers: not transient for
        // this UA, but the next candidate UA may be served fine.
        let ua_gated = matches!(status.as_u16(), 403 | 404 | 406);
        return Err((
            anyhow::anyhow!("subscription HTTP {status} from {host}"),
            is_transient_status(status),
            ua_gated,
        ));
    }
    let mut meta = FetchMeta {
        title: None,
        used_bytes: None,
        total_bytes: None,
        expire_epoch: None,
    };
    if let Some(v) = resp
        .headers()
        .get("profile-title")
        .and_then(|h| h.to_str().ok())
    {
        meta.title = Some(decode_title(v));
    }
    if meta.title.is_none() {
        if let Some(cd) = resp
            .headers()
            .get("content-disposition")
            .and_then(|h| h.to_str().ok())
        {
            meta.title = parse_filename(cd);
        }
    }
    if let Some(v) = resp
        .headers()
        .get("subscription-userinfo")
        .and_then(|h| h.to_str().ok())
    {
        for part in v.split(';') {
            let (k, val) = part.split_once('=').unwrap_or((part, ""));
            let n: u64 = val.trim().parse().unwrap_or(0);
            match k.trim() {
                "upload" | "uploaded" | "download" | "downloaded" => {
                    meta.used_bytes = Some(meta.used_bytes.unwrap_or(0) + n)
                }
                "total" => meta.total_bytes = Some(n),
                "expire" => meta.expire_epoch = Some(n),
                _ => {}
            }
        }
    }
    let encoding = resp
        .headers()
        .get(reqwest::header::CONTENT_ENCODING)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("identity")
        .to_string();
    if let Some(len) = resp.content_length() {
        if len > MAX_BODY as u64 {
            return Err((
                anyhow::anyhow!(
                    "subscription body too large: {len} bytes (limit {} MB)",
                    MAX_BODY / 1024 / 1024
                ),
                false,
                false,
            ));
        }
    }
    let mut buf: Vec<u8> = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if buf.len() + chunk.len() > MAX_BODY {
                    return Err((
                        anyhow::anyhow!(
                            "subscription body exceeds {} MB limit while reading from {host}",
                            MAX_BODY / 1024 / 1024
                        ),
                        false,
                        false,
                    ));
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(e) => {
                let t = e.is_timeout() || e.is_body() || e.is_decode() || e.is_connect();
                let timed_out = e.is_timeout();
                return Err((
                    anyhow::Error::new(e.without_url())
                        .context(format!(
                    "read subscription body from {host} after {} bytes (encoding {encoding})",
                    buf.len())),
                    t,
                    timed_out,
                ));
            }
        }
    }
    if buf.is_empty() {
        return Err((anyhow::anyhow!("empty subscription body from {host}"), true, false));
    }
    Ok((String::from_utf8_lossy(&buf).to_string(), meta))
}

fn decode_title(v: &str) -> String {
    let v = v.trim();
    if let Some(b64) = v.strip_prefix("base64:") {
        return b64_decode(b64).unwrap_or_else(|| v.to_string());
    }
    // Some servers urlencode the title.
    urlencoding_decode(v)
}

fn urlencoding_decode(v: &str) -> String {
    let mut out = String::new();
    let mut it = v.bytes();
    while let Some(b) = it.next() {
        if b == b'%' {
            let h1 = it.next().unwrap_or(b'0');
            let h2 = it.next().unwrap_or(b'0');
            let hex = [h1, h2];
            if let Ok(s) = std::str::from_utf8(&hex) {
                if let Ok(byte) = u8::from_str_radix(s, 16) {
                    out.push(byte as char);
                    continue;
                }
            }
            out.push('%');
        } else if b == b'+' {
            out.push(' ');
        } else {
            out.push(b as char);
        }
    }
    out
}

fn parse_filename(cd: &str) -> Option<String> {
    // filename*=UTF-8''... or filename="..."
    if let Some(idx) = cd.find("filename*=") {
        let rest = &cd[idx + "filename*=".len()..];
        let rest = rest.split(';').next().unwrap_or(rest).trim();
        let rest = rest.trim_matches('"');
        if let Some((_, val)) = rest.split_once("''") {
            return Some(urlencoding_decode(val));
        }
        return Some(urlencoding_decode(rest));
    }
    if let Some(idx) = cd.find("filename=") {
        let rest = &cd[idx + "filename=".len()..];
        let rest = rest.split(';').next().unwrap_or(rest).trim();
        return Some(rest.trim_matches('"').to_string());
    }
    None
}

fn b64_decode(s: &str) -> Option<String> {
    // Panels wrap base64 at 64/76 cols and may prepend a BOM; the
    // strict engines reject embedded whitespace outright.
    let cleaned: String = s
        .trim_start_matches('\u{feff}')
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let s = cleaned.as_str();
    for engine in [
        base64::engine::general_purpose::STANDARD,
        base64::engine::general_purpose::STANDARD_NO_PAD,
        base64::engine::general_purpose::URL_SAFE,
        base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ] {
        if let Ok(bytes) = engine.decode(s) {
            if let Ok(text) = String::from_utf8(bytes) {
                return Some(text);
            }
        }
    }
    None
}

/// Parse a subscription body into nodes. Handles base64 (single/double),
/// JSON array of URI strings, and sing-box/xray JSON outbounds.
pub fn parse_body(body: &str) -> Result<(Vec<ProxyNode>, u32)> {
    let trimmed = body.trim().trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        bail!("empty subscription body");
    }

    // 1. Direct JSON?
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if let Some(nodes) = parse_json_config(&v) {
                return Ok((dedupe_nodes(nodes), 0));
            }
        }
    }

    // 2. Base64 (possibly double) wrapping a URI list?
    if let Some(decoded) = b64_decode(trimmed) {
        if decoded.contains("://") {
            let (nodes, skipped) = parse_many(&decoded)?;
            if !nodes.is_empty() {
                return Ok((dedupe_nodes(nodes), skipped));
            }
        }
        // Maybe the decoded text is itself base64 of JSON.
        if let Some(decoded2) = b64_decode(&decoded) {
            if decoded2.contains("://") || decoded2.starts_with('{') {
                let (nodes, skipped) = parse_many(&decoded2)?;
                if !nodes.is_empty() {
                    return Ok((dedupe_nodes(nodes), skipped));
                }
            }
        }
    }

    // 3. Plain URI list.
    let (nodes, skipped) = parse_many(trimmed)?;
    if nodes.is_empty() {
        bail!("no parsable configs found in subscription body");
    }
    Ok((dedupe_nodes(nodes), skipped))
}

/// Extract nodes from sing-box or xray JSON config.
fn parse_json_config(v: &serde_json::Value) -> Option<Vec<ProxyNode>> {
    // sing-box: { "outbounds": [ ... ] }  /  xray: { "outbounds": [ ... ] }
    let outbounds = v.get("outbounds")?.as_array()?;
    let mut nodes = Vec::new();
    for ob in outbounds {
        if let Some(node) = node_from_outbound(ob) {
            nodes.push(node);
        }
    }
    if nodes.is_empty() {
        None
    } else {
        Some(nodes)
    }
}

fn jstr<'a>(v: &'a serde_json::Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(|x| x.as_str())
        .map(String::from)
        .filter(|s| !s.is_empty())
}

/// TLS + transport from a sing-box outbound (`tls`/`transport` blocks) or
/// an Xray outbound (`streamSettings`). The old importer dropped both, so
/// a JSON subscription's Reality/WS/gRPC nodes imported as plain TCP
/// no-TLS nodes that could never connect.
fn fields_from_tls_transport(ob: &serde_json::Value, f: &mut ManualProtocolFields) -> bool {
    // sing-box shape
    if let Some(tls) = ob.get("tls") {
        if tls.get("enabled").and_then(|e| e.as_bool()) == Some(true) {
            f.tls = Some(TlsKind::Tls);
            f.sni = jstr(tls, "server_name");
            f.allow_insecure = tls.get("insecure").and_then(|i| i.as_bool());
            if let Some(alpn) = tls.get("alpn").and_then(|a| a.as_array()) {
                let list: Vec<&str> = alpn.iter().filter_map(|a| a.as_str()).collect();
                if !list.is_empty() {
                    f.alpn = Some(list.join(","));
                }
            }
            if let Some(utls) = tls.get("utls") {
                f.fingerprint = jstr(utls, "fingerprint");
            }
            if let Some(reality) = tls.get("reality") {
                if reality.get("enabled").and_then(|e| e.as_bool()) == Some(true) {
                    f.tls = Some(TlsKind::Reality);
                    f.public_key = jstr(reality, "public_key");
                    f.short_id = jstr(reality, "short_id");
                }
            }
        } else {
            f.tls = Some(TlsKind::None);
        }
    }
    if let Some(t) = ob.get("transport") {
        match t.get("type").and_then(|x| x.as_str()) {
            Some("ws") => {
                f.transport = Some(TransportKind::Ws);
                // Preserve early data through the model as ?ed= (the
                // sing-box builder splits it back out).
                if let Some(ed) = t.get("max_early_data").and_then(|v| v.as_u64()) {
                    if ed > 0 {
                        let path = jstr(t, "path").unwrap_or_else(|| "/".into());
                        let sep = if path.contains('?') { "&" } else { "?" };
                        f.obfs_password = Some(format!("{path}{sep}ed={ed}"));
                    }
                }
                if f.obfs_password.is_none() {
                    f.obfs_password = jstr(t, "path");
                }
                f.obfs = t
                    .get("headers")
                    .and_then(|h| jstr(h, "Host").or_else(|| jstr(h, "host")));
            }
            Some("grpc") => {
                f.transport = Some(TransportKind::Grpc);
                f.obfs_password = jstr(t, "service_name");
            }
            Some("http") => {
                f.transport = Some(TransportKind::H2);
                f.obfs_password = jstr(t, "path");
                f.obfs = t
                    .get("host")
                    .and_then(|h| h.as_array())
                    .and_then(|a| a.first())
                    .and_then(|h| h.as_str())
                    .map(String::from)
                    .or_else(|| jstr(t, "host"));
            }
            Some("xhttp") | Some("splithttp") => {
                f.transport = Some(TransportKind::Xhttp);
                f.obfs_password = jstr(t, "path");
                f.obfs = jstr(t, "host");
                f.xhttp_mode = jstr(t, "mode")
                    .map(|m| m.to_ascii_lowercase())
                    .filter(|m| m != "stat");
            }
            Some("tcp") | Some("raw") | None => {}
            // kcp/quic/unknown: skip the node, never import as TCP.
            Some(other) => {
                log::warn!("subscription: skipping node with unsupported transport {other:?}");
                return false;
            }
        }
    }
    // Xray shape
    if let Some(ss) = ob.get("streamSettings") {
        match ss.get("network").and_then(|n| n.as_str()) {
            Some("ws") => {
                f.transport = Some(TransportKind::Ws);
                if let Some(ws) = ss.get("wsSettings") {
                    if let Some(ed) = ws
                        .get("maxEarlyData")
                        .and_then(|v| v.as_u64())
                        .filter(|v| *v > 0)
                    {
                        let path = jstr(ws, "path").unwrap_or_else(|| "/".into());
                        if !path.contains("ed=") {
                            let sep = if path.contains('?') { "&" } else { "?" };
                            f.obfs_password = Some(format!("{path}{sep}ed={ed}"));
                        }
                    }
                    if f.obfs_password.is_none() {
                        f.obfs_password = jstr(ws, "path");
                    }
                    f.obfs = jstr(ws, "host").or_else(|| {
                        ws.get("headers")
                            .and_then(|h| jstr(h, "Host").or_else(|| jstr(h, "host")))
                    });
                }
            }
            Some("grpc") => {
                f.transport = Some(TransportKind::Grpc);
                if let Some(g) = ss.get("grpcSettings") {
                    f.obfs_password = jstr(g, "serviceName");
                    f.obfs = jstr(g, "authority");
                }
            }
            Some("h2") | Some("http") => {
                f.transport = Some(TransportKind::H2);
                if let Some(h) = ss.get("httpSettings") {
                    f.obfs_password = jstr(h, "path");
                    f.obfs = h
                        .get("host")
                        .and_then(|x| x.as_array())
                        .and_then(|a| a.first())
                        .and_then(|x| x.as_str())
                        .map(String::from);
                }
            }
            Some("xhttp") | Some("splithttp") => {
                f.transport = Some(TransportKind::Xhttp);
                if let Some(x) = ss
                    .get("xhttpSettings")
                    .or_else(|| ss.get("splithttpSettings"))
                {
                    f.obfs_password = jstr(x, "path");
                    f.obfs = jstr(x, "host");
                    f.xhttp_mode = jstr(x, "mode")
                        .map(|m| m.to_ascii_lowercase())
                        .filter(|m| m != "stat");
                }
            }
            Some("tcp") | Some("raw") | None => f.transport = Some(TransportKind::Tcp),
            Some(other) => {
                log::warn!("subscription: skipping node with unsupported transport {other:?}");
                return false;
            }
        }
        match ss.get("security").and_then(|n| n.as_str()) {
            Some("tls") => {
                f.tls = Some(TlsKind::Tls);
                if let Some(t) = ss.get("tlsSettings") {
                    f.sni = jstr(t, "serverName");
                    f.fingerprint = jstr(t, "fingerprint");
                }
            }
            Some("reality") => {
                f.tls = Some(TlsKind::Reality);
                if let Some(r) = ss.get("realitySettings") {
                    f.sni = jstr(r, "serverName");
                    f.fingerprint = jstr(r, "fingerprint");
                    f.public_key = jstr(r, "publicKey");
                    f.short_id = jstr(r, "shortId");
                    f.spider_x = jstr(r, "spiderX");
                }
            }
            Some("none") => f.tls = Some(TlsKind::None),
            _ => {}
        }
    }
    // Normalise fingerprint / SNI / host like share-link import.
    f.fingerprint = f
        .fingerprint
        .take()
        .map(|v| v.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|v| !v.is_empty());
    f.sni = f
        .sni
        .take()
        .map(|v| v.trim().trim_end_matches('.').to_string())
        .filter(|v| !v.is_empty());
    f.obfs = f
        .obfs
        .take()
        .map(|v| v.trim().trim_end_matches('.').to_string())
        .filter(|v| !v.is_empty());
    true
}

fn node_from_outbound(ob: &serde_json::Value) -> Option<ProxyNode> {
    let protocol = ob.get("protocol").or_else(|| ob.get("type"))?.as_str()?;
    let tag = ob
        .get("tag")
        .and_then(|t| t.as_str())
        .unwrap_or("node")
        .to_string();

    // Server/port: sing-box top level, Xray flat settings, or legacy
    // Xray settings.vnext[0] / settings.servers[0].
    let settings = ob.get("settings");
    let legacy = settings
        .and_then(|st| st.get("vnext").or_else(|| st.get("servers")))
        .and_then(|a| a.as_array())
        .and_then(|a| a.first());
    let server = ob
        .get("server")
        .and_then(|s| s.as_str())
        .map(String::from)
        .or_else(|| settings.and_then(|st| jstr(st, "address")))
        .or_else(|| legacy.and_then(|l| jstr(l, "address")))
        .unwrap_or_default();
    let port = ob
        .get("server_port")
        .and_then(|p| p.as_u64())
        .or_else(|| {
            settings
                .and_then(|st| st.get("port"))
                .and_then(|p| p.as_u64())
        })
        .or_else(|| legacy.and_then(|l| l.get("port")).and_then(|p| p.as_u64()))
        .unwrap_or(443) as u16;
    // Credential helpers across shapes.
    let cred = |key: &str| -> Option<String> {
        jstr(ob, key)
            .or_else(|| settings.and_then(|st| jstr(st, key)))
            .or_else(|| {
                legacy
                    .and_then(|l| l.get("users"))
                    .and_then(|u| u.as_array())
                    .and_then(|a| a.first())
                    .and_then(|u| jstr(u, key))
            })
            .or_else(|| legacy.and_then(|l| jstr(l, key)))
    };

    let (proto_type, core, mut fields) = match protocol {
        "vless" => (
            crate::models::ProtocolType::Vless,
            CoreEngine::SingBox,
            crate::models::ManualProtocolFields {
                uuid: cred("uuid").or_else(|| cred("id")),
                flow: cred("flow"),
                cipher: cred("encryption"),
                ..Default::default()
            },
        ),
        "vmess" => (
            crate::models::ProtocolType::Vmess,
            CoreEngine::SingBox,
            crate::models::ManualProtocolFields {
                uuid: cred("uuid").or_else(|| cred("id")),
                cipher: Some(
                    match cred("security").map(|c| c.to_ascii_lowercase()).as_deref() {
                        Some("chacha20-poly1305") => "chacha20-poly1305".to_string(),
                        _ => "aes-128-gcm".to_string(),
                    },
                ),
                // alter_id > 0 is pre-AEAD; never carry it forward.
                alter_id: Some(0),
                ..Default::default()
            },
        ),
        "trojan" => (
            crate::models::ProtocolType::Trojan,
            CoreEngine::SingBox,
            crate::models::ManualProtocolFields {
                password: cred("password"),
                ..Default::default()
            },
        ),
        "shadowsocks" => (
            crate::models::ProtocolType::Shadowsocks,
            CoreEngine::SingBox,
            crate::models::ManualProtocolFields {
                cipher: cred("method").map(|m| m.to_ascii_lowercase()),
                plugin: jstr(ob, "plugin").map(|p| super::uri::normalize_ss_plugin(&p)),
                plugin_opts: jstr(ob, "plugin_opts"),
                password: cred("password"),
                ..Default::default()
            },
        ),
        "hysteria2" => (
            crate::models::ProtocolType::Hysteria2,
            CoreEngine::Hysteria2,
            crate::models::ManualProtocolFields {
                password: cred("password"),
                server_ports: ob
                    .get("server_ports")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str())
                            .map(|r| r.replace(':', "-"))
                            .collect::<Vec<_>>()
                            .join(",")
                    })
                    .filter(|s| !s.is_empty()),
                hop_interval: jstr(ob, "hop_interval"),
                obfs: ob
                    .get("obfs")
                    .and_then(|o| jstr(o, "type"))
                    .map(|o| o.to_ascii_lowercase()),
                obfs_password: ob.get("obfs").and_then(|o| jstr(o, "password")),
                up_mbps: ob.get("up_mbps").and_then(|v| v.as_f64()),
                down_mbps: ob.get("down_mbps").and_then(|v| v.as_f64()),
                ..Default::default()
            },
        ),
        "wireguard" => (
            crate::models::ProtocolType::WireGuard,
            CoreEngine::Wireguard,
            crate::models::ManualProtocolFields {
                private_key: jstr(ob, "private_key"),
                peer_public_key: ob
                    .get("peers")
                    .and_then(|p| p.as_array())
                    .and_then(|a| a.first())
                    .and_then(|p| jstr(p, "public_key")),
                preshared_key: ob
                    .get("peers")
                    .and_then(|p| p.as_array())
                    .and_then(|a| a.first())
                    .and_then(|p| jstr(p, "pre_shared_key")),
                local_address: ob
                    .get("address")
                    .and_then(|a| a.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str())
                            .collect::<Vec<_>>()
                            .join(",")
                    })
                    .filter(|s| !s.is_empty()),
                mtu: ob.get("mtu").and_then(|m| m.as_u64()).map(|v| v as u16),
                ..Default::default()
            },
        ),
        "socks" | "http" => (
            if protocol == "socks" {
                crate::models::ProtocolType::Socks5
            } else {
                crate::models::ProtocolType::Http
            },
            CoreEngine::SingBox,
            crate::models::ManualProtocolFields {
                username: ob
                    .get("username")
                    .and_then(|u| u.as_str())
                    .map(String::from),
                password: ob
                    .get("password")
                    .and_then(|p| p.as_str())
                    .map(String::from),
                ..Default::default()
            },
        ),
        _ => return None,
    };

    if !fields_from_tls_transport(ob, &mut fields) {
        return None;
    }
    // WireGuard endpoint lives in peers[0] when server/port are absent.
    let (server, port) = if server.is_empty() {
        let peer = ob
            .get("peers")
            .and_then(|p| p.as_array())
            .and_then(|a| a.first());
        (
            peer.and_then(|p| jstr(p, "address")).unwrap_or(server),
            peer.and_then(|p| p.get("port"))
                .and_then(|p| p.as_u64())
                .map(|v| v as u16)
                .unwrap_or(port),
        )
    } else {
        (server, port)
    };
    // Reality/WS/XHTTP nodes run on Xray like share-link imports do
    // (XHTTP is Xray-only; sing-box-extended rejects its transport field).
    let core = if fields.tls == Some(TlsKind::Reality)
        || fields.transport == Some(TransportKind::Ws)
        || fields.transport == Some(TransportKind::Xhttp)
    {
        if proto_type == crate::models::ProtocolType::Hysteria2
            || proto_type == crate::models::ProtocolType::WireGuard
        {
            core
        } else {
            CoreEngine::Xray
        }
    } else {
        core
    };
    Some(ProxyNode {
        id: format!("n-{}", uuid::Uuid::new_v4()),
        name: tag,
        country: String::new(),
        city: String::new(),
        region: crate::models::Region::Other,
        exit_ip: None,
        detected_country: None,
        manual_country: None,
        manual_region: None,
        protocol: proto_type,
        core,
        host: server,
        port,
        latency_ms: 0.0,
        loss_percent: 0.0,
        load_percent: 0.0,
        gaming_ready: false,
        latency_e2e: false,
        tcping_ms: 0.0,
        ping_stable: false,
        jitter_ms: 0.0,
        udp_loss_percent: 0.0,
        stability_rounds: 0,
        source: Some(crate::models::ImportSource::Subscription),
        subscription_id: None,
        uri: None,
        raw_config: Some(ob.to_string()),
        manual_fields: Some(fields),
        is_custom: false,
        aether: None,
    })
}

/// Full identity of a node for dedupe + sync matching. Includes EVERYTHING
/// that changes how the core connects — the whole share link minus its
/// `#remark`, the raw outbound JSON minus its `tag`, and all manual fields
/// (transport, ws/xhttp host+path in obfs/obfs_password, SNI, Reality
/// public key/short id, flow, …). The old key (protocol|host|port|uuid)
/// collapsed distinct configs that share a server+uuid but differ in
/// path/SNI/Reality; on sync they all matched the same old node and were
/// assigned the SAME id. Display-only data (name, country, latency) is
/// excluded so remark edits keep the identity.
pub fn node_key(n: &ProxyNode) -> String {
    let strip_fragment = |s: &str| s.split('#').next().unwrap_or(s).trim().to_string();
    let uri = n.uri.as_deref().map(strip_fragment).unwrap_or_default();
    let raw = match n.raw_config.as_deref() {
        Some(r) => match serde_json::from_str::<serde_json::Value>(r) {
            Ok(mut v) => {
                if let Some(obj) = v.as_object_mut() {
                    obj.remove("tag");
                }
                v.to_string()
            }
            Err(_) => r.trim().to_string(),
        },
        None => String::new(),
    };
    let fields = n.manual_fields.as_ref().map(|f| {
        let mut f = f.clone();
        if let Some(raw_link) = &f.raw {
            f.raw = Some(strip_fragment(raw_link));
        }
        serde_json::to_string(&f).unwrap_or_default()
    });
    let aether = n
        .aether
        .as_ref()
        .map(|a| serde_json::to_string(a).unwrap_or_default())
        .unwrap_or_default();
    format!(
        "{}|{:?}|{}|{}|{}|{}|{}|{}",
        n.protocol,
        n.core,
        n.host.to_ascii_lowercase(),
        n.port,
        uri,
        raw,
        fields.unwrap_or_default(),
        aether
    )
}

/// Deterministic id for a subscription node: FNV-1a-128 of its full
/// identity. Same config -> same id on every fetch/machine (so SOCKS port
/// assignments and app assignments survive syncs); different path/SNI/
/// Reality -> different id. (Not DefaultHasher: its keys are not stable
/// across processes.)
pub fn stable_node_id(n: &ProxyNode) -> String {
    let mut hash: u128 = 0x6c62272e07bb014262b821756295c58d;
    let prime: u128 = (1u128 << 88) + (1u128 << 8) + 0x3b;
    for b in node_key(n).bytes() {
        hash ^= b as u128;
        hash = hash.wrapping_mul(prime);
    }
    format!("n-{hash:032x}")
}

/// Drop exact-duplicate configs (same full identity, remark aside) and give
/// every survivor its stable id, suffixing `-2`, `-3`, … if an id is ever
/// taken by a different config. Guarantees: no two returned nodes share
/// an id, and re-fetching the same subscription yields the same ids.
pub fn dedupe_nodes(nodes: Vec<ProxyNode>) -> Vec<ProxyNode> {
    let mut seen_keys = std::collections::HashSet::new();
    let mut seen_ids = std::collections::HashSet::new();
    let mut out = Vec::new();
    let mut dropped = 0usize;
    for mut n in nodes {
        if !seen_keys.insert(node_key(&n)) {
            dropped += 1;
            continue;
        }
        let base = stable_node_id(&n);
        let mut id = base.clone();
        let mut suffix = 2u32;
        while !seen_ids.insert(id.clone()) {
            id = format!("{base}-{suffix}");
            suffix += 1;
        }
        n.id = id;
        out.push(n);
    }
    if dropped > 0 {
        log::warn!("subscription: dropped {dropped} duplicate config(s)");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vless(path: &str, sni: &str, remark: &str) -> String {
        format!(
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=reality&type=ws&path={path}&sni={sni}&pbk=PUBKEY&sid=ab12#{remark}"
        )
    }

    #[test]
    fn same_server_uuid_different_path_or_sni_get_different_ids() {
        // Regression: the old sync key collapsed these into one id.
        let body = [
            vless("%2Fa", "a.example.com", "One"),
            vless("%2Fb", "a.example.com", "Two"),
            vless("%2Fa", "b.example.com", "Three"),
        ]
        .join("\n");
        let (nodes, _) = parse_body(&body).unwrap();
        assert_eq!(nodes.len(), 3);
        let ids: std::collections::HashSet<&str> = nodes.iter().map(|n| n.id.as_str()).collect();
        assert_eq!(ids.len(), 3);
    }

    #[test]
    fn ua_fallback_order_and_wrapped_base64() {
        assert_eq!(ua_candidates(UserAgentKind::SingBox)[0], UserAgentKind::SingBox);
        assert_eq!(ua_candidates(UserAgentKind::SingBox)[1], UserAgentKind::Xray);
        assert_eq!(ua_candidates(UserAgentKind::Xray).len(), 3);
        // Sanitized panel fixture: base64 URI list wrapped with CRLF.
        let inner = "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls&type=ws&host=cdn.example.com&sni=example.com#One\ntrojan://pass@5.6.7.8:443?security=tls#Two";
        let encoded = base64::engine::general_purpose::STANDARD.encode(inner);
        let wrapped = encoded.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("\r\n");
        let (nodes, _) = parse_body(&format!("\u{feff}{wrapped}")).unwrap();
        assert_eq!(nodes.len(), 2);
    }

    #[test]
    fn transient_status_and_backoff() {
        assert!(is_transient_status(reqwest::StatusCode::BAD_GATEWAY));
        assert!(is_transient_status(reqwest::StatusCode::TOO_MANY_REQUESTS));
        assert!(!is_transient_status(reqwest::StatusCode::NOT_FOUND));
        assert!(backoff(2) > backoff(1));
        assert!(MAX_BODY >= 16 * 1024 * 1024);
    }

    #[test]
    fn exact_duplicates_dedupe_and_ids_are_stable_across_fetches() {
        let body = [
            vless("%2Fa", "a.example.com", "One"),
            vless("%2Fa", "a.example.com", "Same config, other remark"),
        ]
        .join("\n");
        let (first, _) = parse_body(&body).unwrap();
        let (second, _) = parse_body(&body).unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].id, second[0].id);
        // Remark-only change keeps identity (and therefore the id).
        let (renamed, _) = parse_body(&vless("%2Fa", "a.example.com", "Renamed")).unwrap();
        assert_eq!(renamed[0].id, first[0].id);
    }
}
