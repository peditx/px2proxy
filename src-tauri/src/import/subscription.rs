//! Subscription link fetch + parse (base64 list, JSON URI array, sing-box/xray JSON).
use super::uri::parse_many;
use crate::models::{CoreEngine, ProxyNode, UserAgentKind};
use anyhow::{bail, Context, Result};
use base64::Engine;

const MAX_BODY: usize = 2 * 1024 * 1024; // 2 MB
const FETCH_TIMEOUT_SECS: u64 = 20;

fn user_agent_for(kind: UserAgentKind) -> &'static str {
    match kind {
        UserAgentKind::SingBox => "sing-box",
        UserAgentKind::Xray => "v2rayN",
        UserAgentKind::Clash => "clash.meta",
    }
}

pub struct FetchMeta {
    pub title: Option<String>,
    pub used_bytes: Option<u64>,
    pub total_bytes: Option<u64>,
    pub expire_epoch: Option<u64>,
}

/// Fetch a subscription URL and return (body, metadata from headers).
pub async fn fetch(url: &str, ua: UserAgentKind) -> Result<(String, FetchMeta)> {
    let parsed = url::Url::parse(url).context("invalid subscription URL")?;
    if !matches!(parsed.scheme(), "http" | "https") {
        bail!("subscription URL must be http(s)");
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(FETCH_TIMEOUT_SECS))
        .user_agent(user_agent_for(ua))
        .build()?;
    let resp = client.get(url).send().await.context("subscription fetch failed")?;
    let status = resp.status();
    if !status.is_success() {
        bail!("subscription HTTP {status}");
    }

    let mut meta = FetchMeta {
        title: None,
        used_bytes: None,
        total_bytes: None,
        expire_epoch: None,
    };

    // profile-title: may be `base64:<b64>` or plain (possibly urlencoded).
    if let Some(v) = resp.headers().get("profile-title").and_then(|h| h.to_str().ok()) {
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
    // subscription-userinfo: upload=N; download=N; total=N; expire=EPOCH
    if let Some(v) = resp
        .headers()
        .get("subscription-userinfo")
        .and_then(|h| h.to_str().ok())
    {
        for part in v.split(';') {
            let (k, val) = part.split_once('=').unwrap_or((part, ""));
            let n: u64 = val.trim().parse().unwrap_or(0);
            match k.trim() {
                "upload" | "uploaded" => meta.used_bytes = Some(meta.used_bytes.unwrap_or(0) + n),
                "download" | "downloaded" => {
                    meta.used_bytes = Some(meta.used_bytes.unwrap_or(0) + n)
                }
                "total" => meta.total_bytes = Some(n),
                "expire" => meta.expire_epoch = Some(n),
                _ => {}
            }
        }
    }

    let bytes = resp.bytes().await.context("read subscription body")?;
    if bytes.len() > MAX_BODY {
        bail!("subscription body exceeds 2 MB limit");
    }
    let body = String::from_utf8_lossy(&bytes).to_string();
    Ok((body, meta))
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
    let s = s.trim();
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
    let trimmed = body.trim();
    if trimmed.is_empty() {
        bail!("empty subscription body");
    }

    // 1. Direct JSON?
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if let Some(nodes) = parse_json_config(&v) {
                return Ok((nodes, 0));
            }
        }
    }

    // 2. Base64 (possibly double) wrapping a URI list?
    if let Some(decoded) = b64_decode(trimmed) {
        if decoded.contains("://") {
            let (nodes, skipped) = parse_many(&decoded)?;
            if !nodes.is_empty() {
                return Ok((nodes, skipped));
            }
        }
        // Maybe the decoded text is itself base64 of JSON.
        if let Some(decoded2) = b64_decode(&decoded) {
            if decoded2.contains("://") || decoded2.starts_with('{') {
                let (nodes, skipped) = parse_many(&decoded2)?;
                if !nodes.is_empty() {
                    return Ok((nodes, skipped));
                }
            }
        }
    }

    // 3. Plain URI list.
    let (nodes, skipped) = parse_many(trimmed)?;
    if nodes.is_empty() {
        bail!("no parsable configs found in subscription body");
    }
    Ok((nodes, skipped))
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

fn node_from_outbound(ob: &serde_json::Value) -> Option<ProxyNode> {
    let protocol = ob.get("protocol").or_else(|| ob.get("type"))?.as_str()?;
    let tag = ob
        .get("tag")
        .and_then(|t| t.as_str())
        .unwrap_or("node")
        .to_string();

    // Server/port live at top level for most protocols.
    let server = ob
        .get("server")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .to_string();
    let port = ob.get("server_port").and_then(|p| p.as_u64()).unwrap_or(443) as u16;

    let (proto_type, core, fields) = match protocol {
        "vless" => (
            crate::models::ProtocolType::Vless,
            CoreEngine::SingBox,
            crate::models::ManualProtocolFields {
                uuid: ob.get("uuid").and_then(|u| u.as_str()).map(String::from),
                flow: ob.get("flow").and_then(|f| f.as_str()).map(String::from),
                ..Default::default()
            },
        ),
        "vmess" => (
            crate::models::ProtocolType::Vmess,
            CoreEngine::SingBox,
            crate::models::ManualProtocolFields {
                uuid: ob.get("uuid").and_then(|u| u.as_str()).map(String::from),
                alter_id: ob.get("alter_id").and_then(|a| a.as_u64()).map(|v| v as u32),
                ..Default::default()
            },
        ),
        "trojan" => (
            crate::models::ProtocolType::Trojan,
            CoreEngine::SingBox,
            crate::models::ManualProtocolFields {
                password: ob.get("password").and_then(|p| p.as_str()).map(String::from),
                ..Default::default()
            },
        ),
        "shadowsocks" => (
            crate::models::ProtocolType::Shadowsocks,
            CoreEngine::SingBox,
            crate::models::ManualProtocolFields {
                cipher: ob.get("method").and_then(|m| m.as_str()).map(String::from),
                password: ob.get("password").and_then(|p| p.as_str()).map(String::from),
                ..Default::default()
            },
        ),
        "hysteria2" => (
            crate::models::ProtocolType::Hysteria2,
            CoreEngine::Hysteria2,
            crate::models::ManualProtocolFields {
                password: ob.get("password").and_then(|p| p.as_str()).map(String::from),
                ..Default::default()
            },
        ),
        "wireguard" => (
            crate::models::ProtocolType::WireGuard,
            CoreEngine::Wireguard,
            crate::models::ManualProtocolFields {
                private_key: ob.get("private_key").and_then(|p| p.as_str()).map(String::from),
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
                username: ob.get("username").and_then(|u| u.as_str()).map(String::from),
                password: ob.get("password").and_then(|p| p.as_str()).map(String::from),
                ..Default::default()
            },
        ),
        _ => return None,
    };

    Some(ProxyNode {
        id: format!("n-{}", uuid::Uuid::new_v4()),
        name: tag,
        country: String::new(),
        city: String::new(),
        region: crate::models::Region::Other,
        protocol: proto_type,
        core,
        host: server,
        port,
        latency_ms: 0.0,
        loss_percent: 0.0,
        load_percent: 0.0,
        gaming_ready: false,
        source: Some(crate::models::ImportSource::Subscription),
        subscription_id: None,
        uri: None,
        raw_config: Some(ob.to_string()),
        manual_fields: Some(fields),
        is_custom: false,
        aether: None,
    })
}

/// Stable identity key for sync matching (survives remark edits).
pub fn node_key(n: &ProxyNode) -> String {
    let f = n.manual_fields.as_ref();
    let id = f
        .and_then(|f| f.uuid.as_deref().or(f.password.as_deref()))
        .unwrap_or("");
    format!(
        "{}|{}|{}|{}|{:?}",
        n.protocol, n.host, n.port, id, n.core
    )
}