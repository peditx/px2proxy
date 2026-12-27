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
    let resp = client
        .get(url)
        .send()
        .await
        .context("subscription fetch failed")?;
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
    let port = ob
        .get("server_port")
        .and_then(|p| p.as_u64())
        .unwrap_or(443) as u16;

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
                alter_id: ob
                    .get("alter_id")
                    .and_then(|a| a.as_u64())
                    .map(|v| v as u32),
                ..Default::default()
            },
        ),
        "trojan" => (
            crate::models::ProtocolType::Trojan,
            CoreEngine::SingBox,
            crate::models::ManualProtocolFields {
                password: ob
                    .get("password")
                    .and_then(|p| p.as_str())
                    .map(String::from),
                ..Default::default()
            },
        ),
        "shadowsocks" => (
            crate::models::ProtocolType::Shadowsocks,
            CoreEngine::SingBox,
            crate::models::ManualProtocolFields {
                cipher: ob.get("method").and_then(|m| m.as_str()).map(String::from),
                password: ob
                    .get("password")
                    .and_then(|p| p.as_str())
                    .map(String::from),
                ..Default::default()
            },
        ),
        "hysteria2" => (
            crate::models::ProtocolType::Hysteria2,
            CoreEngine::Hysteria2,
            crate::models::ManualProtocolFields {
                password: ob
                    .get("password")
                    .and_then(|p| p.as_str())
                    .map(String::from),
                ..Default::default()
            },
        ),
        "wireguard" => (
            crate::models::ProtocolType::WireGuard,
            CoreEngine::Wireguard,
            crate::models::ManualProtocolFields {
                private_key: ob
                    .get("private_key")
                    .and_then(|p| p.as_str())
                    .map(String::from),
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
