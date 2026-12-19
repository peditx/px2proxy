//! Share-link / URI parsers → `ProxyNode`.
//!
//! Supported: vless://, vmess://, trojan://, ss://, hysteria2://, hy2://,
//! hysteria://, socks5://, socks://, http(s)://, wireguard:// (base64 INI),
//! and raw WireGuard INI / OpenVPN .ovpn text detection.
use crate::models::{
    CoreEngine, ImportSource, ManualProtocolFields, ProtocolType, ProxyNode, Region,
    TransportKind, TlsKind,
};
use anyhow::{Context, Result};
use base64::Engine;
use std::collections::HashMap;

fn b64_decode(s: &str) -> Option<String> {
    let s = s.trim();
    // base64url tolerant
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

fn parse_query(q: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
        map.insert(k.into_owned(), v.into_owned());
    }
    map
}

fn split_fragment(uri: &str) -> (String, String) {
    match uri.split_once('#') {
        Some((base, frag)) => (
            base.to_string(),
            b64_decode(frag).unwrap_or_else(|| frag.to_string()),
        ),
        None => (uri.to_string(), String::new()),
    }
}

fn authority_host_port(rest: &str) -> Result<(String, u16, Option<String>, Option<String>)> {
    // rest = [user:pass@]host:port[/path][?query]
    let (authpart, hostport) = match rest.split_once('@') {
        Some((a, h)) => (Some(a.to_string()), h),
        None => (None, rest),
    };
    let userinfo = authpart.as_ref().map(|a| {
        let (u, p) = a.split_once(':').unwrap_or((a.as_str(), ""));
        (u.to_string(), p.to_string())
    });
    let hostport = hostport.split(['/', '?']).next().unwrap_or(hostport);
    let (host, port) = hostport.rsplit_once(':').unwrap_or((hostport, "443"));
    let port: u16 = port.parse().unwrap_or(443);
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    Ok((
        host,
        port,
        userinfo.as_ref().map(|(u, _)| u.clone()),
        userinfo.map(|(_, p)| p),
    ))
}

fn query_of(base: &str) -> String {
    base.split_once('?')
        .map(|(_, q)| q.split('#').next().unwrap_or(q).to_string())
        .unwrap_or_default()
}

fn region_from_country(country: &str) -> Region {
    let c = country.to_lowercase();
    if matches!(
        c.as_str(),
        "de" | "fr" | "gb" | "nl" | "pl" | "se" | "it" | "es" | "tr" | "ru" | "ua" | "cz"
    ) {
        Region::Europe
    } else if matches!(c.as_str(), "ae" | "ir" | "qa" | "om" | "kw" | "bh" | "jo" | "iq" | "il" | "sa") {
        Region::MiddleEast
    } else if matches!(c.as_str(), "cn" | "jp" | "kr" | "sg" | "in" | "hk" | "tw" | "th" | "my") {
        Region::Asia
    } else if matches!(c.as_str(), "us" | "ca" | "br" | "mx") {
        Region::NorthAmerica
    } else {
        Region::Other
    }
}

/// Parse a single share link into a node. Returns None if not a known scheme.
pub fn parse_uri(uri: &str) -> Result<Option<ProxyNode>> {
    let uri = uri.trim();
    let (base, name) = split_fragment(uri);
    let lower = base.to_lowercase();

    let node = if lower.starts_with("vless://") {
        parse_vless(&base, &name)?
    } else if lower.starts_with("vmess://") {
        parse_vmess(&base, &name)?
    } else if lower.starts_with("trojan://") {
        parse_trojan(&base, &name)?
    } else if lower.starts_with("ss://") {
        parse_ss(&base, &name)?
    } else if lower.starts_with("hysteria2://") || lower.starts_with("hy2://") {
        parse_hysteria2(&base, &name)?
    } else if lower.starts_with("hysteria://") {
        parse_hysteria1(&base, &name)?
    } else if lower.starts_with("socks5://") || lower.starts_with("socks://") {
        parse_socks(&base, &name, ProtocolType::Socks5, CoreEngine::SingBox)?
    } else if lower.starts_with("http://") || lower.starts_with("https://") {
        // Only treat as a proxy node when it has an authority + port and looks
        // like a proxy share link (has a fragment or user info), not a web URL.
        if is_proxy_http_link(&base) {
            parse_socks(&base, &name, ProtocolType::Http, CoreEngine::SingBox)?
        } else {
            return Ok(None);
        }
    } else if lower.starts_with("wireguard://") {
        parse_wireguard_uri(&base, &name)?
    } else if uri.contains("[Interface]") {
        parse_wireguard_ini(uri, &name)?
    } else if is_openvpn_text(uri) {
        parse_openvpn_text(uri, &name)?
    } else {
        return Ok(None);
    };

    Ok(Some(node))
}

fn is_proxy_http_link(base: &str) -> bool {
    // http://[user:pass@]host:port — must carry a port and (ideally) credentials
    let rest = base
        .strip_prefix("http://")
        .or_else(|| base.strip_prefix("https://"))
        .unwrap_or("");
    let hostport = rest.split(['/', '?']).next().unwrap_or("");
    hostport.contains(':') && !hostport.ends_with(':')
}

fn make_node(
    name: String,
    protocol: ProtocolType,
    core: CoreEngine,
    host: String,
    port: u16,
    fields: ManualProtocolFields,
    uri: Option<String>,
) -> ProxyNode {
    ProxyNode {
        id: format!("n-{}", uuid::Uuid::new_v4()),
        name: if name.is_empty() {
            format!("{host}:{port}")
        } else {
            name
        },
        country: String::new(),
        city: String::new(),
        region: region_from_country(""),
        protocol,
        core,
        host,
        port,
        latency_ms: 0.0,
        loss_percent: 0.0,
        load_percent: 0.0,
        gaming_ready: false,
        source: Some(ImportSource::Uri),
        subscription_id: None,
        uri,
        raw_config: None,
        manual_fields: Some(fields),
        is_custom: false,
    }
}

fn parse_vless(base: &str, name: &str) -> Result<ProxyNode> {
    let rest = base.strip_prefix("vless://").unwrap_or("");
    let (uuid, rest) = rest.split_once('@').unwrap_or((rest, ""));
    let (host, port, _, _) = authority_host_port(rest)?;
    let q = parse_query(&query_of(base));
    let network = q.get("type").or_else(|| q.get("network")).cloned();
    let security = q.get("security").cloned().unwrap_or_else(|| "none".into());
    let mut f = ManualProtocolFields {
        uuid: Some(uuid.to_string()),
        transport: match network.as_deref() {
            Some("ws") | Some("websocket") => Some(TransportKind::Ws),
            Some("grpc") | Some("gRPC") => Some(TransportKind::Grpc),
            Some("h2") | Some("http") => Some(TransportKind::H2),
            Some("udp") => Some(TransportKind::Udp),
            _ => Some(TransportKind::Tcp),
        },
        tls: match security.as_str() {
            "tls" => Some(TlsKind::Tls),
            "reality" => Some(TlsKind::Reality),
            _ => Some(TlsKind::None),
        },
        sni: q.get("sni").or_else(|| q.get("serverName")).cloned(),
        public_key: q.get("publicKey").or_else(|| q.get("pbk")).cloned(),
        short_id: q.get("shortId").or_else(|| q.get("sid")).cloned(),
        fingerprint: q.get("fp").or_else(|| q.get("fingerprint")).cloned(),
        ..Default::default()
    };
    if network.as_deref() == Some("ws") {
        f.obfs = q.get("host").cloned(); // ws Host header
        f.obfs_password = q.get("path").cloned(); // ws path
    }
    if let Some(enc) = q.get("encryption") {
        f.cipher = Some(enc.clone());
    }
    let core = if network.as_deref() == Some("ws") || security == "reality" {
        CoreEngine::Xray
    } else {
        CoreEngine::SingBox
    };
    Ok(make_node(
        name.to_string(),
        ProtocolType::Vless,
        core,
        host,
        port,
        f,
        Some(base.to_string()),
    ))
}

fn parse_vmess(base: &str, name: &str) -> Result<ProxyNode> {
    let rest = base.strip_prefix("vmess://").unwrap_or("");
    let json = b64_decode(rest).unwrap_or_default();
    let v: serde_json::Value = serde_json::from_str(&json).unwrap_or_else(|_| {
        serde_json::from_str::<serde_json::Value>(rest).unwrap_or(serde_json::json!({}))
    });
    let get = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    let host = get("add");
    let port: u16 = get("port").parse().unwrap_or(443);
    let net = get("net");
    let tls = get("tls");
    let mut f = ManualProtocolFields {
        uuid: Some(get("id")),
        transport: match net.as_str() {
            "ws" => Some(TransportKind::Ws),
            "grpc" => Some(TransportKind::Grpc),
            "h2" => Some(TransportKind::H2),
            "tcp" | "" => Some(TransportKind::Tcp),
            _ => None,
        },
        tls: match tls.as_str() {
            "tls" => Some(TlsKind::Tls),
            _ => Some(TlsKind::None),
        },
        sni: Some(get("sni")).filter(|s| !s.is_empty()),
        public_key: Some(get("pbk")).filter(|s| !s.is_empty()),
        short_id: Some(get("sid")).filter(|s| !s.is_empty()),
        fingerprint: Some(get("fp")).filter(|s| !s.is_empty()),
        cipher: Some(get("scy")).filter(|s| !s.is_empty()),
        ..Default::default()
    };
    if net == "ws" {
        f.obfs = Some(get("host")).filter(|s| !s.is_empty());
        f.obfs_password = Some(get("path")).filter(|s| !s.is_empty());
    }
    let ps = get("ps");
    let display = if !name.is_empty() {
        name.to_string()
    } else if !ps.is_empty() {
        ps
    } else {
        format!("{host}:{port}")
    };
    let core = if net == "ws" || tls == "reality" {
        CoreEngine::Xray
    } else {
        CoreEngine::SingBox
    };
    Ok(make_node(
        display,
        ProtocolType::Vmess,
        core,
        host,
        port,
        f,
        Some(base.to_string()),
    ))
}

fn parse_trojan(base: &str, name: &str) -> Result<ProxyNode> {
    let rest = base.strip_prefix("trojan://").unwrap_or("");
    let (pass, rest) = rest.split_once('@').unwrap_or((rest, ""));
    let (host, port, _, _) = authority_host_port(rest)?;
    let q = parse_query(&query_of(base));
    let network = q.get("type").or_else(|| q.get("network")).cloned();
    let mut f = ManualProtocolFields {
        password: Some(pass.to_string()),
        transport: match network.as_deref() {
            Some("ws") => Some(TransportKind::Ws),
            Some("grpc") => Some(TransportKind::Grpc),
            Some("h2") => Some(TransportKind::H2),
            _ => Some(TransportKind::Tcp),
        },
        tls: Some(TlsKind::Tls),
        sni: q.get("sni").or_else(|| q.get("peer")).or_else(|| q.get("sni")).cloned(),
        fingerprint: q.get("fp").cloned(),
        allow_insecure: q.get("allowInsecure").map(|v| v == "1" || v.eq_ignore_ascii_case("true")),
        ..Default::default()
    };
    if network.as_deref() == Some("ws") {
        f.obfs = q.get("host").cloned();
        f.obfs_password = q.get("path").cloned();
    }
    Ok(make_node(
        name.to_string(),
        ProtocolType::Trojan,
        CoreEngine::SingBox,
        host,
        port,
        f,
        Some(base.to_string()),
    ))
}

fn parse_ss(base: &str, name: &str) -> Result<ProxyNode> {
    let rest = base.strip_prefix("ss://").unwrap_or("");
    // SIP002: ss://base64(method:password)@host:port#name
    // legacy: ss://base64(method:password@host:port)#name
    let (method, password, host, port) = if let Some((b64part, hostport)) = rest.split_once('@') {
        let decoded = b64_decode(b64part).unwrap_or_else(|| b64part.to_string());
        let (m, p) = decoded.split_once(':').unwrap_or((decoded.as_str(), ""));
        let (h, pt) = hostport.split(['/', '?']).next().unwrap_or(hostport).rsplit_once(':').unwrap_or((hostport, "8388"));
        (
            m.to_string(),
            p.to_string(),
            h.trim_start_matches('[').trim_end_matches(']').to_string(),
            pt.parse().unwrap_or(8388),
        )
    } else {
        let decoded = b64_decode(rest).unwrap_or_default();
        let (cred, hp) = decoded.rsplit_once('@').unwrap_or((decoded.as_str(), ""));
        let (m, p) = cred.split_once(':').unwrap_or((cred, ""));
        let (h, pt) = hp.rsplit_once(':').unwrap_or((hp, "8388"));
        (
            m.to_string(),
            p.to_string(),
            h.trim_start_matches('[').trim_end_matches(']').to_string(),
            pt.parse().unwrap_or(8388),
        )
    };
    let f = ManualProtocolFields {
        cipher: Some(method),
        password: Some(password),
        ..Default::default()
    };
    Ok(make_node(
        name.to_string(),
        ProtocolType::Shadowsocks,
        CoreEngine::SingBox,
        host,
        port,
        f,
        Some(base.to_string()),
    ))
}

fn parse_hysteria2(base: &str, name: &str) -> Result<ProxyNode> {
    let rest = base
        .strip_prefix("hysteria2://")
        .or_else(|| base.strip_prefix("hy2://"))
        .unwrap_or("");
    let (auth, rest) = rest.split_once('@').unwrap_or((rest, ""));
    let (host, port, _, _) = authority_host_port(rest)?;
    let q = parse_query(&query_of(base));
    let f = ManualProtocolFields {
        password: Some(auth.to_string()).filter(|s| !s.is_empty()),
        sni: q.get("sni").cloned(),
        allow_insecure: q.get("insecure").map(|v| v == "1" || v.eq_ignore_ascii_case("true")),
        obfs: q.get("obfs").cloned(),
        obfs_password: q.get("obfs-password").cloned(),
        up_mbps: q.get("up").or_else(|| q.get("upmbps")).and_then(|v| v.parse().ok()),
        down_mbps: q.get("down").or_else(|| q.get("downmbps")).and_then(|v| v.parse().ok()),
        ..Default::default()
    };
    Ok(make_node(
        name.to_string(),
        ProtocolType::Hysteria2,
        CoreEngine::Hysteria2,
        host,
        port,
        f,
        Some(base.to_string()),
    ))
}

fn parse_hysteria1(base: &str, name: &str) -> Result<ProxyNode> {
    // hysteria://host:port?protocol=auth&obfs=... (v1, legacy)
    let rest = base.strip_prefix("hysteria://").unwrap_or("");
    let (hostport, qs) = rest.split_once('?').unwrap_or((rest, ""));
    let (host, port) = hostport.rsplit_once(':').unwrap_or((hostport, "443"));
    let q = parse_query(qs);
    let f = ManualProtocolFields {
        password: q.get("auth").cloned(),
        sni: q.get("peer").cloned(),
        obfs: q.get("obfs").cloned(),
        obfs_password: q.get("obfs-password").cloned(),
        up_mbps: q.get("up_mbps").or_else(|| q.get("up")).and_then(|v| v.parse().ok()),
        down_mbps: q.get("down_mbps").or_else(|| q.get("down")).and_then(|v| v.parse().ok()),
        ..Default::default()
    };
    Ok(make_node(
        name.to_string(),
        ProtocolType::Hysteria2,
        CoreEngine::Hysteria2,
        host.trim_start_matches('[').trim_end_matches(']').to_string(),
        port.parse().unwrap_or(443),
        f,
        Some(base.to_string()),
    ))
}

fn parse_socks(
    base: &str,
    name: &str,
    protocol: ProtocolType,
    core: CoreEngine,
) -> Result<ProxyNode> {
    let rest = base
        .strip_prefix("socks5://")
        .or_else(|| base.strip_prefix("socks://"))
        .or_else(|| base.strip_prefix("http://"))
        .or_else(|| base.strip_prefix("https://"))
        .unwrap_or("");
    let (host, port, user, pass) = authority_host_port(rest)?;
    let f = ManualProtocolFields {
        username: user,
        password: pass,
        ..Default::default()
    };
    Ok(make_node(
        name.to_string(),
        protocol,
        core,
        host,
        port,
        f,
        Some(base.to_string()),
    ))
}

fn parse_wireguard_uri(base: &str, name: &str) -> Result<ProxyNode> {
    let rest = base.strip_prefix("wireguard://").unwrap_or("");
    let ini = b64_decode(rest).unwrap_or_else(|| rest.to_string());
    parse_wireguard_ini(&ini, name)
}

fn parse_wireguard_ini(ini: &str, name: &str) -> Result<ProxyNode> {
    // Minimal INI parse: [Interface] PrivateKey/Address/DNS, [Peer] PublicKey/Endpoint/AllowedIPs/PresharedKey
    let mut private_key = None;
    let mut address = None;
    let mut public_key = None;
    let mut endpoint = None;
    let mut allowed_ips = None;
    let mut preshared_key = None;
    let mut section = String::new();
    for line in ini.lines() {
        let line = line.trim();
        if line.starts_with('[') && line.ends_with(']') {
            section = line.trim_matches(|c| c == '[' || c == ']').to_lowercase();
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let (k, v) = (k.trim().to_lowercase(), v.trim().to_string());
            match (section.as_str(), k.as_str()) {
                (_, "privatekey") => private_key = Some(v),
                (_, "address") => address = Some(v),
                ("peer", "publickey") => public_key = Some(v),
                ("peer", "endpoint") => endpoint = Some(v),
                ("peer", "allowedips") => allowed_ips = Some(v),
                ("peer", "presharedkey") => preshared_key = Some(v),
                _ => {}
            }
        }
    }
    let endpoint = endpoint.context("wireguard config has no [Peer] Endpoint")?;
    let (host, port) = endpoint.rsplit_once(':').unwrap_or((endpoint.as_str(), "51820"));
    let f = ManualProtocolFields {
        private_key,
        public_key,
        preshared_key,
        local_address: address,
        allowed_ips,
        ..Default::default()
    };
    let mut node = make_node(
        if name.is_empty() {
            format!("wg-{}", &host)
        } else {
            name.to_string()
        },
        ProtocolType::WireGuard,
        CoreEngine::Wireguard,
        host.trim_start_matches('[').trim_end_matches(']').to_string(),
        port.parse().unwrap_or(51820),
        f,
        None,
    );
    node.raw_config = Some(ini.to_string());
    Ok(node)
}

fn is_openvpn_text(text: &str) -> bool {
    let t = text.to_lowercase();
    t.lines().any(|l| {
        let l = l.trim();
        l.starts_with("client")
            || l.starts_with("remote ")
            || l.starts_with("dev tun")
            || l.starts_with("dev tap")
    }) && (t.contains("cipher ") || t.contains("proto ") || t.contains("<ca>") || t.contains("remote "))
}

fn parse_openvpn_text(text: &str, name: &str) -> Result<ProxyNode> {
    // Extract the first `remote host port` for display; the .ovpn itself is kept raw.
    let mut host = String::new();
    let mut port: u16 = 1194;
    let mut proto = "udp".to_string();
    for line in text.lines() {
        let l = line.trim();
        if let Some(rest) = l.strip_prefix("remote ") {
            let mut it = rest.split_whitespace();
            if let Some(h) = it.next() {
                host = h.to_string();
            }
            if let Some(p) = it.next() {
                port = p.parse().unwrap_or(1194);
            }
        }
        if let Some(rest) = l.strip_prefix("proto ") {
            proto = rest.split_whitespace().next().unwrap_or("udp").to_string();
        }
        if !host.is_empty() {
            break;
        }
    }
    let mut node = make_node(
        if name.is_empty() {
            format!("ovpn-{}", if host.is_empty() { "server" } else { &host })
        } else {
            name.to_string()
        },
        ProtocolType::OpenVpn,
        CoreEngine::Openvpn,
        host,
        port,
        ManualProtocolFields {
            transport: Some(if proto == "tcp" {
                TransportKind::Tcp
            } else {
                TransportKind::Udp
            }),
            ..Default::default()
        },
        None,
    );
    node.raw_config = Some(text.to_string());
    Ok(node)
}

/// Parse many lines / a blob that may contain multiple share links.
pub fn parse_many(text: &str) -> Result<(Vec<ProxyNode>, u32)> {
    let mut nodes = Vec::new();
    let mut skipped = 0u32;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        // Some subscriptions base64-encode the whole list.
        let candidate = if line.contains("://") {
            line.to_string()
        } else {
            match b64_decode(line) {
                Some(decoded) if decoded.contains("://") => decoded,
                _ => {
                    skipped += 1;
                    continue;
                }
            }
        };
        let mut matched = false;
        for single in candidate.lines() {
            let single = single.trim();
            if single.is_empty() {
                continue;
            }
            match parse_uri(single) {
                Ok(Some(node)) => {
                    nodes.push(node);
                    matched = true;
                }
                Ok(None) => skipped += 1,
                Err(_) => skipped += 1,
            }
        }
        let _ = matched;
    }
    Ok((nodes, skipped))
}