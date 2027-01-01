//! Share-link / URI parsers → `ProxyNode`.
//!
//! Supported: vless://, vmess://, trojan://, ss://, hysteria2://, hy2://,
//! hysteria://, socks5://, socks://, http(s)://, wireguard:// (base64 INI),
//! and raw WireGuard INI text detection.
use crate::models::{
    CoreEngine, ImportSource, ManualProtocolFields, ProtocolType, ProxyNode, Region, TlsKind,
    TransportKind,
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
        Some((base, frag)) => (base.to_string(), percent_decode(frag)),
        None => (uri.to_string(), String::new()),
    }
}

/// Percent-decodes a share-link fragment (the node's display name). Fragments
/// percent-encode spaces and UTF-8 (emoji flags, Persian text); `+` stays
/// literal per RFC 3986. The previous code base64-decoded the fragment, which
/// mangled ordinary names into garbage or left `%XX` escapes unreadable.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(byte) =
                u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or(""), 16)
            {
                out.push(byte);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn authority_host_port(rest: &str) -> Result<(String, u16, Option<String>, Option<String>)> {
    // rest = [user:pass@]host:port[/path][?query]. The authority ends at
    // the first '/' or '?'; userinfo is split at the LAST '@' inside it
    // (passwords may contain a literal '@'), and user/pass are
    // percent-decoded — share links encode '@', ':' etc. in credentials,
    // and sending the encoded form is a silent auth failure.
    let authority = rest.split(['/', '?']).next().unwrap_or(rest);
    let (authpart, hostport) = match authority.rsplit_once('@') {
        Some((a, h)) => (Some(a.to_string()), h),
        None => (None, authority),
    };
    let userinfo = authpart.as_ref().map(|a| {
        let (u, p) = a.split_once(':').unwrap_or((a.as_str(), ""));
        (percent_decode(u), percent_decode(p))
    });
    let (host, port) = hostport.rsplit_once(':').unwrap_or((hostport, "443"));
    let port: u16 = port.parse().unwrap_or(443);
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_string();
    Ok((
        host,
        port,
        userinfo.as_ref().map(|(u, _)| u.clone()),
        userinfo.map(|(_, p)| p),
    ))
}

/// Whole userinfo (before the last '@' of the authority), percent-decoded.
/// Trojan/Hysteria2 passwords and VLESS uuids are the entire userinfo —
/// splitting on ':' would truncate a password that contains one.
fn userinfo_of(rest: &str) -> String {
    let authority = rest.split(['/', '?']).next().unwrap_or(rest);
    match authority.rsplit_once('@') {
        Some((a, _)) => percent_decode(a),
        None => String::new(),
    }
}

/// Transport name from a share link -> TransportKind. `splithttp` is the
/// old name of XHTTP; `http` is H2. kcp/quic (and anything unknown that
/// is not plain tcp/raw) is an error: silently mapping it to TCP imports
/// a node that can never connect, with no explanation.
fn transport_from_name(network: Option<&str>) -> Result<TransportKind> {
    match network.map(|n| n.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") | Some("tcp") | Some("raw") | Some("none") => Ok(TransportKind::Tcp),
        Some("ws") | Some("websocket") => Ok(TransportKind::Ws),
        Some("grpc") => Ok(TransportKind::Grpc),
        Some("h2") | Some("http") => Ok(TransportKind::H2),
        Some("xhttp") | Some("splithttp") | Some("split-http") => Ok(TransportKind::Xhttp),
        Some("udp") => Ok(TransportKind::Udp),
        Some(other) => {
            log::warn!("import: skipping node with unsupported transport {other:?} (kcp/quic cannot run on sing-box/Xray here)");
            anyhow::bail!("unsupported transport {other:?}")
        }
    }
}

/// security= / tls= value -> TlsKind. Unknown/empty = `default`.
fn tls_from_name(security: Option<&str>, default: TlsKind) -> TlsKind {
    match security.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
        Some("tls") => TlsKind::Tls,
        Some("reality") => TlsKind::Reality,
        Some("none") | Some("") => TlsKind::None,
        _ => default,
    }
}

/// Normalise a uTLS fingerprint: lowercase, no trailing dot. Validity is
/// the config builder's call (an invalid fp is dropped there, not fatal).
fn norm_fp(fp: Option<String>) -> Option<String> {
    fp.map(|v| v.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|v| !v.is_empty())
}

/// SNI / Host header: trim whitespace and the FQDN trailing dot, which
/// some panels emit and strict TLS stacks reject as a server name.
fn norm_name(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().trim_end_matches('.').to_string())
        .filter(|s| !s.is_empty())
}

fn query_of(base: &str) -> String {
    base.split_once('?')
        .map(|(_, q)| q.split('#').next().unwrap_or(q).to_string())
        .unwrap_or_default()
}

fn q_bool(q: &HashMap<String, String>, keys: &[&str]) -> Option<bool> {
    keys.iter()
        .find_map(|k| q.get(*k))
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("yes"))
}

fn region_from_country(country: &str) -> Region {
    let c = country.to_lowercase();
    if matches!(
        c.as_str(),
        "de" | "fr" | "gb" | "nl" | "pl" | "se" | "it" | "es" | "tr" | "ru" | "ua" | "cz"
    ) {
        Region::Europe
    } else if matches!(
        c.as_str(),
        "ae" | "ir" | "qa" | "om" | "kw" | "bh" | "jo" | "iq" | "il" | "sa"
    ) {
        Region::MiddleEast
    } else if matches!(
        c.as_str(),
        "cn" | "jp" | "kr" | "sg" | "in" | "hk" | "tw" | "th" | "my"
    ) {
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
        exit_ip: None,
        detected_country: None,
        manual_country: None,
        manual_region: None,
        protocol,
        core,
        host,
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
        source: Some(ImportSource::Uri),
        subscription_id: None,
        uri,
        raw_config: None,
        manual_fields: Some(fields),
        is_custom: false,
        aether: None,
    }
}

fn parse_vless(base: &str, name: &str) -> Result<ProxyNode> {
    let rest = base.strip_prefix("vless://").unwrap_or("");
    let uuid = userinfo_of(rest);
    let (host, port, _, _) = authority_host_port(rest)?;
    let q = parse_query(&query_of(base));
    let network = q.get("type").or_else(|| q.get("network")).cloned();
    let transport = transport_from_name(network.as_deref())?;
    let tls = tls_from_name(q.get("security").map(|v| v.as_str()), TlsKind::None);
    let mut f = ManualProtocolFields {
        uuid: Some(uuid),
        transport: Some(transport),
        tls: Some(tls),
        sni: norm_name(q.get("sni").or_else(|| q.get("serverName")).cloned()),
        public_key: q.get("publicKey").or_else(|| q.get("pbk")).cloned(),
        short_id: q.get("shortId").or_else(|| q.get("sid")).cloned(),
        fingerprint: norm_fp(q.get("fp").or_else(|| q.get("fingerprint")).cloned()),
        // flow=xtls-rprx-vision is load-bearing for Reality/Vision servers;
        // dropping it silently downgraded every such node.
        flow: q.get("flow").cloned().filter(|v| !v.is_empty()),
        alpn: q.get("alpn").cloned().filter(|v| !v.is_empty()),
        spider_x: q.get("spx").cloned().filter(|v| !v.is_empty()),
        pin_sha256: q
            .get("pcs")
            .or_else(|| q.get("pinSHA256"))
            .cloned()
            .filter(|v| !v.is_empty()),
        allow_insecure: q_bool(&q, &["allowInsecure", "insecure", "allow_insecure"]),
        ..Default::default()
    };
    match transport {
        TransportKind::Ws | TransportKind::Xhttp | TransportKind::H2 => {
            f.obfs = norm_name(q.get("host").cloned()); // Host header / authority
            f.obfs_password = q.get("path").cloned();
        }
        TransportKind::Grpc => {
            // serviceName is the gRPC service the server routes on; the
            // generators read it from obfs_password. Dropping it made every
            // gRPC node dial an empty service.
            f.obfs_password = q
                .get("serviceName")
                .or_else(|| q.get("service_name"))
                .cloned()
                .filter(|v| !v.is_empty());
            f.obfs = norm_name(q.get("authority").cloned());
        }
        _ => {}
    }
    if transport == TransportKind::Xhttp {
        f.xhttp_mode = q
            .get("mode")
            .map(|m| m.trim().to_ascii_lowercase())
            .filter(|m| !m.is_empty() && m != "stat");
    }
    if let Some(enc) = q.get("encryption") {
        f.cipher = Some(enc.trim().to_string());
    }
    // Reality always runs on Xray (engine_for_node forces it anyway);
    // ws historically too, and XHTTP is Xray-only (the pinned
    // sing-box-extended rejects the xhttp transport field).
    let core = if transport == TransportKind::Ws
        || transport == TransportKind::Xhttp
        || tls == TlsKind::Reality
    {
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
    // Panels emit port/aid as JSON numbers as often as strings; reading
    // only strings silently turned those nodes into port 443 / aid unset.
    let get = |k: &str| match v.get(k) {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Number(n)) => n.to_string(),
        Some(serde_json::Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    };
    let host = get("add").trim().trim_end_matches('.').to_string();
    let port: u16 = get("port").parse().unwrap_or(443);
    let net = get("net");
    let transport = transport_from_name(Some(net.as_str()))?;
    // Security lives in "tls" on most panels, "security" on others; both
    // may carry tls/reality/none and must be honoured, not assumed.
    let tls_raw = {
        let t = get("tls");
        if t.is_empty() {
            get("security")
        } else {
            t
        }
    };
    let tls = tls_from_name(Some(tls_raw.as_str()), TlsKind::None);
    // VMess AEAD only: auto/none/zero (legacy non-AEAD spellings panels
    // still emit) map to aes-128-gcm, the security sing-box actually
    // negotiates; alter_id > 0 is the pre-AEAD scheme and is dropped.
    let cipher = match get("scy").trim().to_ascii_lowercase().as_str() {
        "chacha20-poly1305" => "chacha20-poly1305".to_string(),
        _ => "aes-128-gcm".to_string(),
    };
    let mut f = ManualProtocolFields {
        uuid: Some(get("id")),
        transport: Some(transport),
        tls: Some(tls),
        sni: norm_name(Some(get("sni"))),
        public_key: Some(get("pbk")).filter(|s| !s.is_empty()),
        short_id: Some(get("sid")).filter(|s| !s.is_empty()),
        fingerprint: norm_fp(Some(get("fp"))),
        cipher: Some(cipher),
        alter_id: Some(0),
        alpn: Some(get("alpn")).filter(|s| !s.is_empty()),
        spider_x: Some(get("spx")).filter(|s| !s.is_empty()),
        allow_insecure: {
            let v = get("allowInsecure");
            if v.is_empty() {
                None
            } else {
                Some(v == "1" || v.eq_ignore_ascii_case("true"))
            }
        },
        ..Default::default()
    };
    match transport {
        TransportKind::Ws | TransportKind::Xhttp | TransportKind::H2 => {
            f.obfs = norm_name(Some(get("host")));
            f.obfs_password = Some(get("path")).filter(|s| !s.is_empty());
        }
        TransportKind::Grpc => {
            // VMess JSON carries the gRPC service name in "path".
            f.obfs_password = Some(get("path")).filter(|s| !s.is_empty());
            f.obfs = norm_name(Some(get("host")));
        }
        _ => {}
    }
    if transport == TransportKind::Xhttp {
        f.xhttp_mode =
            Some(get("mode").trim().to_ascii_lowercase()).filter(|m| !m.is_empty() && m != "stat");
    }
    let ps = get("ps");
    let display = if !name.is_empty() {
        name.to_string()
    } else if !ps.is_empty() {
        ps
    } else {
        format!("{host}:{port}")
    };
    let core = if transport == TransportKind::Ws
        || transport == TransportKind::Xhttp
        || tls == TlsKind::Reality
    {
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
    let pass = userinfo_of(rest);
    let (host, port, _, _) = authority_host_port(rest)?;
    let q = parse_query(&query_of(base));
    let network = q.get("type").or_else(|| q.get("network")).cloned();
    let transport = transport_from_name(network.as_deref())?;
    // Trojan implies TLS, but security=none / security=reality in the link
    // are real configurations (plain trojan, trojan+Reality) — respect
    // them instead of forcing TLS and silently failing the handshake.
    let tls = tls_from_name(q.get("security").map(|v| v.as_str()), TlsKind::Tls);
    let mut f = ManualProtocolFields {
        password: Some(pass),
        transport: Some(transport),
        tls: Some(tls),
        sni: norm_name(
            q.get("sni")
                .or_else(|| q.get("peer"))
                .or_else(|| q.get("serverName"))
                .cloned(),
        ),
        public_key: q.get("publicKey").or_else(|| q.get("pbk")).cloned(),
        short_id: q.get("shortId").or_else(|| q.get("sid")).cloned(),
        fingerprint: norm_fp(q.get("fp").or_else(|| q.get("fingerprint")).cloned()),
        spider_x: q.get("spx").cloned().filter(|v| !v.is_empty()),
        allow_insecure: q_bool(&q, &["allowInsecure", "insecure", "allow_insecure"]),
        alpn: q.get("alpn").cloned().filter(|v| !v.is_empty()),
        pin_sha256: q
            .get("pcs")
            .or_else(|| q.get("pinSHA256"))
            .cloned()
            .filter(|v| !v.is_empty()),
        ..Default::default()
    };
    match transport {
        TransportKind::Ws | TransportKind::Xhttp | TransportKind::H2 => {
            f.obfs = norm_name(q.get("host").cloned());
            f.obfs_password = q.get("path").cloned();
        }
        TransportKind::Grpc => {
            f.obfs_password = q
                .get("serviceName")
                .or_else(|| q.get("service_name"))
                .cloned()
                .filter(|v| !v.is_empty());
            f.obfs = norm_name(q.get("authority").cloned());
        }
        _ => {}
    }
    if transport == TransportKind::Xhttp {
        f.xhttp_mode = q
            .get("mode")
            .map(|m| m.trim().to_ascii_lowercase())
            .filter(|m| !m.is_empty() && m != "stat");
    }
    let core = if transport == TransportKind::Xhttp || tls == TlsKind::Reality {
        CoreEngine::Xray
    } else {
        CoreEngine::SingBox
    };
    Ok(make_node(
        name.to_string(),
        ProtocolType::Trojan,
        core,
        host,
        port,
        f,
        Some(base.to_string()),
    ))
}

fn parse_ss(base: &str, name: &str) -> Result<ProxyNode> {
    let rest = base.strip_prefix("ss://").unwrap_or("");
    let q = parse_query(&query_of(base));
    // SIP002: ss://base64(method:password)@host:port/?plugin=...#name
    //        ss://method:percent-encoded-password@host:port (plain form)
    // legacy: ss://base64(method:password@host:port)#name
    let authority = rest.split(['/', '?']).next().unwrap_or(rest);
    let (method, password, host, port) = if let Some((cred, hostport)) = authority.rsplit_once('@')
    {
        let (m, p) = if cred.contains(':') {
            // Plain (non-base64) userinfo: percent-decode both halves.
            let (m, p) = cred.split_once(':').unwrap();
            (percent_decode(m), percent_decode(p))
        } else {
            let decoded = b64_decode(cred).unwrap_or_else(|| cred.to_string());
            let (m, p) = decoded.split_once(':').unwrap_or((decoded.as_str(), ""));
            (m.to_string(), p.to_string())
        };
        let (h, pt) = hostport.rsplit_once(':').unwrap_or((hostport, "8388"));
        (
            m,
            p,
            h.trim_start_matches('[')
                .trim_end_matches(']')
                .trim_end_matches('.')
                .to_string(),
            pt.parse().unwrap_or(8388),
        )
    } else {
        let decoded = b64_decode(authority).unwrap_or_default();
        let (cred, hp) = decoded.rsplit_once('@').unwrap_or((decoded.as_str(), ""));
        let (m, p) = cred.split_once(':').unwrap_or((cred, ""));
        let (h, pt) = hp.rsplit_once(':').unwrap_or((hp, "8388"));
        (
            m.to_string(),
            p.to_string(),
            h.trim_start_matches('[')
                .trim_end_matches(']')
                .trim_end_matches('.')
                .to_string(),
            pt.parse().unwrap_or(8388),
        )
    };
    // SIP003 plugin: ?plugin=obfs-local;obfs=http;obfs-host=example.com
    // (the whole value, options included, is one query parameter).
    let (plugin, plugin_opts) = match q.get("plugin").filter(|v| !v.is_empty()) {
        Some(raw) => {
            let (name, opts) = raw.split_once(';').unwrap_or((raw.as_str(), ""));
            (
                Some(normalize_ss_plugin(name)),
                Some(opts.to_string()).filter(|o| !o.is_empty()),
            )
        }
        None => (None, None),
    };
    let f = ManualProtocolFields {
        cipher: Some(method.trim().to_ascii_lowercase()),
        password: Some(password),
        plugin,
        plugin_opts,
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

/// sing-box only knows the SIP003 names `obfs-local` and `v2ray-plugin`;
/// panels also write `obfs` / `simple-obfs` for the same thing.
pub(crate) fn normalize_ss_plugin(name: &str) -> String {
    match name.trim().to_ascii_lowercase().as_str() {
        "obfs" | "simple-obfs" | "obfs-local" => "obfs-local".to_string(),
        other => other.to_string(),
    }
}

fn parse_hysteria2(base: &str, name: &str) -> Result<ProxyNode> {
    let rest = base
        .strip_prefix("hysteria2://")
        .or_else(|| base.strip_prefix("hy2://"))
        .unwrap_or("");
    let auth = userinfo_of(rest);
    let (host, mut port, _, _) = authority_host_port(rest)?;
    let q = parse_query(&query_of(base));
    // Port hopping: ?mport=443,5000-6000 — or, on some panels, the range
    // list sits in the authority itself (host:443,5000-6000).
    let mut server_ports = q
        .get("mport")
        .or_else(|| q.get("ports"))
        .or_else(|| q.get("server_ports"))
        .cloned()
        .filter(|v| !v.trim().is_empty());
    if server_ports.is_none() {
        let authority = rest.split(['/', '?']).next().unwrap_or(rest);
        let hostport = authority
            .rsplit_once('@')
            .map(|(_, h)| h)
            .unwrap_or(authority);
        if let Some((_, plist)) = hostport.rsplit_once(':') {
            if plist.contains(',') || plist.contains('-') {
                server_ports = Some(plist.to_string());
                if let Some(first) = plist.split([',', '-']).next() {
                    port = first.trim().parse().unwrap_or(port);
                }
            }
        }
    }
    let f = ManualProtocolFields {
        password: Some(auth).filter(|s| !s.is_empty()),
        sni: norm_name(q.get("sni").or_else(|| q.get("peer")).cloned()),
        allow_insecure: q_bool(&q, &["insecure", "allowInsecure", "allow_insecure"]),
        // salamander and gecko are both real obfs types; keep whichever
        // the link names, with its password (obfs-password spelling varies).
        obfs: q
            .get("obfs")
            .map(|o| o.trim().to_ascii_lowercase())
            .filter(|o| !o.is_empty()),
        obfs_password: q
            .get("obfs-password")
            .or_else(|| q.get("obfs_password"))
            .or_else(|| q.get("obfsPassword"))
            .cloned()
            .filter(|v| !v.is_empty()),
        pin_sha256: q
            .get("pinSHA256")
            .or_else(|| q.get("pcs"))
            .cloned()
            .filter(|v| !v.is_empty()),
        alpn: q.get("alpn").cloned().filter(|v| !v.is_empty()),
        server_ports,
        hop_interval: q
            .get("hopInterval")
            .or_else(|| q.get("hop_interval"))
            .or_else(|| q.get("hop-interval"))
            .cloned()
            .filter(|v| !v.trim().is_empty()),
        up_mbps: q
            .get("up")
            .or_else(|| q.get("upmbps"))
            .and_then(|v| v.parse().ok()),
        down_mbps: q
            .get("down")
            .or_else(|| q.get("downmbps"))
            .and_then(|v| v.parse().ok()),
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
        sni: norm_name(q.get("peer").or_else(|| q.get("sni")).cloned()),
        obfs: q.get("obfs").cloned(),
        obfs_password: q
            .get("obfs-password")
            .or_else(|| q.get("obfs_password"))
            .cloned(),
        up_mbps: q
            .get("up_mbps")
            .or_else(|| q.get("up"))
            .and_then(|v| v.parse().ok()),
        down_mbps: q
            .get("down_mbps")
            .or_else(|| q.get("down"))
            .and_then(|v| v.parse().ok()),
        ..Default::default()
    };
    Ok(make_node(
        name.to_string(),
        ProtocolType::Hysteria2,
        CoreEngine::Hysteria2,
        host.trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_string(),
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
    let https = base.to_ascii_lowercase().starts_with("https://");
    let rest = base
        .strip_prefix("socks5://")
        .or_else(|| base.strip_prefix("socks://"))
        .or_else(|| base.strip_prefix("http://"))
        .or_else(|| base.strip_prefix("https://"))
        .unwrap_or("");
    let (host, port, user, pass) = authority_host_port(rest)?;
    let q = parse_query(&query_of(base));
    // An https:// proxy link (or security=tls) is an HTTP proxy behind
    // TLS; dropping that made it dial plaintext to a TLS port.
    let tls = if https
        || q.get("security")
            .is_some_and(|v| v.eq_ignore_ascii_case("tls"))
    {
        Some(TlsKind::Tls)
    } else {
        None
    };
    let f = ManualProtocolFields {
        username: user.filter(|u| !u.is_empty()),
        password: pass.filter(|p| !p.is_empty()),
        tls,
        sni: norm_name(q.get("sni").or_else(|| q.get("peer")).cloned()),
        allow_insecure: q_bool(&q, &["allowInsecure", "insecure", "allow_insecure"]),
        alpn: q.get("alpn").cloned().filter(|v| !v.is_empty()),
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
    let mut mtu = None;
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
                (_, "mtu") => mtu = v.parse().ok(),
                _ => {}
            }
        }
    }
    let endpoint = endpoint.context("wireguard config has no [Peer] Endpoint")?;
    let (host, port) = endpoint
        .rsplit_once(':')
        .unwrap_or((endpoint.as_str(), "51820"));
    let f = ManualProtocolFields {
        private_key,
        // The sing-box endpoint builder reads peer_public_key; storing the
        // peer key in public_key (the Reality field) made every imported
        // WireGuard config fail validation as "missing peer public key".
        peer_public_key: public_key,
        preshared_key,
        local_address: address,
        allowed_ips,
        mtu,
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
        host.trim_start_matches('[')
            .trim_end_matches(']')
            .to_string(),
        port.parse().unwrap_or(51820),
        f,
        None,
    );
    node.raw_config = Some(ini.to_string());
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragment_names_are_percent_decoded() {
        // Standard share-link fragment: URL-encoded emoji flag + space + text.
        let uri = "vless://abc@1.2.3.4:443?security=tls#%F0%9F%87%A9%F0%9F%87%AA%20Germany%201";
        let node = parse_uri(uri).unwrap().unwrap();
        assert_eq!(node.name, "🇩🇪 Germany 1");
    }

    #[test]
    fn persian_fragment_decodes() {
        // "سرور آلمان" percent-encoded as UTF-8.
        let uri = "trojan://pass@5.6.7.8:443?security=tls#%D8%B3%D8%B1%D9%88%D8%B1%20%D8%A2%D9%84%D9%85%D8%A7%D9%86";
        let node = parse_uri(uri).unwrap().unwrap();
        assert_eq!(node.name, "سرور آلمان");
    }

    #[test]
    fn plain_fragment_is_untouched() {
        // A plain ASCII name must survive unchanged (the old base64 path could
        // mangle names that happened to be valid base64).
        let uri = "vless://abc@1.2.3.4:443#My-Server";
        let node = parse_uri(uri).unwrap().unwrap();
        assert_eq!(node.name, "My-Server");
    }

    #[test]
    fn base64_subscription_body_names_decode() {
        // Whole subscription base64-wraps a URI list; names come from fragments.
        let inner = "vless://abc@9.9.9.9:443?security=reality#%F0%9F%87%AB%F0%9F%87%B7 France";
        let body = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode(inner)
        };
        let (nodes, _) = parse_many(&body).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].name, "🇫🇷 France");
    }

    #[test]
    fn vless_reality_grpc_keeps_flow_and_service_name() {
        // Regression: flow= and serviceName= were dropped, so Reality
        // Vision and gRPC nodes dialed without their load-bearing fields.
        let uri = "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=reality&type=grpc&serviceName=grpc-svc&authority=auth.example.com&sni=www.microsoft.com&pbk=PUB&sid=abcd&fp=chrome&flow=xtls-rprx-vision&spx=%2Fspider#FI";
        let node = parse_uri(uri).unwrap().unwrap();
        let f = node.manual_fields.unwrap();
        assert_eq!(f.flow.as_deref(), Some("xtls-rprx-vision"));
        assert_eq!(f.obfs_password.as_deref(), Some("grpc-svc"));
        assert_eq!(f.obfs.as_deref(), Some("auth.example.com"));
        assert_eq!(f.spider_x.as_deref(), Some("/spider"));
    }

    #[test]
    fn wireguard_ini_peer_key_lands_in_peer_public_key() {
        let ini = "[Interface]\nPrivateKey = PRIV\nAddress = 10.8.0.2/32\nMTU = 1400\n[Peer]\nPublicKey = PEER\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 0.0.0.0/0\n";
        let node = parse_uri(ini).unwrap().unwrap();
        let f = node.manual_fields.unwrap();
        assert_eq!(f.peer_public_key.as_deref(), Some("PEER"));
        assert_eq!(f.mtu, Some(1400));
    }

    #[test]
    fn vless_xhttp_parses_transport_and_fields() {
        // The old parser mapped type=xhttp to tcp; it must now become Xhttp and
        // carry path/host/mode through for config generation.
        let uri = "vless://abc@1.2.3.4:443?security=reality&type=xhttp&path=%2Fxhttp&host=cdn.example.com&mode=packet-up&sni=www.microsoft.com&pbk=PUB&sid=ABCD&fp=chrome#XHTTP%20Node";
        let node = parse_uri(uri).unwrap().unwrap();
        let f = node.manual_fields.unwrap();
        assert_eq!(f.transport, Some(TransportKind::Xhttp));
        assert_eq!(f.xhttp_mode.as_deref(), Some("packet-up"));
        assert_eq!(f.obfs.as_deref(), Some("cdn.example.com"));
        assert_eq!(f.obfs_password.as_deref(), Some("/xhttp"));
        assert_eq!(node.core, CoreEngine::Xray); // Reality is always Xray
    }
    #[test]
    fn percent_encoded_credentials_decode() {
        // p%40ss%3Aw%2Frd = p@ss:w/rd — the encoded form must not be sent.
        let n = parse_uri("trojan://p%40ss%3Aw%2Frd@1.2.3.4:443?security=tls#X")
            .unwrap()
            .unwrap();
        assert_eq!(
            n.manual_fields.unwrap().password.as_deref(),
            Some("p@ss:w/rd")
        );
        let n = parse_uri("socks5://us%40er:p%3Ass@1.2.3.4:1080#X")
            .unwrap()
            .unwrap();
        let f = n.manual_fields.unwrap();
        assert_eq!(f.username.as_deref(), Some("us@er"));
        assert_eq!(f.password.as_deref(), Some("p:ss"));
        let n = parse_uri("hysteria2://p%40ss@1.2.3.4:443?sni=example.com#X")
            .unwrap()
            .unwrap();
        assert_eq!(n.manual_fields.unwrap().password.as_deref(), Some("p@ss"));
    }

    #[test]
    fn trojan_security_and_http_transport_parse() {
        let n = parse_uri(
            "trojan://pass@1.2.3.4:443?security=none&type=http&host=cdn.example.com&path=%2Fh2#X",
        )
        .unwrap()
        .unwrap();
        let f = n.manual_fields.unwrap();
        assert_eq!(f.tls, Some(TlsKind::None));
        assert_eq!(f.transport, Some(TransportKind::H2));
        assert_eq!(f.obfs.as_deref(), Some("cdn.example.com"));
        assert_eq!(f.obfs_password.as_deref(), Some("/h2"));
        let n = parse_uri("trojan://pass@1.2.3.4:443?security=reality&sni=www.microsoft.com&pbk=PUB&sid=abcd&fp=Chrome.#X")
            .unwrap()
            .unwrap();
        let f = n.manual_fields.unwrap();
        assert_eq!(f.tls, Some(TlsKind::Reality));
        assert_eq!(f.public_key.as_deref(), Some("PUB"));
        assert_eq!(f.fingerprint.as_deref(), Some("chrome"));
        assert_eq!(n.core, CoreEngine::Xray);
    }

    #[test]
    fn splithttp_maps_to_xhttp_and_kcp_quic_reject() {
        let n = parse_uri("vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls&type=splithttp&path=%2Fx&mode=stat#X")
            .unwrap()
            .unwrap();
        let f = n.manual_fields.unwrap();
        assert_eq!(f.transport, Some(TransportKind::Xhttp));
        assert_eq!(f.xhttp_mode, None); // stat is dropped on import
        assert_eq!(n.core, CoreEngine::Xray); // XHTTP is Xray-only
        for t in ["kcp", "quic", "mkcp"] {
            let uri =
                format!("vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?type={t}#X");
            assert!(parse_uri(&uri).is_err(), "{t} must not import as tcp");
        }
    }

    #[test]
    fn vmess_numeric_port_aid_and_security_normalise() {
        // Numeric port/aid, scy=auto, tls=reality in the JSON.
        let json = r#"{"v":"2","ps":"VM","add":"1.2.3.4","port":8443,"id":"11111111-2222-3333-4444-555555555555","aid":2,"scy":"zero","net":"ws","host":"cdn.example.com","path":"/ws?ed=2048","tls":"reality","sni":"www.microsoft.com.","pbk":"PUB","sid":"abcd","fp":"Chrome"}"#;
        let uri = format!(
            "vmess://{}",
            base64::engine::general_purpose::STANDARD.encode(json)
        );
        let n = parse_uri(&uri).unwrap().unwrap();
        assert_eq!(n.port, 8443);
        let f = n.manual_fields.unwrap();
        assert_eq!(f.alter_id, Some(0));
        assert_eq!(f.cipher.as_deref(), Some("aes-128-gcm"));
        assert_eq!(f.tls, Some(TlsKind::Reality));
        assert_eq!(f.sni.as_deref(), Some("www.microsoft.com"));
        assert_eq!(f.fingerprint.as_deref(), Some("chrome"));
    }

    #[test]
    fn ss_plugin_and_plain_userinfo_parse() {
        let n = parse_uri("ss://YWVzLTI1Ni1nY206c2VjcmV0@1.2.3.4:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dexample.com#X")
            .unwrap()
            .unwrap();
        let f = n.manual_fields.unwrap();
        assert_eq!(f.plugin.as_deref(), Some("obfs-local"));
        assert_eq!(
            f.plugin_opts.as_deref(),
            Some("obfs=http;obfs-host=example.com")
        );
        // Plain userinfo with percent-encoded password.
        let n = parse_uri("ss://aes-256-gcm:p%40ss@1.2.3.4:8388#X")
            .unwrap()
            .unwrap();
        let f = n.manual_fields.unwrap();
        assert_eq!(f.cipher.as_deref(), Some("aes-256-gcm"));
        assert_eq!(f.password.as_deref(), Some("p@ss"));
    }

    #[test]
    fn hy2_mport_gecko_and_https_proxy_parse() {
        let n = parse_uri("hysteria2://pass@1.2.3.4:443?sni=example.com&mport=443,5000-6000&obfs=gecko&obfs-password=gp#X")
            .unwrap()
            .unwrap();
        let f = n.manual_fields.unwrap();
        assert_eq!(f.server_ports.as_deref(), Some("443,5000-6000"));
        assert_eq!(f.obfs.as_deref(), Some("gecko"));
        assert_eq!(f.obfs_password.as_deref(), Some("gp"));
        let n = parse_uri("https://user:pass@1.2.3.4:8443?sni=proxy.example.com#X")
            .unwrap()
            .unwrap();
        let f = n.manual_fields.unwrap();
        assert_eq!(f.tls, Some(TlsKind::Tls));
        assert_eq!(f.sni.as_deref(), Some("proxy.example.com"));
    }
}
