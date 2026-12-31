//! sing-box config generation.
use crate::models::{
    AppRoutingMode, CoreEngine, DirectDnsStrategy, DnsMode, LogLevel, ManualProtocolFields,
    ProtocolRoute, ProtocolType, ProxyNode, ProxySettings, RoutingAction, RoutingMode,
    RuleListType, RuleType, ServiceApp, Store, TlsKind, TransportKind,
};
use anyhow::Result;
use serde_json::{json, Value};

/// Warn through the app log (UI-visible), not just stderr: a skipped node or
/// rule must be discoverable by the user, never a silent config change.
fn log_warn(message: String) {
    crate::logs::record(LogLevel::Warn, "singbox", message);
}

/// Deterministic 64-bit FNV-1a hash (with a splitmix64 finaliser for
/// avalanche) of the *full* node id. `DefaultHasher` is not guaranteed
/// stable across Rust releases, and tags must not change between builds.
fn short_hash(id: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in id.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash ^= hash >> 30;
    hash = hash.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    hash ^= hash >> 27;
    hash = hash.wrapping_mul(0x94d0_49bb_1331_11eb);
    hash ^= hash >> 31;
    format!("{hash:016x}")
}

/// Sanitised, collision-resistant tag stem for a node id. Sanitising alone
/// collides (`a/b`, `a:b` and `a-b` all become `a-b`, and a long id could
/// shadow another), so the stem always carries a hash of the full,
/// unsanitised id; the readable part is truncated, the hash is not.
fn tag_stem(node_id: &str) -> String {
    let clean: String = node_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .take(48)
        .collect();
    let clean = clean.trim_matches('-');
    let clean = if clean.is_empty() { "node" } else { clean };
    format!("{clean}-{}", short_hash(node_id))
}

/// Outbound tag for a node id inside the main sing-box process.
pub fn node_tag(node_id: &str) -> String {
    format!("out-{}", tag_stem(node_id))
}

fn inbound_tag(node_id: &str) -> String {
    format!("in-{}", tag_stem(node_id))
}

// ---------------------------------------------------------------------------
// Validation. One malformed node/rule must be skipped with a log line, never
// handed to sing-box: sing-box refuses the *whole* config on a bad outbound
// or route rule, which would take every healthy node down with it.
// ---------------------------------------------------------------------------

fn non_empty(value: &Option<String>) -> Option<&str> {
    value.as_deref().map(str::trim).filter(|v| !v.is_empty())
}

/// A DNS name (or single label): labels of letters/digits/hyphen/underscore,
/// no leading/trailing hyphen or dot, no empty label, total <= 253.
fn valid_domain_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 || name.starts_with('.') || name.ends_with('.') {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    })
}

/// Normalised server host (trimmed, IPv6 brackets stripped) or an error.
/// Rejects URLs, embedded ports/paths and unspecified addresses, all of
/// which sing-box would either reject or dial somewhere unintended.
fn normalized_host(raw: &str) -> Result<String, String> {
    let host = raw.trim();
    if host.is_empty() {
        return Err("missing server host".to_string());
    }
    if host.chars().any(|c| c.is_whitespace() || c.is_control())
        || host.contains("://")
        || host.contains(['/', '?', '#', '@'])
    {
        return Err(format!("invalid server host {host:?}"));
    }
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
        .trim_end_matches('.');
    if host.starts_with('[') && bare == host {
        return Err(format!("invalid server host {host:?}"));
    }
    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        if ip.is_unspecified() {
            return Err("server host is the unspecified address".to_string());
        }
        return Ok(bare.to_string());
    }
    if bare.contains(':') {
        // A colon means an embedded port (or a broken IPv6 literal); the
        // port has its own field.
        return Err(format!("invalid server host {host:?} (embedded port?)"));
    }
    // An all-numeric dotted string is a mistyped IPv4 address, not a name
    // worth handing to a resolver.
    if bare.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return Err(format!("invalid IPv4 server host {host:?}"));
    }
    if !valid_domain_name(bare) {
        return Err(format!("invalid server host {host:?}"));
    }
    Ok(bare.to_string())
}

fn valid_uuid(raw: &str) -> bool {
    let value = raw.trim();
    let hex: String = value.chars().filter(|c| *c != '-').collect();
    let shape_ok = (value.len() == 36
        && value.char_indices().all(|(i, c)| {
            if [8, 13, 18, 23].contains(&i) {
                c == '-'
            } else {
                c.is_ascii_hexdigit()
            }
        }))
        || (value.len() == 32 && value.chars().all(|c| c.is_ascii_hexdigit()));
    // The nil UUID is a placeholder, not a credential.
    shape_ok && hex.len() == 32 && hex.chars().any(|c| c != '0')
}

/// Decode standard or URL-safe base64, padded or not.
fn decode_b64_flexible(raw: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    let mut normalized: String = raw
        .trim()
        .chars()
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    while normalized.len() % 4 != 0 {
        normalized.push('=');
    }
    base64::engine::general_purpose::STANDARD
        .decode(normalized)
        .ok()
}

fn valid_key_32(raw: &str) -> bool {
    decode_b64_flexible(raw).is_some_and(|bytes| bytes.len() == 32 && bytes.iter().any(|b| *b != 0))
}

fn valid_short_id(raw: &str) -> bool {
    let value = raw.trim();
    value.is_empty()
        || (value.len() <= 16
            && value.len() % 2 == 0
            && value.chars().all(|c| c.is_ascii_hexdigit()))
}

const UTLS_FINGERPRINTS: &[&str] = &[
    "chrome",
    "chrome_psk",
    "chrome_psk_shuffle",
    "chrome_padding_psk_shuffle",
    "chrome_pq",
    "chrome_pq_psk",
    "firefox",
    "safari",
    "ios",
    "android",
    "edge",
    "360",
    "qq",
    "random",
    "randomized",
];

/// Normalised uTLS fingerprint, or None when absent/invalid. An invalid
/// fingerprint is dropped (plain TLS still works), never a reason to skip
/// the whole node — panels invent values like "chrome120" / "safari_ios"
/// that sing-box rejects at startup, killing every node in the config.
fn valid_fingerprint(f: &ManualProtocolFields) -> Option<String> {
    let fp = non_empty(&f.fingerprint)?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    UTLS_FINGERPRINTS.contains(&fp.as_str()).then_some(fp)
}

/// SNI as emitted: trimmed, FQDN trailing dot removed.
fn normalized_sni(f: &ManualProtocolFields) -> Option<String> {
    non_empty(&f.sni).map(|s| s.trim_end_matches('.').to_string())
}

/// ALPN list for this transport. The link's alpn is sanitised per
/// transport: WebSocket needs http/1.1 (an h2 offer makes CDNs pick h2
/// and the upgrade never happens), gRPC/H2 need h2. Other transports keep
/// the link's list, filtered to tokens TLS stacks actually negotiate.
fn sanitized_alpn(f: &ManualProtocolFields) -> Option<Vec<String>> {
    match f.transport {
        Some(TransportKind::Ws) => Some(vec!["http/1.1".to_string()]),
        Some(TransportKind::Grpc) | Some(TransportKind::H2) => Some(vec!["h2".to_string()]),
        _ => {
            let raw = non_empty(&f.alpn)?;
            let mut out: Vec<String> = Vec::new();
            for token in raw.split(',') {
                let token = token.trim().to_ascii_lowercase();
                if ["h2", "http/1.1", "h3"].contains(&token.as_str()) && !out.contains(&token) {
                    out.push(token);
                }
            }
            (!out.is_empty()).then_some(out)
        }
    }
}

/// Shape check for VLESS Encryption (mlkem768x25519plus.<mode>.<rtt>.<key>…),
/// matching what the extended core's parser accepts: mode native/xorpub/
/// random, rtt 0rtt/1rtt, each key base64url of 32 (X25519) or 1184
/// (ML-KEM-768) bytes. Garbage must skip the node here — handed to
/// sing-box it is a fatal config error that takes every node down.
fn valid_vless_encryption(enc: &str) -> bool {
    let mut parts = enc.trim().split('.');
    if parts.next() != Some("mlkem768x25519plus") {
        return false;
    }
    if !matches!(parts.next(), Some("native" | "xorpub" | "random")) {
        return false;
    }
    if !matches!(parts.next(), Some("0rtt" | "1rtt")) {
        return false;
    }
    let keys: Vec<&str> = parts.collect();
    !keys.is_empty()
        && keys
            .iter()
            .all(|k| decode_b64_flexible(k).is_some_and(|b| b.len() == 32 || b.len() == 1184))
}

/// Transport/TLS/flow combinations the outbound builders below would either
/// emit in a form sing-box rejects at startup, or silently drop (downgrading
/// the connection the user configured). Both are validation errors.
fn validate_transport_tls(node: &ProxyNode, f: &ManualProtocolFields) -> Result<(), String> {
    if !matches!(
        node.protocol,
        ProtocolType::Vless | ProtocolType::Vmess | ProtocolType::Trojan
    ) {
        return Ok(());
    }
    let transport = f.transport;
    // Trojan implies TLS unless the link said security=none; VLESS/VMess
    // only when configured. Reality always emits.
    let tls_emitted = match node.protocol {
        ProtocolType::Trojan => f.tls != Some(TlsKind::None),
        _ => matches!(f.tls, Some(TlsKind::Tls) | Some(TlsKind::Reality)),
    };
    if transport == Some(TransportKind::Udp) {
        return Err("UDP transport is not supported by this config builder".to_string());
    }
    if transport == Some(TransportKind::Xhttp) {
        if let Some(mode) = non_empty(&f.xhttp_mode) {
            // "stat" is an Xray-only mode the extended core rejects at
            // startup; it is dropped (auto) in transport_block. Anything
            // else unknown skips the node instead of killing the config.
            let mode = mode.to_ascii_lowercase();
            if !["auto", "packet-up", "stream-up", "stream-one", "stat"].contains(&mode.as_str()) {
                return Err(format!("invalid xhttp mode {mode:?}"));
            }
        }
    }
    if tls_emitted && non_empty(&f.fingerprint).is_some() && valid_fingerprint(f).is_none() {
        log_warn(format!(
            "sing-box: node {} has unknown uTLS fingerprint {:?}; dropping it (plain TLS)",
            truncated(&node.name),
            truncated(f.fingerprint.as_deref().unwrap_or_default())
        ));
    }
    if tls_emitted {
        if let Some(sni) = normalized_sni(f) {
            if sni.contains('*')
                || !(sni.parse::<std::net::IpAddr>().is_ok() || valid_domain_name(&sni))
            {
                return Err(format!("invalid TLS server name {sni:?}"));
            }
        }
    }
    // Reality material is only emitted with Reality TLS (see tls_block);
    // leftover key/short-id fields under plain TLS/none are ignored.
    let reality = f.tls == Some(TlsKind::Reality);
    if reality {
        let key = non_empty(&f.public_key)
            .ok_or_else(|| "Reality node is missing its public key".to_string())?;
        if !valid_key_32(key) {
            return Err("Reality public key is not a base64 32-byte key".to_string());
        }
        if let Some(sid) = f.short_id.as_deref() {
            if !valid_short_id(sid) {
                return Err(format!(
                    "Reality short id {sid:?} is not even-length hex of at most 16 chars"
                ));
            }
        }
        if non_empty(&f.sni).is_none() {
            return Err("Reality node is missing its TLS server name (sni)".to_string());
        }
        if f.allow_insecure.unwrap_or(false) {
            return Err("allowInsecure is meaningless with Reality".to_string());
        }
    }
    if let Some(flow) = non_empty(&f.flow) {
        if node.protocol != ProtocolType::Vless {
            return Err(format!(
                "flow is only valid for VLESS, not {}",
                node.protocol_name()
            ));
        }
        // The only flow sing-box accepts.
        if flow != "xtls-rprx-vision" {
            return Err(format!("unsupported VLESS flow {flow:?}"));
        }
        if !matches!(f.tls, Some(TlsKind::Tls) | Some(TlsKind::Reality)) {
            return Err("xtls-rprx-vision requires TLS or Reality".to_string());
        }
        if !matches!(transport, None | Some(TransportKind::Tcp)) {
            return Err("xtls-rprx-vision requires plain TCP transport".to_string());
        }
    }
    Ok(())
}

const SS_METHODS: &[&str] = &[
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "none",
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "aes-128-ctr",
    "aes-192-ctr",
    "aes-256-ctr",
    "aes-128-cfb",
    "aes-192-cfb",
    "aes-256-cfb",
    "rc4-md5",
    "chacha20-ietf",
    "xchacha20",
];

/// Hysteria2 `mport` list ("443,5000-6000" / "443:8443") -> sing-box
/// `server_ports` ranges ("443:443", "5000:6000"). None = invalid.
fn parse_server_ports(raw: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return None;
        }
        let (lo, hi) = match part.split_once(['-', ':']) {
            Some((lo, hi)) => (lo.trim(), hi.trim()),
            None => (part, part),
        };
        let lo: u32 = lo.parse().ok()?;
        let hi: u32 = hi.parse().ok()?;
        if lo == 0 || hi == 0 || lo > 65535 || hi > 65535 || lo > hi {
            return None;
        }
        out.push(format!("{lo}:{hi}"));
    }
    (!out.is_empty()).then_some(out)
}

/// Validate a node before it becomes an outbound/endpoint. `Err(reason)`
/// means: skip this node, log the reason, keep every other node.
pub(crate) fn validate_node(node: &ProxyNode) -> Result<(), String> {
    normalized_host(&node.host)?;
    if node.port == 0 {
        return Err("missing server port".to_string());
    }
    let f = node.manual_fields.clone().unwrap_or_default();
    validate_transport_tls(node, &f)?;
    match node.protocol {
        ProtocolType::Vless => {
            let uuid = non_empty(&f.uuid).ok_or_else(|| "missing uuid".to_string())?;
            if !valid_uuid(uuid) {
                return Err("uuid is not a valid UUID".to_string());
            }
            // VLESS Encryption (mlkem768x25519plus…) is supported by the
            // extended core and emitted as-is when well-formed. Garbage
            // skips this node only. (A Shadowsocks cipher in this field
            // is manual-UI leftover and ignored.)
            if let Some(enc) = non_empty(&f.cipher) {
                if enc != "none" && !SS_METHODS.contains(&enc) && !valid_vless_encryption(enc) {
                    return Err(format!(
                        "invalid VLESS encryption {enc:?} (expected mlkem768x25519plus.<mode>.<rtt>.<key>)"
                    ));
                }
            }
        }
        ProtocolType::Vmess => {
            let uuid = non_empty(&f.uuid).ok_or_else(|| "missing uuid".to_string())?;
            if !valid_uuid(uuid) {
                return Err("uuid is not a valid UUID".to_string());
            }
            if let Some(security) = non_empty(&f.cipher) {
                if !["auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305"].contains(&security)
                    && !SS_METHODS.contains(&security)
                {
                    return Err(format!("unsupported VMess security {security:?}"));
                }
            }
        }
        ProtocolType::Trojan => {
            if non_empty(&f.password).is_none() {
                return Err("missing password".to_string());
            }
        }
        ProtocolType::Shadowsocks => {
            let method = non_empty(&f.cipher).ok_or_else(|| "missing cipher".to_string())?;
            if !SS_METHODS.contains(&method) {
                return Err(format!("unsupported Shadowsocks cipher {method:?}"));
            }
            if let Some(plugin) = non_empty(&f.plugin) {
                let plugin = crate::import::uri::normalize_ss_plugin(plugin);
                if !["obfs-local", "v2ray-plugin"].contains(&plugin.as_str()) {
                    return Err(format!(
                        "unsupported Shadowsocks plugin {plugin:?} (sing-box knows obfs-local / v2ray-plugin)"
                    ));
                }
            }
            let password = f.password.as_deref().unwrap_or_default();
            if method == "none" {
                // No password needed (and none is emitted).
            } else if password.is_empty() {
                return Err("missing password".to_string());
            }
            // SIP022 (2022) passwords are base64 keys of an exact length;
            // sing-box refuses to start otherwise.
            let key_len = match method {
                "2022-blake3-aes-128-gcm" => Some(16),
                "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305" => Some(32),
                _ => None,
            };
            if let Some(len) = key_len {
                if decode_b64_flexible(password).is_none_or(|bytes| bytes.len() != len) {
                    return Err(format!("{method} password is not a base64 {len}-byte key"));
                }
            }
        }
        ProtocolType::Hysteria2 => {
            if let Some(sni) = non_empty(&f.sni) {
                if sni.contains('*')
                    || !(sni.parse::<std::net::IpAddr>().is_ok() || valid_domain_name(sni))
                {
                    return Err(format!("invalid TLS server name {sni:?}"));
                }
            }
            if let Some(obfs) = non_empty(&f.obfs).filter(|o| *o != "none") {
                let obfs = obfs.to_ascii_lowercase();
                if !["salamander", "gecko"].contains(&obfs.as_str()) {
                    return Err(format!("unsupported Hysteria2 obfs {obfs:?}"));
                }
                if non_empty(&f.obfs_password).is_none() {
                    return Err("Hysteria2 obfs is missing its password".to_string());
                }
            }
            if let Some(ports) = non_empty(&f.server_ports) {
                if parse_server_ports(ports).is_none() {
                    return Err(format!(
                        "invalid Hysteria2 port-hopping range {ports:?} (expected e.g. 443,5000-6000)"
                    ));
                }
            }
            for (name, value) in [("up_mbps", f.up_mbps), ("down_mbps", f.down_mbps)] {
                if let Some(v) = value {
                    if !v.is_finite() || v <= 0.0 {
                        return Err(format!("invalid Hysteria2 {name} {v}"));
                    }
                }
            }
        }
        ProtocolType::WireGuard => {
            let private_key =
                non_empty(&f.private_key).ok_or_else(|| "missing private key".to_string())?;
            if !valid_key_32(private_key) {
                return Err("WireGuard private key is not a base64 32-byte key".to_string());
            }
            let peer_key = non_empty(&f.peer_public_key)
                .ok_or_else(|| "missing peer public key".to_string())?;
            if !valid_key_32(peer_key) {
                return Err("WireGuard peer public key is not a base64 32-byte key".to_string());
            }
            if let Some(psk) = non_empty(&f.preshared_key) {
                if !valid_key_32(psk) {
                    return Err("WireGuard preshared key is not a base64 32-byte key".to_string());
                }
            }
            if let Some(address) = non_empty(&f.local_address) {
                for part in address.split(',') {
                    parse_cidr_pattern(part.trim())
                        .ok_or_else(|| format!("invalid WireGuard local address {part:?}"))?;
                }
            }
            if let Some(mtu) = f.mtu {
                if !(576..=9000).contains(&mtu) {
                    return Err(format!("invalid WireGuard mtu {mtu}"));
                }
            }
        }
        ProtocolType::Socks5 | ProtocolType::Http => {
            if f.password.as_deref().is_some_and(|p| !p.is_empty())
                && non_empty(&f.username).is_none()
            {
                return Err("password set without a username".to_string());
            }
            if let Some(sni) = normalized_sni(&f) {
                if sni.contains('*')
                    || !(sni.parse::<std::net::IpAddr>().is_ok() || valid_domain_name(&sni))
                {
                    return Err(format!("invalid TLS server name {sni:?}"));
                }
            }
        }
    }
    Ok(())
}

/// Parse an IP or CIDR pattern, returning the normalised network CIDR
/// (host bits masked off, bare IP widened to a host route). `None` =
/// invalid; the caller logs and skips the rule instead of letting sing-box
/// reject the whole config over one typo.
fn parse_cidr_pattern(raw: &str) -> Option<String> {
    let value = raw.trim();
    if value.is_empty() || value.contains('%') {
        return None;
    }
    let (ip_part, prefix_part) = match value.split_once('/') {
        Some((ip, prefix)) => (ip, Some(prefix)),
        None => (value, None),
    };
    let ip: std::net::IpAddr = ip_part.parse().ok()?;
    let max_prefix = if ip.is_ipv4() { 32 } else { 128 };
    let prefix: u32 = match prefix_part {
        Some(prefix) => {
            if prefix.is_empty() || !prefix.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
            prefix.parse().ok()?
        }
        None => max_prefix,
    };
    if prefix > max_prefix {
        return None;
    }
    let network = match ip {
        std::net::IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            std::net::IpAddr::V4(std::net::Ipv4Addr::from(bits & mask))
        }
        std::net::IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            std::net::IpAddr::V6(std::net::Ipv6Addr::from(bits & mask))
        }
    };
    Some(format!("{network}/{prefix}"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DomainPattern {
    /// `example.com`, `*.example.com`, `domain:example.com`
    Suffix(String),
    /// `full:example.com`
    Exact(String),
    /// `keyword:example`
    Keyword(String),
}

/// Normalise a custom/catalog domain pattern. URLs, ports, paths and
/// `regexp:` patterns are rejected (`None`): guessing at them would route
/// something other than what the user wrote.
fn parse_domain_pattern(raw: &str) -> Option<DomainPattern> {
    let value = raw.trim().to_ascii_lowercase();
    let prefixed =
        value.starts_with("domain:") || value.starts_with("full:") || value.starts_with("keyword:");
    if value.is_empty()
        || value.contains("://")
        || value.contains(['/', '?', '#', '@', ' '])
        || (!prefixed && value.contains(':'))
    {
        return None;
    }
    if let Some(keyword) = value.strip_prefix("keyword:") {
        let keyword = keyword.trim();
        if keyword.is_empty()
            || keyword.len() > 253
            || !keyword
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_')
        {
            return None;
        }
        return Some(DomainPattern::Keyword(keyword.to_string()));
    }
    let (exact, domain) = if let Some(domain) = value.strip_prefix("full:") {
        (true, domain)
    } else if let Some(domain) = value.strip_prefix("domain:") {
        (false, domain)
    } else {
        (false, value.as_str())
    };
    let domain = domain
        .trim()
        .strip_prefix("*.")
        .or_else(|| domain.trim().strip_prefix('.'))
        .unwrap_or(domain.trim())
        .trim_end_matches('.');
    if domain.contains('*') || !valid_domain_name(domain) {
        return None;
    }
    // A bare TLD suffix would capture half the internet by typo.
    if !domain.contains('.') {
        return None;
    }
    Some(if exact {
        DomainPattern::Exact(domain.to_string())
    } else {
        DomainPattern::Suffix(domain.to_string())
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProcessPattern {
    Name(String),
    PathRegex(String),
}

/// Validate a custom process pattern. Plain patterns are executable names
/// (`game.exe`); `*` wildcards become a path regex, mirroring WinDivert's
/// name matching. Paths, bare `*` and control characters are rejected.
fn parse_process_pattern(raw: &str) -> Option<ProcessPattern> {
    let value = raw.trim();
    if value.is_empty()
        || value.len() > 255
        || value.chars().any(|c| c.is_control())
        || value.contains(['/', '\\'])
        || !value.chars().any(|c| c.is_ascii_alphanumeric())
    {
        return None;
    }
    if value.contains('*') {
        if value.chars().all(|c| c == '*') {
            return None;
        }
        // Anchor to the executable basename: WinDivert matches the exe
        // name, so a wildcard must not match a parent directory either.
        let regex = format!(
            "(?i)(^|[\\\\/]){}$",
            regex_escape(value).replace("\\*", "[^\\\\/]*")
        );
        return Some(ProcessPattern::PathRegex(regex));
    }
    if !value.to_ascii_lowercase().ends_with(".exe") {
        return None;
    }
    Some(ProcessPattern::Name(value.to_string()))
}

fn truncated(pattern: &str) -> String {
    let clean: String = pattern
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .take(120)
        .collect();
    clean
}

/// Result of building the multi-node sing-box config: which nodes made it in
/// and which were skipped (with the reason), so one bad config can never
/// take the others down with it.
pub struct MultiConfig {
    pub value: Value,
    pub included: Vec<String>,
    pub skipped: Vec<(String, String)>,
}

/// Build the sing-box config for ALL sing-box-family nodes at once.
///
/// Every node gets its own outbound (tag `out-<id>`) and its own mixed
/// SOCKS5+HTTP inbound on its assigned port, with a route rule pinning that
/// inbound to that outbound — so `127.0.0.1:<port>` always exits through
/// exactly that config, TCP and UDP alike.
///
/// `external` lists Xray/PattN/Aether nodes that already run as their own
/// process on the given SOCKS port (id, port, server host — the host is
/// excluded from TUN capture so the external core's own dial to its
/// server can never loop through the TUN). In TUN mode they also get a `socks`
/// outbound here, so TUN per-app rules can route a game to them; the port
/// exposed to the user stays the external core's own (no double chain).
/// Outside TUN mode they are not referenced at all.
///
/// When `tun` is on (Wintun mode), per-app split routing is expressed as
/// sing-box `process_name` route rules built from the same store + catalog
/// the WinDivert engine uses, so both engines honour identical app rules:
///   - action Proxy + Full routing mode -> all of the app's traffic via
///     its assigned node (or the active node when unassigned; rejected
///     when the assigned node is not running, never silently rerouted)
///   - action Proxy + Shunt routing mode -> selective PC-Shunt rules
///     (see `crate::shunt`): gameplay UDP direct, listed domains / game
///     TCP ports / other UDP via the assigned node, rest direct
///   - action Direct -> direct (explicit, so Full mode still excludes it)
///   - action Block  -> blocked
///   - udp_boost     -> only the app's UDP via its assigned node
/// A service's domains follow that service's assigned node (rejected when
/// it is not running, never rerouted via the active node); shunt domains
/// stay per-app only. Custom include rules and the Full-mode final use the
/// active node; the Split final stays direct. Remote DNS detours via the
/// assigned/active node, or a dead sink when there is none — never direct.
/// Invalid nodes/rules are skipped with a log line so one bad entry cannot
/// stop sing-box (and every healthy node) from starting.
/// Requires sing-box >= 1.12.
pub fn config_multi(
    nodes: &[(ProxyNode, u16)],
    external: &[(String, u16, String)],
    active_id: &str,
    settings: &ProxySettings,
    tun: bool,
    store: &Store,
    catalog: &[ServiceApp],
) -> MultiConfig {
    config_multi_inner(
        nodes, external, active_id, settings, tun, store, catalog, None,
    )
}

/// Single-node wrapper kept for existing callers/tests: one node, one mixed
/// inbound, tags `user-out`/`mixed-in` as before.
pub fn config(
    node: &ProxyNode,
    settings: &ProxySettings,
    mixed_port: u16,
    tun: bool,
    store: &Store,
    catalog: &[ServiceApp],
) -> Result<Value> {
    let multi = config_multi_inner(
        &[(node.clone(), mixed_port)],
        &[],
        &node.id,
        settings,
        tun,
        store,
        catalog,
        Some(("user-out", "mixed-in")),
    );
    if let Some((_, why)) = multi.skipped.into_iter().next() {
        anyhow::bail!(why);
    }
    Ok(multi.value)
}

fn config_multi_inner(
    nodes: &[(ProxyNode, u16)],
    external: &[(String, u16, String)],
    active_id: &str,
    settings: &ProxySettings,
    tun: bool,
    store: &Store,
    catalog: &[ServiceApp],
    tag_override: Option<(&str, &str)>,
) -> MultiConfig {
    use std::collections::HashMap;
    let split = matches!(
        settings.routing_mode,
        RoutingMode::Split | RoutingMode::Direct
    );
    let mut inbounds = Vec::new();
    let mut tun_addrs: Vec<String> = Vec::new();

    if tun {
        let mut addr: Vec<String> = settings
            .tun_address
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .filter(|s| match parse_cidr_pattern(s) {
                // A bare IP is not a TUN address; sing-box wants a prefix.
                // Host bits are the interface address (172.19.0.1/30) and
                // must be kept as written — comparing against the masked
                // network address rejected every normal TUN address.
                Some(_) if s.contains('/') => true,
                _ => {
                    log_warn(format!(
                        "sing-box: ignoring invalid TUN address {:?}",
                        truncated(s)
                    ));
                    false
                }
            })
            .collect();
        if addr.is_empty() {
            addr.push("172.19.0.1/30".to_string());
        }
        // Capture IPv6 in the TUN as well; without a v6 address on the TUN,
        // apps with IPv6 connectivity bypass the tunnel entirely.
        if !addr.iter().any(|a| a.contains(':')) {
            addr.push("fdfe:dcba:9876::1/126".to_string());
        }
        tun_addrs = addr.clone();
        // Exclude every node server IP from TUN auto-routing: the core's
        // own outbound dial to its server (e.g. 65.109.187.80:9443) must
        // go via the physical interface, never be captured by the TUN it
        // feeds — that loop presents as a dial wsarecv timeout. Hostname
        // servers cannot be excluded by address; for those the
        // process_name direct rule + auto_detect_interface + bootstrap
        // domain_resolver are the loop prevention.
        let mut route_exclude: Vec<String> = Vec::new();
        let mut exclude_host = |host: &str| {
            if let Ok(ip) = host.trim().trim_matches(['[', ']']).split('%').next().unwrap_or("").parse::<std::net::IpAddr>() {
                let cidr = if ip.is_ipv4() {
                    format!("{ip}/32")
                } else {
                    format!("{ip}/128")
                };
                if !route_exclude.contains(&cidr) {
                    route_exclude.push(cidr);
                }
            }
        };
        for (node, _) in nodes {
            exclude_host(&node.host);
        }
        for (_, _, host) in external {
            exclude_host(host);
        }
        let mut tun_inbound = json!({
            "type": "tun",
            "tag": "tun-in",
            "interface_name": "px2proxy-tun",
            "address": addr,
            "mtu": settings.tun_mtu,
            "auto_route": true,
            // strict_route stops Windows from leaking DNS / traffic via the
            // physical interface next to the TUN.
            "strict_route": true,
            // system stack: the Windows kernel handles UDP NAT mapping.
            // gVisor's endpoint-dependent NAT breaks Discord voice and
            // Overwatch match entry (server replies land on the wrong port).
            "stack": "system",
        });
        if !route_exclude.is_empty() {
            tun_inbound["route_exclude_address"] = json!(route_exclude);
        }
        inbounds.push(tun_inbound);
    }

    let mut outbounds = Vec::new();
    let mut endpoints = Vec::new();
    let mut inbound_rules: Vec<Value> = Vec::new();
    let mut tag_map: HashMap<String, String> = HashMap::new();
    let mut included: Vec<String> = Vec::new();
    let mut skipped: Vec<(String, String)> = Vec::new();
    let mut used_ports: Vec<u16> = Vec::new();

    // Tags share one namespace across inbounds/outbounds/endpoints in
    // sing-box; reserve the fixed ones so a node can never shadow them.
    let mut used_tags: std::collections::HashSet<String> = ["direct", "block", "tun-in"]
        .map(String::from)
        .into_iter()
        .collect();
    let skip_node = |skipped: &mut Vec<(String, String)>, node: &ProxyNode, why: String| {
        log_warn(format!(
            "sing-box: skipping node {} ({}): {why}",
            truncated(&node.id),
            truncated(&node.name)
        ));
        skipped.push((node.id.clone(), why));
    };

    for (node, port) in nodes {
        if tag_map.contains_key(&node.id) {
            skip_node(&mut skipped, node, "duplicate node id".to_string());
            continue;
        }
        if *port == 0 || used_ports.contains(port) {
            skip_node(
                &mut skipped,
                node,
                format!("SOCKS port {port} is invalid or already assigned"),
            );
            continue;
        }
        if let Err(why) = validate_node(node) {
            skip_node(&mut skipped, node, why);
            continue;
        }
        let (tag, in_tag) = match tag_override {
            Some((t, i)) => (t.to_string(), i.to_string()),
            None => (node_tag(&node.id), inbound_tag(&node.id)),
        };
        if used_tags.contains(&tag) || used_tags.contains(&in_tag) {
            skip_node(
                &mut skipped,
                node,
                format!("tag collision on {tag}/{in_tag}"),
            );
            continue;
        }
        // Literal IPv6 server + IPv6 protection: there is no hostname
        // to fall back to an A record, so the core would dial the v6
        // address and fail "invalid argument" on IPv4-only networks,
        // repeatedly, in every probe round. Skip fast with a clear
        // reason instead; turning protection off re-enables the node.
        if settings.ipv6_protection
            && node
                .host
                .trim()
                .trim_matches(['[', ']']).split('%').next().unwrap_or("")
                .parse::<std::net::Ipv6Addr>()
                .is_ok()
        {
            skip_node(
                &mut skipped,
                node,
                "IPv6-only server address with IPv6 protection on: no IPv4 fallback".to_string(),
            );
            continue;
        }
        // WireGuard is an endpoint in modern sing-box, not an outbound. The
        // tag stays the same, so route rules do not care which kind it is.
        let built = if node.protocol == ProtocolType::WireGuard {
            wireguard_endpoint(
                node,
                &tag,
                settings.ipv6_protection,
                // TUN: bootstrap DoH (system resolver loops into TUN).
                // Non-TUN: local system resolver, as in v0.4.8 — direct
                // DoH to a bare IP is blocked on filtered networks and
                // broke every sing-box connect in v0.6.5, while the
                // AAAA dials in that log were literal-IPv6 hosts (now
                // skipped above), not hostname answers. The ipv4_only /
                // prefer_ipv4 strategy still applies to the lookup.
                if tun { "bootstrap" } else { "local" },
            )
            .map(|ep| {
                endpoints.push(ep);
            })
        } else {
            outbound(node, &tag, settings.ipv6_protection, if tun { "bootstrap" } else { "local" }).map(|ob| {
                outbounds.push(ob);
            })
        };
        if let Err(e) = built {
            skip_node(&mut skipped, node, format!("{e:#}"));
            continue;
        }
        used_ports.push(*port);
        used_tags.insert(tag.clone());
        used_tags.insert(in_tag.clone());
        // Mixed inbound: SOCKS5 + HTTP on one port. sing-box mixed inbounds
        // support UDP by default; no explicit "udp" field needed.
        inbounds.push(json!({
            "type": "mixed",
            "tag": in_tag,
            "listen": "127.0.0.1",
            "listen_port": port,
        }));
        inbound_rules.push(json!({"inbound": [in_tag], "outbound": tag}));
        tag_map.insert(node.id.clone(), tag);
        included.push(node.id.clone());
    }

    // External cores (Xray/PattN/Aether) as socks outbounds for TUN routing.
    if tun {
        for (node_id, port, _host) in external {
            if tag_map.contains_key(node_id) {
                continue;
            }
            if node_id.trim().is_empty() || *port == 0 {
                log_warn(format!(
                    "sing-box: skipping external node {:?} with invalid id/port {port}",
                    truncated(node_id)
                ));
                continue;
            }
            let tag = node_tag(node_id);
            if used_tags.contains(&tag) {
                log_warn(format!(
                    "sing-box: skipping external node {}: tag collision on {tag}",
                    truncated(node_id)
                ));
                continue;
            }
            used_tags.insert(tag.clone());
            outbounds.push(json!({
                "type": "socks",
                "tag": tag,
                "server": "127.0.0.1",
                "server_port": port,
                "version": "5",
            }));
            tag_map.insert(node_id.clone(), tag);
        }
    }

    // domain_resolver keeps this from being an "empty direct outbound":
    // stock sing-box 1.14 rejects DNS detour to an empty direct outbound
    // at startup (the extended fork tolerates it, which hid the drift).
    outbounds.push(json!({
        "type": "direct",
        "tag": "direct",
        "domain_resolver": domain_resolver("bootstrap", settings.ipv6_protection),
    }));
    // No legacy `block` outbound: removed in sing-box 1.13 while the core
    // installer always grabs the latest release, so emitting it could stop
    // the whole process from starting. Blocking is expressed with the
    // `reject` route-rule action (present since 1.11, the documented 1.13
    // replacement). `route.final` still needs an outbound tag, so for the
    // no-active-node Full case a sink socks outbound to a dead loopback
    // port stands in: dials are refused, nothing leaks direct.
    outbounds.push(json!({
        "type": "socks", "tag": "block",
        "server": "127.0.0.1", "server_port": 9, "version": "5",
    }));

    let active_tag = tag_map.get(active_id).cloned();

    // Inbound rules first: whatever connects to a node's SOCKS port asked
    // for that node — before sniff/DNS-hijack (so a DNS query through a
    // node's SOCKS really travels through that node, which the UDP probe
    // relies on) and before the self-process rule (it arrives from our own
    // process and would otherwise go direct).
    let mut rules = inbound_rules;
    let mut domain_groups: Vec<DomainGroup> = Vec::new();
    if tun {
        let tun = tun_rules(
            settings,
            store,
            catalog,
            &tag_map,
            active_tag.as_deref(),
            split,
            &tun_addrs,
        );
        rules.extend(tun.rules);
        domain_groups = tun.domain_groups;
    }

    let route = json!({
        "rules": rules,
        "final": if tun && !split {
            active_tag.clone().unwrap_or_else(|| "block".to_string())
        } else {
            "direct".to_string()
        },
        "auto_detect_interface": true,
        // process_name rules need the process lookup; without this the
        // per-app TUN rules silently never match on some builds.
        "find_process": tun,
        // In TUN mode the system resolver is a loop: strict_route funnels every
        // DNS query into the TUN, so "local" resolves through the tunnel it is
        // supposed to bootstrap. The pure-IP bootstrap server has no such
        // dependency (v2rayN's proven pattern).
        // See outbound resolver note: bootstrap only in TUN mode;
        // non-TUN keeps the proven local resolver (v0.4.8 shape).
        "default_domain_resolver": domain_resolver(
            if tun { "bootstrap" } else { "local" },
            settings.ipv6_protection,
        ),
    });

    // No active node => remote DNS detours via the dead `block` sink (see
    // dns_config), never via `direct`: a connected client must not leak
    // the names it meant to resolve through the tunnel.
    let mut root = json!({
        "log": {"disabled": false, "level": "warn", "timestamp": true},
        "dns": dns_config(settings, store, catalog, active_tag.as_deref(), &tag_map, &domain_groups, tun, split),
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": route,
    });
    if !endpoints.is_empty() {
        root["endpoints"] = json!(endpoints);
    }

    MultiConfig {
        value: root,
        included,
        skipped,
    }
}

/// Outbound for a custom list rule; None = reject (block).
fn list_outbound<'a>(list_type: RuleListType, tag: Option<&'a str>) -> Option<&'a str> {
    match list_type {
        RuleListType::Include => tag,
        RuleListType::Exclude => Some("direct"),
        RuleListType::Block => None,
    }
}

/// Attach a verdict to a route rule: an outbound tag, or the `reject`
/// action when there is no outbound to send to (blocked app, assigned node
/// not running, no active node). Reject is the sing-box >=1.11 spelling of
/// the removed legacy `block` outbound (gone in 1.13).
fn verdict(mut rule: Value, outbound: Option<&str>) -> Value {
    match outbound {
        Some(tag) => rule["outbound"] = json!(tag),
        None => rule["action"] = json!("reject"),
    }
    rule
}

/// Outbound for an app rule: its assigned node's tag, the active node's tag
/// when unassigned, and `None` (reject) when the assigned node is not
/// running — proxied traffic must never leak direct or exit elsewhere.
fn assigned_outbound(
    rule: &crate::models::AppRuleState,
    tag_map: &std::collections::HashMap<String, String>,
    active_tag: Option<&str>,
) -> Option<String> {
    match &rule.node_id {
        Some(id) => tag_map.get(id).cloned(),
        None => active_tag.map(str::to_string),
    }
}

/// Outbound for a protocol-specific config override (Custom mode);
/// `None` override = the app's assigned node. A down override rejects.
fn proto_outbound(
    rule: &crate::models::AppRuleState,
    override_id: &Option<String>,
    tag_map: &std::collections::HashMap<String, String>,
    active_tag: Option<&str>,
) -> Option<String> {
    match override_id {
        Some(id) => tag_map.get(id).cloned(),
        None => assigned_outbound(rule, tag_map, active_tag),
    }
}


/// Case-insensitive process match for sing-box: `process_name` is
/// case-sensitive and variant lists miss arbitrary mixed case
/// (OverWatch.exe), so match the basename via (?i) process_path_regex.
fn process_path_regex(name: &str) -> String {
    let esc: String = name
        .chars()
        .flat_map(|c| {
            if ".+()|[]{}^$#&-~".contains(c) {
                vec!['\\', c]
            } else {
                vec![c]
            }
        })
        .collect();
    format!(r"(?i)(^|[\\/]){esc}$")
}

fn expand_process_names(names: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for n in names {
        let v = process_path_regex(n);
        if !out.contains(&v) { out.push(v); }
    }
    out
}

/// Valid executable names of a service (catalog or user-created). Invalid
/// entries are dropped (logged once here) instead of emitting a
/// `process_name` sing-box can never match.
fn valid_executables(svc: &ServiceApp, log: bool) -> Vec<String> {
    // Website-only services route by domain only; ignore any stale exe.
    if svc.website_only == Some(true) {
        return Vec::new();
    }
    let mut seen = std::collections::HashSet::new();
    let mut exes = Vec::new();
    for exe in &svc.executables {
        match parse_process_pattern(exe) {
            Some(ProcessPattern::Name(name)) => {
                if seen.insert(name.to_ascii_lowercase()) {
                    exes.push(name);
                }
            }
            _ => {
                if log {
                    log_warn(format!(
                        "sing-box: ignoring invalid executable {:?} of service {}",
                        truncated(exe),
                        truncated(&svc.id)
                    ));
                }
            }
        }
    }
    expand_process_names(&exes)
}

/// What a service's domains should do, independent of its executables.
#[derive(Debug, Clone, PartialEq, Eq)]
enum DomainVerdict {
    Block,
    Direct,
    /// Via this outbound tag; `None` = assigned/active node not running,
    /// so reject rather than fall back to another node or direct.
    Proxy(Option<String>),
}

#[derive(Debug, Clone)]
struct DomainGroup {
    verdict: DomainVerdict,
    domains: Vec<String>,
}

struct TunRules {
    rules: Vec<Value>,
    domain_groups: Vec<DomainGroup>,
}

/// Domain verdict for one service, or `None` when its domains carry no
/// rule of their own:
/// - domain-only services are routed by domain alone (block/direct/proxy,
///   honouring the assigned node);
/// - proxied exe services also claim their domains, via the same node the
///   app's TCP traffic uses, so a browser hitting the service follows the
///   assignment too;
/// - shunt services never claim domains globally (shunt is per-app only);
/// - direct/blocked exe services claim nothing (their exe rule is the
///   whole verdict; the browser is a different program).
fn domain_verdict(
    svc: &ServiceApp,
    rule: &crate::models::AppRuleState,
    has_exes: bool,
    tag_map: &std::collections::HashMap<String, String>,
    active_tag: Option<&str>,
    overwatch_proxied: bool,
) -> Option<DomainVerdict> {
    if svc.domains.is_empty() {
        return None;
    }
    match rule.action {
        RoutingAction::Block => (!has_exes).then_some(DomainVerdict::Block),
        RoutingAction::Direct => (!has_exes).then_some(DomainVerdict::Direct),
        // Forced-Full services claim their domains even when a stored
        // selective mode says shunt/custom (see models::forced_full).
        RoutingAction::Proxy => match rule.effective_routing_mode(svc, overwatch_proxied) {
            AppRoutingMode::Shunt => {
                if !has_exes {
                    log_warn(format!(
                        "sing-box: service {} is domain-only but set to shunt; \
                         shunt is per-app only, so its domains get no rule",
                        truncated(&svc.id)
                    ));
                }
                None
            }
            AppRoutingMode::Custom => {
                // Claim domains when either protocol routes via config
                // (WinDivert parity); prefer the TCP node, else UDP node.
                if rule.tcp_route == ProtocolRoute::Config {
                    Some(DomainVerdict::Proxy(proto_outbound(
                        rule,
                        &rule.tcp_node_id,
                        tag_map,
                        active_tag,
                    )))
                } else if rule.udp_route == ProtocolRoute::Config {
                    Some(DomainVerdict::Proxy(proto_outbound(
                        rule,
                        &rule.udp_node_id,
                        tag_map,
                        active_tag,
                    )))
                } else {
                    None
                }
            }
            AppRoutingMode::Full | AppRoutingMode::GameplayDirect => Some(DomainVerdict::Proxy(
                assigned_outbound(rule, tag_map, active_tag),
            )),
        },
    }
}

/// One route rule per domain, most specific (longest) first, so a
/// subdomain verdict beats a parent-domain verdict from another service.
fn domain_route_rules(groups: &[DomainGroup], block: bool) -> Vec<Value> {
    let mut entries: Vec<(&str, &DomainVerdict)> = groups
        .iter()
        .filter(|g| (g.verdict == DomainVerdict::Block) == block)
        .flat_map(|g| g.domains.iter().map(move |d| (d.as_str(), &g.verdict)))
        .collect();
    entries.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(b.0)));
    entries
        .into_iter()
        .map(|(domain, domain_verdict)| {
            let outbound = match domain_verdict {
                DomainVerdict::Block => None,
                DomainVerdict::Direct => Some("direct"),
                DomainVerdict::Proxy(tag) => tag.as_deref(),
            };
            verdict(json!({"domain_suffix": [domain]}), outbound)
        })
        .collect()
}

/// One custom rule as a sing-box route rule, or `None` when it is invalid
/// or cannot be honoured in Wintun (logged, then skipped — never emitted
/// in a form sing-box would reject wholesale).
///
/// Geosite is the cannot-honour case: sing-box >= 1.12 removed the
/// `geosite` route field in favour of binary rule-sets, and px2proxy ships
/// no geosite database/rule-set to reference, so inventing a mapping would
/// silently route the wrong hosts. The user is told to use a domain rule.
fn custom_route_rule(
    rule: &crate::models::CustomRule,
    active_tag: Option<&str>,
    log: bool,
) -> Option<Value> {
    let outbound = list_outbound(rule.list_type, active_tag);
    let invalid = |what: &str| {
        if log {
            log_warn(format!(
                "sing-box: skipping invalid custom {what} rule {:?}",
                truncated(&rule.pattern)
            ));
        }
        None
    };
    let base = match rule.rule_type {
        RuleType::Process => match parse_process_pattern(&rule.pattern) {
            Some(ProcessPattern::Name(name)) => json!({"process_path_regex": [process_path_regex(&name)]}),
            Some(ProcessPattern::PathRegex(regex)) => {
                json!({"process_path_regex": [regex]})
            }
            None => return invalid("process"),
        },
        RuleType::Cidr => match parse_cidr_pattern(&rule.pattern) {
            Some(cidr) => json!({"ip_cidr": [cidr]}),
            None => return invalid("CIDR"),
        },
        RuleType::Domain => match parse_domain_pattern(&rule.pattern) {
            Some(DomainPattern::Suffix(domain)) => json!({"domain_suffix": [domain]}),
            Some(DomainPattern::Exact(domain)) => json!({"domain": [domain]}),
            Some(DomainPattern::Keyword(keyword)) => {
                json!({"domain_keyword": [keyword]})
            }
            None => return invalid("domain"),
        },
        RuleType::Geosite => {
            let category = rule
                .pattern
                .trim()
                .strip_prefix("geosite:")
                .unwrap_or(rule.pattern.trim())
                .to_ascii_lowercase();
            let valid = !category.is_empty()
                && category.len() <= 64
                && category
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
            if !valid {
                return invalid("geosite");
            }
            if log {
                log_warn(format!(
                    "sing-box: custom geosite rule {:?} cannot be honoured in Wintun \
                     (sing-box has no geosite field and px2proxy ships no geosite \
                     rule-set); skipped — add a domain rule for the hosts instead",
                    truncated(&rule.pattern)
                ));
            }
            return None;
        }
    };
    Some(verdict(base, outbound))
}

/// Well-known hardcoded DoH/DoT endpoints. Plain DNS (port 53) is hijacked
/// below, but an app with a baked-in encrypted resolver (Chrome Secure DNS,
/// a game launcher) would otherwise resolve *around* the DNS module: the
/// query name leaks to that provider and the answer is not the assigned
/// node's view. These are routed like the app's own traffic instead (see
/// `hardcoded_doh_rules`). Domain matching needs the sniffed SNI/Host/QUIC
/// name; the IP list catches bare-IP endpoints with no SNI. An unknown DoH
/// endpoint (custom NextDNS/AdGuard host, nonstandard port, ECH-hidden SNI
/// to an unlisted IP) cannot be recognised and is a documented limitation.
const HARDCODED_DOH_DOMAINS: &[&str] = &[
    "dns.google",
    "cloudflare-dns.com",
    "one.one.one.one",
    "dns.quad9.net",
    "doh.opendns.com",
    "dns.adguard-dns.com",
];
const HARDCODED_DOH_IPS: &[&str] = &[
    "8.8.8.8/32",
    "8.8.4.4/32",
    "1.1.1.1/32",
    "1.0.0.1/32",
    "9.9.9.9/32",
    "149.112.112.112/32",
    "2001:4860:4860::8888/128",
    "2001:4860:4860::8844/128",
    "2606:4700:4700::1111/128",
    "2606:4700:4700::1001/128",
    "2620:fe::fe/128",
];

/// Route rules sending hardcoded DoH (443, TCP+UDP/QUIC) and DoT/DoQ (853)
/// to `outbound` (reject when `None`: assigned/active node down — never a
/// silent direct fallback). `processes` scopes the rules to proxied apps;
/// `None` is the global form. `network` restricts to one protocol (Custom
/// mode apps that only route one protocol via config).
///
/// Our own remote/bootstrap/direct DoH can never loop through these rules:
/// sing-box dials DNS servers internally via their `detour`, not via a TUN
/// inbound connection, and the core/own-process direct rule precedes them.
fn hardcoded_doh_rules(
    processes: Option<&[String]>,
    network: Option<&str>,
    outbound: Option<&str>,
) -> Vec<Value> {
    let mut domain_rule = json!({
        "domain_suffix": HARDCODED_DOH_DOMAINS,
        "port": [443, 853],
    });
    let mut ip_rule = json!({
        "ip_cidr": HARDCODED_DOH_IPS,
        "port": [443, 853],
    });
    if let Some(processes) = processes {
        domain_rule["process_path_regex"] = json!(processes);
        ip_rule["process_path_regex"] = json!(processes);
    }
    if let Some(network) = network {
        domain_rule["network"] = json!(network);
        ip_rule["network"] = json!(network);
    }
    vec![verdict(domain_rule, outbound), verdict(ip_rule, outbound)]
}

/// Route rules for Wintun mode. First match wins, so the order *is* the
/// precedence policy:
///   1. sniff (dns/tls/http/quic: domain + protocol detection) and the
///      own/core-process direct rule (loop prevention)
///   2. explicit app Block (exe and domain-only) and custom Block rules —
///      absolute, and *before* the DNS hijack, so a blocked app's DNS
///      query is rejected outright instead of being resolved (and leaked)
///      by the DNS module
///   3. DNS hijack (port 53 TCP+UDP, plus sniffed DNS on any port; no
///      address-family restriction, and before the IPv6 guard / LAN
///      bypass / TUN-self drop, so IPv6, LAN-resolver and TUN-resolver
///      queries are hijacked too, never leaked or dropped)
///   4. TUN-self drop / IPv6 guard
///   5. custom Exclude rules (destination exceptions) / LAN bypass
///   6. hardcoded DoH/DoT of proxied apps, via their assigned node
///   7. per-app rules (assigned node, shunt, udp_boost, direct)
///   8. service domain rules (assigned node, reject when it is down)
///   9. custom Include rules (process/CIDR/domain via the active node),
///      then the global hardcoded-DoH rule in Full/RemoteDns mode
///  10. mode default (`route.final`)
///
/// In particular an explicit app block/assignment/direct verdict (2/7/8)
/// always wins over a custom *include* rule (9): a custom include can
/// never resurrect a blocked app or pull an assigned app onto the active
/// node. Custom block/exclude still act as destination exceptions, with
/// Block (2) now absolute over Exclude (5) for the same pattern.
fn tun_rules(
    settings: &ProxySettings,
    store: &Store,
    catalog: &[ServiceApp],
    tag_map: &std::collections::HashMap<String, String>,
    active_tag: Option<&str>,
    split: bool,
    tun_addrs: &[String],
) -> TunRules {
    // Domain rules are emitted in both modes (see below); `split` only
    // gates the global hardcoded-DoH rule at the end.
    let mut rules: Vec<Value> = Vec::new();

    // Per-node SOCKS inbound rules were emitted before these TUN rules (see
    // config_multi_inner), so they win over the self-process rule below:
    // a DNS query sent *through* a node's SOCKS port intentionally travels
    // through that node instead of being hijacked (the UDP probe relies
    // on it).

    // Never capture ourselves or the core: loop prevention on top of
    // auto_detect_interface. Before the block/hijack rules so a core
    // resolving its own server can never be hijacked into the tunnel it
    // is bootstrapping (or rejected by a stray block pattern).
    let mut self_names = [
        "sing-box-extended.exe",
        // (stock name kept for a manually installed core)
        "sing-box.exe",
        "xray.exe",
        "xray-pattn.exe",
        "aether.exe",
    ]
    .map(String::from)
    .to_vec();
    if let Some(name) = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
    {
        if !self_names.iter().any(|n| n.eq_ignore_ascii_case(&name)) {
            self_names.push(name);
        }
    }
    // Core/own-process direct FIRST, before sniffing: a core dialing its
    // node server must never be sniffed, hijacked or routed into the
    // tunnel it feeds (the dial-timeout loop). find_process (route
    // level) makes process_name match at all.
    rules.push(json!({"process_path_regex": expand_process_names(&self_names), "outbound": "direct"}));
    // Explicit domain/protocol sniffers (all sniffers are on by
    // default; naming them makes the requirement testable and stops
    // unrelated sniffing): dns for the hijack + blocked-domain match,
    // tls/http/quic for SNI/Host domain rules and DoH-domain rules.
    rules.push(
        json!({"action": "sniff", "sniffer": ["dns", "tls", "http", "quic"], "timeout": "100ms"}),
    );

    // Strongest first using the shared ranking
    // (`AppRuleState::shared_exe_rank`): block > TCP-via-config proxy >
    // shunt > UDP-only proxy > direct. The sort is stable, so ties keep
    // catalog order — exactly WinDivert's tie-break for a shared exe.
    let mut ordered: Vec<(&ServiceApp, Vec<String>)> = catalog
        .iter()
        .map(|svc| (svc, valid_executables(svc, true)))
        .collect();
    ordered.sort_by_key(|(svc, _)| {
        std::cmp::Reverse(
            store
                .app_rules
                .get(&svc.id)
                .map(|r| r.shared_exe_rank())
                .unwrap_or(0),
        )
    });

    // Service domain groups, collected in precedence order: the first
    // service to claim a domain owns it, so a shared domain follows the
    // strongest service's assignment. Emitted in both Split and Full
    // mode — in Full mode the final is the active node, but an assigned
    // service's domains must still exit via its own node (or reject when
    // that node is down), never via the active fallback.
    let mut domain_groups: Vec<DomainGroup> = Vec::new();
    let mut claimed_domains = std::collections::HashSet::new();
    for (svc, exes) in &ordered {
        let Some(rule) = store.app_rules.get(&svc.id) else {
            continue;
        };
        let overwatch_proxied = store
            .app_rules
            .get("overwatch2")
            .is_some_and(|r| r.action == RoutingAction::Proxy);
        let Some(verdict) =
            domain_verdict(svc, rule, !exes.is_empty(), tag_map, active_tag, overwatch_proxied)
        else {
            continue;
        };
        for raw in &svc.domains {
            let domain = match parse_domain_pattern(raw) {
                Some(DomainPattern::Suffix(domain)) => domain,
                _ => {
                    log_warn(format!(
                        "sing-box: ignoring invalid domain {:?} of service {}",
                        truncated(raw),
                        truncated(&svc.id)
                    ));
                    continue;
                }
            };
            if !claimed_domains.insert(domain.clone()) {
                continue;
            }
            match domain_groups.iter_mut().find(|g| g.verdict == verdict) {
                Some(group) => group.domains.push(domain),
                None => domain_groups.push(DomainGroup {
                    verdict: verdict.clone(),
                    domains: vec![domain],
                }),
            }
        }
    }
    for group in &mut domain_groups {
        group.domains.sort();
    }

    // 2. Blocked apps/domains and custom Block rules, *before* the DNS
    //    hijack: a blocked app's DNS query (any resolver, either family)
    //    is rejected here and never reaches the DNS module, so the name
    //    cannot leak through remote/direct resolution. Sniffing above
    //    gives the domain rules the queried name to match.
    let mut blocked_exes = std::collections::HashSet::new();
    for (svc, exes) in &ordered {
        let Some(rule) = store.app_rules.get(&svc.id) else {
            continue;
        };
        if rule.action == RoutingAction::Block {
            let fresh: Vec<String> = exes
                .iter()
                .filter(|exe| blocked_exes.insert(exe.to_ascii_lowercase()))
                .cloned()
                .collect();
            if !fresh.is_empty() {
                rules.push(json!({"process_path_regex": fresh, "action": "reject"}));
            }
        }
    }
    rules.extend(domain_route_rules(&domain_groups, true));
    for rule in store
        .custom_rules
        .iter()
        .filter(|r| r.list_type == RuleListType::Block)
    {
        if let Some(value) = custom_route_rule(rule, active_tag, true) {
            rules.push(value);
        }
    }

    // 3. DNS hijack: every remaining plain-DNS query goes through
    //    sing-box's DNS module (see dns_config), never straight out of
    //    the physical interface — proxied, direct and unlisted apps
    //    alike; dns_config decides remote vs direct per app/domain/mode.
    //    Port 53 is spelled out per network (TCP fallback included), and
    //    sniffed DNS on any other port is hijacked too. No ip_version
    //    restriction: IPv6 DNS is hijacked exactly like IPv4, and this
    //    precedes the IPv6 guard / LAN bypass / TUN-self drop below, so
    //    a query to a global-v6, LAN or TUN resolver address cannot leak
    //    direct or be dropped instead of answered.
    rules.push(json!({"network": "udp", "port": [53], "action": "hijack-dns"}));
    rules.push(json!({"network": "tcp", "port": [53], "action": "hijack-dns"}));
    rules.push(json!({"protocol": "dns", "action": "hijack-dns"}));

    // 4. Packets addressed to the TUN's own addresses must never reach an
    //    outbound: auto_route makes the TUN the default gateway, so
    //    anything an outbound writes back to the TUN address re-enters it
    //    and loops forever (sing-box#4455, v2rayN's proven guard). DNS
    //    for the TUN resolver was hijacked above, before this drop.
    let self_cidrs: Vec<String> = tun_addrs
        .iter()
        .filter_map(|a| {
            let ip = a.split('/').next().filter(|s| !s.is_empty())?;
            Some(format!("{ip}/{}", if ip.contains(':') { 128 } else { 32 }))
        })
        .collect();
    if !self_cidrs.is_empty() {
        rules.push(json!({"ip_cidr": self_cidrs, "action": "reject", "method": "drop"}));
    }

    // IPv6 protection: block global IPv6 only (2000::/3), leaving LAN and
    // link-local alone. After the hijack, so IPv6 *DNS* is answered by
    // the DNS module (which suppresses AAAA, see dns_config) instead of
    // being rejected here; every other global-v6 connection — including
    // hardcoded DoH to a v6 resolver address — is rejected, so there is
    // no AAAA/DoH bypass around the guard.
    if settings.ipv6_protection {
        rules.push(json!({"ip_cidr": ["2000::/3"], "action": "reject"}));
    }

    // 5. Custom Exclude rules (destination exceptions, in user order),
    //    then LAN bypass. An explicit exclude still wins over the
    //    hardcoded-DoH and per-app rules below.
    for rule in store
        .custom_rules
        .iter()
        .filter(|r| r.list_type == RuleListType::Exclude)
    {
        if let Some(value) = custom_route_rule(rule, active_tag, true) {
            rules.push(value);
        }
    }
    if settings.lan_bypass {
        rules.push(json!({"ip_is_private": true, "outbound": "direct"}));
    }

    // 6. Hardcoded DoH/DoT of proxied apps, via the same assigned node
    //    as their traffic (reject when it is down). This must precede
    //    the per-app rules: Full apps are covered by their catch-all
    //    anyway, but GameplayDirect/Shunt would otherwise send UDP/TCP
    //    DoH direct, resolving shunt/game names outside the tunnel.
    //    Custom apps are only covered on protocols they route via
    //    config — a protocol the user set direct stays direct, DoH
    //    included. Direct/blocked apps get no rule here: blocked is
    //    already rejected above, and a direct app's DoH following its
    //    direct verdict is the user's explicit choice (Split mode must
    //    not silently proxy direct apps' DNS).
    let mut doh_groups: Vec<(Option<String>, Option<&str>, Vec<String>)> = Vec::new();
    for (svc, exes) in &ordered {
        let Some(rule) = store.app_rules.get(&svc.id) else {
            continue;
        };
        if exes.is_empty() || rule.action != RoutingAction::Proxy {
            continue;
        }
        // (network, outbound) pairs this app's DoH must follow.
        let overwatch_proxied = store
            .app_rules
            .get("overwatch2")
            .is_some_and(|r| r.action == RoutingAction::Proxy);
        let pairs: Vec<(Option<&str>, Option<String>)> =
            match rule.effective_routing_mode(svc, overwatch_proxied) {
            AppRoutingMode::Full | AppRoutingMode::GameplayDirect | AppRoutingMode::Shunt => {
                vec![(None, assigned_outbound(rule, tag_map, active_tag))]
            }
            AppRoutingMode::Custom => {
                let mut pairs = Vec::new();
                if rule.tcp_route == ProtocolRoute::Config {
                    pairs.push((
                        Some("tcp"),
                        proto_outbound(rule, &rule.tcp_node_id, tag_map, active_tag),
                    ));
                }
                if rule.udp_route == ProtocolRoute::Config {
                    pairs.push((
                        Some("udp"),
                        proto_outbound(rule, &rule.udp_node_id, tag_map, active_tag),
                    ));
                }
                pairs
            }
        };
        for (network, outbound) in pairs {
            match doh_groups
                .iter_mut()
                .find(|(o, n, _)| *o == outbound && *n == network)
            {
                Some((_, _, group)) => group.extend(exes.iter().cloned()),
                None => doh_groups.push((outbound, network, exes.clone())),
            }
        }
    }
    for (outbound, network, mut exes) in doh_groups {
        exes.sort();
        exes.dedup();
        if outbound.is_none() {
            log_warn(format!(
                "sing-box: hardcoded DoH/DoT of {} rejected: assigned node is not running",
                truncated(&exes.join(", "))
            ));
        }
        rules.extend(hardcoded_doh_rules(
            Some(&exes),
            network,
            outbound.as_deref(),
        ));
    }

    // 7. Per-app proxy/direct rules, with udp_boost as a UDP-only rule
    //    placed before the app's main rule.
    for (svc, exes) in &ordered {
        let Some(rule) = store.app_rules.get(&svc.id) else {
            continue;
        };
        if exes.is_empty() {
            // Domain-only service: handled by the domain rules below.
            continue;
        }
        match rule.action {
            RoutingAction::Block => {} // already emitted above
            RoutingAction::Proxy
                if rule.effective_routing_mode(
                    svc,
                    store
                        .app_rules
                        .get("overwatch2")
                        .is_some_and(|r| r.action == RoutingAction::Proxy),
                ) == AppRoutingMode::Shunt =>
            {
                // PC-Shunt selective routing for this app (crate::shunt):
                // gameplay UDP ranges direct, other UDP + game TCP ports +
                // listed domains via the assigned config, rest direct.
                // Proxied categories reject when the assigned node is down;
                // direct categories stay direct either way.
                let out = assigned_outbound(rule, tag_map, active_tag);
                let direct_ranges: Vec<String> = crate::shunt::SHUNT_UDP_DIRECT_RANGES
                    .iter()
                    .map(|(lo, hi)| format!("{lo}:{hi}"))
                    .collect();
                rules.push(json!({
                    "process_path_regex": exes, "network": "udp",
                    "port_range": direct_ranges, "outbound": "direct",
                }));
                rules.push(verdict(
                    json!({"process_path_regex": exes, "network": "udp"}),
                    out.as_deref(),
                ));
                rules.push(verdict(
                    json!({
                        "process_path_regex": exes, "network": "tcp",
                        "port": crate::shunt::SHUNT_TCP_PROXY_PORTS,
                    }),
                    out.as_deref(),
                ));
                rules.push(verdict(
                    json!({
                        "process_path_regex": exes, "network": "tcp",
                        "domain_suffix": crate::shunt::SHUNT_DOMAINS,
                    }),
                    out.as_deref(),
                ));
                rules.push(json!({"process_path_regex": exes, "outbound": "direct"}));
                // Shunt domains are per-app only: svc.domains were not
                // added to the global domain rules (that would proxy
                // other programs).
            }
            RoutingAction::Proxy => {
                // Per-protocol routes. A config-routed protocol rejects
                // when its node is down; a direct protocol stays direct.
                let effective_mode = rule.effective_routing_mode(
                    svc,
                    store
                        .app_rules
                        .get("overwatch2")
                        .is_some_and(|r| r.action == RoutingAction::Proxy),
                );
                let (tcp_cfg, udp_cfg) = match effective_mode {
                    AppRoutingMode::Full => (true, true),
                    AppRoutingMode::GameplayDirect => (true, false),
                    AppRoutingMode::Custom => (
                        rule.tcp_route == ProtocolRoute::Config,
                        rule.udp_route == ProtocolRoute::Config,
                    ),
                    AppRoutingMode::Shunt => unreachable!("handled above"),
                };
                let custom = effective_mode == AppRoutingMode::Custom;
                let tcp_out = if custom {
                    proto_outbound(rule, &rule.tcp_node_id, tag_map, active_tag)
                } else {
                    assigned_outbound(rule, tag_map, active_tag)
                };
                let udp_out = if custom {
                    proto_outbound(rule, &rule.udp_node_id, tag_map, active_tag)
                } else {
                    assigned_outbound(rule, tag_map, active_tag)
                };
                if tcp_cfg && udp_cfg && tcp_out == udp_out {
                    rules.push(verdict(json!({"process_path_regex": exes}), tcp_out.as_deref()));
                } else {
                    rules.push(verdict(
                        json!({"process_path_regex": exes, "network": "tcp"}),
                        if tcp_cfg {
                            tcp_out.as_deref()
                        } else {
                            Some("direct")
                        },
                    ));
                    rules.push(verdict(
                        json!({"process_path_regex": exes, "network": "udp"}),
                        if udp_cfg {
                            udp_out.as_deref()
                        } else {
                            Some("direct")
                        },
                    ));
                }
            }
            RoutingAction::Direct => {
                if rule.udp_boost {
                    let out = assigned_outbound(rule, tag_map, active_tag);
                    rules.push(verdict(
                        json!({"process_path_regex": exes, "network": "udp"}),
                        out.as_deref(),
                    ));
                }
                rules.push(json!({"process_path_regex": exes, "outbound": "direct"}));
            }
        }
    }

    // 8. Service domain rules (browser traffic to selected sites, and
    //    domain-only services). Needs the sniff rule above.
    rules.extend(domain_route_rules(&domain_groups, false));

    // 9. Custom Include rules, in user order: they only catch traffic no
    //    explicit app verdict claimed, and ride the active node
    //    (rejecting when there is none, never leaking direct).
    for rule in store
        .custom_rules
        .iter()
        .filter(|r| r.list_type == RuleListType::Include)
    {
        if let Some(value) = custom_route_rule(rule, active_tag, true) {
            rules.push(value);
        }
    }

    // Global hardcoded DoH/DoT, last before `route.final`: only when the
    // user asked for everything (Full routing) or for remote DNS
    // (RemoteDns) — then an unlisted app's baked-in resolver must follow
    // the active node too (reject when there is none, mirroring the
    // remote-DNS sink), instead of resolving around the tunnel. In
    // Split+SplitDns/DirectDns it is deliberately absent: unlisted and
    // direct traffic, its DoH included, stays direct by the user's
    // split choice, and forcing it through the node would give direct
    // connections remote-geo DNS answers. Explicit verdicts above
    // (direct app, custom exclude, assigned app) still win either way.
    if !split || settings.dns_mode == DnsMode::RemoteDns {
        if active_tag.is_none() {
            log_warn(
                "sing-box: hardcoded DoH/DoT rejected: no active node in Full/RemoteDns mode"
                    .to_string(),
            );
        }
        rules.extend(hardcoded_doh_rules(None, None, active_tag));
    }

    TunRules {
        rules,
        domain_groups,
    }
}

fn regex_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if "\\.+*?()|[]{}^$#&-~".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// DNS server tag for remote DoH detoured via `outbound`. The active node
/// keeps the historical `remote` tag; an assigned node gets its own server
/// so its apps' names exit through the same node as their traffic; a
/// missing node gets `remote-block`, detoured via the dead sink outbound.
fn remote_dns_tag(outbound: Option<&str>, active_tag: Option<&str>) -> String {
    match outbound {
        None => "remote-block".to_string(),
        Some(tag) if Some(tag) == active_tag => "remote".to_string(),
        Some(tag) => format!("remote-{tag}"),
    }
}

/// DNS configuration.
///
/// Servers:
/// - `bootstrap`: bare-IP DoH used *only* to resolve proxy-server (and
///   remote-DoH) hostnames — via each outbound's `domain_resolver`, the
///   remote servers' `domain_resolver`, and `route.default_domain_resolver`
///   in TUN mode. It is never the final server and no DNS rule points at
///   it, so general names never fall back to it.
/// - `remote` / `remote-<tag>`: the user's remote DoH detoured via the
///   active / assigned node. When that node is not running the detour is
///   the dead `block` sink: queries fail instead of leaking direct. There
///   is deliberately no direct fallback for remote DNS while connected.
/// - `direct-dns`: the user's `direct_dns` resolver (default 1.1.1.1,
///   PassWall2-style plain DNS) explicitly detoured `direct`, for traffic
///   the user routed direct; transport from `direct_dns_strategy`
///   (`tcp` = TCP only; `udp`/`tcp-udp` = UDP, whose sing-box transport
///   already retries truncated answers over TCP, so the two are the same
///   server here). A separate tag from `bootstrap` so the two roles can
///   never be confused. (`local` cannot serve this in TUN: strict_route
///   funnels the system resolver back into the TUN and the stack
///   deadlocks.) Direct names are therefore plaintext to `direct_dns`;
///   remote names stay DoH through the tunnel — that split is the point
///   of the two settings. The bootstrap endpoint stays derived DoH (the
///   remote endpoint when it is a bare IP, else 1.1.1.1) so proxy-server
///   hostnames never leak to the plain direct resolver.
/// - `local` (non-TUN only): system resolver for split traffic.
///
/// AAAA/strategy, consistent with routing: with `ipv6_protection` on,
/// global IPv6 is rejected at the route level, so AAAA queries are
/// answered locally with an empty NOERROR (the name is not even sent
/// upstream) and the DNS strategy is `ipv4_only` for internal resolution
/// (proxy-server / DoH-host / outbound domains) — no AAAA answer can
/// make an app or the core dial around the IPv6 guard. With protection
/// off, IPv6 is captured by the TUN and follows the same route rules as
/// IPv4 (proxied in Full, direct in Split), so AAAA is answered normally
/// and the strategy is only `prefer_ipv4`: v6-only hosts must still
/// resolve. HTTPS/SVCB (type 65) answers can still carry an `ipv6hint`
/// under protection; the route-level 2000::/3 reject is the backstop
/// (suppressing type 65 would also kill ECH).
///
/// `reverse_mapping` (TUN) is the ipset analogue: answers to hijacked
/// queries are remembered IP -> domain, so a later connection to that IP
/// can match domain route rules even without SNI. Per-server DNS cache
/// (the sing-box 1.14 default; the old independent_cache flag is
/// deprecated there) keeps remote (per assigned node), direct and
/// bootstrap answers from polluting each other.
///
/// Per-process limitation: on Windows most name resolution happens in the
/// DNS Client service (svchost.exe), not in the originating app, so
/// `process_name` DNS rules often match nothing. They are kept for apps
/// that resolve in-process, and the domain rules below are the practical
/// fallback — including DNS-only domain rules for shunt services (their
/// domains get no global route rule, but svchost queries for them still
/// resolve via the assigned node). A proxied app resolving an unlisted
/// domain in SplitDns mode can still get a direct-dns answer (the
/// connection itself still follows the per-app route rule). RemoteDns
/// mode avoids that by sending every query through the tunnel.
///
/// Every remote DNS rule carries `remove_client_subnet: true` (a DNS
/// *rule* field; validated on the pinned extended + stock cores): an
/// EDNS Client Subnet option naming the real client network would make
/// the resolver geolocate answers by the direct origin instead of the
/// tunnel exit — the region-split shape (far-away game servers, dead
/// voice) this exists to prevent. When the final server is `remote`, a
/// catch-all remote rule applies the same stripping to unmatched names.
#[allow(clippy::too_many_arguments)]
fn dns_config(
    settings: &ProxySettings,
    store: &Store,
    catalog: &[ServiceApp],
    active_tag: Option<&str>,
    tag_map: &std::collections::HashMap<String, String>,
    domain_groups: &[DomainGroup],
    tun: bool,
    split: bool,
) -> Value {
    let (doh_host, doh_port, doh_path) = parse_doh(&settings.remote_dns);
    let doh_is_ip = doh_host.parse::<std::net::IpAddr>().is_ok();
    // Bootstrap/direct endpoint: the DoH server itself when it is already
    // a bare IP, else a well-known bare-IP resolver. A hostname here would
    // need resolving before the tunnel exists — the loop this avoids.
    let (bare_host, bare_port, bare_path) = if doh_is_ip {
        (doh_host.clone(), doh_port, doh_path.clone())
    } else {
        ("1.1.1.1".to_string(), None, "/dns-query".to_string())
    };

    let mut dns_rules: Vec<Value> = Vec::new();
    // Outbounds that need their own remote DNS server.
    let mut referenced: Vec<Option<String>> = Vec::new();
    let reference = |outbound: &Option<String>, referenced: &mut Vec<Option<String>>| {
        if !referenced.contains(outbound) {
            referenced.push(outbound.clone());
        }
    };

    if tun {
        // Blocked domains do not even resolve: resolving them through
        // remote/direct DNS would leak the name the user blocked.
        let mut blocked_domains: Vec<String> = domain_groups
            .iter()
            .filter(|g| g.verdict == DomainVerdict::Block)
            .flat_map(|g| g.domains.iter().cloned())
            .collect();
        for rule in store
            .custom_rules
            .iter()
            .filter(|r| r.list_type == RuleListType::Block && r.rule_type == RuleType::Domain)
        {
            if let Some(DomainPattern::Suffix(domain)) = parse_domain_pattern(&rule.pattern) {
                blocked_domains.push(domain);
            }
        }
        blocked_domains.sort();
        blocked_domains.dedup();
        if !blocked_domains.is_empty() {
            dns_rules.push(json!({"domain_suffix": blocked_domains, "action": "reject"}));
        }
    }

    if settings.ipv6_protection {
        // Global IPv6 is blocked at the route level (TUN) / not captured
        // (mixed); do not hand out AAAA records apps can only waste time
        // or leak around the guard with (Windows dials v6 first). Empty
        // NOERROR answered locally: the queried name is not sent upstream
        // at all. After the blocked-domain reject above, so blocked names
        // are rejected for every query type; before every server rule, so
        // no remote/direct/local answer can reintroduce AAAA. Applies in
        // DirectDns mode too — it is a family guard, not a server choice.
        dns_rules.push(json!({"query_type": [28], "action": "predefined", "rcode": "NOERROR"}));
    }

    if tun && settings.dns_mode != DnsMode::DirectDns {
        // Custom Block/Exclude DNS, mirroring route precedence.
        for rule in store
            .custom_rules
            .iter()
            .filter(|r| r.list_type != RuleListType::Include)
        {
            match (rule.list_type, rule.rule_type) {
                (RuleListType::Block, RuleType::Process) => {
                    if let Some(pattern) = parse_process_pattern(&rule.pattern) {
                        dns_rules.push(process_dns_rule(&pattern, None));
                    }
                }
                (RuleListType::Exclude, RuleType::Process) => {
                    if let Some(pattern) = parse_process_pattern(&rule.pattern) {
                        dns_rules.push(process_dns_rule(&pattern, Some("direct-dns")));
                    }
                }
                (RuleListType::Exclude, RuleType::Domain) => {
                    if let Some(pattern) = parse_domain_pattern(&rule.pattern) {
                        dns_rules.push(domain_dns_rule(&pattern, "direct-dns"));
                    }
                }
                _ => {}
            }
        }

        // Per-app process DNS via the app's assigned node (see the
        // svchost limitation above).
        let mut process_groups: Vec<(Option<String>, Vec<String>)> = Vec::new();
        for svc in catalog {
            let Some(rule) = store.app_rules.get(&svc.id) else {
                continue;
            };
            let overwatch_proxied = store
                .app_rules
                .get("overwatch2")
                .is_some_and(|r| r.action == RoutingAction::Proxy);
            let outbound = match rule.action {
                RoutingAction::Proxy => match rule.effective_routing_mode(svc, overwatch_proxied) {
                    AppRoutingMode::Custom => {
                        if rule.tcp_route == ProtocolRoute::Config {
                            Some(proto_outbound(rule, &rule.tcp_node_id, tag_map, active_tag))
                        } else if rule.udp_route == ProtocolRoute::Config {
                            Some(proto_outbound(rule, &rule.udp_node_id, tag_map, active_tag))
                        } else {
                            None
                        }
                    }
                    _ => Some(assigned_outbound(rule, tag_map, active_tag)),
                },
                RoutingAction::Direct if rule.udp_boost => {
                    Some(assigned_outbound(rule, tag_map, active_tag))
                }
                _ => None,
            };
            let Some(outbound) = outbound else { continue };
            let exes = valid_executables(svc, false);
            if exes.is_empty() {
                continue;
            }
            reference(&outbound, &mut referenced);
            match process_groups.iter_mut().find(|(o, _)| *o == outbound) {
                Some((_, group)) => group.extend(exes),
                None => process_groups.push((outbound, exes)),
            }
        }
        for (outbound, mut exes) in process_groups {
            exes.sort();
            exes.dedup();
            let server = remote_dns_tag(outbound.as_deref(), active_tag);
            dns_rules.push(json!({
                "process_path_regex": exes,
                "server": server,
                "remove_client_subnet": true,
            }));
        }

        // Service domains via their assigned node, most specific
        // first (same specificity rule as the route rules).
        let mut domain_entries: Vec<(&str, &DomainVerdict)> = domain_groups
            .iter()
            .filter(|g| g.verdict != DomainVerdict::Block)
            .flat_map(|g| g.domains.iter().map(move |d| (d.as_str(), &g.verdict)))
            .collect();
        domain_entries.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(b.0)));
        let mut claimed_dns_domains: std::collections::HashSet<String> = domain_groups
            .iter()
            .flat_map(|g| g.domains.iter().cloned())
            .collect();
        for (domain, verdict) in domain_entries {
            let server = match verdict {
                DomainVerdict::Direct => "direct-dns".to_string(),
                DomainVerdict::Proxy(outbound) => {
                    reference(outbound, &mut referenced);
                    remote_dns_tag(outbound.as_deref(), active_tag)
                }
                DomainVerdict::Block => unreachable!("filtered above"),
            };
            let mut rule = json!({"domain_suffix": [domain], "server": server});
            if server.starts_with("remote") {
                rule["remove_client_subnet"] = json!(true);
            }
            dns_rules.push(rule);
        }

        // Shunt services: DNS-only domain rules. Their domains claim no
        // global route rule (shunt is per-app), but on Windows the query
        // usually comes from svchost.exe, so the process rule above
        // matches nothing and the name would resolve direct (foreign-geo
        // answer, then a direct-category flow to a far server). Resolve
        // the service's own domains via its assigned node instead; the
        // connection itself still follows the per-app shunt verdict.
        let overwatch_proxied = store
            .app_rules
            .get("overwatch2")
            .is_some_and(|r| r.action == RoutingAction::Proxy);
        let mut shunt_dns: Vec<(String, Option<String>)> = Vec::new();
        for svc in catalog {
            let Some(rule) = store.app_rules.get(&svc.id) else {
                continue;
            };
            if rule.action != RoutingAction::Proxy
                || rule.effective_routing_mode(svc, overwatch_proxied)
                    != AppRoutingMode::Shunt
                || valid_executables(svc, false).is_empty()
            {
                continue;
            }
            let outbound = assigned_outbound(rule, tag_map, active_tag);
            for raw in &svc.domains {
                let Some(DomainPattern::Suffix(domain)) = parse_domain_pattern(raw) else {
                    continue;
                };
                if claimed_dns_domains.insert(domain.clone()) {
                    shunt_dns.push((domain, outbound.clone()));
                }
            }
        }
        shunt_dns.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        for (domain, outbound) in shunt_dns {
            reference(&outbound, &mut referenced);
            let server = remote_dns_tag(outbound.as_deref(), active_tag);
            dns_rules.push(json!({
                "domain_suffix": [domain],
                "server": server,
                "remove_client_subnet": true,
            }));
        }

        // Custom Include DNS last, via the active node (sink when
        // there is none), mirroring route precedence.
        for rule in store
            .custom_rules
            .iter()
            .filter(|r| r.list_type == RuleListType::Include)
        {
            let server = remote_dns_tag(active_tag, active_tag);
            match rule.rule_type {
                RuleType::Process => {
                    if let Some(pattern) = parse_process_pattern(&rule.pattern) {
                        reference(&active_tag.map(str::to_string), &mut referenced);
                        dns_rules.push(process_dns_rule(&pattern, Some(&server)));
                    }
                }
                RuleType::Domain => {
                    if let Some(pattern) = parse_domain_pattern(&rule.pattern) {
                        reference(&active_tag.map(str::to_string), &mut referenced);
                        dns_rules.push(domain_dns_rule(&pattern, &server));
                    }
                }
                // CIDR/geosite carries no DNS name to route.
                _ => {}
            }
        }
    }

    let remote_server = |tag: String, detour: &str| {
        let mut server = json!({
            "type": "https",
            "tag": tag,
            "server": doh_host,
            "path": doh_path,
            "detour": detour,
            "domain_resolver": domain_resolver("bootstrap", settings.ipv6_protection),
        });
        if let Some(port) = doh_port {
            server["server_port"] = json!(port);
        }
        server
    };
    let mut servers = vec![
        {
            let mut bootstrap = json!({
                "type": "https",
                "tag": "bootstrap",
                "server": bare_host,
                "path": bare_path,
                // Explicit: bootstrap resolution (node server hostnames)
                // must never detour through the tunnel it bootstraps.
                "detour": "direct",
            });
            if let Some(port) = bare_port {
                bootstrap["server_port"] = json!(port);
            }
            bootstrap
        },
        // Missing active node => sink detour, never direct.
        remote_server("remote".to_string(), active_tag.unwrap_or("block")),
    ];
    referenced.sort();
    for outbound in &referenced {
        let tag = remote_dns_tag(outbound.as_deref(), active_tag);
        if tag == "remote" {
            continue;
        }
        servers.push(remote_server(tag, outbound.as_deref().unwrap_or("block")));
    }
    {
        let (direct_host, direct_port) = parse_direct_dns(&settings.direct_dns);
        let mut direct_dns = json!({
            "type": match settings.direct_dns_strategy {
                DirectDnsStrategy::Tcp => "tcp",
                DirectDnsStrategy::Udp | DirectDnsStrategy::TcpUdp => "udp",
            },
            "tag": "direct-dns",
            "server": direct_host,
            "detour": "direct",
        });
        if let Some(port) = direct_port {
            direct_dns["server_port"] = json!(port);
        }
        if direct_host.parse::<std::net::IpAddr>().is_err() {
            // A hostname direct resolver needs resolving first; bootstrap
            // DoH does it without depending on the tunnel or on itself.
            direct_dns["domain_resolver"] = domain_resolver("bootstrap", settings.ipv6_protection);
        }
        servers.push(direct_dns);
    }
    if !tun {
        servers.push(json!({"type": "local", "tag": "local"}));
    }

    let final_server = if !tun {
        // Mixed-inbound only (WinDivert/SystemProxy): RemoteDns through
        // the tunnel (sink when no active node), DirectDns via the
        // user's direct resolver, SplitDns via the system resolver
        // (LAN names keep working; per-domain rules are TUN-only).
        match settings.dns_mode {
            DnsMode::RemoteDns => "remote",
            DnsMode::DirectDns => "direct-dns",
            DnsMode::SplitDns => "local",
        }
    } else {
        match settings.dns_mode {
            DnsMode::RemoteDns => "remote",
            DnsMode::DirectDns => "direct-dns",
            DnsMode::SplitDns => {
                if split {
                    "direct-dns"
                } else {
                    "remote"
                }
            }
        }
    };
    if final_server == "remote" {
        // Catch-all so unmatched names resolving via the remote final
        // also get ECS stripped (see the remove_client_subnet note).
        dns_rules.push(json!({"server": "remote", "remove_client_subnet": true}));
    }
    let mut dns = json!({
        "servers": servers,
        // See the AAAA/strategy note above: ipv4_only exactly when the
        // route level rejects global IPv6, prefer_ipv4 (v6 still usable)
        // otherwise. The frontend config preview uses the same pairing.
        "strategy": if settings.ipv6_protection { "ipv4_only" } else { "prefer_ipv4" },
        "final": final_server,
        // No independent_cache: deprecated in sing-box 1.14 (per-server
        // cache is the default there) and removed in 1.16, so emitting it
        // would break the pinned core's successor. Remote-per-node /
        // direct / bootstrap answers stay separated by the 1.14 default.
    });
    if tun {
        // Answers to hijacked queries populate the IP -> domain map used
        // by domain route rules (the ipset analogue).
        dns["reverse_mapping"] = json!(true);
    }
    if !dns_rules.is_empty() {
        dns["rules"] = json!(dns_rules);
    }
    dns
}

fn process_dns_rule(pattern: &ProcessPattern, server: Option<&str>) -> Value {
    let mut rule = match pattern {
        ProcessPattern::Name(name) => json!({"process_path_regex": [process_path_regex(name)]}),
        ProcessPattern::PathRegex(regex) => json!({"process_path_regex": [regex]}),
    };
    match server {
        Some(server) => {
            rule["server"] = json!(server);
            if server.starts_with("remote") {
                rule["remove_client_subnet"] = json!(true);
            }
        }
        None => rule["action"] = json!("reject"),
    }
    rule
}

fn domain_dns_rule(pattern: &DomainPattern, server: &str) -> Value {
    let mut rule = match pattern {
        DomainPattern::Suffix(domain) => {
            json!({"domain_suffix": [domain], "server": server})
        }
        DomainPattern::Exact(domain) => json!({"domain": [domain], "server": server}),
        DomainPattern::Keyword(keyword) => {
            json!({"domain_keyword": [keyword], "server": server})
        }
    };
    if server.starts_with("remote") {
        rule["remove_client_subnet"] = json!(true);
    }
    rule
}

/// Split "https://1.1.1.1/dns-query" into ("1.1.1.1", None, "/dns-query"),
/// honouring an explicit port. Anything unparseable falls back to
/// Cloudflare DoH with a log line instead of emitting a broken server.
fn parse_doh(url: &str) -> (String, Option<u16>, String) {
    let fallback = || ("1.1.1.1".to_string(), None, "/dns-query".to_string());
    let rest = url
        .trim()
        .strip_prefix("https://")
        .or_else(|| url.trim().strip_prefix("http://"));
    let Some(rest) = rest else {
        if !url.trim().is_empty() {
            log_warn(format!(
                "sing-box: ignoring invalid remote DNS URL {:?}",
                truncated(url)
            ));
        }
        return fallback();
    };
    let (authority, path) = match rest.split_once('/') {
        Some((authority, path)) => (authority, format!("/{path}")),
        None => (rest, "/dns-query".to_string()),
    };
    if path.chars().any(|c| c.is_whitespace() || c.is_control()) {
        log_warn(format!(
            "sing-box: ignoring remote DNS URL with invalid path {:?}",
            truncated(url)
        ));
        return fallback();
    }
    // Authority is host, host:port, [ipv6] or [ipv6]:port. Userinfo is
    // not a DoH feature; reject it rather than guessing.
    if authority.contains('@') {
        log_warn("sing-box: ignoring remote DNS URL with userinfo".to_string());
        return fallback();
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        match stripped.split_once(']') {
            Some((host, "")) => (host.to_string(), None),
            Some((host, rest)) => match rest.strip_prefix(':').and_then(|p| p.parse().ok()) {
                Some(port) => (host.to_string(), Some(port)),
                None => return fallback(),
            },
            None => return fallback(),
        }
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        match port.parse::<u16>() {
            Ok(port) if port != 0 => (host.to_string(), Some(port)),
            _ => return fallback(),
        }
    } else {
        (authority.to_string(), None)
    };
    match normalized_host(&host) {
        Ok(host) => (host, port, path),
        Err(_) => {
            log_warn(format!(
                "sing-box: ignoring remote DNS URL with invalid host {:?}",
                truncated(url)
            ));
            fallback()
        }
    }
}

/// Split the `direct_dns` setting ("1.1.1.1", "1.1.1.1:5353",
/// "[2606:4700:4700::1111]:53", "dns.example.com") into (host, port).
/// Anything unparseable falls back to 1.1.1.1 with a log line instead of
/// emitting a server sing-box would reject wholesale. Settings validation
/// already rejects most bad shapes; this is the config-generation guard.
fn parse_direct_dns(value: &str) -> (String, Option<u16>) {
    let fallback = || ("1.1.1.1".to_string(), None);
    let value = value.trim();
    if value.is_empty() {
        return fallback();
    }
    let (host, port) = if let Some(stripped) = value.strip_prefix('[') {
        match stripped.split_once(']') {
            Some((host, "")) => (host.to_string(), None),
            Some((host, rest)) => match rest
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .filter(|p| *p != 0)
            {
                Some(port) => (host.to_string(), Some(port)),
                None => return fallback(),
            },
            None => return fallback(),
        }
    } else if let Some((host, port)) = value.rsplit_once(':') {
        // A bare IPv6 literal has many colons and no port; only treat the
        // tail as a port when the head is not itself an IPv6 address.
        if value.parse::<std::net::IpAddr>().is_ok() {
            (value.to_string(), None)
        } else {
            match port.parse::<u16>() {
                Ok(port) if port != 0 => (host.to_string(), Some(port)),
                _ => return fallback(),
            }
        }
    } else {
        (value.to_string(), None)
    };
    match normalized_host(&host) {
        Ok(host) => (host, port),
        Err(_) => {
            log_warn(format!(
                "sing-box: ignoring invalid direct DNS {:?}",
                truncated(value)
            ));
            fallback()
        }
    }
}

fn wireguard_endpoint(
    node: &ProxyNode,
    tag: &str,
    ipv6_protection: bool,
    resolver: &str,
) -> Result<Value> {
    let f = node.manual_fields.clone().unwrap_or_default();
    let pk = non_empty(&f.peer_public_key)
        .context_missing("peer public key")?
        .to_string();
    let private_key = non_empty(&f.private_key)
        .context_missing("private key")?
        .to_string();
    // Bare IPs get a host prefix; sing-box endpoint addresses are CIDRs.
    let address: Vec<String> = non_empty(&f.local_address)
        .unwrap_or("10.8.0.2/32")
        .split(',')
        .filter_map(|part| parse_cidr_pattern(part.trim()))
        .collect();
    let allowed_ips: Vec<String> = non_empty(&f.allowed_ips)
        .map(|raw| {
            raw.split(',')
                .filter_map(|part| parse_cidr_pattern(part.trim()))
                .collect::<Vec<_>>()
        })
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| vec!["0.0.0.0/0".to_string(), "::/0".to_string()]);
    let mut peer = json!({
        "address": normalized_host(&node.host).map_err(anyhow::Error::msg)?,
        "port": node.port,
        "public_key": std_b64_key(&pk),
        "allowed_ips": allowed_ips,
        "persistent_keepalive_interval": 25,
    });
    if let Some(psk) = non_empty(&f.preshared_key) {
        peer["pre_shared_key"] = json!(std_b64_key(psk));
    }
    Ok(json!({
        "type": "wireguard",
        "tag": tag,
        "mtu": f.mtu.unwrap_or(1280),
        "address": address,
        "private_key": std_b64_key(&private_key),
        "peers": [peer],
        // Peer hostname resolution, same rule as proxy outbounds.
        "domain_resolver": domain_resolver(resolver, ipv6_protection),
    }))
}

/// Modern replacement for the legacy dial `domain_strategy` field
/// (deprecated in sing-box 1.12, removed in 1.14 — emitting it makes
/// `sing-box check` reject the whole config unless
/// ENABLE_DEPRECATED_LEGACY_DOMAIN_STRATEGY_OPTIONS is set): the
/// strategy now rides on `domain_resolver` next to the DNS server tag
/// that resolves the dialed hostname.
fn domain_resolver(server: &str, ipv6_protection: bool) -> Value {
    json!({
        "server": server,
        "strategy": if ipv6_protection { "ipv4_only" } else { "prefer_ipv4" },
    })
}

fn outbound(node: &ProxyNode, tag: &str, ipv6_protection: bool, resolver: &str) -> Result<Value> {
    let f = node.manual_fields.clone().unwrap_or_default();
    let server = normalized_host(&node.host).map_err(anyhow::Error::msg)?;
    let server = server.as_str();
    let port = node.port;

    let base = match node.protocol {
        ProtocolType::Vless => vless_outbound(&f, server, port, tag),
        ProtocolType::Vmess => vmess_outbound(&f, server, port, tag),
        ProtocolType::Trojan => trojan_outbound(&f, server, port, tag),
        ProtocolType::Shadowsocks => ss_outbound(&f, server, port, tag),
        ProtocolType::Hysteria2 => hysteria2_outbound(&f, server, port, tag),
        // WireGuard never reaches here: config() emits it as an endpoint.
        ProtocolType::WireGuard => unreachable!("wireguard is an endpoint"),
        ProtocolType::Socks5 => socks_outbound(&f, server, port, tag, false),
        ProtocolType::Http => socks_outbound(&f, server, port, tag, true),
    };
    let mut base = base?;
    // Bounded dial: a filtered/dead server (the 9443 wsarecv timeout
    // shape) must surface as an error in seconds, not hang the gate.
    // ipv4_only: with IPv6 protection on, a server hostname resolving
    // to AAAA first must not waste the dial on a v6 timeout.
    base["connect_timeout"] = json!("10s");
    // Server hostname resolution: bootstrap DoH in TUN mode (never
    // the tunnel it creates), local system resolver outside TUN
    // (direct DoH is blocked on filtered networks; v0.6.5 regression).
    // ipv4_only with protection on; prefer_ipv4 with it off, so a
    // dual-stack server dials IPv4 first and only falls back to IPv6
    // when there is no A record.
    base["domain_resolver"] = domain_resolver(resolver, ipv6_protection);
    Ok(base)
}

/// Certificate pins arrive as hex (pinSHA256=/pcs=) or base64; sing-box
/// wants base64 of the 32-byte SHA-256.
fn pin_to_b64(pin: &str) -> Option<String> {
    use base64::Engine;
    let pin = pin.trim();
    if pin.len() == 64 && pin.chars().all(|c| c.is_ascii_hexdigit()) {
        let bytes: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&pin[i * 2..i * 2 + 2], 16).ok())
            .collect::<Option<Vec<_>>>()?;
        return Some(base64::engine::general_purpose::STANDARD.encode(bytes));
    }
    decode_b64_flexible(pin)
        .filter(|b| b.len() == 32)
        .map(|b| base64::engine::general_purpose::STANDARD.encode(b))
}

/// WireGuard / SS-2022 keys must be standard base64 for the core; share
/// links sometimes carry the URL-safe alphabet, which sing-box rejects
/// ("illegal base64 data") even though our validator accepts it.
fn std_b64_key(raw: &str) -> String {
    use base64::Engine;
    match decode_b64_flexible(raw) {
        Some(bytes) if bytes.len() == 32 => base64::engine::general_purpose::STANDARD.encode(bytes),
        _ => raw.to_string(),
    }
}

fn tls_block(f: &ManualProtocolFields, server: &str) -> Value {
    // record_fragment only: full TLS `fragment` costs ~500ms per
    // connection (measured) and breaks some CDNs; record-level splitting
    // keeps the SNI-obscuring benefit without the delay. Reality
    // handshakes are uTLS-shaped already; fragmenting them is not part
    // of the Reality protocol and can break strict servers.
    // WS nodes are almost always CDN-fronted (Cloudflare): record
    // fragmentation there makes the edge hang the TLS/WS handshake
    // (Berlin-CF: established TCP, then wsarecv timeout, while Xray
    // without fragmentation works). Keep it for direct TCP TLS only.
    let mut tls = if f.tls == Some(TlsKind::Reality)
        || f.transport == Some(crate::models::TransportKind::Ws)
    {
        json!({"enabled": true})
    } else {
        json!({"enabled": true, "record_fragment": true})
    };
    if let Some(alpn) = sanitized_alpn(f) {
        tls["alpn"] = json!(alpn);
    }
    if let Some(pin) = non_empty(&f.pin_sha256) {
        if let Some(b64) = pin_to_b64(pin) {
            tls["certificate_public_key_sha256"] = json!([b64]);
        }
    }
    match normalized_sni(f) {
        Some(sni) => tls["server_name"] = json!(sni),
        // No SNI in the link: default to the server hostname so cert
        // verification has a name. For an IP server there is no name to
        // invent — sing-box/Go then verifies against the IP SAN, and a
        // panel cert for a domain needs sni= in the link (or insecure).
        None if server.parse::<std::net::IpAddr>().is_err() => {
            tls["server_name"] = json!(server.trim_end_matches('.'));
        }
        None => {}
    }
    if f.allow_insecure.unwrap_or(false) && f.tls != Some(TlsKind::Reality) {
        tls["insecure"] = json!(true);
    }
    if let Some(fp) = valid_fingerprint(f) {
        tls["utls"] = json!({"enabled": true, "fingerprint": fp});
    }
    if f.tls == Some(TlsKind::Reality) {
        if let Some(pbk) = non_empty(&f.public_key) {
            let mut reality = json!({"enabled": true, "public_key": pbk});
            if let Some(sid) = non_empty(&f.short_id) {
                reality["short_id"] = json!(sid);
            }
            tls["reality"] = reality;
            // sing-box refuses to start a reality client without uTLS;
            // an absent OR invalid fingerprint defaults to chrome.
            if valid_fingerprint(f).is_none() {
                tls["utls"] = json!({"enabled": true, "fingerprint": "chrome"});
            }
        }
    }
    tls
}

/// WebSocket path with Xray's `?ed=<bytes>` early-data marker split out:
/// sing-box wants max_early_data + early_data_header_name and a clean
/// path; leaving `?ed=` in the path makes the server 404 the upgrade.
fn ws_path_early_data(raw: &str) -> (String, Option<u32>) {
    let Some((path, query)) = raw.split_once('?') else {
        return (raw.to_string(), None);
    };
    let mut early = None;
    let mut kept: Vec<&str> = Vec::new();
    for part in query.split('&') {
        match part.split_once('=') {
            Some(("ed", value)) => {
                early = value.trim().parse::<u32>().ok().filter(|v| *v > 0);
            }
            _ => kept.push(part),
        }
    }
    let path = if kept.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{}", kept.join("&"))
    };
    (path, early)
}

fn transport_block(f: &ManualProtocolFields) -> Option<Value> {
    match f.transport {
        Some(crate::models::TransportKind::Ws) => {
            let mut t = json!({"type": "ws"});
            if let Some(path) = non_empty(&f.obfs_password) {
                let (path, early) = ws_path_early_data(path);
                t["path"] = json!(path);
                if let Some(early) = early {
                    t["max_early_data"] = json!(early);
                    t["early_data_header_name"] = json!("Sec-WebSocket-Protocol");
                }
            }
            if let Some(host) = non_empty(&f.obfs) {
                t["headers"] = json!({"Host": host.trim_end_matches('.')});
            }
            Some(t)
        }
        Some(crate::models::TransportKind::Grpc) => {
            let mut t = json!({"type": "grpc"});
            if let Some(svc) = non_empty(&f.obfs_password) {
                // Panels write serviceName with a leading slash; the
                // gRPC service name itself has none.
                t["service_name"] = json!(svc.trim_start_matches('/'));
            }
            Some(t)
        }
        Some(crate::models::TransportKind::H2) => {
            // sing-box "http" transport: host is a list, path is the
            // request path. Emitting a bare {"type":"http"} dialed the
            // server with no authority/path and silently failed.
            let mut t = json!({"type": "http"});
            if let Some(host) = non_empty(&f.obfs) {
                let hosts: Vec<String> = host
                    .split(',')
                    .map(|h| h.trim().trim_end_matches('.').to_string())
                    .filter(|h| !h.is_empty())
                    .collect();
                if !hosts.is_empty() {
                    t["host"] = json!(hosts);
                }
            }
            if let Some(path) = non_empty(&f.obfs_password) {
                t["path"] = json!(path);
            }
            Some(t)
        }
        Some(crate::models::TransportKind::Xhttp) => {
            // XHTTP needs sing-box-extended, which rejects an unset padding
            // range. 100-1000 is Xray's default.
            let mut t = json!({"type": "xhttp", "x_padding_bytes": "100-1000"});
            if let Some(path) = non_empty(&f.obfs_password) {
                t["path"] = json!(path);
            }
            if let Some(host) = non_empty(&f.obfs) {
                t["host"] = json!(host.trim_end_matches('.'));
            }
            if let Some(mode) = non_empty(&f.xhttp_mode) {
                let mode = mode.to_ascii_lowercase();
                // "stat" is Xray-only and fatal on the extended core;
                // dropping it falls back to auto negotiation.
                if mode != "stat" {
                    t["mode"] = json!(mode);
                }
            }
            Some(t)
        }
        _ => None,
    }
}

/// XUDP packet encoding on every VLESS/VMess outbound, all transports
/// (plain TCP and Vision included): without it UDP over a stream
/// transport (ws/grpc/xhttp/h2) silently dies while TCP works — the
/// exact "connected but game won't enter / voice dead" shape — and on
/// plain TCP it keeps one stable UDP association identity per socket
/// instead of per-destination packet-addr sessions. Validated on the
/// pinned extended + stock sing-box (`sing-box check`, 2026-12-28),
/// Vision flow included.
fn add_packet_encoding(o: &mut Value, _f: &ManualProtocolFields) {
    o["packet_encoding"] = json!("xudp");
}

fn vless_outbound(f: &ManualProtocolFields, server: &str, port: u16, tag: &str) -> Result<Value> {
    let uuid = f.uuid.clone().context_missing("uuid")?;
    let mut o = json!({
        "type": "vless", "tag": tag, "server": server, "server_port": port, "uuid": uuid,
    });
    // Vision flow is TCP-only.
    if matches!(f.transport, None | Some(crate::models::TransportKind::Tcp)) {
        if let Some(flow) = &f.flow {
            if !flow.is_empty() {
                o["flow"] = json!(flow);
            }
        }
    }
    // VLESS Encryption (mlkem768x25519plus...) from encryption= — only
    // when well-formed (validate_node already skipped garbage nodes;
    // this keeps a manual-UI cipher leftover out of the config).
    if let Some(enc) = non_empty(&f.cipher).filter(|e| valid_vless_encryption(e)) {
        o["encryption"] = json!(enc);
    }
    add_packet_encoding(&mut o, f);
    match f.tls {
        Some(crate::models::TlsKind::Tls) | Some(crate::models::TlsKind::Reality) => {
            o["tls"] = tls_block(f, server);
        }
        _ => {
            o["tls"] = json!({"enabled": false});
        }
    }
    if let Some(t) = transport_block(f) {
        o["transport"] = t;
    }
    Ok(o)
}

fn vmess_outbound(f: &ManualProtocolFields, server: &str, port: u16, tag: &str) -> Result<Value> {
    let uuid = f.uuid.clone().context_missing("uuid")?;
    let mut o = json!({
        "type": "vmess", "tag": tag, "server": server, "server_port": port, "uuid": uuid,
        // VMess AEAD only. auto/none/zero are legacy spellings panels
        // emit; sing-box accepts them in `check` but then fails to
        // connect silently. aes-128-gcm is what AEAD servers negotiate.
        "security": match non_empty(&f.cipher)
            .map(|c| c.to_ascii_lowercase())
            .as_deref()
        {
            Some("chacha20-poly1305") => "chacha20-poly1305",
            _ => "aes-128-gcm",
        },
        // alter_id > 0 is the pre-AEAD scheme; never emit it.
        "alter_id": 0,
    });
    match f.tls {
        Some(TlsKind::Tls) | Some(TlsKind::Reality) => {
            o["tls"] = tls_block(f, server);
        }
        _ => {
            o["tls"] = json!({"enabled": false});
        }
    }
    if let Some(t) = transport_block(f) {
        o["transport"] = t;
    }
    add_packet_encoding(&mut o, f);
    Ok(o)
}

fn trojan_outbound(f: &ManualProtocolFields, server: &str, port: u16, tag: &str) -> Result<Value> {
    let password = f.password.clone().context_missing("password")?;
    // Trojan implies TLS, but security=none / security=reality links are
    // real: respect f.tls instead of always wrapping in TLS.
    let tls = if f.tls == Some(TlsKind::None) {
        json!({"enabled": false})
    } else {
        tls_block(f, server)
    };
    let mut o = json!({
        "type": "trojan", "tag": tag, "server": server, "server_port": port, "password": password,
        "tls": tls,
    });
    if let Some(t) = transport_block(f) {
        o["transport"] = t;
    }
    // No packet_encoding: trojan has no such field (UDP is native to the
    // protocol) and sing-box rejects unknown fields at startup.
    Ok(o)
}

fn ss_outbound(f: &ManualProtocolFields, server: &str, port: u16, tag: &str) -> Result<Value> {
    let method = non_empty(&f.cipher).context_missing("cipher")?;
    let method = method.to_ascii_lowercase();
    let mut o = json!({
        "type": "shadowsocks", "tag": tag, "server": server, "server_port": port,
        "method": method,
    });
    if method != "none" {
        let password = f.password.clone().context_missing("password")?;
        // 2022-blake3 keys are base64; normalize URL-safe links.
        o["password"] = json!(if method.starts_with("2022-") {
            std_b64_key(&password)
        } else {
            password
        });
    }
    if let Some(plugin) = non_empty(&f.plugin) {
        o["plugin"] = json!(crate::import::uri::normalize_ss_plugin(plugin));
        if let Some(opts) = non_empty(&f.plugin_opts) {
            o["plugin_opts"] = json!(opts);
        }
    }
    Ok(o)
}

fn hysteria2_outbound(
    f: &ManualProtocolFields,
    server: &str,
    port: u16,
    tag: &str,
) -> Result<Value> {
    let mut o = json!({
        "type": "hysteria2", "tag": tag, "server": server, "server_port": port,
        "tls": {"enabled": true},
    });
    // Port hopping (mport): server_ports ranges replace the single port
    // as the dial target set; hop_interval is a duration string.
    if let Some(ports) = non_empty(&f.server_ports).and_then(parse_server_ports) {
        o["server_ports"] = json!(ports);
        if let Some(hop) = non_empty(&f.hop_interval) {
            let hop = hop.trim();
            o["hop_interval"] = json!(if hop.chars().all(|c| c.is_ascii_digit()) {
                format!("{hop}s")
            } else {
                hop.to_string()
            });
        }
    }
    if let Some(pw) = &f.password {
        if !pw.is_empty() {
            o["password"] = json!(pw);
        }
    }
    match normalized_sni(f) {
        Some(sni) => o["tls"]["server_name"] = json!(sni),
        None if server.parse::<std::net::IpAddr>().is_err() => {
            o["tls"]["server_name"] = json!(server.trim_end_matches('.'));
        }
        None => {}
    }
    if f.allow_insecure.unwrap_or(false) {
        o["tls"]["insecure"] = json!(true);
    }
    if let Some(alpn) = sanitized_alpn(f) {
        o["tls"]["alpn"] = json!(alpn);
    }
    if let Some(pin) = non_empty(&f.pin_sha256) {
        if let Some(b64) = pin_to_b64(pin) {
            o["tls"]["certificate_public_key_sha256"] = json!([b64]);
        }
    }
    if let Some(obfs) = non_empty(&f.obfs).filter(|o| *o != "none") {
        o["obfs"] = json!({
            "type": obfs.to_ascii_lowercase(),
            "password": f.obfs_password.clone().unwrap_or_default()
        });
    }
    if let Some(up) = f.up_mbps {
        o["up_mbps"] = json!(up);
    }
    if let Some(down) = f.down_mbps {
        o["down_mbps"] = json!(down);
    }
    Ok(o)
}

fn socks_outbound(
    f: &ManualProtocolFields,
    server: &str,
    port: u16,
    tag: &str,
    http: bool,
) -> Result<Value> {
    let mut o = json!({
        "type": if http { "http" } else { "socks" },
        "tag": tag, "server": server, "server_port": port,
    });
    if !http {
        // `version` is a socks-outbound field; the http outbound has no
        // such field and sing-box rejects unknown fields.
        o["version"] = json!("5");
    }
    if let Some(u) = non_empty(&f.username) {
        o["username"] = json!(u);
    }
    if let Some(p) = f.password.as_deref().filter(|p| !p.is_empty()) {
        o["password"] = json!(p);
    }
    // https:// proxy links: HTTP CONNECT over TLS.
    if http && f.tls == Some(TlsKind::Tls) {
        let mut tls = json!({"enabled": true, "record_fragment": true});
        match normalized_sni(f) {
            Some(sni) => tls["server_name"] = json!(sni),
            None if server.parse::<std::net::IpAddr>().is_err() => {
                tls["server_name"] = json!(server.trim_end_matches('.'));
            }
            None => {}
        }
        if f.allow_insecure.unwrap_or(false) {
            tls["insecure"] = json!(true);
        }
        tls["alpn"] = json!(sanitized_alpn(f).unwrap_or_else(|| vec!["http/1.1".into()]));
        o["tls"] = tls;
    }
    Ok(o)
}

trait ContextMissing<T> {
    fn context_missing(self, name: &str) -> Result<T>;
}

impl<T> ContextMissing<T> for Option<T> {
    fn context_missing(self, name: &str) -> Result<T> {
        self.ok_or_else(|| anyhow::anyhow!("missing required field: {name}"))
    }
}

impl ProxyNode {
    pub fn protocol_name(&self) -> &'static str {
        match self.protocol {
            ProtocolType::Vless => "VLESS",
            ProtocolType::Vmess => "VMess",
            ProtocolType::Hysteria2 => "Hysteria 2",
            ProtocolType::Trojan => "Trojan",
            ProtocolType::WireGuard => "WireGuard",
            ProtocolType::Socks5 => "SOCKS5",
            ProtocolType::Http => "HTTP",
            ProtocolType::Shadowsocks => "Shadowsocks",
        }
    }
}

// Keep CoreEngine referenced to avoid unused import warnings in some builds.
const _ENGINES: [CoreEngine; 1] = [CoreEngine::SingBox];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::import::uri::parse_uri;


    #[test]
    fn process_path_regex_is_case_insensitive() {
        let v = process_path_regex("Overwatch.exe");
        assert!(v.starts_with("(?i)"), "{v}");
        assert!(v.contains("Overwatch"), "{v}");
        assert!(v.contains(r"\.exe"), "{v}");
    }

    #[test]
    fn xhttp_transport_block_is_xhttp() {
        let node = parse_uri("vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=reality&type=xhttp&path=%2Fxhttp&host=cdn.example.com&mode=packet-up&sni=www.microsoft.com&pbk=AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA&sid=abcd&fp=chrome#X")
            .unwrap()
            .unwrap();
        let cfg = config(
            &node,
            &ProxySettings::default(),
            2080,
            false,
            &Store::default(),
            &[],
        )
        .unwrap();
        let ob = &cfg["outbounds"][0];
        assert_eq!(ob["type"], "vless");
        assert_eq!(ob["transport"]["type"], "xhttp");
        assert_eq!(ob["transport"]["path"], "/xhttp");
        assert_eq!(ob["transport"]["host"], "cdn.example.com");
        assert_eq!(ob["transport"]["mode"], "packet-up");
    }

    fn svc(id: &str, exes: &[&str]) -> ServiceApp {
        ServiceApp {
            id: id.into(),
            name: id.into(),
            category: crate::models::ServiceCategory::Games,
            logo_key: String::new(),
            brand_color: String::new(),
            executables: exes.iter().map(|s| s.to_string()).collect(),
            domains: Vec::new(),
            steam_app_id: None,
            icon_url: None,
            icon_slug: None,
            udp_recommended: None,
            default_routing_mode: None,
            region_blocked: None,
            is_custom: None,
            website_only: None,
        }
    }

    #[test]
    fn tun_split_process_rules() {
        use crate::models::AppRuleState;
        let node = parse_uri("hysteria2://pass@1.2.3.4:443#X")
            .unwrap()
            .unwrap();
        let catalog = vec![
            svc("overwatch2", &["Overwatch.exe"]),
            svc("discord", &["Discord.exe"]),
        ];
        let mut store = Store::default();
        store.app_rules.insert(
            "overwatch2".into(),
            AppRuleState {
                action: RoutingAction::Proxy,
                udp_boost: false,
                bytes_down: 0,
                bytes_up: 0,
                node_id: None,
                routing_mode: AppRoutingMode::Full,
                ..Default::default()
            },
        );
        store.app_rules.insert(
            "discord".into(),
            AppRuleState {
                action: RoutingAction::Direct,
                udp_boost: true,
                bytes_down: 0,
                bytes_up: 0,
                node_id: None,
                routing_mode: AppRoutingMode::Full,
                ..Default::default()
            },
        );
        let cfg = config(
            &node,
            &ProxySettings::default(),
            2080,
            true,
            &store,
            &catalog,
        )
        .unwrap();
        assert_eq!(cfg["inbounds"][0]["stack"], "system");
        assert_eq!(cfg["inbounds"][0]["strict_route"], true);
        assert_eq!(cfg["route"]["final"], "direct");
        let rules = cfg["route"]["rules"].as_array().unwrap();
        let has = |exe: &str, network: Option<&str>, outbound: &str| {
            rules.iter().any(|r| {
                r["process_path_regex"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|v| v.as_str().is_some_and(|x| x.contains(exe.trim_end_matches(".exe")))))
                    && r["outbound"] == outbound
                    && network.map_or(r.get("network").is_none(), |n| r["network"] == n)
            })
        };
        assert!(has("Overwatch.exe", None, "user-out"));
        // udp_boost: Discord UDP via tunnel, TCP direct.
        assert!(has("Discord.exe", Some("udp"), "user-out"));
        assert!(has("Discord.exe", None, "direct"));
        // IPv6 protection must not wipe the other rules (old bug).
        assert!(rules.iter().any(|r| r["ip_cidr"][0] == "2000::/3"));
        // TUN self-address guard against the #4455 packet loop.
        assert!(rules.iter().any(|r| r["action"] == "reject"
            && r["method"] == "drop"
            && r["ip_cidr"]
                .as_array()
                .is_some_and(|a| a.iter().any(|c| c == "172.19.0.1/32"))));
        assert!(rules.len() > 5);
    }

    #[test]
    fn tun_stream_protocols_carry_udp_through_the_node() {
        use crate::models::AppRuleState;
        let catalog = vec![
            svc("discord", &["Discord.exe"]),
            svc("overwatch2", &["Overwatch.exe"]),
        ];
        let mut store = Store::default();
        store.app_rules.insert(
            "discord".into(),
            AppRuleState {
                action: RoutingAction::Direct,
                udp_boost: true,
                bytes_down: 0,
                bytes_up: 0,
                node_id: None,
                routing_mode: AppRoutingMode::Full,
                ..Default::default()
            },
        );
        store.app_rules.insert(
            "overwatch2".into(),
            AppRuleState {
                action: RoutingAction::Proxy,
                udp_boost: false,
                bytes_down: 0,
                bytes_up: 0,
                node_id: None,
                routing_mode: AppRoutingMode::Full,
                ..Default::default()
            },
        );
        // VLESS, VMess, Trojan and Shadowsocks all relay UDP (over their TCP
        // stream or natively), so nothing may force UDP around the node.
        for uri in [
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443#X",
            "trojan://pass@1.2.3.4:443#X",
            "ss://YWVzLTI1Ni1nY206cGFzcw==@1.2.3.4:443#X",
        ] {
            let node = parse_uri(uri).unwrap().unwrap();
            let cfg = config(
                &node,
                &ProxySettings::default(),
                2080,
                true,
                &store,
                &catalog,
            )
            .unwrap();
            let rules = cfg["route"]["rules"].as_array().unwrap();
            assert!(
                rules
                    .iter()
                    .all(|r| !(r["network"] == "udp" && r["outbound"] == "direct")),
                "{uri}"
            );
            assert!(
                rules
                    .iter()
                    .any(|r| r["network"] == "udp" && r["outbound"] == "user-out"),
                "{uri}"
            );
            assert!(
                rules.iter().any(|r| r["process_path_regex"][0].as_str().is_some_and(|v| v.contains("Overwatch"))
                    && r.get("network").is_none()
                    && r["outbound"] == "user-out"),
                "{uri}"
            );
        }
    }

    #[test]
    fn tls_outbounds_use_record_fragment_only() {
        for uri in [
            "vless://11111111-2222-3333-4444-555555555555@a.com:443?security=tls#X",
            "trojan://pass@a.com:443#X",
        ] {
            let node = parse_uri(uri).unwrap().unwrap();
            let cfg = config(
                &node,
                &ProxySettings::default(),
                2080,
                false,
                &Store::default(),
                &[],
            )
            .unwrap();
            // Full fragment cost ~500ms/conn; record_fragment stays.
            assert!(
                cfg["outbounds"][0]["tls"].get("fragment").is_none(),
                "{uri}"
            );
            assert_eq!(cfg["outbounds"][0]["tls"]["record_fragment"], true, "{uri}");
            assert_eq!(cfg["log"]["level"], "warn", "{uri}");
        }
    }

    #[test]
    fn tun_dns_bootstrap_does_not_loop() {
        // The whole DNS stack must bootstrap without depending on the tunnel,
        // otherwise Full mode deadlocks (system resolver -> TUN -> hijack ->
        // remote DoH -> proxy dial -> resolve proxy domain -> system resolver).
        let node = parse_uri("vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443#X")
            .unwrap()
            .unwrap();
        let cfg = config(
            &node,
            &ProxySettings::default(),
            2080,
            true,
            &Store::default(),
            &[],
        )
        .unwrap();
        let dns = &cfg["dns"];
        let bootstrap = &dns["servers"][0];
        assert_eq!(bootstrap["tag"], "bootstrap");
        assert!(bootstrap["server"]
            .as_str()
            .unwrap()
            .parse::<std::net::IpAddr>()
            .is_ok());
        assert_eq!(bootstrap["detour"], "direct"); // never via the tunnel it bootstraps
        assert_eq!(
            dns["servers"][1]["domain_resolver"],
            json!({"server": "bootstrap", "strategy": "ipv4_only"})
        );
        assert_eq!(
            cfg["route"]["default_domain_resolver"],
            json!({"server": "bootstrap", "strategy": "ipv4_only"})
        );
        // Split mode default: DNS final must not be the looping "local" server.
        // Split final is the explicit direct resolver, never bootstrap:
        // bootstrap exists only for proxy-server resolution.
        assert_eq!(dns["final"], "direct-dns");
        assert!(dns["servers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|srv| srv["tag"] == "direct-dns" && srv["detour"] == "direct"));
        // ipv6_protection is on by default: AAAA queries get an empty answer.
        let rules = dns["rules"].as_array().unwrap();
        assert!(rules
            .iter()
            .any(|r| r["query_type"][0] == 28 && r["action"] == "predefined"));
    }

    #[test]
    fn multi_node_config_gives_each_node_its_own_socks() {
        use crate::models::AppRuleState;
        let mut a = parse_uri("vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443#DE")
            .unwrap()
            .unwrap();
        a.id = "node-de".into();
        let mut b = parse_uri("hysteria2://pass@5.6.7.8:443#FI")
            .unwrap()
            .unwrap();
        b.id = "node-fi".into();
        // A broken node (no uuid) must be skipped, not kill the others.
        let mut broken = a.clone();
        broken.id = "node-broken".into();
        broken.manual_fields.as_mut().unwrap().uuid = None;

        let catalog = vec![
            svc("overwatch2", &["Overwatch.exe"]),
            svc("discord", &["Discord.exe"]),
        ];
        let mut store = Store::default();
        store.app_rules.insert(
            "overwatch2".into(),
            AppRuleState {
                action: RoutingAction::Proxy,
                udp_boost: false,
                bytes_down: 0,
                bytes_up: 0,
                node_id: Some("node-fi".into()),
                routing_mode: AppRoutingMode::Full,
                ..Default::default()
            },
        );
        store.app_rules.insert(
            "discord".into(),
            AppRuleState {
                action: RoutingAction::Direct,
                udp_boost: true,
                bytes_down: 0,
                bytes_up: 0,
                node_id: Some("node-gone".into()),
                routing_mode: AppRoutingMode::Full,
                ..Default::default()
            },
        );

        let multi = config_multi(
            &[(a, 2280), (b, 2282), (broken, 2284)],
            &[("node-xray".to_string(), 2286, "9.9.9.9".to_string())],
            "node-de",
            &ProxySettings::default(),
            true,
            &store,
            &catalog,
        );
        assert_eq!(
            multi.included,
            vec!["node-de".to_string(), "node-fi".to_string()]
        );
        assert_eq!(multi.skipped.len(), 1);
        assert_eq!(multi.skipped[0].0, "node-broken");
        let cfg = &multi.value;
        // Distinct mixed inbounds on the assigned ports.
        let inbounds = cfg["inbounds"].as_array().unwrap();
        let ports: Vec<u64> = inbounds
            .iter()
            .filter(|i| i["type"] == "mixed")
            .map(|i| i["listen_port"].as_u64().unwrap())
            .collect();
        assert_eq!(ports, vec![2280, 2282]);
        // Inbound -> own outbound routes come before TUN process rules.
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["inbound"][0], inbound_tag("node-de"));
        assert_eq!(rules[0]["outbound"], node_tag("node-de"));
        assert_eq!(rules[1]["inbound"][0], inbound_tag("node-fi"));
        assert_eq!(rules[1]["outbound"], node_tag("node-fi"));
        // External Xray node is a socks outbound for TUN routing.
        let outbounds = cfg["outbounds"].as_array().unwrap();
        assert!(outbounds.iter().any(|o| o["tag"] == node_tag("node-xray")
            && o["type"] == "socks"
            && o["server_port"] == 2286));
        // Per-app assigned node wins over the active node.
        assert!(rules.iter().any(
            |r| r["process_path_regex"][0].as_str().is_some_and(|v| v.contains("Overwatch")) && r["outbound"] == node_tag("node-fi")
        ));
        // Assigned-but-not-running node blocks instead of leaking.
        assert!(rules.iter().any(|r| r["process_path_regex"][0].as_str().is_some_and(|v| v.contains("Discord"))
            && r["network"] == "udp"
            && r["action"] == "reject"));
        // Split final stays direct.
        assert_eq!(cfg["route"]["final"], "direct");
    }
    #[test]
    fn tun_shunt_rules_and_no_legacy_block_outbound() {
        use crate::models::AppRuleState;
        let node = parse_uri("hysteria2://pass@1.2.3.4:443#X")
            .unwrap()
            .unwrap();
        let catalog = vec![
            svc("steam", &["steam.exe"]),
            svc("overwatch2", &["Overwatch.exe"]),
            svc("fortnite", &["Fortnite.exe"]),
            svc("custom", &["Custom.exe"]),
        ];
        let mut store = Store::default();
        store.app_rules.insert(
            "steam".into(),
            AppRuleState {
                action: RoutingAction::Proxy,
                udp_boost: false,
                bytes_down: 0,
                bytes_up: 0,
                node_id: None,
                routing_mode: AppRoutingMode::Shunt,
                ..Default::default()
            },
        );
        store.app_rules.insert(
            "overwatch2".into(),
            AppRuleState {
                action: RoutingAction::Proxy,
                udp_boost: false,
                bytes_down: 0,
                bytes_up: 0,
                node_id: None,
                routing_mode: AppRoutingMode::Full,
                ..Default::default()
            },
        );
        store.app_rules.insert(
            "fortnite".into(),
            AppRuleState {
                action: RoutingAction::Proxy,
                udp_boost: false,
                bytes_down: 0,
                bytes_up: 0,
                node_id: None,
                routing_mode: AppRoutingMode::GameplayDirect,
                ..Default::default()
            },
        );
        store.app_rules.insert(
            "custom".into(),
            AppRuleState {
                action: RoutingAction::Proxy,
                udp_boost: false,
                bytes_down: 0,
                bytes_up: 0,
                node_id: None,
                routing_mode: AppRoutingMode::Custom,
                tcp_route: ProtocolRoute::Direct,
                udp_route: ProtocolRoute::Config,
                ..Default::default()
            },
        );
        let cfg = config(
            &node,
            &ProxySettings::default(),
            2080,
            true,
            &store,
            &catalog,
        )
        .unwrap();
        // sing-box 1.13 removed the legacy block outbound; never emit it.
        assert!(cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|o| o["type"] != "block"));
        let rules = cfg["route"]["rules"].as_array().unwrap();
        // Hardcoded-DoH rules (port 853) also name these exes; the shunt
        // assertions below are about the per-app rules proper.
        let app_rules_for = |exe: &str| {
            rules
                .iter()
                .filter(|r| {
                    r["process_path_regex"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|v| v.as_str().is_some_and(|x| x.contains(exe.trim_end_matches(".exe")))))
                        && !r["port"]
                            .as_array()
                            .is_some_and(|a| a.iter().any(|v| v == 853))
                })
                .collect::<Vec<_>>()
        };
        let steam = app_rules_for("steam.exe");
        // Order: excluded UDP direct, other UDP via node, game TCP ports,
        // shunt domains, then direct final for the app.
        assert_eq!(steam.len(), 5);
        assert_eq!(steam[0]["network"], "udp");
        assert!(steam[0]["port_range"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "27000:27200"));
        assert_eq!(steam[0]["outbound"], "direct");
        assert_eq!(steam[1]["network"], "udp");
        assert_eq!(steam[1]["outbound"], "user-out");
        assert!(steam[2]["port"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == 6112));
        assert_eq!(steam[2]["outbound"], "user-out");
        assert!(steam[3]["domain_suffix"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "battle.net"));
        assert_eq!(steam[3]["outbound"], "user-out");
        assert_eq!(steam[4]["outbound"], "direct");
        // Full-mode Overwatch: one catch-all rule via the node, no direct.
        let ow = app_rules_for("Overwatch.exe");
        assert_eq!(ow.len(), 1);
        assert_eq!(ow[0]["outbound"], "user-out");
        // Gameplay-direct: TCP via node, UDP direct.
        let fn_rules = app_rules_for("Fortnite.exe");
        assert_eq!(fn_rules.len(), 2);
        assert!(fn_rules
            .iter()
            .any(|r| r["network"] == "tcp" && r["outbound"] == "user-out"));
        assert!(fn_rules
            .iter()
            .any(|r| r["network"] == "udp" && r["outbound"] == "direct"));
        // Custom TCP direct / UDP config.
        let cu = app_rules_for("Custom.exe");
        assert!(cu
            .iter()
            .any(|r| r["network"] == "tcp" && r["outbound"] == "direct"));
        assert!(cu
            .iter()
            .any(|r| r["network"] == "udp" && r["outbound"] == "user-out"));
    }
    fn svc_domains(id: &str, exes: &[&str], domains: &[&str]) -> ServiceApp {
        let mut svc = svc(id, exes);
        svc.domains = domains.iter().map(|s| s.to_string()).collect();
        svc
    }

    fn app_rule(
        action: RoutingAction,
        node_id: Option<&str>,
        routing_mode: AppRoutingMode,
    ) -> crate::models::AppRuleState {
        crate::models::AppRuleState {
            action,
            node_id: node_id.map(str::to_string),
            routing_mode,
            ..Default::default()
        }
    }

    fn hy2_node(id: &str) -> ProxyNode {
        let mut node = parse_uri("hysteria2://pass@1.2.3.4:443#X")
            .unwrap()
            .unwrap();
        node.id = id.into();
        node
    }

    fn custom_rule(
        id: &str,
        list_type: RuleListType,
        rule_type: RuleType,
        pattern: &str,
    ) -> crate::models::CustomRule {
        crate::models::CustomRule {
            id: id.into(),
            list_type,
            rule_type,
            pattern: pattern.into(),
            note: String::new(),
        }
    }

    #[test]
    fn tags_are_deterministic_and_collision_resistant() {
        // Sanitising alone would collide all of these onto `a-b`.
        let tags: Vec<String> = ["a/b", "a:b", "a-b", "a b", ""]
            .iter()
            .map(|id| node_tag(id))
            .collect();
        let unique: std::collections::HashSet<&String> = tags.iter().collect();
        assert_eq!(unique.len(), tags.len());
        assert_eq!(node_tag("a/b"), node_tag("a/b"));
        assert_ne!(node_tag("a/b"), inbound_tag("a/b"));
        // Long ids sharing a 48-char prefix still differ by hash.
        let long_a = format!("{}-a", "x".repeat(80));
        let long_b = format!("{}-b", "x".repeat(80));
        assert_ne!(node_tag(&long_a), node_tag(&long_b));
    }

    #[test]
    fn colliding_sanitised_ids_both_get_their_own_inbound() {
        let multi = config_multi(
            &[(hy2_node("a/b"), 2280), (hy2_node("a:b"), 2282)],
            &[],
            "a/b",
            &ProxySettings::default(),
            true,
            &Store::default(),
            &[],
        );
        assert_eq!(multi.included.len(), 2);
        assert!(multi.skipped.is_empty());
        let inbounds = multi.value["inbounds"].as_array().unwrap();
        let mixed_tags: Vec<&str> = inbounds
            .iter()
            .filter(|i| i["type"] == "mixed")
            .map(|i| i["tag"].as_str().unwrap())
            .collect();
        assert_ne!(mixed_tags[0], mixed_tags[1]);
    }

    #[test]
    fn domain_services_follow_assigned_node_and_reject_when_down() {
        let catalog = vec![
            svc_domains("youtube", &[], &["youtube.com"]),
            svc_domains("overwatch2", &["Overwatch.exe"], &["battle.net"]),
            svc_domains("steam", &["steam.exe"], &["shunt-only.example.com"]),
        ];
        let mut store = Store::default();
        store.app_rules.insert(
            "youtube".into(),
            app_rule(RoutingAction::Proxy, Some("node-b"), AppRoutingMode::Full),
        );
        store.app_rules.insert(
            "overwatch2".into(),
            app_rule(RoutingAction::Proxy, Some("node-b"), AppRoutingMode::Full),
        );
        store.app_rules.insert(
            "steam".into(),
            app_rule(RoutingAction::Proxy, Some("node-b"), AppRoutingMode::Shunt),
        );
        let domain_rule = |cfg: &Value, domain: &str| {
            cfg["route"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| {
                    r["domain_suffix"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|v| v == domain))
                        && r.get("process_path_regex").is_none()
                })
                .cloned()
        };

        // Assigned node running: domains exit via node-b, not the active
        // node-a, in both route and DNS rules.
        let multi = config_multi(
            &[(hy2_node("node-a"), 2280), (hy2_node("node-b"), 2282)],
            &[],
            "node-a",
            &ProxySettings::default(),
            true,
            &store,
            &catalog,
        );
        let cfg = &multi.value;
        assert_eq!(
            domain_rule(cfg, "youtube.com").unwrap()["outbound"],
            node_tag("node-b")
        );
        assert_eq!(
            domain_rule(cfg, "battle.net").unwrap()["outbound"],
            node_tag("node-b")
        );
        // Shunt domains claim no global route rule (per-app only)...
        assert!(domain_rule(cfg, "shunt-only.example.com").is_none());
        let dns = &cfg["dns"];
        let assigned_dns = format!("remote-{}", node_tag("node-b"));
        // ...but get a DNS-only rule via the assigned node, so svchost
        // queries resolve through the tunnel exit, ECS stripped.
        assert!(dns["rules"].as_array().unwrap().iter().any(|r| {
            r["domain_suffix"][0] == "shunt-only.example.com"
                && r["server"] == assigned_dns
                && r["remove_client_subnet"] == true
        }));
        assert!(dns["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| { r["domain_suffix"][0] == "youtube.com" && r["server"] == assigned_dns
                && r["remove_client_subnet"] == true }));
        assert!(dns["servers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| { s["tag"] == assigned_dns && s["detour"] == node_tag("node-b") }));

        // Assigned node down: reject, never the active node or direct.
        let multi = config_multi(
            &[(hy2_node("node-a"), 2280)],
            &[],
            "node-a",
            &ProxySettings::default(),
            true,
            &store,
            &catalog,
        );
        let cfg = &multi.value;
        let rule = domain_rule(cfg, "youtube.com").unwrap();
        assert_eq!(rule["action"], "reject");
        assert!(rule.get("outbound").is_none());
        let dns = &cfg["dns"];
        assert!(dns["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| { r["domain_suffix"][0] == "youtube.com" && r["server"] == "remote-block" }));
        assert!(dns["servers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["tag"] == "remote-block" && s["detour"] == "block"));
    }

    #[test]
    fn forced_full_and_xudp_packet_encoding() {
        // Stored selective modes for Overwatch (shunt) and linked
        // Battle.net (gameplay-direct) must not leak: both enforce
        // Full in TUN route + domain + DNS rules.
        let catalog = vec![
            svc_domains("overwatch2", &["Overwatch.exe"], &["battle.net"]),
            svc_domains(
                "battlenet",
                &["Battle.net.exe", "Battle.net Helper.exe"],
                &["battlenet.com"],
            ),
        ];
        let mut store = Store::default();
        store.app_rules.insert(
            "overwatch2".into(),
            app_rule(RoutingAction::Proxy, None, AppRoutingMode::Shunt),
        );
        store.app_rules.insert(
            "battlenet".into(),
            app_rule(RoutingAction::Proxy, None, AppRoutingMode::GameplayDirect),
        );
        let node = parse_uri(
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=reality&type=tcp&sni=www.microsoft.com&pbk=WgchQDpa3fHiQZ1YbU8W4GFbbHCrDGut0nYrixsb-0M&sid=abcd&fp=chrome&flow=xtls-rprx-vision#X",
        )
        .unwrap()
        .unwrap();
        let cfg = config(
            &node,
            &ProxySettings::default(),
            2080,
            true,
            &store,
            &catalog,
        )
        .unwrap();
        // Plain-TCP Vision VLESS still carries XUDP packet encoding.
        assert_eq!(cfg["outbounds"][0]["packet_encoding"], "xudp");
        let rules = cfg["route"]["rules"].as_array().unwrap();
        // Process names ride as escaped regexes: Battle\.net\.exe.
        for (exe, regex) in [
            ("Overwatch.exe", r"Overwatch\.exe"),
            ("Battle.net.exe", r"Battle\.net\.exe"),
        ] {
            let app: Vec<_> = rules
                .iter()
                .filter(|r| {
                    r["process_path_regex"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|v| v.as_str().is_some_and(|x| x.contains(regex))))
                        && !r["port"]
                            .as_array()
                            .is_some_and(|a| a.iter().any(|v| v == 853))
                })
                .collect();
            assert_eq!(app.len(), 1, "{exe}: {app:?}");
            assert_eq!(app[0]["outbound"], "user-out", "{exe}");
            assert!(app[0].get("network").is_none(), "{exe} must be Full");
        }
        // Domains claimed globally (not shunt DNS-only), ECS stripped.
        let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
        for domain in ["battle.net", "battlenet.com"] {
            assert!(
                rules.iter().any(|r| {
                    r["domain_suffix"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|v| v == domain))
                        && r.get("process_path_regex").is_none()
                        && r["outbound"] == "user-out"
                }),
                "{domain} route"
            );
            assert!(
                dns_rules.iter().any(|r| {
                    r["domain_suffix"][0] == domain
                        && r["server"] == "remote"
                        && r["remove_client_subnet"] == true
                }),
                "{domain} dns"
            );
        }
        // VMess plain TCP also gets XUDP.
        let mut vmess = node.clone();
        vmess.protocol = ProtocolType::Vmess;
        if let Some(f) = vmess.manual_fields.as_mut() {
            f.flow = None;
            f.tls = Some(TlsKind::Tls);
        }
        let cfg = config(
            &vmess,
            &ProxySettings::default(),
            2080,
            false,
            &Store::default(),
            &[],
        )
        .unwrap();
        assert_eq!(cfg["outbounds"][0]["type"], "vmess");
        assert_eq!(cfg["outbounds"][0]["packet_encoding"], "xudp");
    }

    #[test]
    fn explicit_app_verdicts_win_over_custom_include() {
        let catalog = vec![
            svc("blocked", &["Blocked.exe"]),
            svc("game", &["Game.exe"]),
            svc_domains("blocked-site", &[], &["blocked.example.com"]),
            svc_domains("direct-site", &[], &["direct.example.com"]),
        ];
        let mut store = Store::default();
        store.app_rules.insert(
            "blocked".into(),
            app_rule(RoutingAction::Block, None, AppRoutingMode::Full),
        );
        store.app_rules.insert(
            "game".into(),
            app_rule(RoutingAction::Proxy, Some("node-b"), AppRoutingMode::Full),
        );
        store.app_rules.insert(
            "blocked-site".into(),
            app_rule(RoutingAction::Block, None, AppRoutingMode::Full),
        );
        store.app_rules.insert(
            "direct-site".into(),
            app_rule(RoutingAction::Direct, None, AppRoutingMode::Full),
        );
        store.custom_rules = vec![
            custom_rule("1", RuleListType::Include, RuleType::Process, "Blocked.exe"),
            custom_rule("2", RuleListType::Include, RuleType::Process, "Game.exe"),
            custom_rule("3", RuleListType::Include, RuleType::Domain, "Example.COM"),
            custom_rule(
                "4",
                RuleListType::Include,
                RuleType::Domain,
                "blocked.example.com",
            ),
            custom_rule(
                "5",
                RuleListType::Include,
                RuleType::Domain,
                "direct.example.com",
            ),
            custom_rule(
                "6",
                RuleListType::Include,
                RuleType::Geosite,
                "geosite:discord",
            ),
            custom_rule("7", RuleListType::Include, RuleType::Cidr, "999.0.0.0/24"),
            custom_rule(
                "8",
                RuleListType::Include,
                RuleType::Domain,
                "https://bad.example.com/x",
            ),
            custom_rule("9", RuleListType::Include, RuleType::Process, "notanexe"),
            custom_rule(
                "10",
                RuleListType::Exclude,
                RuleType::Cidr,
                "198.51.100.9/24",
            ),
            custom_rule(
                "11",
                RuleListType::Block,
                RuleType::Domain,
                "ads.example.com",
            ),
        ];
        let multi = config_multi(
            &[(hy2_node("node-a"), 2280), (hy2_node("node-b"), 2282)],
            &[],
            "node-a",
            &ProxySettings::default(),
            true,
            &store,
            &catalog,
        );
        let cfg = &multi.value;
        let rules = cfg["route"]["rules"].as_array().unwrap();
        let first_process = |exe: &str| {
            rules
                .iter()
                .find(|r| {
                    r["process_path_regex"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|v| v.as_str().is_some_and(|x| x.contains(exe.trim_end_matches(".exe")))))
                })
                .unwrap()
                .clone()
        };
        // Block and assignment beat the custom includes for the same exe.
        assert_eq!(first_process("Blocked.exe")["action"], "reject");
        assert_eq!(first_process("Game.exe")["outbound"], node_tag("node-b"));
        let domain_rules: Vec<&Value> = rules
            .iter()
            .filter(|r| r.get("domain_suffix").is_some() && r.get("process_path_regex").is_none())
            .collect();
        let first_domain = |domain: &str| {
            domain_rules
                .iter()
                .find(|r| r["domain_suffix"][0] == domain)
                .unwrap()
        };
        // Custom domain include is emitted (normalised) via the active node.
        assert_eq!(first_domain("example.com")["outbound"], node_tag("node-a"));
        // Explicit domain-only block/direct beat custom domain includes.
        assert_eq!(first_domain("blocked.example.com")["action"], "reject");
        assert_eq!(first_domain("direct.example.com")["outbound"], "direct");
        assert_eq!(first_domain("ads.example.com")["action"], "reject");
        // Geosite and invalid rules are skipped, not emitted.
        assert!(rules.iter().all(|r| r.get("geosite").is_none()));
        assert!(domain_rules
            .iter()
            .all(|r| r["domain_suffix"][0] != "discord"));
        assert!(rules.iter().all(|r| r["ip_cidr"][0] != "999.0.0.0/24"));
        // Exclude CIDR is normalised to its network address.
        assert!(rules
            .iter()
            .any(|r| { r["ip_cidr"][0] == "198.51.100.0/24" && r["outbound"] == "direct" }));
        // The skipped geosite rule is logged for the user.
        assert!(crate::logs::snapshot()
            .iter()
            .any(|entry| entry.message.contains("geosite")));
    }

    #[test]
    fn remote_dns_never_falls_back_to_direct_without_active_node() {
        let settings = ProxySettings {
            routing_mode: RoutingMode::Full,
            dns_mode: DnsMode::RemoteDns,
            ..ProxySettings::default()
        };
        let multi = config_multi(&[], &[], "gone", &settings, true, &Store::default(), &[]);
        let cfg = &multi.value;
        assert_eq!(cfg["route"]["final"], "block");
        let dns = &cfg["dns"];
        assert_eq!(dns["final"], "remote");
        let remote = dns["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["tag"] == "remote")
            .unwrap();
        assert_eq!(remote["detour"], "block");
        // Bootstrap is never a general-purpose resolver.
        assert_ne!(dns["final"], "bootstrap");
        if let Some(rules) = dns["rules"].as_array() {
            assert!(rules.iter().all(|r| r["server"] != "bootstrap"));
        }
    }

    #[test]
    fn invalid_nodes_are_skipped_and_others_survive() {
        let valid_vless = || {
            parse_uri("vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=reality&sni=www.microsoft.com&pbk=AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA&sid=abcd&fp=chrome#X")
                .unwrap()
                .unwrap()
        };
        let mut bad_nodes: Vec<ProxyNode> = Vec::new();
        let mut node = valid_vless();
        node.manual_fields.as_mut().unwrap().uuid = Some("abc".into());
        bad_nodes.push(node);
        let mut node = valid_vless();
        node.manual_fields.as_mut().unwrap().public_key = Some("PUB".into());
        bad_nodes.push(node);
        let mut node = valid_vless();
        node.manual_fields.as_mut().unwrap().short_id = Some("xyz".into());
        bad_nodes.push(node);
        let mut node = valid_vless();
        node.manual_fields.as_mut().unwrap().flow = Some("xtls-rprx-direct".into());
        bad_nodes.push(node);
        let mut node = valid_vless();
        {
            let fields = node.manual_fields.as_mut().unwrap();
            fields.flow = Some("xtls-rprx-vision".into());
            fields.transport = Some(TransportKind::Ws);
        }
        bad_nodes.push(node);
        let mut node = valid_vless();
        node.host = "https://example.com".into();
        bad_nodes.push(node);
        let mut node = valid_vless();
        node.port = 0;
        bad_nodes.push(node);
        let mut node = parse_uri("ss://YWVzLTI1Ni1nY206cGFzcw==@1.2.3.4:443#X")
            .unwrap()
            .unwrap();
        node.manual_fields.as_mut().unwrap().cipher = Some("rc4".into());
        bad_nodes.push(node);
        let mut node = parse_uri("ss://YWVzLTI1Ni1nY206cGFzcw==@1.2.3.4:443#X")
            .unwrap()
            .unwrap();
        node.manual_fields.as_mut().unwrap().cipher = Some("2022-blake3-aes-128-gcm".into());
        bad_nodes.push(node);
        let mut node = valid_vless();
        node.protocol = ProtocolType::Vmess;
        node.manual_fields.as_mut().unwrap().cipher = Some("des-cfb".into());
        bad_nodes.push(node);
        let mut node = parse_uri("trojan://pass@1.2.3.4:443#X").unwrap().unwrap();
        node.manual_fields.as_mut().unwrap().password = Some(String::new());
        bad_nodes.push(node);
        let mut node = hy2_node("bad");
        {
            let fields = node.manual_fields.get_or_insert_with(Default::default);
            fields.obfs = Some("xor".into());
            fields.obfs_password = Some("x".into());
        }
        bad_nodes.push(node);
        let mut node = hy2_node("bad");
        node.protocol = ProtocolType::WireGuard;
        {
            let fields = node.manual_fields.get_or_insert_with(Default::default);
            fields.private_key = Some("bad".into());
            fields.peer_public_key = Some("AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=".into());
        }
        bad_nodes.push(node);

        for mut bad in bad_nodes {
            bad.id = "bad".into();
            let multi = config_multi(
                &[(hy2_node("good"), 2280), (bad, 2282)],
                &[],
                "good",
                &ProxySettings::default(),
                true,
                &Store::default(),
                &[],
            );
            assert_eq!(multi.included, vec!["good".to_string()]);
            assert_eq!(multi.skipped.len(), 1);
            assert_eq!(multi.skipped[0].0, "bad");
            assert!(!multi.skipped[0].1.is_empty());
        }
    }

    #[test]
    fn valid_edge_nodes_are_included() {
        // Shadowsocks 2022 with a proper base64 key.
        let mut ss = parse_uri("ss://YWVzLTI1Ni1nY206cGFzcw==@1.2.3.4:443#X")
            .unwrap()
            .unwrap();
        {
            let fields = ss.manual_fields.as_mut().unwrap();
            fields.cipher = Some("2022-blake3-aes-128-gcm".into());
            fields.password = Some("AQIDBAUGBwgJCgsMDQ4PEA==".into());
        }
        let cfg = config(
            &ss,
            &ProxySettings::default(),
            2080,
            true,
            &Store::default(),
            &[],
        )
        .unwrap();
        assert_eq!(cfg["outbounds"][0]["method"], "2022-blake3-aes-128-gcm");
        assert_eq!(
            cfg["outbounds"][0]["domain_resolver"],
            json!({"server": "bootstrap", "strategy": "ipv4_only"})
        );
        // HTTP outbound carries no socks `version` field.
        let http = parse_uri("http://1.2.3.4:8080#X").unwrap().unwrap();
        let cfg = config(
            &http,
            &ProxySettings::default(),
            2080,
            false,
            &Store::default(),
            &[],
        )
        .unwrap();
        assert_eq!(cfg["outbounds"][0]["type"], "http");
        assert!(cfg["outbounds"][0].get("version").is_none());

        // Manual-UI leftover fields (one shared fields object spread over
        // every protocol: tls=reality, fingerprint=chrome, an SS cipher,
        // obfs=none) must not make an otherwise valid node invalid.
        let mut ss = parse_uri("ss://YWVzLTI1Ni1nY206cGFzcw==@1.2.3.4:443#X")
            .unwrap()
            .unwrap();
        {
            let fields = ss.manual_fields.as_mut().unwrap();
            fields.tls = Some(TlsKind::Reality);
            fields.fingerprint = Some("chrome".into());
        }
        assert!(validate_node(&ss).is_ok());
        let mut hy2 = hy2_node("hy2");
        {
            let fields = hy2.manual_fields.get_or_insert_with(Default::default);
            fields.tls = Some(TlsKind::Reality);
            fields.obfs = Some("none".into());
            fields.cipher = Some("2022-blake3-aes-128-gcm".into());
        }
        let cfg = config(
            &hy2,
            &ProxySettings::default(),
            2080,
            false,
            &Store::default(),
            &[],
        )
        .unwrap();
        assert!(cfg["outbounds"][0].get("obfs").is_none());
        let mut vless = parse_uri("vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443#X")
            .unwrap()
            .unwrap();
        {
            let fields = vless.manual_fields.as_mut().unwrap();
            fields.fingerprint = Some("chrome".into());
            fields.cipher = Some("2022-blake3-aes-128-gcm".into());
        }
        assert!(validate_node(&vless).is_ok());
    }

    #[test]
    fn pattern_parsers_normalise_and_reject() {
        assert_eq!(
            parse_cidr_pattern("192.168.1.5/24").as_deref(),
            Some("192.168.1.0/24")
        );
        assert_eq!(
            parse_cidr_pattern("203.0.113.7").as_deref(),
            Some("203.0.113.7/32")
        );
        assert_eq!(parse_cidr_pattern("10.0.0.0/33"), None);
        assert_eq!(parse_cidr_pattern("example.com/24"), None);
        assert_eq!(
            parse_domain_pattern("*.Example.COM"),
            Some(DomainPattern::Suffix("example.com".into()))
        );
        assert_eq!(
            parse_domain_pattern("full:example.com"),
            Some(DomainPattern::Exact("example.com".into()))
        );
        assert_eq!(parse_domain_pattern("com"), None);
        assert_eq!(parse_domain_pattern("example.com:443"), None);
        assert_eq!(
            parse_process_pattern("Game.exe"),
            Some(ProcessPattern::Name("Game.exe".into()))
        );
        assert_eq!(
            parse_process_pattern("*game*"),
            Some(ProcessPattern::PathRegex(
                r"(?i)(^|[\\/])[^\\/]*game[^\\/]*$".into()
            ))
        );
        assert_eq!(parse_process_pattern("*"), None);
        assert_eq!(parse_process_pattern("C:\\game.exe"), None);
        assert!(valid_uuid("11111111-2222-3333-4444-555555555555"));
        assert!(!valid_uuid("00000000-0000-0000-0000-000000000000"));
        assert!(!valid_uuid("abc"));
        assert!(valid_short_id("abcd"));
        assert!(!valid_short_id("abc"));
    }

    #[test]
    fn dns_hijack_after_block_and_hardcoded_doh_scoping() {
        let catalog = vec![
            svc("blocked", &["Blocked.exe"]),
            svc("game", &["Game.exe"]),
            svc("gd", &["Gd.exe"]),
            svc("custom", &["Custom.exe"]),
            svc("direct", &["Direct.exe"]),
        ];
        let mut store = Store::default();
        store.app_rules.insert(
            "blocked".into(),
            app_rule(RoutingAction::Block, None, AppRoutingMode::Full),
        );
        store.app_rules.insert(
            "game".into(),
            app_rule(RoutingAction::Proxy, Some("node-b"), AppRoutingMode::Shunt),
        );
        store.app_rules.insert(
            "gd".into(),
            app_rule(
                RoutingAction::Proxy,
                Some("node-b"),
                AppRoutingMode::GameplayDirect,
            ),
        );
        let mut custom = app_rule(RoutingAction::Proxy, Some("node-b"), AppRoutingMode::Custom);
        custom.tcp_route = ProtocolRoute::Direct;
        custom.udp_route = ProtocolRoute::Config;
        store.app_rules.insert("custom".into(), custom);
        store.app_rules.insert(
            "direct".into(),
            app_rule(RoutingAction::Direct, None, AppRoutingMode::Full),
        );
        store.custom_rules = vec![custom_rule(
            "1",
            RuleListType::Block,
            RuleType::Domain,
            "ads.example.com",
        )];
        // Default settings: Split routing, SplitDns, ipv6_protection on.
        let multi = config_multi(
            &[(hy2_node("node-a"), 2280), (hy2_node("node-b"), 2282)],
            &[],
            "node-a",
            &ProxySettings::default(),
            true,
            &store,
            &catalog,
        );
        let cfg = &multi.value;
        let rules = cfg["route"]["rules"].as_array().unwrap();
        let pos = |pred: &dyn Fn(&Value) -> bool| rules.iter().position(|r| pred(r)).unwrap();
        // Process names ride as escaped regexes (sing\-box\.exe).
        let has_exe = |r: &Value, exe: &str| {
            let regex = exe.replace('.', r"\.").replace('-', r"\-");
            r["process_path_regex"]
                .as_array()
                .is_some_and(|a| a.iter().any(|v| v.as_str().is_some_and(|x| x.contains(regex.as_str()))))
        };

        // Sniff enables domain/protocol detection for the TUN.
        let sniff = pos(&|r| r["action"] == "sniff");
        for sniffer in ["dns", "tls", "http", "quic"] {
            assert!(
                rules[sniff]["sniffer"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|v| v == sniffer),
                "{sniffer}"
            );
        }

        // Block (app, domain, custom) precedes the hijack, so blocked
        // DNS is rejected, never resolved.
        let hijack = pos(&|r| r["action"] == "hijack-dns");
        assert!(pos(&|r| has_exe(r, "Blocked.exe") && r["action"] == "reject") < hijack);
        assert!(
            pos(&|r| r["domain_suffix"][0] == "ads.example.com" && r["action"] == "reject")
                < hijack
        );
        // Own/core processes stay direct before the hijack (no self-loop).
        assert!(pos(&|r| has_exe(r, "sing-box.exe") && r["outbound"] == "direct") < hijack);

        // Hijack covers UDP+TCP port 53 and sniffed DNS on any port, with
        // no family restriction, before the IPv6 guard / LAN / TUN-self.
        for network in ["udp", "tcp"] {
            let idx = pos(&|r| {
                r["action"] == "hijack-dns" && r["network"] == network && r["port"][0] == 53
            });
            assert!(rules[idx].get("ip_version").is_none());
        }
        assert!(rules
            .iter()
            .any(|r| r["action"] == "hijack-dns" && r["protocol"] == "dns"));
        assert!(hijack < pos(&|r| r["ip_cidr"][0] == "2000::/3"));
        assert!(hijack < pos(&|r| r["ip_is_private"] == true));
        assert!(
            hijack
                < pos(&|r| r["method"] == "drop"
                    && r["ip_cidr"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|c| c == "172.19.0.1/32")))
        );

        // Hardcoded DoH/DoT: proxied apps via their assigned node, before
        // their direct categories (shunt catch-all, gameplay UDP direct).
        let doh_for = |exe: &str| {
            rules
                .iter()
                .filter(|r| {
                    has_exe(r, exe)
                        && r["domain_suffix"]
                            .as_array()
                            .is_some_and(|a| a.iter().any(|v| v == "dns.google"))
                })
                .cloned()
                .collect::<Vec<_>>()
        };
        for exe in ["Game.exe", "Gd.exe"] {
            let doh = doh_for(exe);
            assert_eq!(doh.len(), 1, "{exe}");
            assert_eq!(doh[0]["outbound"], node_tag("node-b"), "{exe}");
            assert!(doh[0].get("network").is_none(), "{exe}: both networks");
            let ports: Vec<u64> = doh[0]["port"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| p.as_u64().unwrap())
                .collect();
            assert_eq!(ports, vec![443, 853], "{exe}");
        }
        // Bare-IP form covers the well-known resolver addresses.
        assert!(rules.iter().any(|r| {
            has_exe(r, "Game.exe")
                && r["ip_cidr"].as_array().is_some_and(|a| {
                    a.iter().any(|c| c == "8.8.8.8/32")
                        && a.iter().any(|c| c == "1.1.1.1/32")
                        && a.iter().any(|c| c == "9.9.9.9/32")
                })
                && r["outbound"] == node_tag("node-b")
        }));
        let game_doh = pos(&|r| {
            has_exe(r, "Game.exe")
                && r["domain_suffix"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|v| v == "dns.google"))
        });
        assert!(
            game_doh
                < pos(&|r| has_exe(r, "Game.exe")
                    && r["outbound"] == "direct"
                    && r.get("network").is_none()
                    && r.get("port").is_none()
                    && r.get("domain_suffix").is_none()),
            "shunt DoH must precede the shunt direct catch-all"
        );
        // Custom TCP-direct/UDP-config: only UDP DoH follows the node.
        let custom_doh = doh_for("Custom.exe");
        assert_eq!(custom_doh.len(), 1);
        assert_eq!(custom_doh[0]["network"], "udp");
        assert_eq!(custom_doh[0]["outbound"], node_tag("node-b"));
        // Direct and blocked apps get no hardcoded-DoH rule, and there is
        // no global rule in Split+SplitDns.
        assert!(doh_for("Direct.exe").is_empty());
        assert!(doh_for("Blocked.exe").is_empty());
        assert!(rules.iter().all(|r| {
            !(r.get("process_path_regex").is_none()
                && r["domain_suffix"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|v| v == "dns.google")))
        }));

        // AAAA/strategy consistent with the IPv6 guard; answers feed the
        // reverse map; caches are per-server.
        let dns = &cfg["dns"];
        assert_eq!(dns["strategy"], "ipv4_only");
        assert_eq!(dns["reverse_mapping"], true);
        assert!(
            dns.get("independent_cache").is_none(),
            "deprecated in sing-box 1.14"
        );
        let dns_rules = dns["rules"].as_array().unwrap();
        let blocked_dns = dns_rules
            .iter()
            .position(|r| r["domain_suffix"][0] == "ads.example.com" && r["action"] == "reject")
            .unwrap();
        let aaaa = dns_rules
            .iter()
            .position(|r| r["query_type"][0] == 28 && r["action"] == "predefined")
            .unwrap();
        assert!(blocked_dns < aaaa, "blocked names reject for AAAA too");
        // Our own DoH detours are untouched by the hardcoded rules.
        let remote = dns["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["tag"] == "remote")
            .unwrap();
        assert_eq!(remote["detour"], node_tag("node-a"));
    }

    #[test]
    fn hardcoded_doh_global_and_aaaa_strategy_modes() {
        let catalog = vec![svc("direct", &["Direct.exe"])];
        let mut store = Store::default();
        store.app_rules.insert(
            "direct".into(),
            app_rule(RoutingAction::Direct, None, AppRoutingMode::Full),
        );
        let node = hy2_node("node-a");
        let global_doh = |cfg: &Value| {
            cfg["route"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| {
                    r.get("process_path_regex").is_none()
                        && r["domain_suffix"]
                            .as_array()
                            .is_some_and(|a| a.iter().any(|v| v == "cloudflare-dns.com"))
                })
                .cloned()
        };

        // Full routing: unlisted hardcoded DoH via the active node, but an
        // explicit direct app verdict still precedes it.
        let settings = ProxySettings {
            routing_mode: RoutingMode::Full,
            ..ProxySettings::default()
        };
        let cfg = config(&node, &settings, 2080, true, &store, &catalog).unwrap();
        assert_eq!(global_doh(&cfg).unwrap()["outbound"], "user-out");
        let rules = cfg["route"]["rules"].as_array().unwrap();
        let direct_idx = rules
            .iter()
            .position(|r| r["process_path_regex"][0].as_str().is_some_and(|v| v.contains("Direct")) && r["outbound"] == "direct")
            .unwrap();
        let global_idx = rules
            .iter()
            .position(|r| {
                r.get("process_path_regex").is_none()
                    && r["domain_suffix"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|v| v == "cloudflare-dns.com"))
            })
            .unwrap();
        assert!(direct_idx < global_idx);

        // Split + RemoteDns: global DoH follows remote DNS via active.
        let settings = ProxySettings {
            dns_mode: DnsMode::RemoteDns,
            ..ProxySettings::default()
        };
        let cfg = config(&node, &settings, 2080, true, &store, &catalog).unwrap();
        assert_eq!(global_doh(&cfg).unwrap()["outbound"], "user-out");
        assert_eq!(cfg["dns"]["final"], "remote");

        // IPv6 protection off: AAAA answered, strategy only prefer_ipv4,
        // no IPv6 guard rule — v6 follows the normal route rules.
        let settings = ProxySettings {
            ipv6_protection: false,
            ..ProxySettings::default()
        };
        let cfg = config(&node, &settings, 2080, true, &store, &catalog).unwrap();
        assert_eq!(cfg["dns"]["strategy"], "prefer_ipv4");
        assert!(cfg["dns"]["rules"]
            .as_array()
            .map_or(true, |rules| rules.iter().all(|r| r["query_type"][0] != 28)));
        assert!(cfg["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["ip_cidr"][0] != "2000::/3"));
        // Split+SplitDns: no global hardcoded-DoH rule.
        assert!(global_doh(&cfg).is_none());

        // Non-TUN with protection on: AAAA still suppressed and strategy
        // ipv4_only; reverse mapping is TUN-only.
        let cfg = config(
            &node,
            &ProxySettings::default(),
            2080,
            false,
            &Store::default(),
            &[],
        )
        .unwrap();
        assert_eq!(cfg["dns"]["strategy"], "ipv4_only");
        assert!(cfg["dns"].get("reverse_mapping").is_none());
        assert!(cfg["dns"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["query_type"][0] == 28 && r["action"] == "predefined"));

        // Settings integration: remote DoH (default 8.8.8.8) detours via
        // the node; direct DNS is the separate plain resolver detoured
        // direct, transport from direct_dns_strategy.
        let cfg = config(
            &node,
            &ProxySettings::default(),
            2080,
            true,
            &Store::default(),
            &[],
        )
        .unwrap();
        let servers = cfg["dns"]["servers"].as_array().unwrap();
        let remote = servers.iter().find(|s| s["tag"] == "remote").unwrap();
        assert_eq!(remote["type"], "https");
        assert_eq!(remote["server"], "8.8.8.8");
        assert_eq!(remote["detour"], "user-out");
        let direct = servers.iter().find(|s| s["tag"] == "direct-dns").unwrap();
        assert_eq!(direct["type"], "udp"); // tcp-udp: UDP + truncation fallback
        assert_eq!(direct["server"], "1.1.1.1");
        assert_eq!(direct["detour"], "direct");
        let settings = ProxySettings {
            direct_dns: "9.9.9.9:5353".into(),
            direct_dns_strategy: DirectDnsStrategy::Tcp,
            ..ProxySettings::default()
        };
        let cfg = config(&node, &settings, 2080, true, &Store::default(), &[]).unwrap();
        let direct = cfg["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["tag"] == "direct-dns")
            .unwrap()
            .clone();
        assert_eq!(direct["type"], "tcp");
        assert_eq!(direct["server"], "9.9.9.9");
        assert_eq!(direct["server_port"], 5353);

        // Assigned node down: proxied app's hardcoded DoH rejects,
        // never direct or via the active node. (No log-snapshot assert:
        // the global log buffer races with parallel tests.)
        let catalog = vec![svc("down", &["DownGame.exe"])];
        let mut store = Store::default();
        store.app_rules.insert(
            "down".into(),
            app_rule(RoutingAction::Proxy, Some("gone"), AppRoutingMode::Shunt),
        );
        let multi = config_multi(
            &[(hy2_node("node-a"), 2280)],
            &[],
            "node-a",
            &ProxySettings::default(),
            true,
            &store,
            &catalog,
        );
        let rules = multi.value["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| {
            r["process_path_regex"]
                .as_array()
                .is_some_and(|a| a.iter().any(|v| v.as_str().is_some_and(|x| x.contains("DownGame"))))
                && r["domain_suffix"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|v| v == "dns.google"))
                && r["action"] == "reject"
                && r.get("outbound").is_none()
        }));
    }
    fn cfg_of(uri: &str) -> Value {
        let node = parse_uri(uri).unwrap().unwrap();
        config(
            &node,
            &ProxySettings::default(),
            2080,
            false,
            &Store::default(),
            &[],
        )
        .unwrap()
    }

    #[test]
    fn vmess_security_and_alter_id_normalise() {
        for scy in ["auto", "none", "zero"] {
            let mut node = parse_uri("vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443#X")
                .unwrap()
                .unwrap();
            node.protocol = ProtocolType::Vmess;
            let f = node.manual_fields.as_mut().unwrap();
            f.cipher = Some(scy.into());
            f.alter_id = Some(2);
            let cfg = config(
                &node,
                &ProxySettings::default(),
                2080,
                false,
                &Store::default(),
                &[],
            )
            .unwrap();
            assert_eq!(cfg["outbounds"][0]["security"], "aes-128-gcm", "{scy}");
            assert_eq!(cfg["outbounds"][0]["alter_id"], 0, "{scy}");
        }
    }

    #[test]
    fn alpn_sanitised_per_transport_and_ws_early_data() {
        let cfg = cfg_of("vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls&type=ws&path=%2Fws%3Fed%3D2048&host=cdn.example.com&sni=example.com&alpn=h2,http/1.1#X");
        let ob = &cfg["outbounds"][0];
        assert_eq!(ob["tls"]["alpn"], json!(["http/1.1"]));
        // CDN-fronted WS must not record-fragment (edge hangs handshake).
        assert!(ob["tls"].get("record_fragment").is_none());
        assert_eq!(ob["transport"]["path"], "/ws");
        assert_eq!(ob["transport"]["max_early_data"], 2048);
        assert_eq!(
            ob["transport"]["early_data_header_name"],
            "Sec-WebSocket-Protocol"
        );
        let cfg = cfg_of("vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls&type=grpc&serviceName=svc&sni=example.com&alpn=http/1.1#X");
        assert_eq!(cfg["outbounds"][0]["tls"]["alpn"], json!(["h2"]));
        let cfg = cfg_of("trojan://pass@1.2.3.4:443?security=tls&type=http&host=cdn.example.com&path=%2Fh2&sni=example.com#X");
        let ob = &cfg["outbounds"][0];
        assert_eq!(ob["tls"]["alpn"], json!(["h2"]));
        assert_eq!(ob["transport"]["type"], "http");
        assert_eq!(ob["transport"]["host"], json!(["cdn.example.com"]));
        assert_eq!(ob["transport"]["path"], "/h2");
    }

    #[test]
    fn vless_encryption_valid_emitted_garbage_skips_node() {
        // 32-byte key component, base64url.
        let key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
        let cfg = cfg_of(&format!(
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls&sni=example.com&encryption=mlkem768x25519plus.native.0rtt.{key}#X"
        ));
        assert!(cfg["outbounds"][0]["encryption"]
            .as_str()
            .unwrap()
            .starts_with("mlkem768x25519plus.native.0rtt."));
        // Garbage encryption: node skipped, config still generated for others.
        let bad = parse_uri(
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?encryption=garbage!!#B",
        )
        .unwrap()
        .unwrap();
        let good = parse_uri("trojan://pass@5.6.7.8:443#G").unwrap().unwrap();
        let multi = config_multi(
            &[(bad.clone(), 2280), (good.clone(), 2282)],
            &[],
            &good.id,
            &ProxySettings::default(),
            false,
            &Store::default(),
            &[],
        );
        assert_eq!(multi.included, vec![good.id.clone()]);
        assert_eq!(multi.skipped.len(), 1);
        assert_eq!(multi.skipped[0].0, bad.id);
    }

    #[test]
    fn xhttp_stat_dropped_unknown_mode_skips_and_bad_fp_dropped() {
        let cfg = cfg_of("vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls&type=xhttp&path=%2Fx&mode=stat&sni=example.com&fp=chrome120#X");
        let ob = &cfg["outbounds"][0];
        assert!(ob["transport"].get("mode").is_none());
        assert!(
            ob["tls"].get("utls").is_none(),
            "invalid fp dropped, node kept"
        );
        let bad = parse_uri("vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls&type=xhttp&mode=bogus#X")
            .unwrap()
            .unwrap();
        assert!(validate_node(&bad).is_err());
        // Extended fingerprint list + case/dot normalisation.
        let cfg = cfg_of("vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls&sni=example.com.&fp=Chrome_PQ_PSK#X");
        let ob = &cfg["outbounds"][0];
        assert_eq!(ob["tls"]["utls"]["fingerprint"], "chrome_pq_psk");
        assert_eq!(ob["tls"]["server_name"], "example.com");
    }

    #[test]
    fn trojan_none_and_ss_plugin_hy2_mport_https_tls() {
        let cfg = cfg_of("trojan://pass@1.2.3.4:80?security=none#X");
        assert_eq!(cfg["outbounds"][0]["tls"]["enabled"], false);
        let cfg = cfg_of(
            "ss://YWVzLTI1Ni1nY206c2VjcmV0@1.2.3.4:8388/?plugin=simple-obfs%3Bobfs%3Dhttp#X",
        );
        assert_eq!(cfg["outbounds"][0]["plugin"], "obfs-local");
        assert_eq!(cfg["outbounds"][0]["plugin_opts"], "obfs=http");
        let cfg = cfg_of("hysteria2://pass@1.2.3.4:443?sni=example.com&mport=443,5000-6000&obfs=gecko&obfs-password=gp#X");
        let ob = &cfg["outbounds"][0];
        assert_eq!(ob["server_ports"], json!(["443:443", "5000:6000"]));
        assert_eq!(ob["obfs"]["type"], "gecko");
        let cfg = cfg_of("https://user:pass@1.2.3.4:8443?sni=proxy.example.com#X");
        let ob = &cfg["outbounds"][0];
        assert_eq!(ob["type"], "http");
        assert_eq!(ob["tls"]["enabled"], true);
        assert_eq!(ob["tls"]["server_name"], "proxy.example.com");
    }

    #[test]
    fn tun_host_cidr_sniff_timeout_find_process() {
        let node = parse_uri("vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443#X")
            .unwrap()
            .unwrap();
        let mut settings = ProxySettings::default();
        settings.tun_address = "10.9.0.5/24".into();
        let multi = config_multi(
            &[(node.clone(), 2280)],
            &[],
            &node.id,
            &settings,
            true,
            &Store::default(),
            &[],
        );
        let tun = multi.value["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["type"] == "tun")
            .unwrap();
        assert_eq!(tun["address"][0], "10.9.0.5/24");
        assert_eq!(multi.value["route"]["find_process"], true);
        let sniff = multi.value["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["action"] == "sniff")
            .unwrap();
        assert_eq!(sniff["timeout"], "100ms");
    }
    #[test]
    fn tun_excludes_node_server_ips_and_core_direct_first() {
        // The 65.109.187.80:9443 dial-timeout shape: the core's own
        // outbound to its server must bypass TUN capture.
        let node = parse_uri(
            "vless://11111111-2222-3333-4444-555555555555@65.109.187.80:9443?security=tls&type=ws&path=%2Fws&host=cdn.example.com#X",
        )
        .unwrap()
        .unwrap();
        let multi = config_multi(
            &[(node.clone(), 2280)],
            &[("ext1".to_string(), 2282, "5.6.7.8".to_string())],
            &node.id,
            &ProxySettings::default(),
            true,
            &Store::default(),
            &[],
        );
        let tun = multi.value["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["type"] == "tun")
            .unwrap();
        assert_eq!(
            tun["route_exclude_address"],
            json!(["65.109.187.80/32", "5.6.7.8/32"])
        );
        // Core process direct is the first TUN rule (after the mixed
        // inbound pin), before sniff/hijack.
        let rules = multi.value["route"]["rules"].as_array().unwrap();
        let self_pos = rules
            .iter()
            .position(|r| {
                r["process_path_regex"].as_array().is_some_and(|names| {
                    names.iter().any(|n| {
                        n.as_str()
                            .is_some_and(|x| x.contains(r"sing\-box\-extended\.exe"))
                    })
                })
            })
            .unwrap();
        let sniff_pos = rules.iter().position(|r| r["action"] == "sniff").unwrap();
        assert!(self_pos < sniff_pos, "core direct must precede sniff");
        assert_eq!(rules[self_pos]["outbound"], "direct");
        // TLS: no SNI in link + IP server = no invented server_name;
        // bounded dial on the outbound.
        let ob = multi.value["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["type"] == "vless")
            .unwrap();
        assert!(ob["tls"].get("server_name").is_none());
        assert_eq!(ob["tls"]["alpn"], json!(["http/1.1"]));
        assert!(ob["tls"].get("fragment").is_none());
        assert_eq!(ob["connect_timeout"], "10s");
        // No legacy domain_strategy anywhere (sing-box 1.14 rejects
        // the config); strategy rides on domain_resolver instead.
        assert!(ob.get("domain_strategy").is_none());
        assert_eq!(
            ob["domain_resolver"],
            json!({"server": "bootstrap", "strategy": "ipv4_only"})
        );
        assert!(!multi.value.to_string().contains("domain_strategy"));
        // Hostname server defaults server_name to the hostname.
        let cfg = cfg_of(
            "vless://11111111-2222-3333-4444-555555555555@node.example.com:9443?security=tls#X",
        );
        assert_eq!(
            cfg["outbounds"][0]["tls"]["server_name"],
            "node.example.com"
        );
    }

    #[test]
    fn non_tun_server_resolution_prefers_ipv4_via_local() {
        // Field shape: WinDivert/probe (non-TUN) config. v0.6.5 moved
        // server resolution to direct bare-IP DoH, which filtered
        // networks block, so sing-box configs stopped connecting at
        // all; the AAAA dials behind that change were literal-IPv6
        // hosts (skipped fast below), not hostname answers. Non-TUN
        // is back to the v0.4.8 local resolver, strategy intact.
        let node = parse_uri(
            "vless://11111111-2222-3333-4444-555555555555@node.example.com:9443?security=tls#X",
        )
        .unwrap()
        .unwrap();
        let cfg = config(
            &node,
            &ProxySettings::default(),
            2080,
            false,
            &Store::default(),
            &[],
        )
        .unwrap();
        assert_eq!(
            cfg["outbounds"][0]["domain_resolver"],
            json!({"server": "local", "strategy": "ipv4_only"})
        );
        assert_eq!(
            cfg["route"]["default_domain_resolver"],
            json!({"server": "local", "strategy": "ipv4_only"})
        );
        // Protection off: prefer IPv4, IPv6 only as fallback.
        let mut settings = ProxySettings::default();
        settings.ipv6_protection = false;
        let cfg = config(&node, &settings, 2080, false, &Store::default(), &[]).unwrap();
        assert_eq!(
            cfg["outbounds"][0]["domain_resolver"],
            json!({"server": "local", "strategy": "prefer_ipv4"})
        );
        // Literal IPv6 server: no A-record fallback exists, so with
        // protection on the node is skipped fast with a clear reason
        // instead of repeated invalid-argument dials; off includes it.
        let mut v6 = node.clone();
        v6.host = "2a01:4f8:1c1b:20cb::1%eth0".to_string();
        let multi = config_multi(
            &[(v6.clone(), 2280)],
            &[],
            &v6.id,
            &ProxySettings::default(),
            false,
            &Store::default(),
            &[],
        );
        assert!(multi.included.is_empty());
        assert_eq!(multi.skipped.len(), 1);
        assert!(multi.skipped[0].1.contains("IPv6-only"));
        let multi = config_multi(
            &[(v6.clone(), 2280)],
            &[],
            &v6.id,
            &settings,
            false,
            &Store::default(),
            &[],
        );
        assert_eq!(multi.included, vec![v6.id.clone()]);
    }
}
