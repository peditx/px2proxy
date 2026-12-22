//! sing-box config generation.
use crate::models::{
    CoreEngine, DnsMode, ManualProtocolFields, ProtocolType, ProxyNode, ProxySettings,
    RoutingAction, RoutingMode, RuleListType, RuleType, ServiceApp, Store,
};
use anyhow::Result;
use serde_json::{json, Value};

/// Build the sing-box config.
///
/// When `tun` is on (Wintun mode), per-app split routing is expressed as
/// sing-box `process_name` route rules built from the same store + catalog
/// the WinDivert engine uses (`capture::build_rule_set`), so both engines
/// honour identical app rules:
///   - action Proxy  -> all of the app's traffic via the tunnel
///   - action Direct -> direct (explicit, so Full mode still excludes it)
///   - action Block  -> blocked
///   - udp_boost     -> only the app's UDP via the tunnel, TCP per action
/// In Split mode the route final is `direct`; in Full/SystemProxy it is the
/// tunnel. Requires sing-box >= 1.12 (new DNS server format, rule actions,
/// WireGuard as an endpoint).
pub fn config(
    node: &ProxyNode,
    settings: &ProxySettings,
    mixed_port: u16,
    tun: bool,
    store: &Store,
    catalog: &[ServiceApp],
) -> Result<Value> {
    let tag = "user-out";
    let split = matches!(settings.routing_mode, RoutingMode::Split | RoutingMode::Direct);
    let mut inbounds = Vec::new();
    let mut tun_addrs: Vec<String> = Vec::new();

    if tun {
        let mut addr: Vec<String> = settings
            .tun_address
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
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
        inbounds.push(json!({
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
        }));
    }

    // Mixed inbound: SOCKS5 + HTTP on one port.
    // Note: sing-box mixed inbounds support UDP by default; no explicit "udp" field needed.
    inbounds.push(json!({
        "type": "mixed",
        "tag": "mixed-in",
        "listen": "127.0.0.1",
        "listen_port": mixed_port,
    }));

    // WireGuard is an endpoint in modern sing-box, not an outbound. The tag
    // stays the same, so route rules do not care which kind it is.
    let mut outbounds = Vec::new();
    let mut endpoints = Vec::new();
    if node.protocol == ProtocolType::WireGuard {
        endpoints.push(wireguard_endpoint(node, tag)?);
    } else {
        outbounds.push(outbound(node, tag)?);
    }
    outbounds.push(json!({"type": "direct", "tag": "direct"}));
    outbounds.push(json!({"type": "block", "tag": "block"}));

    let rules = if tun {
        tun_rules(settings, store, catalog, tag, split, &tun_addrs)
    } else {
        Vec::new()
    };

    let route = json!({
        "rules": rules,
        "final": if tun && split { "direct" } else { tag },
        "auto_detect_interface": true,
        // In TUN mode the system resolver is a loop: strict_route funnels every
        // DNS query into the TUN, so "local" resolves through the tunnel it is
        // supposed to bootstrap. The pure-IP bootstrap server has no such
        // dependency (v2rayN's proven pattern).
        "default_domain_resolver": if tun { "bootstrap" } else { "local" },
    });

    let mut root = json!({
        "log": {"disabled": false, "level": "warn", "timestamp": true},
        "dns": dns_config(settings, store, catalog, tag, tun, split),
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": route,
    });
    if !endpoints.is_empty() {
        root["endpoints"] = json!(endpoints);
    }

    Ok(root)
}

fn list_outbound<'a>(list_type: RuleListType, tag: &'a str) -> &'a str {
    match list_type {
        RuleListType::Include => tag,
        RuleListType::Exclude => "direct",
        RuleListType::Block => "block",
    }
}

/// Route rules for Wintun mode, mirroring `capture::RuleSet::decide` order:
/// custom process rules, custom CIDRs, per-app rules, domain services,
/// then the mode default (`final`).
fn tun_rules(
    settings: &ProxySettings,
    store: &Store,
    catalog: &[ServiceApp],
    tag: &str,
    split: bool,
    tun_addrs: &[String],
) -> Vec<Value> {
    let mut rules: Vec<Value> = vec![
        json!({"action": "sniff"}),
        // All DNS goes through sing-box's DNS module (see dns_config), never
        // straight out of the physical interface.
        json!({"port": [53], "action": "hijack-dns"}),
        json!({"protocol": "dns", "action": "hijack-dns"}),
    ];

    // Packets addressed to the TUN's own addresses must never reach an
    // outbound: auto_route makes the TUN the default gateway, so anything an
    // outbound writes back to the TUN address re-enters it and loops forever
    // (sing-box#4455, v2rayN's proven guard). DNS for the TUN resolver is
    // hijacked by the rules above, before this drop.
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

    // Whatever connects to the local proxy asked for the tunnel. It arrives
    // from our own process, so this must precede the self-process rule below,
    // which would otherwise send all of it direct.
    rules.push(json!({"inbound": ["mixed-in"], "outbound": tag}));

    // Never capture ourselves or the core: loop prevention on top of
    // auto_detect_interface.
    let mut self_names = ["sing-box-extended.exe", "sing-box.exe", "xray.exe", "xray-pattn.exe", "aether.exe"]
        .map(String::from)
        .to_vec();
    if let Some(name) = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
    {
        self_names.push(name);
    }
    rules.push(json!({"process_name": self_names, "outbound": "direct"}));

    // IPv6 protection: block global IPv6 only (2000::/3), leaving LAN and
    // link-local alone. Appended as a rule instead of replacing the rule
    // list, which used to silently drop the LAN bypass rules.
    if settings.ipv6_protection {
        rules.push(json!({"ip_cidr": ["2000::/3"], "outbound": "block"}));
    }

    // 1. Custom process rules. Wildcard patterns become path regexes;
    //    plain names match exactly. Keep the catalog's original exe casing
    //    everywhere below (e.g. Overwatch.exe, Discord.exe).
    for r in store.custom_rules.iter().filter(|r| r.rule_type == RuleType::Process) {
        let outbound = list_outbound(r.list_type, tag);
        if r.pattern.contains('*') {
            let regex = format!(
                "(?i){}$",
                regex_escape(&r.pattern).replace("\\*", ".*")
            );
            rules.push(json!({"process_path_regex": [regex], "outbound": outbound}));
        } else {
            rules.push(json!({"process_name": [r.pattern], "outbound": outbound}));
        }
    }

    // 2. Custom CIDR rules, in user order.
    for r in store.custom_rules.iter().filter(|r| r.rule_type == RuleType::Cidr) {
        rules.push(json!({
            "ip_cidr": [r.pattern],
            "outbound": list_outbound(r.list_type, tag),
        }));
    }

    // 3a. Blocked apps first, so LAN bypass cannot resurrect them.
    for svc in catalog {
        let Some(rule) = store.app_rules.get(&svc.id) else { continue };
        if rule.action == RoutingAction::Block && !svc.executables.is_empty() {
            rules.push(json!({"process_name": svc.executables, "outbound": "block"}));
        }
    }

    // LAN bypass.
    if settings.lan_bypass {
        rules.push(json!({"ip_is_private": true, "outbound": "direct"}));
    }

    // 3b. Per-app proxy/direct rules, with udp_boost as a UDP-only rule
    //     placed before the app's main rule.
    // First match wins, so for an exe shared by several services the order is
    // proxy, then udp_boost, then direct (same ranking as `ExeRule::rank`).
    let mut ordered: Vec<&ServiceApp> = catalog.iter().collect();
    ordered.sort_by_key(|svc| match store.app_rules.get(&svc.id) {
        Some(r) if r.action == RoutingAction::Proxy => 0,
        Some(r) if r.udp_boost => 1,
        _ => 2,
    });
    let mut proxied_domains: Vec<String> = Vec::new();
    for svc in ordered {
        let Some(rule) = store.app_rules.get(&svc.id) else { continue };
        if svc.executables.is_empty() {
            // Domain-only service: handled by domain rules below.
            if rule.action == RoutingAction::Proxy {
                proxied_domains.extend(svc.domains.iter().cloned());
            }
            continue;
        }
        match rule.action {
            RoutingAction::Block => {} // already emitted above
            RoutingAction::Proxy => {
                rules.push(json!({"process_name": svc.executables, "outbound": tag}));
                proxied_domains.extend(svc.domains.iter().cloned());
            }
            RoutingAction::Direct => {
                if rule.udp_boost {
                    rules.push(json!({
                        "process_name": svc.executables,
                        "network": "udp",
                        "outbound": tag,
                    }));
                }
                rules.push(json!({"process_name": svc.executables, "outbound": "direct"}));
            }
        }
    }

    // 4. Domain-based services (browser traffic to selected sites). Needs
    //    the sniff rule above; only meaningful when final is direct.
    if split && !proxied_domains.is_empty() {
        proxied_domains.sort();
        proxied_domains.dedup();
        rules.push(json!({"domain_suffix": proxied_domains, "outbound": tag}));
    }

    rules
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

/// DNS for TUN mode: proxied/boosted apps resolve through the tunnel
/// (remote DoH), everything else resolves locally. SplitDns is the default;
/// RemoteDns sends all DNS through the tunnel, DirectDns keeps all local.
fn dns_config(
    settings: &ProxySettings,
    store: &Store,
    catalog: &[ServiceApp],
    tag: &str,
    tun: bool,
    split: bool,
) -> Value {
    let (doh_server, doh_path) = parse_doh(&settings.remote_dns);
    // The bootstrap resolver must be a bare IP: it answers lookups for the
    // proxy server's own domain and the DoH server address without touching
    // the tunnel. On Windows TUN + strict_route every system DNS query is
    // funneled back into the TUN (its resolver address wins by metric), so a
    // "local" resolver here would recurse into the DNS module and the whole
    // stack deadlocks — Full mode opened no sites at all. (v2rayN's
    // bootstrap-DNS pattern.)
    let bootstrap_server = if doh_server.parse::<std::net::IpAddr>().is_ok() {
        doh_server.clone()
    } else {
        "1.1.1.1".to_string()
    };
    let mut dns = json!({
        "servers": [
            {"type": "https", "tag": "bootstrap", "server": bootstrap_server, "path": doh_path.clone()},
            {"type": "https", "tag": "remote", "server": doh_server, "path": doh_path, "detour": tag, "domain_resolver": "bootstrap"},
            {"type": "local", "tag": "local"},
        ],
        "strategy": "prefer_ipv4",
        "final": "local",
    });
    if !tun {
        // Mixed-inbound only (WinDivert/SystemProxy): keep the old meaning
        // of RemoteDns, everything else resolves locally.
        if settings.dns_mode == DnsMode::RemoteDns {
            dns["final"] = json!("remote");
        }
        return dns;
    }
    // TUN mode: "local" (system resolver) queries re-enter the TUN and loop,
    // so the direct side answers from the pure-IP bootstrap instead.
    let mut dns_rules: Vec<Value> = Vec::new();
    if settings.ipv6_protection {
        // Global IPv6 is blocked at the route level; do not hand apps AAAA
        // records they can only waste time on (Windows dials v6 first).
        dns_rules.push(json!({"query_type": [28], "action": "predefined", "rcode": "NOERROR"}));
    }
    match settings.dns_mode {
        DnsMode::RemoteDns => dns["final"] = json!("remote"),
        DnsMode::DirectDns => dns["final"] = json!("bootstrap"),
        DnsMode::SplitDns => {
            dns["final"] = if split { json!("bootstrap") } else { json!("remote") };
            if split {
                let mut exes: Vec<String> = Vec::new();
                for svc in catalog {
                    let Some(rule) = store.app_rules.get(&svc.id) else { continue };
                    if rule.action == RoutingAction::Proxy || rule.udp_boost {
                        exes.extend(svc.executables.iter().cloned());
                    }
                }
                if !exes.is_empty() {
                    exes.sort();
                    exes.dedup();
                    dns_rules.push(json!({"process_name": exes, "server": "remote"}));
                }
                // Windows resolves most names in svchost, which no process
                // rule matches, so also match the selected services' domains.
                let mut domains: Vec<String> = catalog
                    .iter()
                    .filter(|svc| {
                        store.app_rules.get(&svc.id).is_some_and(|r| r.action == RoutingAction::Proxy)
                    })
                    .flat_map(|svc| svc.domains.iter().cloned())
                    .collect();
                if !domains.is_empty() {
                    domains.sort();
                    domains.dedup();
                    dns_rules.push(json!({"domain_suffix": domains, "server": "remote"}));
                }
            }
        }
    }
    if !dns_rules.is_empty() {
        dns["rules"] = json!(dns_rules);
    }
    dns
}

/// Split "https://1.1.1.1/dns-query" into ("1.1.1.1", "/dns-query").
fn parse_doh(url: &str) -> (String, String) {
    let rest = url
        .trim()
        .strip_prefix("https://")
        .or_else(|| url.trim().strip_prefix("http://"))
        .unwrap_or("1.1.1.1/dns-query");
    match rest.split_once('/') {
        Some((host, path)) if !host.is_empty() => {
            (host.to_string(), format!("/{path}"))
        }
        _ if !rest.is_empty() => (rest.to_string(), "/dns-query".to_string()),
        _ => ("1.1.1.1".to_string(), "/dns-query".to_string()),
    }
}

fn wireguard_endpoint(node: &ProxyNode, tag: &str) -> Result<Value> {
    let f = node.manual_fields.clone().unwrap_or_default();
    let pk = f.peer_public_key.clone().context_missing("peer public key")?;
    let private_key = f.private_key.clone().context_missing("private key")?;
    let address: Vec<String> = f
        .local_address
        .as_deref()
        .unwrap_or("10.8.0.2/32")
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let mut peer = json!({
        "address": node.host,
        "port": node.port,
        "public_key": pk,
        "allowed_ips": ["0.0.0.0/0", "::/0"],
        "persistent_keepalive_interval": 25,
    });
    if let Some(psk) = &f.preshared_key {
        peer["pre_shared_key"] = json!(psk);
    }
    Ok(json!({
        "type": "wireguard",
        "tag": tag,
        "mtu": f.mtu.unwrap_or(1280),
        "address": address,
        "private_key": private_key,
        "peers": [peer],
    }))
}

fn outbound(node: &ProxyNode, tag: &str) -> Result<Value> {
    let f = node
        .manual_fields
        .clone()
        .unwrap_or_default();
    let server = &node.host;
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
    Ok(base?)
}

fn tls_block(f: &ManualProtocolFields) -> Value {
    // Split the ClientHello so SNI filters cannot read it in one piece.
    let mut tls = json!({"enabled": true, "fragment": true, "record_fragment": true});
    if let Some(sni) = &f.sni {
        tls["server_name"] = json!(sni);
    }
    if f.allow_insecure.unwrap_or(false) {
        tls["insecure"] = json!(true);
    }
    if let Some(fp) = &f.fingerprint {
        tls["utls"] = json!({"enabled": true, "fingerprint": fp});
    }
    if let Some(pbk) = &f.public_key {
        let mut reality = json!({"enabled": true, "public_key": pbk});
        if let Some(sid) = &f.short_id {
            reality["short_id"] = json!(sid);
        }
        tls["reality"] = reality;
        // sing-box refuses to start a reality client without uTLS.
        if f.fingerprint.as_deref().unwrap_or("").is_empty() {
            tls["utls"] = json!({"enabled": true, "fingerprint": "chrome"});
        }
    }
    tls
}

fn transport_block(f: &ManualProtocolFields) -> Option<Value> {
    match f.transport {
        Some(crate::models::TransportKind::Ws) => {
            let mut t = json!({"type": "ws"});
            if let Some(path) = &f.obfs_password {
                t["path"] = json!(path);
            }
            if let Some(host) = &f.obfs {
                t["headers"] = json!({"Host": host});
            }
            Some(t)
        }
        Some(crate::models::TransportKind::Grpc) => {
            let mut t = json!({"type": "grpc"});
            if let Some(svc) = &f.obfs_password {
                t["service_name"] = json!(svc);
            }
            Some(t)
        }
        Some(crate::models::TransportKind::H2) => Some(json!({"type": "http"})),
        Some(crate::models::TransportKind::Xhttp) => {
            // XHTTP needs sing-box-extended, which rejects an unset padding
            // range. 100-1000 is Xray's default.
            let mut t = json!({"type": "xhttp", "x_padding_bytes": "100-1000"});
            if let Some(path) = &f.obfs_password {
                t["path"] = json!(path);
            }
            if let Some(host) = &f.obfs {
                t["host"] = json!(host);
            }
            if let Some(mode) = f.xhttp_mode.as_deref().filter(|m| !m.is_empty()) {
                t["mode"] = json!(mode);
            }
            Some(t)
        }
        _ => None,
    }
}

fn vless_outbound(f: &ManualProtocolFields, server: &str, port: u16, tag: &str) -> Result<Value> {
    let uuid = f.uuid.clone().context_missing("uuid")?;
    let mut o = json!({
        "type": "vless", "tag": tag, "server": server, "server_port": port, "uuid": uuid,
    });
    if let Some(flow) = &f.flow {
        if !flow.is_empty() {
            o["flow"] = json!(flow);
        }
    }
    match f.tls {
        Some(crate::models::TlsKind::Tls) | Some(crate::models::TlsKind::Reality) => {
            o["tls"] = tls_block(f);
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
        "security": f.cipher.clone().unwrap_or_else(|| "auto".into()),
    });
    if let Some(aid) = f.alter_id {
        o["alter_id"] = json!(aid);
    }
    match f.tls {
        Some(crate::models::TlsKind::Tls) => {
            o["tls"] = tls_block(f);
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

fn trojan_outbound(f: &ManualProtocolFields, server: &str, port: u16, tag: &str) -> Result<Value> {
    let password = f.password.clone().context_missing("password")?;
    let mut o = json!({
        "type": "trojan", "tag": tag, "server": server, "server_port": port, "password": password,
        "tls": tls_block(f),
    });
    if let Some(t) = transport_block(f) {
        o["transport"] = t;
    }
    Ok(o)
}

fn ss_outbound(f: &ManualProtocolFields, server: &str, port: u16, tag: &str) -> Result<Value> {
    let method = f.cipher.clone().context_missing("cipher")?;
    let password = f.password.clone().context_missing("password")?;
    Ok(json!({
        "type": "shadowsocks", "tag": tag, "server": server, "server_port": port,
        "method": method, "password": password,
    }))
}

fn hysteria2_outbound(f: &ManualProtocolFields, server: &str, port: u16, tag: &str) -> Result<Value> {
    let mut o = json!({
        "type": "hysteria2", "tag": tag, "server": server, "server_port": port,
        "tls": {"enabled": true},
    });
    if let Some(pw) = &f.password {
        if !pw.is_empty() {
            o["password"] = json!(pw);
        }
    }
    if let Some(sni) = &f.sni {
        o["tls"]["server_name"] = json!(sni);
    }
    if f.allow_insecure.unwrap_or(false) {
        o["tls"]["insecure"] = json!(true);
    }
    if let Some(obfs) = &f.obfs {
        if !obfs.is_empty() {
            o["obfs"] = json!({"type": obfs, "password": f.obfs_password.clone().unwrap_or_default()});
        }
    }
    if let Some(up) = f.up_mbps {
        o["up_mbps"] = json!(up);
    }
    if let Some(down) = f.down_mbps {
        o["down_mbps"] = json!(down);
    }
    Ok(o)
}

fn socks_outbound(f: &ManualProtocolFields, server: &str, port: u16, tag: &str, http: bool) -> Result<Value> {
    let mut o = json!({
        "type": if http { "http" } else { "socks" },
        "tag": tag, "server": server, "server_port": port, "version": if http { json!("1") } else { json!("5") },
    });
    if let Some(u) = &f.username {
        o["username"] = json!(u);
    }
    if let Some(p) = &f.password {
        o["password"] = json!(p);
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
    fn xhttp_transport_block_is_xhttp() {
        let node = parse_uri("vless://abc@1.2.3.4:443?security=reality&type=xhttp&path=%2Fxhttp&host=cdn.example.com&mode=packet-up&sni=www.microsoft.com&pbk=PUB&sid=ABCD&fp=chrome#X")
            .unwrap()
            .unwrap();
        let cfg = config(&node, &ProxySettings::default(), 2080, false, &Store::default(), &[]).unwrap();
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
            is_custom: None,
        }
    }

    #[test]
    fn tun_split_process_rules() {
        use crate::models::AppRuleState;
        let node = parse_uri("hysteria2://pass@1.2.3.4:443#X").unwrap().unwrap();
        let catalog = vec![
            svc("overwatch2", &["Overwatch.exe"]),
            svc("discord", &["Discord.exe"]),
        ];
        let mut store = Store::default();
        store.app_rules.insert(
            "overwatch2".into(),
            AppRuleState { action: RoutingAction::Proxy, udp_boost: false, bytes_down: 0, bytes_up: 0 },
        );
        store.app_rules.insert(
            "discord".into(),
            AppRuleState { action: RoutingAction::Direct, udp_boost: true, bytes_down: 0, bytes_up: 0 },
        );
        let cfg = config(&node, &ProxySettings::default(), 2080, true, &store, &catalog).unwrap();
        assert_eq!(cfg["inbounds"][0]["stack"], "system");
        assert_eq!(cfg["inbounds"][0]["strict_route"], true);
        assert_eq!(cfg["route"]["final"], "direct");
        let rules = cfg["route"]["rules"].as_array().unwrap();
        let has = |exe: &str, network: Option<&str>, outbound: &str| {
            rules.iter().any(|r| {
                r["process_name"].as_array().is_some_and(|a| a.iter().any(|v| v == exe))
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
        assert!(rules.iter().any(|r| r["action"] == "reject" && r["method"] == "drop"
            && r["ip_cidr"].as_array().is_some_and(|a| a.iter().any(|c| c == "172.19.0.1/32"))));
        assert!(rules.len() > 5);
    }

    #[test]
    fn tun_stream_protocols_carry_udp_through_the_node() {
        use crate::models::AppRuleState;
        let catalog = vec![svc("discord", &["Discord.exe"]), svc("overwatch2", &["Overwatch.exe"])];
        let mut store = Store::default();
        store.app_rules.insert(
            "discord".into(),
            AppRuleState { action: RoutingAction::Direct, udp_boost: true, bytes_down: 0, bytes_up: 0 },
        );
        store.app_rules.insert(
            "overwatch2".into(),
            AppRuleState { action: RoutingAction::Proxy, udp_boost: false, bytes_down: 0, bytes_up: 0 },
        );
        // VLESS, VMess, Trojan and Shadowsocks all relay UDP (over their TCP
        // stream or natively), so nothing may force UDP around the node.
        for uri in [
            "vless://abc@1.2.3.4:443#X",
            "trojan://pass@1.2.3.4:443#X",
            "ss://YWVzLTI1Ni1nY206cGFzcw==@1.2.3.4:443#X",
        ] {
            let node = parse_uri(uri).unwrap().unwrap();
            let cfg = config(&node, &ProxySettings::default(), 2080, true, &store, &catalog).unwrap();
            let rules = cfg["route"]["rules"].as_array().unwrap();
            assert!(rules.iter().all(|r| !(r["network"] == "udp" && r["outbound"] == "direct")), "{uri}");
            assert!(rules.iter().any(|r| r["network"] == "udp" && r["outbound"] == "user-out"), "{uri}");
            assert!(rules.iter().any(|r| r["process_name"][0] == "Overwatch.exe"
                && r.get("network").is_none()
                && r["outbound"] == "user-out"), "{uri}");
        }
    }

    #[test]
    fn tls_outbounds_are_fragmented() {
        for uri in ["vless://abc@a.com:443?security=tls#X", "trojan://pass@a.com:443#X"] {
            let node = parse_uri(uri).unwrap().unwrap();
            let cfg = config(&node, &ProxySettings::default(), 2080, false, &Store::default(), &[]).unwrap();
            assert_eq!(cfg["outbounds"][0]["tls"]["fragment"], true, "{uri}");
            assert_eq!(cfg["outbounds"][0]["tls"]["record_fragment"], true, "{uri}");
        }
    }

    #[test]
    fn tun_dns_bootstrap_does_not_loop() {
        // The whole DNS stack must bootstrap without depending on the tunnel,
        // otherwise Full mode deadlocks (system resolver -> TUN -> hijack ->
        // remote DoH -> proxy dial -> resolve proxy domain -> system resolver).
        let node = parse_uri("vless://abc@1.2.3.4:443#X").unwrap().unwrap();
        let cfg = config(&node, &ProxySettings::default(), 2080, true, &Store::default(), &[]).unwrap();
        let dns = &cfg["dns"];
        let bootstrap = &dns["servers"][0];
        assert_eq!(bootstrap["tag"], "bootstrap");
        assert!(bootstrap["server"].as_str().unwrap().parse::<std::net::IpAddr>().is_ok());
        assert!(bootstrap.get("detour").is_none());
        assert_eq!(dns["servers"][1]["domain_resolver"], "bootstrap");
        assert_eq!(cfg["route"]["default_domain_resolver"], "bootstrap");
        // Split mode default: DNS final must not be the looping "local" server.
        assert_eq!(dns["final"], "bootstrap");
        // ipv6_protection is on by default: AAAA queries get an empty answer.
        let rules = dns["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| r["query_type"][0] == 28 && r["action"] == "predefined"));
    }
}
