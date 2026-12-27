//! sing-box config generation.
use crate::models::{
    AppRoutingMode, CoreEngine, DnsMode, ManualProtocolFields, ProtocolRoute, ProtocolType,
    ProxyNode, ProxySettings, RoutingAction, RoutingMode, RuleListType, RuleType, ServiceApp,
    Store,
};
use anyhow::Result;
use serde_json::{json, Value};

/// Outbound tag for a node id inside the main sing-box process.
pub fn node_tag(node_id: &str) -> String {
    let clean: String = node_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    format!("out-{clean}")
}

fn inbound_tag(node_id: &str) -> String {
    let clean: String = node_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    format!("in-{clean}")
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
/// process on the given SOCKS port. In TUN mode they also get a `socks`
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
/// Domain services, custom include rules and the Full-mode final use the
/// active node; the Split final stays direct. DNS detours via the active
/// node. Requires sing-box >= 1.12.
pub fn config_multi(
    nodes: &[(ProxyNode, u16)],
    external: &[(String, u16)],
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
    external: &[(String, u16)],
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

    let mut outbounds = Vec::new();
    let mut endpoints = Vec::new();
    let mut inbound_rules: Vec<Value> = Vec::new();
    let mut tag_map: HashMap<String, String> = HashMap::new();
    let mut included: Vec<String> = Vec::new();
    let mut skipped: Vec<(String, String)> = Vec::new();
    let mut used_ports: Vec<u16> = Vec::new();

    for (node, port) in nodes {
        if used_ports.contains(port) {
            skipped.push((
                node.id.clone(),
                format!("SOCKS port {port} already assigned"),
            ));
            continue;
        }
        if node.host.trim().is_empty() || node.port == 0 {
            skipped.push((node.id.clone(), "missing server host/port".to_string()));
            continue;
        }
        let (tag, in_tag) = match tag_override {
            Some((t, i)) => (t.to_string(), i.to_string()),
            None => (node_tag(&node.id), inbound_tag(&node.id)),
        };
        // WireGuard is an endpoint in modern sing-box, not an outbound. The
        // tag stays the same, so route rules do not care which kind it is.
        let built = if node.protocol == ProtocolType::WireGuard {
            wireguard_endpoint(node, &tag).map(|ep| {
                endpoints.push(ep);
            })
        } else {
            outbound(node, &tag).map(|ob| {
                outbounds.push(ob);
            })
        };
        if let Err(e) = built {
            skipped.push((node.id.clone(), format!("{e:#}")));
            continue;
        }
        used_ports.push(*port);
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
        for (node_id, port) in external {
            if tag_map.contains_key(node_id) {
                continue;
            }
            let tag = node_tag(node_id);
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

    outbounds.push(json!({"type": "direct", "tag": "direct"}));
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
    if tun {
        rules.extend(tun_rules(
            settings,
            store,
            catalog,
            &tag_map,
            active_tag.as_deref(),
            split,
            &tun_addrs,
        ));
    }

    let route = json!({
        "rules": rules,
        "final": if tun && !split {
            active_tag.clone().unwrap_or_else(|| "block".to_string())
        } else {
            "direct".to_string()
        },
        "auto_detect_interface": true,
        // In TUN mode the system resolver is a loop: strict_route funnels every
        // DNS query into the TUN, so "local" resolves through the tunnel it is
        // supposed to bootstrap. The pure-IP bootstrap server has no such
        // dependency (v2rayN's proven pattern).
        "default_domain_resolver": if tun { "bootstrap" } else { "local" },
    });

    let dns_tag = active_tag.as_deref().unwrap_or("direct");
    let mut root = json!({
        "log": {"disabled": false, "level": "warn", "timestamp": true},
        "dns": dns_config(settings, store, catalog, dns_tag, tun, split),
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

/// Route rules for Wintun mode, mirroring `capture::RuleSet::decide` order:
/// custom process rules, custom CIDRs, per-app rules, domain services,
/// then the mode default (`final`).
fn tun_rules(
    settings: &ProxySettings,
    store: &Store,
    catalog: &[ServiceApp],
    tag_map: &std::collections::HashMap<String, String>,
    active_tag: Option<&str>,
    split: bool,
    tun_addrs: &[String],
) -> Vec<Value> {
    // Outbound for an app rule: its assigned node's tag, the active node's
    // tag when unassigned, and "block" when the assigned node is not
    // running — proxied traffic must never leak direct or exit elsewhere.
    let app_outbound = |rule: &crate::models::AppRuleState| -> Option<String> {
        match &rule.node_id {
            Some(id) => tag_map.get(id).cloned(),
            None => active_tag.map(str::to_string),
        }
    };
    // Outbound for a protocol-specific config override (Custom mode);
    // None override = the app's assigned node.
    let proto_outbound =
        |rule: &crate::models::AppRuleState, override_id: &Option<String>| -> Option<String> {
            match override_id {
                Some(id) => tag_map.get(id).cloned(),
                None => app_outbound(rule),
            }
        };
    let tag = active_tag;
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

    // Per-node SOCKS inbound rules were emitted before these TUN rules (see
    // config_multi_inner), so they win over the self-process rule below.

    // Never capture ourselves or the core: loop prevention on top of
    // auto_detect_interface.
    let mut self_names = [
        "sing-box-extended.exe",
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
        self_names.push(name);
    }
    rules.push(json!({"process_name": self_names, "outbound": "direct"}));

    // IPv6 protection: block global IPv6 only (2000::/3), leaving LAN and
    // link-local alone. Appended as a rule instead of replacing the rule
    // list, which used to silently drop the LAN bypass rules.
    if settings.ipv6_protection {
        rules.push(json!({"ip_cidr": ["2000::/3"], "action": "reject"}));
    }

    // 1. Custom process rules. Wildcard patterns become path regexes;
    //    plain names match exactly. Keep the catalog's original exe casing
    //    everywhere below (e.g. Overwatch.exe, Discord.exe).
    for r in store
        .custom_rules
        .iter()
        .filter(|r| r.rule_type == RuleType::Process)
    {
        let outbound = list_outbound(r.list_type, tag);
        if r.pattern.contains('*') {
            let regex = format!("(?i){}$", regex_escape(&r.pattern).replace("\\*", ".*"));
            rules.push(verdict(json!({"process_path_regex": [regex]}), outbound));
        } else {
            rules.push(verdict(json!({"process_name": [r.pattern]}), outbound));
        }
    }

    // 2. Custom CIDR rules, in user order.
    for r in store
        .custom_rules
        .iter()
        .filter(|r| r.rule_type == RuleType::Cidr)
    {
        rules.push(verdict(
            json!({"ip_cidr": [r.pattern]}),
            list_outbound(r.list_type, tag),
        ));
    }

    // 3a. Blocked apps first, so LAN bypass cannot resurrect them.
    for svc in catalog {
        let Some(rule) = store.app_rules.get(&svc.id) else {
            continue;
        };
        if rule.action == RoutingAction::Block && !svc.executables.is_empty() {
            rules.push(json!({"process_name": svc.executables, "action": "reject"}));
        }
    }

    // LAN bypass.
    if settings.lan_bypass {
        rules.push(json!({"ip_is_private": true, "outbound": "direct"}));
    }

    // 3b. Per-app proxy/direct rules, with udp_boost as a UDP-only rule
    //     placed before the app's main rule.
    // First match wins, so emit strongest first using the shared ranking
    // (`AppRuleState::shared_exe_rank`): block (above) > TCP-via-config
    // proxy > shunt > UDP-only proxy > direct. The sort is stable, so ties
    // keep catalog order — exactly WinDivert's tie-break for a shared exe.
    let mut ordered: Vec<&ServiceApp> = catalog.iter().collect();
    ordered.sort_by_key(|svc| {
        std::cmp::Reverse(
            store
                .app_rules
                .get(&svc.id)
                .map(|r| r.shared_exe_rank())
                .unwrap_or(0),
        )
    });
    let mut proxied_domains: Vec<String> = Vec::new();
    for svc in ordered {
        let Some(rule) = store.app_rules.get(&svc.id) else {
            continue;
        };
        if svc.executables.is_empty() {
            // Domain-only service: handled by domain rules below.
            if rule.action == RoutingAction::Proxy {
                proxied_domains.extend(svc.domains.iter().cloned());
            }
            continue;
        }
        match rule.action {
            RoutingAction::Block => {} // already emitted above
            RoutingAction::Proxy if rule.routing_mode == AppRoutingMode::Shunt => {
                // PC-Shunt selective routing for this app (crate::shunt):
                // gameplay UDP ranges direct, other UDP + game TCP ports +
                // listed domains via the assigned config, rest direct.
                // Proxied categories reject when the assigned node is down;
                // direct categories stay direct either way.
                let out = app_outbound(rule);
                let direct_ranges: Vec<String> = crate::shunt::SHUNT_UDP_DIRECT_RANGES
                    .iter()
                    .map(|(lo, hi)| format!("{lo}:{hi}"))
                    .collect();
                rules.push(json!({
                    "process_name": svc.executables, "network": "udp",
                    "port_range": direct_ranges, "outbound": "direct",
                }));
                rules.push(verdict(
                    json!({"process_name": svc.executables, "network": "udp"}),
                    out.as_deref(),
                ));
                rules.push(verdict(
                    json!({
                        "process_name": svc.executables, "network": "tcp",
                        "port": crate::shunt::SHUNT_TCP_PROXY_PORTS,
                    }),
                    out.as_deref(),
                ));
                rules.push(verdict(
                    json!({
                        "process_name": svc.executables, "network": "tcp",
                        "domain_suffix": crate::shunt::SHUNT_DOMAINS,
                    }),
                    out.as_deref(),
                ));
                rules.push(json!({"process_name": svc.executables, "outbound": "direct"}));
                // Shunt domains are per-app only: do not add svc.domains to
                // the global domain rule (that would proxy other programs).
            }
            RoutingAction::Proxy => {
                // Per-protocol routes. A config-routed protocol rejects
                // when its node is down; a direct protocol stays direct.
                let (tcp_cfg, udp_cfg) = match rule.routing_mode {
                    AppRoutingMode::Full => (true, true),
                    AppRoutingMode::GameplayDirect => (true, false),
                    AppRoutingMode::Custom => (
                        rule.tcp_route == ProtocolRoute::Config,
                        rule.udp_route == ProtocolRoute::Config,
                    ),
                    AppRoutingMode::Shunt => unreachable!("handled above"),
                };
                let custom = rule.routing_mode == AppRoutingMode::Custom;
                let tcp_out = if custom {
                    proto_outbound(rule, &rule.tcp_node_id)
                } else {
                    app_outbound(rule)
                };
                let udp_out = if custom {
                    proto_outbound(rule, &rule.udp_node_id)
                } else {
                    app_outbound(rule)
                };
                if tcp_cfg && udp_cfg && tcp_out == udp_out {
                    rules.push(verdict(
                        json!({"process_name": svc.executables}),
                        tcp_out.as_deref(),
                    ));
                } else {
                    rules.push(verdict(
                        json!({"process_name": svc.executables, "network": "tcp"}),
                        if tcp_cfg {
                            tcp_out.as_deref()
                        } else {
                            Some("direct")
                        },
                    ));
                    rules.push(verdict(
                        json!({"process_name": svc.executables, "network": "udp"}),
                        if udp_cfg {
                            udp_out.as_deref()
                        } else {
                            Some("direct")
                        },
                    ));
                }
                if tcp_cfg {
                    proxied_domains.extend(svc.domains.iter().cloned());
                }
            }
            RoutingAction::Direct => {
                if rule.udp_boost {
                    let out = app_outbound(rule);
                    rules.push(verdict(
                        json!({"process_name": svc.executables, "network": "udp"}),
                        out.as_deref(),
                    ));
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
        rules.push(verdict(json!({"domain_suffix": proxied_domains}), tag));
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
            dns["final"] = if split {
                json!("bootstrap")
            } else {
                json!("remote")
            };
            if split {
                let mut exes: Vec<String> = Vec::new();
                for svc in catalog {
                    let Some(rule) = store.app_rules.get(&svc.id) else {
                        continue;
                    };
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
                        store
                            .app_rules
                            .get(&svc.id)
                            .is_some_and(|r| r.action == RoutingAction::Proxy)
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
        Some((host, path)) if !host.is_empty() => (host.to_string(), format!("/{path}")),
        _ if !rest.is_empty() => (rest.to_string(), "/dns-query".to_string()),
        _ => ("1.1.1.1".to_string(), "/dns-query".to_string()),
    }
}

fn wireguard_endpoint(node: &ProxyNode, tag: &str) -> Result<Value> {
    let f = node.manual_fields.clone().unwrap_or_default();
    let pk = f
        .peer_public_key
        .clone()
        .context_missing("peer public key")?;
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
    let f = node.manual_fields.clone().unwrap_or_default();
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
            o["obfs"] =
                json!({"type": obfs, "password": f.obfs_password.clone().unwrap_or_default()});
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

fn socks_outbound(
    f: &ManualProtocolFields,
    server: &str,
    port: u16,
    tag: &str,
    http: bool,
) -> Result<Value> {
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
                r["process_name"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|v| v == exe))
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
            "vless://abc@1.2.3.4:443#X",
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
                rules.iter().any(|r| r["process_name"][0] == "Overwatch.exe"
                    && r.get("network").is_none()
                    && r["outbound"] == "user-out"),
                "{uri}"
            );
        }
    }

    #[test]
    fn tls_outbounds_are_fragmented() {
        for uri in [
            "vless://abc@a.com:443?security=tls#X",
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
        assert!(bootstrap.get("detour").is_none());
        assert_eq!(dns["servers"][1]["domain_resolver"], "bootstrap");
        assert_eq!(cfg["route"]["default_domain_resolver"], "bootstrap");
        // Split mode default: DNS final must not be the looping "local" server.
        assert_eq!(dns["final"], "bootstrap");
        // ipv6_protection is on by default: AAAA queries get an empty answer.
        let rules = dns["rules"].as_array().unwrap();
        assert!(rules
            .iter()
            .any(|r| r["query_type"][0] == 28 && r["action"] == "predefined"));
    }

    #[test]
    fn multi_node_config_gives_each_node_its_own_socks() {
        use crate::models::AppRuleState;
        let mut a = parse_uri("vless://abc@1.2.3.4:443#DE").unwrap().unwrap();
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
            &[("node-xray".to_string(), 2286)],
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
        assert_eq!(rules[0]["inbound"][0], "in-node-de");
        assert_eq!(rules[0]["outbound"], "out-node-de");
        assert_eq!(rules[1]["inbound"][0], "in-node-fi");
        assert_eq!(rules[1]["outbound"], "out-node-fi");
        // External Xray node is a socks outbound for TUN routing.
        let outbounds = cfg["outbounds"].as_array().unwrap();
        assert!(outbounds.iter().any(|o| o["tag"] == "out-node-xray"
            && o["type"] == "socks"
            && o["server_port"] == 2286));
        // Per-app assigned node wins over the active node.
        assert!(rules
            .iter()
            .any(|r| r["process_name"][0] == "Overwatch.exe" && r["outbound"] == "out-node-fi"));
        // Assigned-but-not-running node blocks instead of leaking.
        assert!(rules.iter().any(|r| r["process_name"][0] == "Discord.exe"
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
        let steam: Vec<&Value> = rules
            .iter()
            .filter(|r| {
                r["process_name"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|v| v == "steam.exe"))
            })
            .collect();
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
        let ow: Vec<&Value> = rules
            .iter()
            .filter(|r| {
                r["process_name"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|v| v == "Overwatch.exe"))
            })
            .collect();
        assert_eq!(ow.len(), 1);
        assert_eq!(ow[0]["outbound"], "user-out");
        // Gameplay-direct: TCP via node, UDP direct.
        let fn_rules: Vec<&Value> = rules
            .iter()
            .filter(|r| {
                r["process_name"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|v| v == "Fortnite.exe"))
            })
            .collect();
        assert_eq!(fn_rules.len(), 2);
        assert!(fn_rules
            .iter()
            .any(|r| r["network"] == "tcp" && r["outbound"] == "user-out"));
        assert!(fn_rules
            .iter()
            .any(|r| r["network"] == "udp" && r["outbound"] == "direct"));
        // Custom TCP direct / UDP config.
        let cu: Vec<&Value> = rules
            .iter()
            .filter(|r| {
                r["process_name"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|v| v == "Custom.exe"))
            })
            .collect();
        assert!(cu
            .iter()
            .any(|r| r["network"] == "tcp" && r["outbound"] == "direct"));
        assert!(cu
            .iter()
            .any(|r| r["network"] == "udp" && r["outbound"] == "user-out"));
    }
}
