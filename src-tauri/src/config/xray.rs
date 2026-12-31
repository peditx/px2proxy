//! xray-core config generation (socks + http inbounds, protocol outbounds).
use crate::models::{ManualProtocolFields, ProtocolType, ProxyNode, ProxySettings};
use anyhow::Result;
use serde_json::{json, Value};

pub fn config(node: &ProxyNode, settings: &ProxySettings, socks_port: u16) -> Result<Value> {
    // Same fast-fail as sing-box: a literal IPv6 server has no A-record
    // fallback, so on an IPv4-only network Xray repeatedly dials an
    // unreachable network and UDP associations die as "closed pipe"
    // instead of the config failing once with a clear reason.
    if settings.ipv6_protection
        && node.host.trim().trim_matches(['[', ']']).split('%').next().unwrap_or("").parse::<std::net::Ipv6Addr>().is_ok()
    {
        anyhow::bail!("IPv6-only server address with IPv6 protection on: no IPv4 fallback");
    }
    // Reality runs here (Xray), so validate here: a clear config error
    // instead of the core dying at startup with a buried Reality error.
    crate::config::validate_reality(node).map_err(anyhow::Error::msg)?;
    let http_port = socks_port.saturating_add(1);

    let root = json!({
        // info, not warning: outbound dial failures (the reason a tunnel
        // "accepts" but carries nothing) are logged at info/error and
        // must reach the UI error, not be filtered by the core itself.
        "log": {"loglevel": "info"},
        "policy": {
            "levels": {"0": {"handshake": 12, "connIdle": 900, "uplinkOnly": 2, "downlinkOnly": 2}}
        },
        // Vivox (Overwatch voice) is excluded from sniff dest-override:
        // rewriting its IP destination to bnxp*.vivox.com made the far
        // end resolve/dial a different endpoint and the WS tunnel closed
        // ~0.8s in (websocket: close sent), killing voice while game UDP
        // worked. Keeping the original IP destination is conservative.
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": true, "auth": "noauth", "udpIPv6": true},
                "sniffing": {"enabled": true, "destOverride": ["http", "tls"], "metadataOnly": false, "domainsExcluded": ["domain:vivox.com"]}
            },
            {
                "listen": "127.0.0.1",
                "port": http_port,
                "protocol": "http",
                "settings": {"allowTransparent": false},
                "sniffing": {"enabled": true, "destOverride": ["http", "tls"], "metadataOnly": false, "domainsExcluded": ["domain:vivox.com"]}
            }
        ],
        "outbounds": outbounds(node)?,
        "routing": {"domainStrategy": "AsIs", "rules": [
            {"type": "field", "network": "udp", "outboundTag": "udp-out"}
        ]}
    });
    Ok(root)
}

/// Separate TCP and UDP outbounds to same node: bulk TCP / health probes
/// must not share mux/WS connection with voice/game UDP (head-of-line
/// queueing showed Discord ping spikes to 5000ms). UDP outbound alone
/// carries multiplex/XUDP; TCP outbound is unmuxed.
fn outbounds(node: &ProxyNode) -> Result<Value> {
    let mut tcp = outbound(node)?;
    tcp["tag"] = json!("tcp-out");
    if let Some(settings) = tcp.get_mut("settings").and_then(|v| v.as_object_mut()) {
        settings.remove("multiplex");
    }
    let mut udp = outbound(node)?;
    udp["tag"] = json!("udp-out");
    Ok(json!([tcp, udp]))
}

/// Multiplex with XUDP for VLESS/VMess: UDP (game/voice) rides XUDP
/// over the mux instead of a fresh association per flow, which is
/// what keeps Overwatch/Discord voice alive on ws/grpc/xhttp nodes.
/// `xudpProxyUDP443: skip` keeps QUIC/443 UDP out of XUDP: the
/// v0.4.8 shape that carried Overwatch/Discord voice. v0.6.4 flipped
/// it to `allow` on a hypothesis and connect broke in the field, so
/// 443/UDP stays on its own UoT association. Vision flow +
/// multiplex/XUDP validates on the pinned Xray 26.12.22 (`xray run
/// -test`, verified 2026-12-28): TCP keeps Vision, UDP goes XUDP.
/// Shape matters: Xray 26.12.22 IGNORES the legacy top-level `mux`
/// outbound field (it warns and runs unmuxed); the honored location
/// is `settings.multiplex`, and only VLESS/VMess parse it — Trojan
/// has no multiplex support in this core, so none is emitted there.
fn multiplex() -> Value {
    json!({"enabled": true, "xudpConcurrency": 16, "xudpProxyUDP443": "skip"})
}

fn outbound(node: &ProxyNode) -> Result<Value> {
    let f = node.manual_fields.clone().unwrap_or_default();
    let server = &node.host;
    let port = node.port;

    match node.protocol {
        ProtocolType::Vless => {
            let uuid = f
                .uuid
                .clone()
                .ok_or_else(|| anyhow::anyhow!("missing uuid"))?;
            let network = network_name(&f);
            // Vision flow is TCP-only; ws/grpc/xhttp/h2 must omit it.
            let flow = if network != "tcp" {
                Value::Null
            } else {
                match &f.flow {
                    Some(fl) if !fl.is_empty() => json!(fl),
                    _ => Value::Null,
                }
            };
            // Xray >= 26.12.22 removed nested settings.vnext[]; flat
            // settings (address/port/id/encryption/flow) is required.
            // VLESS Encryption (mlkem768x25519plus...) rides in cipher from
            // the share link's encryption= param; plain nodes stay "none".
            let encryption = match f.cipher.as_deref() {
                Some(enc) if !enc.is_empty() && enc != "none" => enc.to_string(),
                _ => "none".to_string(),
            };
            let mut settings = json!({
                "address": server, "port": port, "id": uuid, "encryption": encryption
            });
            if !flow.is_null() {
                settings["flow"] = flow;
            }
            settings["multiplex"] = multiplex();
            let ob = json!({
                "protocol": "vless",
                "settings": settings,
                "streamSettings": stream_settings(&f, network),
            });
            Ok(ob)
        }
        ProtocolType::Vmess => {
            let uuid = f
                .uuid
                .clone()
                .ok_or_else(|| anyhow::anyhow!("missing uuid"))?;
            let network = network_name(&f);
            let ob = json!({
                "protocol": "vmess",
                // AEAD only, same normalisation as sing-box: legacy
                // auto/none/zero spellings become aes-128-gcm, and no
                // alterId is emitted (pre-AEAD).
                "settings": {"address": server, "port": port, "id": uuid, "security": match f.cipher.as_deref().map(|c| c.to_ascii_lowercase()).as_deref() {
                    Some("chacha20-poly1305") => "chacha20-poly1305",
                    _ => "aes-128-gcm",
                }, "multiplex": multiplex()},
                "streamSettings": stream_settings(&f, network),
            });
            Ok(ob)
        }
        ProtocolType::Trojan => {
            let password = f
                .password
                .clone()
                .ok_or_else(|| anyhow::anyhow!("missing password"))?;
            let network = network_name(&f);
            // No multiplex: Xray's Trojan outbound does not parse
            // settings.multiplex (verified 2026-12-28) and the legacy
            // top-level mux field is ignored by this core.
            Ok(json!({
                "protocol": "trojan",
                "settings": {"address": server, "port": port, "password": password},
                "streamSettings": stream_settings(&f, network),
            }))
        }
        ProtocolType::Shadowsocks => {
            let method = f
                .cipher
                .clone()
                .ok_or_else(|| anyhow::anyhow!("missing cipher"))?;
            let password = f
                .password
                .clone()
                .ok_or_else(|| anyhow::anyhow!("missing password"))?;
            // 2022-blake3 keys are standard base64; URL-safe links are
            // rejected by the core as "bad key".
            let password = if method.starts_with("2022-") {
                use base64::Engine;
                let mut normalized: String = password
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
                match base64::engine::general_purpose::STANDARD.decode(&normalized) {
                    Ok(bytes) if bytes.len() == 32 => {
                        base64::engine::general_purpose::STANDARD.encode(bytes)
                    }
                    _ => password,
                }
            } else {
                password
            };
            Ok(json!({
                "protocol": "shadowsocks",
                "settings": {"address": server, "port": port, "method": method, "password": password, "udp": true}
            }))
        }
        other => anyhow::bail!(
            "{} is not supported by xray-core; use sing-box",
            other_label(other)
        ),
    }
}

fn network_name(f: &ManualProtocolFields) -> &'static str {
    match f.transport {
        Some(crate::models::TransportKind::Ws) => "ws",
        Some(crate::models::TransportKind::Grpc) => "grpc",
        Some(crate::models::TransportKind::H2) => "h2",
        Some(crate::models::TransportKind::Xhttp) => "xhttp",
        _ => "tcp",
    }
}

fn stream_settings(f: &ManualProtocolFields, network: &str) -> Value {
    let security = match f.tls {
        Some(crate::models::TlsKind::Reality) => "reality",
        Some(crate::models::TlsKind::Tls) => "tls",
        _ => "none",
    };
    // Xray 26.x REMOVED the HTTP (h2) transport; its documented migration
    // is XHTTP stream-one over H2. Emit that instead of a config the core
    // rejects at startup.
    let orig_network = network;
    let network = if network == "h2" { "xhttp" } else { network };
    // tcpNoDelay: Nagle batching adds up to 40ms to small game/voice
    // packets on the tunnel leg.
    let mut ss = json!({
        "network": network,
        "security": security,
        // tcpKeepAlive 15s/5s: the default 45s probe is later than
        // the ~20s idle drop seen on WS/Cloudflare paths, so the
        // tunnel died before keepalive ever fired.
        "sockopt": {"tcpNoDelay": true, "tcpKeepAliveIdle": 15, "tcpKeepAliveInterval": 5},
    });

    if security == "tls" {
        // allowInsecure was removed from Xray (fatal when true in
        // 26.x); never emit it. Certificate verification stays on.
        // Empty serverName/fingerprint are omitted, not sent as "".
        let mut tls = json!({});
        if let Some(sni) = f.sni.as_deref().filter(|s| !s.is_empty()) {
            tls["serverName"] = json!(sni.trim_end_matches('.'));
        }
        if let Some(fp) = f.fingerprint.as_deref().filter(|s| !s.is_empty()) {
            tls["fingerprint"] = json!(fp.trim().trim_end_matches('.').to_ascii_lowercase());
        }
        // ALPN per transport, same rule as sing-box: ws=http/1.1,
        // grpc/h2=h2, otherwise the link's list filtered to real tokens.
        let alpn: Vec<String> = match orig_network {
            "ws" => vec!["http/1.1".into()],
            "grpc" | "h2" => vec!["h2".into()],
            _ => f
                .alpn
                .as_deref()
                .unwrap_or_default()
                .split(',')
                .map(|a| a.trim().to_ascii_lowercase())
                .filter(|a| ["h2", "http/1.1", "h3"].contains(&a.as_str()))
                .collect(),
        };
        if !alpn.is_empty() {
            tls["alpn"] = json!(alpn);
        }
        ss["tlsSettings"] = tls;
    }
    if security == "reality" {
        let mut reality = json!({
            "serverName": f.sni.clone().unwrap_or_default().trim_end_matches('.').to_string(),
            // Reality needs a uTLS fingerprint; default like sing-box path.
            "fingerprint": f.fingerprint.as_deref().filter(|s| !s.is_empty()).map(|fp| fp.trim().trim_end_matches('.').to_ascii_lowercase()).unwrap_or_else(|| "chrome".into()),
            "publicKey": f.public_key.clone().unwrap_or_default(),
            "shortId": f.short_id.clone().unwrap_or_default(),
        });
        if let Some(spx) = f.spider_x.as_deref().filter(|s| !s.is_empty()) {
            reality["spiderX"] = json!(spx);
        }
        ss["realitySettings"] = reality;
    }
    if network == "ws" {
        // headers.Host is deprecated in Xray 26.x in favour of the
        // independent "host" field.
        // No heartbeatPeriod: v0.6.4 added WS pings every 10s and
        // field connects broke on WS nodes; v0.4.8 shape (no ping,
        // TCP keepalive in sockopt) is the proven one.
        let mut ws = json!({"path": f.obfs_password.clone().unwrap_or_default()});
        if let Some(host) = f.obfs.as_deref().filter(|s| !s.is_empty()) {
            ws["host"] = json!(host);
        }
        ss["wsSettings"] = ws;
    }
    if network == "grpc" {
        let mut grpc = json!({"serviceName": f.obfs_password.clone().unwrap_or_default().trim_start_matches('/').to_string()});
        if let Some(authority) = f.obfs.as_deref().filter(|s| !s.is_empty()) {
            grpc["authority"] = json!(authority);
        }
        ss["grpcSettings"] = grpc;
    }
    if network == "xhttp" {
        let mut xhttp = json!({
            "path": f.obfs_password.clone().unwrap_or_default(),
            "host": f.obfs.clone().unwrap_or_default(),
        });
        if let Some(mode) = f
            .xhttp_mode
            .as_deref()
            .map(|m| m.trim().to_ascii_lowercase())
            .filter(|m| !m.is_empty() && m != "stat")
        {
            xhttp["mode"] = json!(mode);
        } else if matches!(f.transport, Some(crate::models::TransportKind::H2)) {
            xhttp["mode"] = json!("stream-one");
        }
        ss["xhttpSettings"] = xhttp;
    }
    ss
}

fn other_label(p: ProtocolType) -> &'static str {
    match p {
        ProtocolType::Hysteria2 => "Hysteria 2",
        ProtocolType::WireGuard => "WireGuard",
        ProtocolType::Socks5 => "SOCKS5",
        ProtocolType::Http => "HTTP",
        _ => "protocol",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::import::uri::parse_uri;

    fn xhttp_node() -> ProxyNode {
        parse_uri("vless://abc@1.2.3.4:443?security=reality&type=xhttp&path=%2Fxhttp&host=cdn.example.com&mode=packet-up&sni=www.microsoft.com&pbk=WgchQDpa3fHiQZ1YbU8W4GFbbHCrDGut0nYrixsb-0M&sid=ABCD&fp=chrome#X")
            .unwrap()
            .unwrap()
    }

    #[test]
    fn xhttp_reality_config_emits_xhttp_settings() {
        let node = xhttp_node();
        let cfg = config(&node, &ProxySettings::default(), 2080).unwrap();
        let ob = &cfg["outbounds"][0];
        assert_eq!(ob["protocol"], "vless");
        let ss = &ob["streamSettings"];
        assert_eq!(ss["network"], "xhttp");
        assert_eq!(ss["security"], "reality");
        assert_eq!(ss["xhttpSettings"]["path"], "/xhttp");
        assert_eq!(ss["xhttpSettings"]["host"], "cdn.example.com");
        assert_eq!(ss["xhttpSettings"]["mode"], "packet-up");
    }

    #[test]
    fn mux_xudp_and_idle_policy_on_stream_protocols() {
        // Vision + Reality + mux/XUDP is the Overwatch shape: it must
        // stay emitted (validated with `xray run -test` on the pinned
        // core), with connIdle covering the 900s capture flow idle.
        let node = parse_uri("vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=reality&type=tcp&sni=www.microsoft.com&pbk=WgchQDpa3fHiQZ1YbU8W4GFbbHCrDGut0nYrixsb-0M&sid=abcd&fp=chrome&flow=xtls-rprx-vision#V")
            .unwrap()
            .unwrap();
        let cfg = config(&node, &ProxySettings::default(), 2080).unwrap();
        assert_eq!(cfg["policy"]["levels"]["0"]["connIdle"], 900);
        assert_eq!(cfg["inbounds"][0]["settings"]["udpIPv6"], true);
        let ob = &cfg["outbounds"][0];
        assert_eq!(ob["settings"]["flow"], "xtls-rprx-vision");
        assert!(
            ob.get("mux").is_none(),
            "legacy mux is ignored by Xray 26.x"
        );
        assert!(ob["settings"].get("multiplex").is_none());
        let ob = &cfg["outbounds"][1];
        assert_eq!(ob["settings"]["multiplex"]["enabled"], true);
        assert_eq!(ob["settings"]["multiplex"]["xudpConcurrency"], 16);
        assert_eq!(ob["settings"]["multiplex"]["xudpProxyUDP443"], "skip");
        assert_eq!(ob["streamSettings"]["sockopt"]["tcpNoDelay"], true);
        assert_eq!(ob["streamSettings"]["sockopt"]["tcpKeepAliveIdle"], 15);
        // VMess + VLESS-WS carry settings.multiplex too.
        for uri in [
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls&type=ws&path=%2Fws&host=cdn.example.com&sni=example.com#V",
        ] {
            let node = parse_uri(uri).unwrap().unwrap();
            let cfg = config(&node, &ProxySettings::default(), 2080).unwrap();
            assert_eq!(
                cfg["outbounds"][1]["settings"]["multiplex"]["xudpConcurrency"],
                16,
                "{uri}"
            );
        }
        // Trojan: Xray does not parse multiplex for it — emit none
        // rather than a silently-ignored field.
        let node = parse_uri("trojan://secret@1.2.3.4:443?security=tls&sni=example.com#T")
            .unwrap()
            .unwrap();
        let cfg = config(&node, &ProxySettings::default(), 2080).unwrap();
        assert!(cfg["outbounds"][0].get("mux").is_none());
        assert!(cfg["outbounds"][0]["settings"].get("multiplex").is_none());
        // Shadowsocks carries UDP natively: no mux field.
        let node = parse_uri("ss://YWVzLTI1Ni1nY206c2VjcmV0@1.2.3.4:8388#S")
            .unwrap()
            .unwrap();
        let cfg = config(&node, &ProxySettings::default(), 2080).unwrap();
        assert!(cfg["outbounds"][0].get("mux").is_none());
    }

    #[test]
    fn ipv6_literal_server_fast_fails_with_protection_on() {
        let node = parse_uri("vless://11111111-2222-3333-4444-555555555555@[2a01:4f8:1c1b:285::1]:8443?security=tls&type=xhttp&host=example.com&sni=example.com#V6")
            .unwrap().unwrap();
        let mut zoned = node.clone(); zoned.host = "2a01:4f8:1c1b:285::1%eth0".into();
        assert!(config(&zoned, &ProxySettings::default(), 2080).unwrap_err().to_string().contains("IPv6-only"));
        let err = config(&node, &ProxySettings::default(), 2080).unwrap_err().to_string();
        assert!(err.contains("IPv6-only"), "{err}");
        let mut settings = ProxySettings::default();
        settings.ipv6_protection = false;
        assert!(config(&node, &settings, 2080).is_ok());
    }

    #[test]
    fn vivox_excluded_from_sniff_dest_override() {
        let node = parse_uri("vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls&type=ws&path=%2Fws&host=cdn.example.com&sni=example.com#V")
            .unwrap().unwrap();
        let cfg = config(&node, &ProxySettings::default(), 2080).unwrap();
        for inbound in cfg["inbounds"].as_array().unwrap() {
            assert_eq!(
                inbound["sniffing"]["domainsExcluded"][0],
                "domain:vivox.com"
            );
        }
    }

    #[test]
    fn all_outbounds_use_flat_settings_no_legacy_nesting() {
        // Xray 26.12.22 rejects settings.vnext[] / settings.servers[]
        // (exit 23) and allowInsecure:true. Every protocol we emit
        // must be flat.
        let uris = [
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls&sni=example.com&allowInsecure=1#V",
            "trojan://secret@1.2.3.4:443?security=tls&sni=example.com#T",
            "ss://YWVzLTI1Ni1nY206c2VjcmV0@1.2.3.4:8388#S",
        ];
        for uri in uris {
            let node = parse_uri(uri).unwrap().unwrap();
            let cfg = config(&node, &ProxySettings::default(), 2080).unwrap();
            let text = cfg.to_string();
            assert!(!text.contains("vnext"), "{uri}: {text}");
            assert!(!text.contains("\"servers\""), "{uri}: {text}");
            assert!(!text.contains("allowInsecure"), "{uri}: {text}");
            let settings = &cfg["outbounds"][0]["settings"];
            assert_eq!(settings["address"], "1.2.3.4", "{uri}");
            assert!(settings["port"].is_number(), "{uri}");
        }
        // VMess via manual fields (share-link form varies).
        let mut node = xhttp_node();
        node.protocol = ProtocolType::Vmess;
        let cfg = config(&node, &ProxySettings::default(), 2080).unwrap();
        let settings = &cfg["outbounds"][0]["settings"];
        assert!(settings.get("vnext").is_none());
        assert_eq!(settings["address"], "1.2.3.4");
        assert!(settings["id"].is_string());
    }
}
