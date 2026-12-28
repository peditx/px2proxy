//! xray-core config generation (socks + http inbounds, protocol outbounds).
use crate::models::{ManualProtocolFields, ProtocolType, ProxyNode, ProxySettings};
use anyhow::Result;
use serde_json::{json, Value};

pub fn config(node: &ProxyNode, _settings: &ProxySettings, socks_port: u16) -> Result<Value> {
    let http_port = socks_port.saturating_add(1);

    let root = json!({
        // info, not warning: outbound dial failures (the reason a tunnel
        // "accepts" but carries nothing) are logged at info/error and
        // must reach the UI error, not be filtered by the core itself.
        "log": {"loglevel": "info"},
        "policy": {
            "levels": {"0": {"handshake": 12, "connIdle": 600, "uplinkOnly": 2, "downlinkOnly": 2}}
        },
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": true, "auth": "noauth", "udpIPv6": false},
                "sniffing": {"enabled": true, "destOverride": ["http", "tls"], "metadataOnly": false}
            },
            {
                "listen": "127.0.0.1",
                "port": http_port,
                "protocol": "http",
                "settings": {"allowTransparent": false},
                "sniffing": {"enabled": true, "destOverride": ["http", "tls"], "metadataOnly": false}
            }
        ],
        "outbounds": [outbound(node)?]
    });
    Ok(root)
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
                }},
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
    let mut ss = json!({"network": network, "security": security});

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
        if f.allow_insecure == Some(true) {
            if let Some(sni) = f.sni.as_deref().filter(|s| !s.is_empty()) {
                tls["verifyPeerCertByName"] = json!(sni);
            }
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
        parse_uri("vless://abc@1.2.3.4:443?security=reality&type=xhttp&path=%2Fxhttp&host=cdn.example.com&mode=packet-up&sni=www.microsoft.com&pbk=PUB&sid=ABCD&fp=chrome#X")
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
