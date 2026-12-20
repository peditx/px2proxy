//! xray-core config generation (socks + http inbounds, protocol outbounds).
use crate::models::{ManualProtocolFields, ProxyNode, ProxySettings, ProtocolType};
use anyhow::Result;
use serde_json::{json, Value};

pub fn config(
    node: &ProxyNode,
    _settings: &ProxySettings,
    socks_port: u16,
) -> Result<Value> {
    let http_port = socks_port.saturating_add(1);

    let root = json!({
        "log": {"loglevel": "warning"},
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
            let uuid = f.uuid.clone().ok_or_else(|| anyhow::anyhow!("missing uuid"))?;
            let network = network_name(&f);
            // xray WS must omit flow.
            let flow = if network == "ws" {
                Value::Null
            } else {
                match &f.flow {
                    Some(fl) if !fl.is_empty() => json!(fl),
                    _ => Value::Null,
                }
            };
            let mut user = json!({"id": uuid, "encryption": "none"});
            if !flow.is_null() {
                user["flow"] = flow;
            }
            let ob = json!({
                "protocol": "vless",
                "settings": {"vnext": [{"address": server, "port": port, "users": [user]}]},
                "streamSettings": stream_settings(&f, network),
            });
            Ok(ob)
        }
        ProtocolType::Vmess => {
            let uuid = f.uuid.clone().ok_or_else(|| anyhow::anyhow!("missing uuid"))?;
            let network = network_name(&f);
            let ob = json!({
                "protocol": "vmess",
                "settings": {"vnext": [{"address": server, "port": port, "users": [{"id": uuid, "alterId": f.alter_id.unwrap_or(0), "security": f.cipher.clone().unwrap_or_else(|| "auto".into())}]}]},
                "streamSettings": stream_settings(&f, network),
            });
            Ok(ob)
        }
        ProtocolType::Trojan => {
            let password = f.password.clone().ok_or_else(|| anyhow::anyhow!("missing password"))?;
            let network = network_name(&f);
            Ok(json!({
                "protocol": "trojan",
                "settings": {"servers": [{"address": server, "port": port, "password": password}]},
                "streamSettings": stream_settings(&f, network),
            }))
        }
        ProtocolType::Shadowsocks => {
            let method = f.cipher.clone().ok_or_else(|| anyhow::anyhow!("missing cipher"))?;
            let password = f.password.clone().ok_or_else(|| anyhow::anyhow!("missing password"))?;
            Ok(json!({
                "protocol": "shadowsocks",
                "settings": {"servers": [{"address": server, "port": port, "method": method, "password": password, "udp": true}]}
            }))
        }
        other => anyhow::bail!("{} is not supported by xray-core; use sing-box", other_label(other)),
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
    let mut ss = json!({"network": network, "security": security});

    if security == "tls" || security == "reality" {
        let tls = json!({"serverName": f.sni.clone().unwrap_or_default(), "allowInsecure": f.allow_insecure.unwrap_or(false), "fingerprint": f.fingerprint.clone().unwrap_or_default()});
        ss["tlsSettings"] = tls;
    }
    if security == "reality" {
        let reality = json!({"serverName": f.sni.clone().unwrap_or_default(), "fingerprint": f.fingerprint.clone().unwrap_or_default(), "publicKey": f.public_key.clone().unwrap_or_default(), "shortId": f.short_id.clone().unwrap_or_default()});
        ss["realitySettings"] = reality;
    }
    if network == "ws" {
        let ws = json!({"path": f.obfs_password.clone().unwrap_or_default(), "headers": {"Host": f.obfs.clone().unwrap_or_default()}});
        ss["wsSettings"] = ws;
    }
    if network == "grpc" {
        ss["grpcSettings"] = json!({"serviceName": f.obfs_password.clone().unwrap_or_default()});
    }
    if network == "xhttp" {
        let mut xhttp = json!({
            "path": f.obfs_password.clone().unwrap_or_default(),
            "host": f.obfs.clone().unwrap_or_default(),
        });
        if let Some(mode) = f.xhttp_mode.as_deref().filter(|m| !m.is_empty()) {
            xhttp["mode"] = json!(mode);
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
}