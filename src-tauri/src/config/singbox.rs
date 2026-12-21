//! sing-box config generation.
use crate::models::{CoreEngine, ManualProtocolFields, ProxyNode, ProxySettings, ProtocolType};
use anyhow::Result;
use serde_json::{json, Value};

pub fn config(
    node: &ProxyNode,
    settings: &ProxySettings,
    mixed_port: u16,
    tun: bool,
) -> Result<Value> {
    let tag = "user-out";
    let mut inbounds = Vec::new();

    if tun {
        let addr: Vec<String> = settings
            .tun_address
            .split(',')
            .map(|s| s.trim().to_string())
            .collect();
        inbounds.push(json!({
            "type": "tun",
            "tag": "tun-in",
            "interface_name": "px2proxy-tun",
            "address": if addr.is_empty() { vec!["172.19.0.1/30".to_string()] } else { addr },
            "mtu": settings.tun_mtu,
            "auto_route": true,
            "strict_route": false,
            "stack": "gvisor",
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

    let mut outbounds = vec![outbound(node, tag)?];
    outbounds.push(json!({"type": "direct", "tag": "direct"}));
    outbounds.push(json!({"type": "block", "tag": "block"}));

    let mut route = json!({
        "rules": [],
        "final": tag,
        "auto_detect_interface": true,
    });

    // LAN bypass rule.
    if settings.lan_bypass {
        route["rules"] = json!([
            {"ip_cidr": ["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "fc00::/7"], "outbound": "direct"},
            {"protocol": "dns", "outbound": "direct"},
        ]);
    }

    let mut root = json!({
        "log": {"disabled": false, "level": "warn", "timestamp": true},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": route,
    });

    // Remote DNS (DoH) when requested.
    if settings.dns_mode == crate::models::DnsMode::RemoteDns
        && !settings.remote_dns.trim().is_empty()
    {
        root["dns"] = json!({
            "servers": [{"address": settings.remote_dns, "detour": tag}],
        });
    }

    // IPv6 protection: drop IPv6 when enabled.
    if settings.ipv6_protection {
        root["route"]["rules"] = json!([
            {"ip_cidr": ["::/0"], "outbound": "block"},
        ]);
    }

    Ok(root)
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
        ProtocolType::WireGuard => wireguard_outbound(&f, server, port, tag),
        ProtocolType::Socks5 => socks_outbound(&f, server, port, tag, false),
        ProtocolType::Http => socks_outbound(&f, server, port, tag, true),
    };
    Ok(base?)
}

fn tls_block(f: &ManualProtocolFields) -> Value {
    let mut tls = json!({"enabled": true});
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
            let mut t = json!({"type": "xhttp"});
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

fn wireguard_outbound(f: &ManualProtocolFields, server: &str, port: u16, tag: &str) -> Result<Value> {
    let pk = f.peer_public_key.clone().context_missing("peer public key")?;
    let mut peer = json!({"public_key": pk, "allowed_ips": ["0.0.0.0/0"]});
    if let Some(psk) = &f.preshared_key {
        peer["pre_shared_key"] = json!(psk);
    }
    let mut o = json!({
        "type": "wireguard", "tag": tag, "server": server, "server_port": port,
        "system": false,
        "peers": [peer],
    });
    if let Some(mtu) = f.mtu {
        o["mtu"] = json!(mtu);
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
        let cfg = config(&node, &ProxySettings::default(), 2080, false).unwrap();
        let ob = &cfg["outbounds"][0];
        assert_eq!(ob["type"], "vless");
        assert_eq!(ob["transport"]["type"], "xhttp");
        assert_eq!(ob["transport"]["path"], "/xhttp");
        assert_eq!(ob["transport"]["host"], "cdn.example.com");
        assert_eq!(ob["transport"]["mode"], "packet-up");
    }
}