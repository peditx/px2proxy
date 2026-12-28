//! Core config generation (sing-box & xray) from a `ProxyNode`.
#[cfg(all(test, windows))]
mod e2e;
pub mod singbox;
pub mod xray;

use crate::models::{CoreEngine, ProtocolType, ProxyNode, ProxySettings, ServiceApp, Store, TunMode};
use anyhow::Result;

/// Decide which core engine a node needs.
/// - hysteria2 / wireguard → sing-box (xray cannot run them)
/// - vmess over ws, vless over ws or reality → xray (per field experience)
/// - everything else → the user's chosen engine, defaulting to sing-box
pub fn engine_for_node(node: &ProxyNode) -> CoreEngine {
    // Aether is a standalone WARP client: it ignores protocol/host entirely,
    // so when the node explicitly selects it, that always wins.
    if node.core == CoreEngine::Aether {
        return CoreEngine::Aether;
    }

    let f = node.manual_fields.as_ref();
    // Reality ALWAYS runs on Xray: the sing-box-extended fork's Reality
    // client fails authentication against a real Xray Reality server
    // (proven locally 2026-12-28: extended 1.14.10-extended-2.7.6 auth
    // rejected, stock sing-box and Xray clients accepted). XHTTP+Reality
    // included — Xray speaks XHTTP natively. PattN keeps its own core.
    let reality = matches!(f.and_then(|f| f.tls), Some(crate::models::TlsKind::Reality));
    if reality && node.core != CoreEngine::PattN {
        return CoreEngine::Xray;
    }
    if node.core != CoreEngine::Xray {
        return node.core;
    }
    // Stock Xray 26.x refuses VLESS/Trojan without TLS/encryption to a
    // public server ("vless without TLS ... is prohibited"); sing-box
    // runs them fine. PattN exists precisely for unencrypted nodes, so
    // only the stock core is rerouted. (ws:// vless links were imported
    // as Xray nodes and died at startup.)
    let no_tls = !matches!(
        f.and_then(|f| f.tls),
        Some(crate::models::TlsKind::Tls) | Some(crate::models::TlsKind::Reality)
    );
    let encrypted = f
        .and_then(|f| f.cipher.as_deref())
        .is_some_and(|c| !c.is_empty() && c != "none");
    if node.core == CoreEngine::Xray
        && no_tls
        && !encrypted
        && matches!(node.protocol, ProtocolType::Vless | ProtocolType::Trojan)
    {
        return CoreEngine::SingBox;
    }

    node.core
}

/// True when the node runs inside the one main sing-box process (one
/// outbound + one mixed SOCKS inbound per node). SOCKS5/HTTP protocol nodes
/// always live there too — as sing-box socks/http outbounds — so they get
/// their own local SOCKS port like every other config, instead of being
/// chained raw behind the internal mixed proxy.
pub fn is_singbox_family(node: &ProxyNode) -> bool {
    if node.core == CoreEngine::Aether {
        return false;
    }
    if matches!(node.protocol, ProtocolType::Socks5 | ProtocolType::Http) {
        return true;
    }
    matches!(
        engine_for_node(node),
        CoreEngine::SingBox | CoreEngine::Hysteria2 | CoreEngine::Wireguard
    )
}

/// True when the node runs as its own external core process
/// (Xray/PattN/Aether) on its assigned SOCKS port.
pub fn is_external(node: &ProxyNode) -> bool {
    !is_singbox_family(node)
}

/// True when a sing-box TUN captures traffic. In Wintun mode the main
/// sing-box process always owns the TUN — even when the active or assigned
/// node is Xray/Aether (it reaches those through a socks outbound) and even
/// when there are no sing-box nodes at all (TUN-only sing-box). WinDivert
/// capture therefore only runs in Windivert mode.
pub fn core_owns_tun(_node: &ProxyNode, tun_mode: TunMode) -> bool {
    tun_mode == TunMode::Wintun
}

/// Generate the full config JSON for the engine that fits `node`.
/// Single-node path kept for compatibility; the app itself starts nodes
/// through the multi-node sing-box config / per-node external cores.
pub fn generate(
    node: &ProxyNode,
    engine: CoreEngine,
    settings: &ProxySettings,
    mixed_port: u16,
    tun: bool,
    store: &Store,
    catalog: &[ServiceApp],
) -> Result<String> {
    let value = match engine {
        // PattN is a patched Xray-core — same config format as Xray.
        CoreEngine::Xray | CoreEngine::PattN => xray::config(node, settings, mixed_port)?,
        _ => singbox::config(node, settings, mixed_port, tun, store, catalog)?,
    };
    Ok(serde_json::to_string_pretty(&value)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::import::uri::parse_uri;

    #[test]
    fn wintun_always_means_singbox_tun() {
        let mut node = parse_uri("vless://abc@1.2.3.4:443#X").unwrap().unwrap();
        for core in [CoreEngine::SingBox, CoreEngine::Xray, CoreEngine::PattN, CoreEngine::Aether] {
            node.core = core;
            assert!(core_owns_tun(&node, TunMode::Wintun), "{core:?}");
            assert!(!core_owns_tun(&node, TunMode::Windivert), "{core:?}");
            assert!(!core_owns_tun(&node, TunMode::SystemProxy), "{core:?}");
        }
    }

    #[test]
    fn node_family_classification() {
        let mut node = parse_uri(
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls&sni=example.com#X",
        )
        .unwrap()
        .unwrap();
        node.core = CoreEngine::SingBox;
        assert!(is_singbox_family(&node));
        node.core = CoreEngine::Xray;
        assert!(is_external(&node));
        // No-TLS vless on stock Xray is prohibited by Xray 26.x: rerouted
        // to sing-box even when the node says Xray.
        let plain = parse_uri(
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:80?security=none&type=ws&path=%2Fws#X",
        )
        .unwrap()
        .unwrap();
        assert_eq!(engine_for_node(&plain), CoreEngine::SingBox);
        // Reality always Xray (extended fork Reality client is broken),
        // even xhttp+reality imported as a sing-box node.
        let reality = parse_uri(
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=reality&type=xhttp&path=%2Fxh&sni=www.microsoft.com&pbk=PUB&sid=abcd#X",
        )
        .unwrap()
        .unwrap();
        assert_eq!(engine_for_node(&reality), CoreEngine::Xray);
        assert!(is_external(&reality));
        node.core = CoreEngine::Aether;
        assert!(is_external(&node));
        // SOCKS5/HTTP protocol nodes join the main sing-box process.
        let socks = parse_uri("socks5://1.2.3.4:1080#S").unwrap().unwrap();
        assert!(is_singbox_family(&socks));
    }
}
