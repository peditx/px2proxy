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
    
    // Respect the node's explicit core choice (e.g., from subscription import).
    // sing-box now supports XHTTP, WS, and Reality, so we don't need to force Xray.
    if node.core != CoreEngine::Xray {
        return node.core;
    }
    
    let f = node.manual_fields.as_ref();
    // Reality still needs xray's mature handling.
    let reality = matches!(f.and_then(|f| f.tls), Some(crate::models::TlsKind::Reality));
    if reality {
        return CoreEngine::Xray;
    }
    
    node.core
}

/// True when the started core captures traffic itself. Only sing-box gets a
/// TUN inbound; with any other core (or none) in Wintun mode, the WinDivert
/// engine has to do the capturing or nothing reaches the node.
pub fn core_owns_tun(node: &ProxyNode, tun_mode: TunMode) -> bool {
    tun_mode == TunMode::Wintun
        && !matches!(node.protocol, ProtocolType::Socks5 | ProtocolType::Http)
        && matches!(
            engine_for_node(node),
            CoreEngine::SingBox | CoreEngine::Hysteria2 | CoreEngine::Wireguard
        )
}

/// Generate the full config JSON for the engine that fits `node`.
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
    fn only_sing_box_owns_the_tun() {
        let mut node = parse_uri("vless://abc@1.2.3.4:443#X").unwrap().unwrap();
        node.core = CoreEngine::SingBox;
        assert!(core_owns_tun(&node, TunMode::Wintun));
        assert!(!core_owns_tun(&node, TunMode::Windivert));
        for core in [CoreEngine::Xray, CoreEngine::PattN, CoreEngine::Aether] {
            node.core = core;
            assert!(!core_owns_tun(&node, TunMode::Wintun), "{core:?}");
        }
    }
}
