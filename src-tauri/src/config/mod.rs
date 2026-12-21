//! Core config generation (sing-box & xray) from a `ProxyNode`.
pub mod singbox;
pub mod xray;

use crate::models::{CoreEngine, ProxyNode, ProxySettings, ServiceApp, Store};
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