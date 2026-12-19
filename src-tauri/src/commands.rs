//! Tauri commands — the frontend ↔ backend surface.
use crate::engine;
use crate::import;
use crate::logs;
use crate::models::*;
use crate::proxy::{self, Upstream};
use crate::scanner;
use crate::state::AppState;
use anyhow::Result;
use serde::Serialize;
use tauri::{Manager, State};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FullState {
    pub store: Store,
    pub status: ConnStatusPayload,
    pub health: HealthSnapshot,
    pub proxy_addr: Option<String>,
    pub logs: Vec<LogEntry>,
    pub data_dir: String,
}

fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

async fn full_state(state: &State<'_, AppState>) -> Result<FullState, String> {
    Ok(FullState {
        store: state.store.read().await.clone(),
        status: state.status.read().await.clone(),
        health: state.health.read().await.clone(),
        proxy_addr: state.proxy.lock().await.as_ref().map(|p| p.addr().to_string()),
        logs: logs::snapshot(),
        data_dir: state.data_dir.to_string_lossy().to_string(),
    })
}

/// Ensure the local mixed proxy is running.
async fn ensure_proxy(state: &State<'_, AppState>) -> Result<(), String> {
    let mut guard = state.proxy.lock().await;
    if guard.is_some() {
        return Ok(());
    }
    let (host, port, udp) = {
        let s = state.store.read().await;
        (
            s.settings.local_host.clone(),
            s.settings.local_port,
            s.settings.udp_quic_forward,
        )
    };
    let cfg = proxy::ProxyConfig {
        host,
        port,
        username: None,
        password: None,
        udp_enabled: udp,
        udp_idle_secs: 120,
    };
    match proxy::start(cfg, state.upstream.clone()).await {
        Ok(p) => {
            logs::record(LogLevel::Info, "proxy", format!("mixed proxy listening on {}", p.addr()));
            *guard = Some(p);
            Ok(())
        }
        Err(e) => Err(err(e)),
    }
}

fn resource_dir(app: &tauri::AppHandle) -> Option<std::path::PathBuf> {
    app.path().resource_dir().ok()
}

// ---------------------------------------------------------------------------
// State / status
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn get_state(state: State<'_, AppState>) -> Result<FullState, String> {
    full_state(&state).await
}

#[tauri::command]
pub async fn get_status(state: State<'_, AppState>) -> Result<ConnStatusPayload, String> {
    Ok(state.status.read().await.clone())
}

#[tauri::command]
pub fn get_logs() -> Vec<LogEntry> {
    logs::snapshot()
}

#[tauri::command]
pub async fn clear_logs() {
    logs::clear();
}

// ---------------------------------------------------------------------------
// Nodes / profiles
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn save_node(state: State<'_, AppState>, node: ProxyNode) -> Result<FullState, String> {
    {
        let mut store = state.store.write().await;
        match store.nodes.iter_mut().find(|n| n.id == node.id) {
            Some(existing) => *existing = node,
            None => {
                if store.active_node_id.is_empty() {
                    store.active_node_id = node.id.clone();
                }
                store.nodes.push(node);
            }
        }
    }
    state.save_store().await.map_err(err)?;
    full_state(&state).await
}

#[tauri::command]
pub async fn delete_node(state: State<'_, AppState>, id: String) -> Result<FullState, String> {
    {
        let mut store = state.store.write().await;
        store.nodes.retain(|n| n.id != id);
        if store.active_node_id == id {
            store.active_node_id = store.nodes.first().map(|n| n.id.clone()).unwrap_or_default();
        }
    }
    state.save_store().await.map_err(err)?;
    full_state(&state).await
}

#[tauri::command]
pub async fn set_active_node(state: State<'_, AppState>, id: String) -> Result<FullState, String> {
    {
        let mut store = state.store.write().await;
        if store.nodes.iter().any(|n| n.id == id) {
            store.active_node_id = id;
        }
    }
    state.save_store().await.map_err(err)?;
    full_state(&state).await
}

#[tauri::command]
pub async fn import_text(state: State<'_, AppState>, text: String) -> Result<ImportResult, String> {
    let (mut nodes, skipped) = import::import_text(&text).map_err(err)?;
    for n in &mut nodes {
        n.is_custom = true;
    }
    let count = nodes.len();
    {
        let mut store = state.store.write().await;
        store.nodes.extend(nodes.iter().cloned());
        if store.active_node_id.is_empty() && !store.nodes.is_empty() {
            store.active_node_id = store.nodes[0].id.clone();
        }
    }
    state.save_store().await.map_err(err)?;
    logs::record(LogLevel::Info, "import", format!("imported {count} config(s)"));
    Ok(ImportResult {
        nodes,
        subscription: None,
        skipped,
        warnings: vec![],
    })
}

#[tauri::command]
pub async fn import_file(
    state: State<'_, AppState>,
    path: String,
) -> Result<ImportResult, String> {
    let text = std::fs::read_to_string(&path).map_err(err)?;
    let lower = path.to_lowercase();
    // WireGuard .conf / OpenVPN .ovpn are whole-file configs.
    if lower.ends_with(".conf") || lower.ends_with(".ovpn") {
        let node = import::import_single(&text)
            .map_err(err)?
            .ok_or_else(|| "unrecognized config file".to_string())?;
        let mut node = node;
        node.is_custom = true;
        {
            let mut store = state.store.write().await;
            store.nodes.push(node.clone());
            if store.active_node_id.is_empty() {
                store.active_node_id = node.id.clone();
            }
        }
        state.save_store().await.map_err(err)?;
        return Ok(ImportResult {
            nodes: vec![node],
            subscription: None,
            skipped: 0,
            warnings: vec![],
        });
    }
    let (mut nodes, skipped) = import::import_text(&text).map_err(err)?;
    for n in &mut nodes {
        n.is_custom = true;
    }
    let count = nodes.len();
    {
        let mut store = state.store.write().await;
        store.nodes.extend(nodes.iter().cloned());
        if store.active_node_id.is_empty() && !store.nodes.is_empty() {
            store.active_node_id = store.nodes[0].id.clone();
        }
    }
    state.save_store().await.map_err(err)?;
    logs::record(LogLevel::Info, "import", format!("imported {count} config(s) from file"));
    Ok(ImportResult {
        nodes,
        subscription: None,
        skipped,
        warnings: vec![],
    })
}

#[tauri::command]
pub async fn add_subscription(
    state: State<'_, AppState>,
    url: String,
    name: Option<String>,
    user_agent: UserAgentKind,
    interval_hours: Option<u32>,
) -> Result<ImportResult, String> {
    let (source, nodes, warnings) =
        import::add_subscription(&url, name, user_agent, interval_hours.unwrap_or(24))
            .await
            .map_err(err)?;
    let count = nodes.len();
    {
        let mut store = state.store.write().await;
        store.subscriptions.push(source.clone());
        store.nodes.extend(nodes.iter().cloned());
        if store.active_node_id.is_empty() && !store.nodes.is_empty() {
            store.active_node_id = store.nodes[0].id.clone();
        }
    }
    state.save_store().await.map_err(err)?;
    logs::record(LogLevel::Info, "sub", format!("added subscription \"{}\" ({count} nodes)", source.name));
    Ok(ImportResult {
        nodes,
        subscription: Some(source),
        skipped: 0,
        warnings,
    })
}

#[tauri::command]
pub async fn sync_subscription(state: State<'_, AppState>, sub_id: String) -> Result<ImportResult, String> {
    let (url, ua, existing) = {
        let store = state.store.read().await;
        let sub = store
            .subscriptions
            .iter()
            .find(|s| s.id == sub_id)
            .ok_or_else(|| "subscription not found".to_string())?;
        let existing: Vec<ProxyNode> = store
            .nodes
            .iter()
            .filter(|n| n.subscription_id.as_deref() == Some(sub_id.as_str()))
            .cloned()
            .collect();
        (sub.url.clone(), sub.user_agent, existing)
    };

    let outcome = import::sync_subscription(&url, ua, &existing).await.map_err(err)?;
    let removed = outcome.removed_ids.len();
    let new_count = outcome.nodes.len();

    // Apply the reconciliation to the store.
    {
        let mut store = state.store.write().await;
        store.nodes.retain(|n| n.subscription_id.as_deref() != Some(sub_id.as_str()));
        let mut merged = outcome.nodes;
        for n in &mut merged {
            n.subscription_id = Some(sub_id.clone());
        }
        store.nodes.extend(merged.iter().cloned());
        let node_count = store
            .nodes
            .iter()
            .filter(|n| n.subscription_id.as_deref() == Some(sub_id.as_str()))
            .count() as u32;
        if let Some(sub) = store.subscriptions.iter_mut().find(|s| s.id == sub_id) {
            sub.node_count = node_count;
            sub.last_updated = now_time();
            sub.used_gb = outcome.used_gb;
            sub.total_gb = outcome.total_gb;
        }
        if store.nodes.iter().all(|n| n.id != store.active_node_id) {
            store.active_node_id = store.nodes.first().map(|n| n.id.clone()).unwrap_or_default();
        }
    }
    state.save_store().await.map_err(err)?;
    logs::record(LogLevel::Info, "sub", format!("synced {sub_id}: +{new_count} nodes, -{removed} removed"));
    let nodes = {
        let store = state.store.read().await;
        store
            .nodes
            .iter()
            .filter(|n| n.subscription_id.as_deref() == Some(sub_id.as_str()))
            .cloned()
            .collect()
    };
    Ok(ImportResult {
        nodes,
        subscription: None,
        skipped: 0,
        warnings: outcome.warnings,
    })
}

#[tauri::command]
pub async fn delete_subscription(state: State<'_, AppState>, sub_id: String) -> Result<FullState, String> {
    {
        let mut store = state.store.write().await;
        store.subscriptions.retain(|s| s.id != sub_id);
        store.nodes.retain(|n| n.subscription_id.as_deref() != Some(sub_id.as_str()));
        if store.nodes.iter().all(|n| n.id != store.active_node_id) {
            store.active_node_id = store.nodes.first().map(|n| n.id.clone()).unwrap_or_default();
        }
    }
    state.save_store().await.map_err(err)?;
    full_state(&state).await
}

// ---------------------------------------------------------------------------
// Connection
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn connect(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    node_id: Option<String>,
) -> Result<ConnStatusPayload, String> {
    let mut tunnel = state.tunnel.lock().await;

    // Tear down any existing session first.
    if let Some(session) = tunnel.take() {
        if let Some(child) = session.child {
            engine::stop_core(child).await;
        }
    }

    let (node, settings) = {
        let store = state.store.read().await;
        let node = match &node_id {
            Some(id) => store.nodes.iter().find(|n| n.id == *id).cloned(),
            None => store.nodes.iter().find(|n| n.id == store.active_node_id).cloned().or_else(|| store.nodes.first().cloned()),
        };
        let node = node.ok_or_else(|| "no node to connect".to_string())?;
        (node, store.settings.clone())
    };

    *state.status.write().await = ConnStatusPayload {
        status: ConnStatus::Connecting,
        node_id: Some(node.id.clone()),
        node_name: Some(node.name.clone()),
        core: Some(format!("{:?}", node.core)),
        started_at_ms: None,
        error: None,
        exit_ip: None,
        exit_country: None,
        local_socks: None,
        local_http: None,
    };
    logs::record(LogLevel::Info, "tunnel", format!("connecting to {} ({})", node.name, node.protocol));

    ensure_proxy(&state).await?;

    let started_at = crate::models::now_ms();
    let mut session = None;

    match node.protocol {
        ProtocolType::Socks5 => {
            let f = node.manual_fields.clone().unwrap_or_default();
            *state.upstream.write().await = Upstream::Socks5 {
                host: node.host.clone(),
                port: node.port,
                username: f.username,
                password: f.password,
            };
        }
        ProtocolType::Http => {
            let f = node.manual_fields.clone().unwrap_or_default();
            *state.upstream.write().await = Upstream::Http {
                host: node.host.clone(),
                port: node.port,
                username: f.username,
                password: f.password,
            };
        }
        ProtocolType::OpenVpn | ProtocolType::L2tp => {
            *state.status.write().await = ConnStatusPayload {
                status: ConnStatus::Error,
                node_id: Some(node.id.clone()),
                node_name: Some(node.name.clone()),
                core: None,
                started_at_ms: None,
                error: Some(format!("{} requires manual setup (coming soon)", node.protocol)),
                exit_ip: None,
                exit_country: None,
                local_socks: None,
                local_http: None,
            };
            return Err(format!("{} is not wired yet", node.protocol));
        }
        _ => {
            let rdir = resource_dir(&app);
            match engine::start_core(&node, &settings, &state.data_dir, rdir.as_deref()).await {
                Ok(started) => {
                    let engine_name = format!("{:?}", started.engine);
                    *state.upstream.write().await = Upstream::Core {
                        host: "127.0.0.1".into(),
                        port: started.socks_port,
                    };
                    session = Some(crate::state::TunnelSession {
                        node_id: node.id.clone(),
                        core: engine_name,
                        child: Some(started.child),
                        socks_port: Some(started.socks_port),
                        http_port: Some(started.http_port),
                        started_at_ms: started_at,
                        log_tail: started.log_tail,
                    });
                }
                Err(e) => {
                    let msg = err(e);
                    *state.status.write().await = ConnStatusPayload {
                        status: ConnStatus::Error,
                        node_id: Some(node.id.clone()),
                        node_name: Some(node.name.clone()),
                        core: None,
                        started_at_ms: None,
                        error: Some(msg.clone()),
                        exit_ip: None,
                        exit_country: None,
                        local_socks: None,
                        local_http: None,
                    };
                    return Err(msg);
                }
            }
        }
    }

    *tunnel = session;

    let status = ConnStatusPayload {
        status: ConnStatus::Connected,
        node_id: Some(node.id.clone()),
        node_name: Some(node.name.clone()),
        core: Some(format!("{:?}", node.core)),
        started_at_ms: Some(started_at),
        error: None,
        exit_ip: None,
        exit_country: None,
        // The app's mixed proxy is what user-facing apps should point at;
        // the core's own port is internal.
        local_socks: Some(settings.local_port),
        local_http: Some(settings.local_port),
    };
    *state.status.write().await = status.clone();
    logs::record(LogLevel::Info, "tunnel", format!("connected — {} via {}", node.name, node.protocol));

    Ok(status)
}

#[tauri::command]
pub async fn disconnect(state: State<'_, AppState>) -> Result<ConnStatusPayload, String> {
    let mut tunnel = state.tunnel.lock().await;
    if let Some(session) = tunnel.take() {
        if let Some(child) = session.child {
            engine::stop_core(child).await;
        }
    }
    *state.upstream.write().await = Upstream::Direct;
    let status = ConnStatusPayload {
        status: ConnStatus::Idle,
        node_id: None,
        node_name: None,
        core: None,
        started_at_ms: None,
        error: None,
        exit_ip: None,
        exit_country: None,
        local_socks: None,
        local_http: None,
    };
    *state.status.write().await = status.clone();
    logs::record(LogLevel::Info, "tunnel", "disconnected");
    Ok(status)
}

#[tauri::command]
pub async fn health_check(state: State<'_, AppState>) -> Result<HealthSnapshot, String> {
    let (up, host, interval) = {
        let up = state.upstream.read().await.clone();
        let s = state.store.read().await;
        (up, s.settings.health_check_host.clone(), s.settings.health_check_interval_sec)
    };
    let snap = crate::health::run_health_check(&up, &host, interval as u64).await;
    *state.health.write().await = snap.clone();
    Ok(snap)
}

#[tauri::command]
pub async fn probe_node_cmd(state: State<'_, AppState>, node_id: String) -> Result<ProbeResult, String> {
    let (node, up, connected) = {
        let store = state.store.read().await;
        let node = store.nodes.iter().find(|n| n.id == node_id).cloned().ok_or("node not found")?;
        let up = state.upstream.read().await.clone();
        let connected = store.active_node_id.clone();
        (node, up, connected)
    };
    Ok(scanner::probe_node(&node, Some(&connected), &up, std::time::Duration::from_secs(5)).await)
}

#[tauri::command]
pub async fn probe_all(state: State<'_, AppState>) -> Result<Vec<ProbeResult>, String> {
    let (nodes, up, connected) = {
        let store = state.store.read().await;
        (store.nodes.clone(), state.upstream.read().await.clone(), store.active_node_id.clone())
    };
    Ok(scanner::probe_all(&nodes, Some(&connected), &up, std::time::Duration::from_secs(4), 16).await)
}

// ---------------------------------------------------------------------------
// App rules / catalog
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn set_app_rule(
    state: State<'_, AppState>,
    id: String,
    action: RoutingAction,
    udp_boost: Option<bool>,
) -> Result<FullState, String> {
    {
        let mut store = state.store.write().await;
        let (udp_boost, bytes_down, bytes_up) = match store.app_rules.get(&id) {
            Some(e) => (udp_boost.unwrap_or(e.udp_boost), e.bytes_down, e.bytes_up),
            None => (udp_boost.unwrap_or(false), 0, 0),
        };
        store.app_rules.insert(
            id,
            AppRuleState {
                action,
                udp_boost,
                bytes_down,
                bytes_up,
            },
        );
    }
    state.save_store().await.map_err(err)?;
    full_state(&state).await
}

#[tauri::command]
pub async fn bulk_app_rule(state: State<'_, AppState>, ids: Vec<String>, action: RoutingAction) -> Result<FullState, String> {
    {
        let mut store = state.store.write().await;
        for id in ids {
            let (udp_boost, bytes_down, bytes_up) = match store.app_rules.get(&id) {
                Some(e) => (e.udp_boost, e.bytes_down, e.bytes_up),
                None => (false, 0, 0),
            };
            store.app_rules.insert(
                id,
                AppRuleState {
                    action,
                    udp_boost,
                    bytes_down,
                    bytes_up,
                },
            );
        }
    }
    state.save_store().await.map_err(err)?;
    full_state(&state).await
}

#[tauri::command]
pub async fn add_custom_app(state: State<'_, AppState>, app: ServiceApp) -> Result<FullState, String> {
    {
        let mut store = state.store.write().await;
        store.custom_services.retain(|a| a.id != app.id);
        store.custom_services.push(app);
    }
    state.save_store().await.map_err(err)?;
    full_state(&state).await
}

#[tauri::command]
pub async fn delete_custom_app(state: State<'_, AppState>, id: String) -> Result<FullState, String> {
    {
        let mut store = state.store.write().await;
        store.custom_services.retain(|a| a.id != id);
        store.app_rules.remove(&id);
    }
    state.save_store().await.map_err(err)?;
    full_state(&state).await
}

#[tauri::command]
pub async fn detect_apps(catalog: Vec<ServiceApp>) -> Result<Vec<DetectedApp>, String> {
    // Directory + process scans are blocking I/O; keep them off the async runtime.
    tokio::task::spawn_blocking(move || scanner::detect_apps(&catalog))
        .await
        .map_err(err)
}

/// Scan a user-chosen folder (Steam libs, game dirs) for routable apps.
#[tauri::command]
pub async fn scan_folder(path: String, catalog: Vec<ServiceApp>) -> Result<Vec<DetectedApp>, String> {
    tokio::task::spawn_blocking(move || scanner::scan_folder(&path, &catalog))
        .await
        .map_err(err)
}

/// Toggle a service id in the user's favorites list.
#[tauri::command]
pub async fn toggle_favorite(state: State<'_, AppState>, id: String) -> Result<FullState, String> {
    {
        let mut store = state.store.write().await;
        match store.favorites.iter().position(|f| *f == id) {
            Some(pos) => {
                store.favorites.remove(pos);
            }
            None => store.favorites.push(id),
        }
    }
    state.save_store().await.map_err(err)?;
    full_state(&state).await
}

// ---------------------------------------------------------------------------
// Routing rules
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn add_rule(state: State<'_, AppState>, rule: CustomRule) -> Result<FullState, String> {
    {
        let mut store = state.store.write().await;
        store.custom_rules.retain(|r| r.id != rule.id);
        store.custom_rules.insert(0, rule);
    }
    state.save_store().await.map_err(err)?;
    full_state(&state).await
}

#[tauri::command]
pub async fn delete_rule(state: State<'_, AppState>, id: String) -> Result<FullState, String> {
    {
        let mut store = state.store.write().await;
        store.custom_rules.retain(|r| r.id != id);
    }
    state.save_store().await.map_err(err)?;
    full_state(&state).await
}

// ---------------------------------------------------------------------------
// Settings / backup
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn update_settings(state: State<'_, AppState>, patch: serde_json::Value) -> Result<FullState, String> {
    {
        let mut store = state.store.write().await;
        // Merge patch into settings via JSON round-trip.
        let mut val = serde_json::to_value(&store.settings).map_err(err)?;
        if let Some(obj) = patch.as_object() {
            let target = val.as_object_mut().ok_or("settings not an object")?;
            for (k, v) in obj {
                target.insert(k.clone(), v.clone());
            }
        }
        store.settings = serde_json::from_value(val).map_err(err)?;
    }
    state.save_store().await.map_err(err)?;
    full_state(&state).await
}

#[tauri::command]
pub async fn export_backup(state: State<'_, AppState>, path: String) -> Result<(), String> {
    let store = state.store.read().await.clone();
    let body = serde_json::to_string_pretty(&store).map_err(err)?;
    std::fs::write(&path, body).map_err(err)?;
    logs::record(LogLevel::Info, "backup", format!("exported to {path}"));
    Ok(())
}

#[tauri::command]
pub async fn import_backup(state: State<'_, AppState>, path: String) -> Result<FullState, String> {
    let text = std::fs::read_to_string(&path).map_err(err)?;
    let store: Store = serde_json::from_str(&text).map_err(err)?;
    {
        let mut cur = state.store.write().await;
        *cur = store;
    }
    state.save_store().await.map_err(err)?;
    logs::record(LogLevel::Info, "backup", "imported backup");
    full_state(&state).await
}

#[tauri::command]
pub async fn reset_defaults(state: State<'_, AppState>) -> Result<FullState, String> {
    {
        let mut store = state.store.write().await;
        *store = Store::default();
    }
    state.save_store().await.map_err(err)?;
    full_state(&state).await
}

// ---------------------------------------------------------------------------
// Core install
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn install_core_cmd(state: State<'_, AppState>, engine: CoreEngine) -> Result<String, String> {
    let spec = engine::spec_for(engine).ok_or("this engine has no downloadable core")?;
    let path = engine::install_core(&spec, &state.data_dir).await.map_err(err)?;
    logs::record(LogLevel::Info, "core", format!("installed {} at {}", spec.bin_name, path.display()));
    Ok(path.to_string_lossy().to_string())
}

#[tauri::command]
pub async fn core_status(state: State<'_, AppState>) -> Result<Vec<serde_json::Value>, String> {
    let mut out = Vec::new();
    for spec in [engine::XRAY, engine::SINGBOX] {
        let found = engine::find_core(&spec, &state.data_dir, None);
        out.push(serde_json::json!({
            "engine": format!("{:?}", spec.engine),
            "bin": spec.bin_name,
            "installed": found.is_some(),
            "path": found.map(|p| p.to_string_lossy().to_string()),
        }));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Icon cache — download app/game logos once, serve from disk, refresh on demand
// ---------------------------------------------------------------------------

/// One icon to cache: a stable id plus the ordered candidate URLs to try.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IconCacheRequest {
    pub id: String,
    pub urls: Vec<String>,
}

fn icons_dir(state: &State<'_, AppState>) -> std::path::PathBuf {
    state.data_dir.join("icons")
}

fn safe_icon_key(id: &str) -> String {
    id.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect()
}

/// Sniff an image's MIME from its magic bytes and wrap it as a `data:` URL.
/// Returns None for anything that isn't a recognisable raster/SVG image.
fn image_data_url(bytes: &[u8]) -> Option<String> {
    use base64::Engine;
    let mime = if bytes.starts_with(&[0x89, 0x50, 0x4E, 0x47]) {
        "image/png"
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        "image/jpeg"
    } else if bytes.starts_with(b"GIF8") {
        "image/gif"
    } else if bytes.starts_with(b"RIFF") && bytes.len() > 12 && &bytes[8..12] == b"WEBP" {
        "image/webp"
    } else if bytes.starts_with(b"<svg") || bytes.starts_with(b"<?xml") {
        "image/svg+xml"
    } else if bytes.starts_with(&[0x00, 0x00, 0x01, 0x00]) {
        "image/x-icon"
    } else {
        return None;
    };
    Some(format!(
        "data:{mime};base64,{}",
        base64::engine::general_purpose::STANDARD.encode(bytes)
    ))
}

/// Read every previously-cached icon from disk as data URLs (fast, offline).
#[tauri::command]
pub async fn load_icon_cache(state: State<'_, AppState>) -> Result<std::collections::HashMap<String, String>, String> {
    let dir = icons_dir(&state);
    let mut out = std::collections::HashMap::new();
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Ok(out);
    };
    for entry in entries.flatten() {
        let path = entry.path();
        // Only our own `*.img` cache files.
        if path.extension().and_then(|e| e.to_str()) != Some("img") {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else { continue };
        let Some(url) = image_data_url(&bytes) else { continue };
        if let Some(stem) = path.file_stem().map(|s| s.to_string_lossy().to_string()) {
            out.insert(stem, url);
        }
    }
    Ok(out)
}

/// Download (or refresh) icons for the given entries, caching each to disk.
/// `force` re-downloads even when a cached copy exists; otherwise the cache wins.
/// Returns `{ id: dataUrl }` for every icon that could be resolved.
#[tauri::command]
pub async fn cache_icons(
    state: State<'_, AppState>,
    entries: Vec<IconCacheRequest>,
    force: bool,
) -> Result<std::collections::HashMap<String, String>, String> {
    let dir = icons_dir(&state);
    std::fs::create_dir_all(&dir).map_err(err)?;
    let client = reqwest::Client::builder()
        .user_agent("px2proxy")
        .timeout(std::time::Duration::from_secs(20))
        .build()
        .map_err(err)?;

    let mut out = std::collections::HashMap::new();
    for entry in &entries {
        let cache_path = dir.join(format!("{}.img", safe_icon_key(&entry.id)));
        // Cache hit (unless refreshing): serve straight from disk.
        if !force {
            if let Ok(bytes) = std::fs::read(&cache_path) {
                if let Some(url) = image_data_url(&bytes) {
                    out.insert(entry.id.clone(), url);
                    continue;
                }
            }
        }
        // Try each candidate; cache the first one that yields a real image.
        let mut resolved = None;
        for url in &entry.urls {
            if url.trim().is_empty() {
                continue;
            }
            match client.get(url.as_str()).send().await {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(bytes) = resp.bytes().await {
                        if let Some(data_url) = image_data_url(&bytes) {
                            let _ = std::fs::write(&cache_path, &bytes[..]);
                            resolved = Some(data_url);
                            break;
                        }
                    }
                }
                _ => continue,
            }
        }
        // Fall back to any stale cache if every candidate failed this round.
        let final_url = resolved.or_else(|| {
            std::fs::read(&cache_path)
                .ok()
                .and_then(|b| image_data_url(&b))
        });
        if let Some(url) = final_url {
            out.insert(entry.id.clone(), url);
        }
    }
    logs::record(
        LogLevel::Info,
        "icons",
        format!("cached {}/{} icon(s){}", out.len(), entries.len(), if force { " (refresh)" } else { "" }),
    );
    Ok(out)
}