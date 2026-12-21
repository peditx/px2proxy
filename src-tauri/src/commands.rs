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

/// PID of the running core child process. Kept in a global so the elevation
/// takeover watcher (a plain thread without tauri state access) can kill it
/// when this instance is replaced by an elevated one. 0 = no core running.
pub static CORE_CHILD_PID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

fn set_core_pid(pid: Option<u32>) {
    CORE_CHILD_PID.store(pid.unwrap_or(0), std::sync::atomic::Ordering::SeqCst);
}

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
// Per-app enforcement engine (WinDivert, Windows)
// ---------------------------------------------------------------------------

/// Stops the WinDivert engine if one is running. No-op elsewhere.
#[cfg(windows)]
async fn stop_wd_engine(state: &State<'_, AppState>) {
    if let Some(mut session) = state.engine.lock().await.take() {
        session.flush_task.abort();
        session.engine.stop();
        logs::record(LogLevel::Info, "engine", "per-app engine stopped");
    }
}

#[cfg(not(windows))]
async fn stop_wd_engine(_state: &State<'_, AppState>) {}

/// Starts the WinDivert per-app engine when the settings ask for it, wires
/// the traffic-flush task and stores the session. No-op elsewhere.
#[cfg(windows)]
async fn maybe_start_wd_engine(
    app: &tauri::AppHandle,
    state: &State<'_, AppState>,
    settings: &ProxySettings,
    core_pid: Option<u32>,
) -> Result<(), anyhow::Error> {
    use crate::windivert::capture;
    use std::collections::HashMap;
    use std::net::SocketAddr;

    if settings.tun_mode != TunMode::Windivert {
        return Ok(());
    }

    let (mut rules, exe_to_service, baseline) = {
        let store = state.store.read().await;
        let catalog = state.catalog.read().await;
        let rules = capture::build_rule_set(&store, &catalog);
        let mut exe_to_service = HashMap::new();
        for svc in catalog.iter() {
            for exe in &svc.executables {
                exe_to_service.insert(exe.to_lowercase(), svc.id.clone());
            }
        }
        let baseline = store
            .app_rules
            .iter()
            .map(|(id, r)| (id.clone(), (r.bytes_up, r.bytes_down)))
            .collect();
        (rules, exe_to_service, baseline)
    };

    // The core/upstream is already up here, so resolve the domain-based
    // services to real IPs through the tunnel before the engine starts.
    inject_domain_ips(&mut rules, &format!("http://127.0.0.1:{}", settings.local_port)).await;

    // The engine always talks to the mixed proxy on loopback, whatever the
    // listener binds to.
    let socks_addr: SocketAddr = (std::net::Ipv4Addr::LOCALHOST, settings.local_port).into();

    // WinDivert.dll + WinDivert64.sys: bundled resources first, then next to
    // the exe (portable installs / manual driver placement).
    let mut dll_dirs: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            dll_dirs.push(dir.join("windivert"));
            dll_dirs.push(dir.to_path_buf());
        }
    }
    if let Some(rd) = resource_dir(app) {
        dll_dirs.push(rd.join("windivert"));
        dll_dirs.push(rd);
    }

    let engine = capture::start(capture::StartConfig {
        rules,
        socks_addr,
        dll_dirs,
        exclude_pids: core_pid.into_iter().collect(),
    })
    .await?;

    // Flush engine traffic into the store every 2s so the UI shows real
    // per-app numbers. Lock order is always engine → store (see
    // refresh_engine_rules); disk persistence happens at the normal saves.
    let handle = app.clone();
    let flush_task = tokio::spawn(async move {
        let state = handle.state::<AppState>();
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(2));
        loop {
            tick.tick().await;
            let guard = state.engine.lock().await;
            let Some(session) = guard.as_ref() else {
                break; // engine gone: disconnected
            };
            let stats = session.engine.stats();
            let mut by_service: HashMap<String, (u64, u64)> = HashMap::new();
            for pt in &stats.per_process {
                if let Some(sid) = session.exe_to_service.get(&pt.exe) {
                    let e = by_service.entry(sid.clone()).or_default();
                    e.0 += pt.bytes_up;
                    e.1 += pt.bytes_down;
                }
            }
            let baseline = &session.baseline;
            let mut store = state.store.write().await;
            for (sid, (up, down)) in by_service {
                let (bu, bd) = baseline.get(&sid).copied().unwrap_or((0, 0));
                match store.app_rules.get_mut(&sid) {
                    Some(rule) => {
                        rule.bytes_up = bu + up;
                        rule.bytes_down = bd + down;
                    }
                    None => {
                        store.app_rules.insert(
                            sid,
                            AppRuleState {
                                action: RoutingAction::Direct,
                                udp_boost: false,
                                bytes_up: bu + up,
                                bytes_down: bd + down,
                            },
                        );
                    }
                }
            }
        }
    });

    *state.engine.lock().await = Some(crate::state::EngineSession {
        engine,
        exe_to_service,
        baseline,
        flush_task,
    });
    logs::record(
        LogLevel::Info,
        "engine",
        format!("per-app engine active (mode: {})", if settings.routing_mode == RoutingMode::Full { "full" } else { "split" }),
    );
    Ok(())
}

#[cfg(not(windows))]
async fn maybe_start_wd_engine(
    _app: &tauri::AppHandle,
    _state: &State<'_, AppState>,
    _settings: &ProxySettings,
    _core_pid: Option<u32>,
) -> Result<(), anyhow::Error> {
    Ok(())
}

/// Resolves the domains of selected proxy services to real IPs through the
/// tunnel (DNS-over-HTTPS via the mixed proxy) and injects them as Proxy rules.
/// Domain-based services (YouTube, Instagram, AI sites) have no executable, so
/// their traffic can only be matched by destination IP. No-op — and never
/// panics or stalls the caller — when there are no domain services or
/// resolution fails; the engine then simply falls back to exe/CIDR rules.
#[cfg(windows)]
async fn inject_domain_ips(rules: &mut crate::windivert::capture::RuleSet, proxy: &str) {
    if rules.domain_names.is_empty() {
        return;
    }
    let domains: Vec<String> = rules.domain_names.iter().cloned().collect();
    let resolved = crate::doh::resolve_all(proxy, &domains).await;
    for ips in resolved.values() {
        for ip in ips {
            rules
                .domain_ips
                .insert(*ip, crate::windivert::capture::Action::Proxy);
        }
    }
}

/// Rebuilds the engine's rule set from the current store + catalog. Call
/// after every command that changes what the engine enforces. The store
/// guard must NOT be held by the caller: the lock order everywhere is
/// engine → store (the flush task relies on it).
#[cfg(windows)]
async fn refresh_engine_rules(state: &State<'_, AppState>) {
    use crate::windivert::capture;
    // Bail early when the engine isn't running (avoids a pointless DoH round).
    {
        let guard = state.engine.lock().await;
        if guard.is_none() {
            return;
        }
    }
    let mut rules = {
        let store = state.store.read().await;
        let catalog = state.catalog.read().await;
        capture::build_rule_set(&store, &catalog)
    };
    // Resolve domain-based services through the tunnel WITHOUT holding the
    // engine lock: the flush task locks it every 2s and DoH can take seconds.
    let proxy = {
        let store = state.store.read().await;
        format!("http://127.0.0.1:{}", store.settings.local_port)
    };
    inject_domain_ips(&mut rules, &proxy).await;
    let guard = state.engine.lock().await;
    if let Some(session) = guard.as_ref() {
        session.engine.update_rules(rules);
    }
}

#[cfg(not(windows))]
async fn refresh_engine_rules(_state: &State<'_, AppState>) {}

/// The UI pushes its catalog (built-in + custom services) so the engine can
/// map exe names back to service ids for rules and traffic counters.
#[tauri::command]
pub async fn set_catalog(
    state: State<'_, AppState>,
    services: Vec<ServiceApp>,
) -> Result<(), String> {
    *state.catalog.write().await = services;
    refresh_engine_rules(&state).await;
    Ok(())
}

/// Live stats of the per-app engine, for honest telemetry. None when it is
/// not running (other platforms, or WinDivert mode off).
#[cfg(windows)]
async fn engine_stats_inner(state: &State<'_, AppState>) -> Option<WdStats> {
    let g = state.engine.lock().await;
    g.as_ref().map(|s| s.engine.stats())
}

#[cfg(not(windows))]
async fn engine_stats_inner(_state: &State<'_, AppState>) -> Option<WdStats> {
    None
}

#[tauri::command]
pub async fn get_engine_stats(state: State<'_, AppState>) -> Result<Option<WdStats>, String> {
    Ok(engine_stats_inner(&state).await)
}

/// Live reference ping in ms — the first configured health-check host,
/// measured directly when disconnected and through the tunnel when connected.
/// This is what the Overview "Ping" readout shows (never a stored value).
#[tauri::command]
pub async fn ping_reference(state: State<'_, AppState>) -> Result<Option<f64>, String> {
    let (up, host, local_port) = {
        let up = state.upstream.read().await.clone();
        let s = state.store.read().await;
        (up, s.settings.health_check_host.clone(), s.settings.local_port)
    };
    let host = host
        .split(',')
        .map(|s| s.trim())
        .find(|s| !s.is_empty())
        .unwrap_or("google.com:443");
    let (h, p) = match host.rsplit_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(port) => (h.to_string(), port),
            Err(_) => (host.to_string(), 443),
        },
        None => (host.to_string(), 443),
    };
    let timeout = std::time::Duration::from_secs(5);
    let ms = match &up {
        Upstream::Direct => crate::health::tcp_probe(&h, p, timeout).await.ok(),
        // Connected: honest latency through the mixed proxy, measured to a fast
        // no-body endpoint. The configured health host's *homepage* is a page
        // load, not a ping (>1s TTFB measured); generate_204 reports the real
        // ~90ms tunnel latency. Still never the optimistic SOCKS CONNECT.
        _ => {
            let proxy = format!("http://127.0.0.1:{local_port}");
            crate::health::probe_real(&proxy, "https://www.google.com/generate_204", timeout)
                .await
                .ok()
        }
    };
    Ok(ms)
}

/// Whether this process runs elevated (the WinDivert driver needs it).
#[cfg(windows)]
pub(crate) fn admin_flag() -> bool {
    use windows_sys::Win32::UI::Shell::IsUserAnAdmin;
    // SAFETY: plain Win32 query, no inputs.
    let admin = unsafe { IsUserAnAdmin() };
    admin != 0
}

#[cfg(not(windows))]
fn admin_flag() -> bool {
    false
}

#[tauri::command]
pub fn is_admin() -> bool {
    admin_flag()
}

/// Relaunches the app elevated (UAC prompt) and leaves this instance.
#[cfg(windows)]
async fn restart_as_admin_inner() -> Result<(), String> {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    let exe = std::env::current_exe().map_err(|e| err(e))?;
    // Marker for the elevated instance: it must NOT hand off to this process
    // through the single-instance plugin (which would kill it), it takes over.
    std::env::set_var("PX2_ELEVATED_RELAUNCH", "1");
    let verb: Vec<u16> = "runas".encode_utf16().chain(std::iter::once(0)).collect();
    let file: Vec<u16> = exe
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: NUL-terminated UTF-16 strings, null params/handle; a plain
    // Win32 launch call. >32 means the shell accepted the request.
    let rc = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
        )
    };
    if (rc as isize) <= 32 {
        return Err("elevation was declined or failed".to_string());
    }
    // Give the elevated instance a head start past this process's
    // single-instance registration, then leave.
    std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_millis(800));
        std::process::exit(0);
    });
    Ok(())
}

#[cfg(not(windows))]
async fn restart_as_admin_inner() -> Result<(), String> {
    Err("not supported on this platform".to_string())
}

#[tauri::command]
pub async fn restart_as_admin() -> Result<(), String> {
    restart_as_admin_inner().await
}

/// One release check result.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInfo {
    pub current: String,
    pub latest: Option<String>,
    pub available: bool,
    pub download_url: Option<String>,
}

/// `a > b` for dotted numeric versions ("0.3.0" > "0.2.9").
/// ponytail: prerelease tags compare as equal; add semver if they ever ship.
fn version_gt(a: &str, b: &str) -> bool {
    let pa: Vec<u32> = a.split('.').filter_map(|s| s.parse().ok()).collect();
    let pb: Vec<u32> = b.split('.').filter_map(|s| s.parse().ok()).collect();
    for i in 0..pa.len().max(pb.len()) {
        let (x, y) = (
            pa.get(i).copied().unwrap_or(0),
            pb.get(i).copied().unwrap_or(0),
        );
        if x != y {
            return x > y;
        }
    }
    false
}

/// Checks the project's GitHub releases for a newer version.
#[tauri::command]
pub async fn check_updates() -> Result<UpdateInfo, String> {
    let current = env!("CARGO_PKG_VERSION").to_string();
    let client = reqwest::Client::builder()
        .user_agent("px2proxy")
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(err)?;
    let release: serde_json::Value = client
        .get("https://api.github.com/repos/peditx/px2proxy/releases/latest")
        .send()
        .await
        .map_err(err)?
        .error_for_status()
        .map_err(err)?
        .json()
        .await
        .map_err(err)?;
    let latest = release
        .get("tag_name")
        .and_then(|t| t.as_str())
        .unwrap_or("")
        .trim_start_matches('v')
        .to_string();
    let available = !latest.is_empty() && version_gt(&latest, &current);
    let download_url = release
        .get("assets")
        .and_then(|a| a.as_array())
        .and_then(|assets| {
            assets.iter().find_map(|a| {
                let name = a.get("name").and_then(|n| n.as_str()).unwrap_or("");
                if name.ends_with(".exe") {
                    a.get("browser_download_url")
                        .and_then(|u| u.as_str())
                        .map(|s| s.to_string())
                } else {
                    None
                }
            })
        });
    Ok(UpdateInfo {
        current,
        latest: if latest.is_empty() {
            None
        } else {
            Some(latest)
        },
        available,
        download_url,
    })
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
    // WireGuard .conf is a whole-file config.
    if lower.ends_with(".conf") {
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
    stop_wd_engine(&state).await;

    let (node, settings, store_snapshot, catalog_snapshot) = {
        let store = state.store.read().await;
        let catalog = state.catalog.read().await;
        let node = match &node_id {
            Some(id) => store.nodes.iter().find(|n| n.id == *id).cloned(),
            None => store.nodes.iter().find(|n| n.id == store.active_node_id).cloned().or_else(|| store.nodes.first().cloned()),
        };
        let node = node.ok_or_else(|| "no node to connect".to_string())?;
        (node, store.settings.clone(), store.clone(), catalog.clone())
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
        _ => {
            let rdir = resource_dir(&app);
            match engine::start_core(&node, &settings, &state.data_dir, rdir.as_deref(), &store_snapshot, &catalog_snapshot).await {
                Ok(started) => {
                    let engine_name = format!("{:?}", started.engine);
                    set_core_pid(started.child.id());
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
                    set_core_pid(None);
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

    // WinDivert per-app enforcement starts once the upstream is in place.
    // Failure is honest and fatal: the app's promise is enforcement, so a
    // tunnel without it is an error, not a silent downgrade.
    let core_pid = session
        .as_ref()
        .and_then(|s| s.child.as_ref())
        .and_then(|c| c.id());
    if let Err(e) = maybe_start_wd_engine(&app, &state, &settings, core_pid).await {
        if let Some(s) = session.take() {
            if let Some(child) = s.child {
                engine::stop_core(child).await;
            }
        }
        set_core_pid(None);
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
        logs::record(LogLevel::Error, "engine", format!("per-app engine failed: {msg}"));
        return Err(msg);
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

    // Honest gate: "Connected" must mean the tunnel actually carries traffic.
    // Aether binds its SOCKS port while WARP registration is still running and
    // can die mid-registration, so watch the core child and probe through the
    // tunnel on a retry window; on failure flip to Error with the core's own
    // last words and tear down, instead of showing a silently dead tunnel.
    {
        let app2 = app.clone();
        tauri::async_runtime::spawn(async move {
            let state = app2.state::<AppState>();
            let local_port = {
                let s = state.store.read().await;
                s.settings.local_port
            };
            let proxy = format!("http://127.0.0.1:{local_port}");
            let timeout = std::time::Duration::from_secs(8);
            // Honest probe: a real HTTPS request through the tunnel (not the
            // optimistic SOCKS CONNECT). generate_204 is the reliable target.
            let probe_url = "https://www.google.com/generate_204";
            // Checkpoints in seconds from connect: early ones catch dead
            // cores, the tail covers slow WARP registration on filtered nets.
            let checkpoints = [2.0f64, 6.0, 15.0, 30.0, 60.0, 90.0];
            let mut prev = 0.0;
            for cp in checkpoints {
                tokio::time::sleep(std::time::Duration::from_secs_f64(cp - prev)).await;
                prev = cp;
                if core_died(&state).await {
                    let words = core_last_words(&state).await;
                    gate_fail(&state, started_at, format!("the core exited before the tunnel carried traffic{words}")).await;
                    return;
                }
                match crate::health::probe_real(&proxy, probe_url, timeout).await {
                    Ok(ms) => {
                        logs::record(LogLevel::Info, "health", format!("post-connect check ok — {ms:.0} ms through the tunnel"));
                        return;
                    }
                    Err(e) => logs::record(LogLevel::Warn, "health", format!("post-connect check at {cp:.0}s — not through yet: {e:#}")),
                }
            }
            let words = core_last_words(&state).await;
            gate_fail(&state, started_at, format!("connected, but the tunnel is not carrying traffic{words}")).await;
        });
    }

    Ok(status)
}

/// True when the session's core child has exited. A None child (SOCKS5/HTTP
/// upstreams, no core) is never "dead" — those are covered by the probe.
async fn core_died(state: &State<'_, AppState>) -> bool {
    let mut tunnel = state.tunnel.lock().await;
    match tunnel.as_mut().and_then(|s| s.child.as_mut()) {
        Some(child) => matches!(child.try_wait(), Ok(Some(_))),
        None => false,
    }
}

/// The core's last stderr/stdout lines, for honest failure messages.
async fn core_last_words(state: &State<'_, AppState>) -> String {
    let tunnel = state.tunnel.lock().await;
    match tunnel.as_ref() {
        Some(s) => {
            let lines = s.log_tail.lock().await;
            let last: Vec<&str> = lines.iter().rev().take(3).map(|t| t.as_str()).collect();
            if last.is_empty() {
                String::new()
            } else {
                format!(" — {}", last.join(" | "))
            }
        }
        None => String::new(),
    }
}

/// Flip a Connected session to Error and tear it down — but only while it is
/// still the same session (the user may have disconnected or reconnected).
async fn gate_fail(state: &State<'_, AppState>, started_at: i64, msg: String) {
    {
        let st = state.status.read().await;
        if !matches!(st.status, ConnStatus::Connected) || st.started_at_ms != Some(started_at) {
            return;
        }
    }
    logs::record(LogLevel::Error, "tunnel", format!("connection gate: {msg}"));
    let mut tunnel = state.tunnel.lock().await;
    if let Some(session) = tunnel.take() {
        if let Some(child) = session.child {
            engine::stop_core(child).await;
        }
    }
    drop(tunnel);
    set_core_pid(None);
    stop_wd_engine(&state).await;
    *state.upstream.write().await = Upstream::Direct;
    *state.status.write().await = ConnStatusPayload {
        status: ConnStatus::Error,
        node_id: None,
        node_name: None,
        core: None,
        started_at_ms: None,
        error: Some(msg),
        exit_ip: None,
        exit_country: None,
        local_socks: None,
        local_http: None,
    };
}

#[tauri::command]
pub async fn disconnect(state: State<'_, AppState>) -> Result<ConnStatusPayload, String> {
    let mut tunnel = state.tunnel.lock().await;
    if let Some(session) = tunnel.take() {
        if let Some(child) = session.child {
            engine::stop_core(child).await;
        }
    }
    drop(tunnel);
    set_core_pid(None);
    stop_wd_engine(&state).await;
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
    let (up, host, interval, local_port) = {
        let up = state.upstream.read().await.clone();
        let s = state.store.read().await;
        (
            up,
            s.settings.health_check_host.clone(),
            s.settings.health_check_interval_sec,
            s.settings.local_port,
        )
    };
    let proxy = format!("http://127.0.0.1:{local_port}");
    let snap = crate::health::run_health_check(&up, &proxy, &host, interval as u64).await;
    *state.health.write().await = snap.clone();
    Ok(snap)
}

#[tauri::command]
pub async fn probe_node_cmd(state: State<'_, AppState>, node_id: String) -> Result<ProbeResult, String> {
    let (node, proxy, connected) = {
        let store = state.store.read().await;
        let node = store.nodes.iter().find(|n| n.id == node_id).cloned().ok_or("node not found")?;
        let proxy = format!("http://127.0.0.1:{}", store.settings.local_port);
        let connected = store.active_node_id.clone();
        (node, proxy, connected)
    };
    Ok(scanner::probe_node(&node, Some(&connected), &proxy, std::time::Duration::from_secs(5)).await)
}

#[tauri::command]
pub async fn probe_all(state: State<'_, AppState>) -> Result<Vec<ProbeResult>, String> {
    let (nodes, proxy, connected) = {
        let store = state.store.read().await;
        (
            store.nodes.clone(),
            format!("http://127.0.0.1:{}", store.settings.local_port),
            store.active_node_id.clone(),
        )
    };
    let results = scanner::probe_all(&nodes, Some(&connected), &proxy, std::time::Duration::from_secs(4), 16).await;
    // Persist the measured latency/loss so the node list (and any reload) shows
    // real numbers instead of stale ones.
    {
        let mut store = state.store.write().await;
        for r in &results {
            if let Some(n) = store.nodes.iter_mut().find(|n| n.id == r.node_id) {
                n.latency_ms = r.latency_ms;
                n.loss_percent = r.loss_percent;
                n.gaming_ready = r.ok;
            }
        }
    }
    Ok(results)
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
    refresh_engine_rules(&state).await;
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
    refresh_engine_rules(&state).await;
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
    refresh_engine_rules(&state).await;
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
    refresh_engine_rules(&state).await;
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
    refresh_engine_rules(&state).await;
    full_state(&state).await
}

#[tauri::command]
pub async fn delete_rule(state: State<'_, AppState>, id: String) -> Result<FullState, String> {
    {
        let mut store = state.store.write().await;
        store.custom_rules.retain(|r| r.id != id);
    }
    state.save_store().await.map_err(err)?;
    refresh_engine_rules(&state).await;
    full_state(&state).await
}

// ---------------------------------------------------------------------------
// Settings / backup
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn update_settings(state: State<'_, AppState>, patch: serde_json::Value) -> Result<FullState, String> {
    let (old_port, old_tun) = {
        let s = state.store.read().await;
        (s.settings.local_port, s.settings.tun_mode)
    };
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
    // Keep the engine in sync: listener port or tunnel mode changes need a
    // full engine restart (next connect); everything else hot-swaps.
    let (new_port, new_tun) = {
        let s = state.store.read().await;
        (s.settings.local_port, s.settings.tun_mode)
    };
    if old_tun == TunMode::Windivert {
        if new_tun == TunMode::Windivert && new_port == old_port {
            refresh_engine_rules(&state).await;
        } else {
            stop_wd_engine(&state).await;
            logs::record(
                LogLevel::Info,
                "engine",
                "settings changed — reconnect to (re)start the per-app engine",
            );
        }
    } else if new_tun == TunMode::Windivert {
        logs::record(
            LogLevel::Info,
            "engine",
            "per-app engine enabled — connect (or reconnect) to activate it",
        );
    } else if old_tun == TunMode::Wintun && new_tun != TunMode::Wintun {
        logs::record(
            LogLevel::Info,
            "engine",
            "TUN mode changed — reconnect to apply new tunnel settings",
        );
    } else if old_tun != TunMode::Wintun && new_tun == TunMode::Wintun {
        logs::record(
            LogLevel::Info,
            "engine",
            "Wintun TUN enabled — reconnect to activate virtual adapter",
        );
    }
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
    refresh_engine_rules(&state).await;
    full_state(&state).await
}

#[tauri::command]
pub async fn reset_defaults(state: State<'_, AppState>) -> Result<FullState, String> {
    {
        let mut store = state.store.write().await;
        *store = Store::default();
    }
    state.save_store().await.map_err(err)?;
    refresh_engine_rules(&state).await;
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
    for spec in [engine::XRAY, engine::SINGBOX, engine::AETHER, engine::PATTN] {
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