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

/// PIDs of ALL running core child processes (main sing-box + every
/// external Xray/Aether node). Kept in a global so the elevation takeover
/// watcher (a plain thread without tauri state access) can kill them all
/// when this instance is replaced by an elevated one.
static CORE_CHILD_PIDS: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());

fn set_core_pids(pids: Vec<u32>) {
    if let Ok(mut g) = CORE_CHILD_PIDS.lock() {
        *g = pids;
    }
}

pub fn core_child_pids() -> Vec<u32> {
    CORE_CHILD_PIDS
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default()
}

/// Stop every core process in a tunnel state.
async fn stop_sessions(sessions: Vec<crate::state::CoreSession>) {
    for session in sessions {
        if let Some(child) = session.child {
            engine::stop_core(child).await;
        }
    }
    set_core_pids(Vec::new());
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
        proxy_addr: state
            .proxy
            .lock()
            .await
            .as_ref()
            .map(|p| p.addr().to_string()),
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
            logs::record(
                LogLevel::Info,
                "proxy",
                format!("mixed proxy listening on {}", p.addr()),
            );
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

/// Starts the WinDivert per-app engine in Windivert mode (Wintun mode is
/// captured by the main sing-box TUN, SystemProxy captures nothing), wires
/// the traffic-flush task and stores the session. Captured game traffic
/// goes DIRECTLY to each app's assigned node's SOCKS port — never through
/// the internal mixed proxy on local_port. No-op elsewhere.
#[cfg(windows)]
async fn maybe_start_wd_engine(
    app: &tauri::AppHandle,
    state: &State<'_, AppState>,
    settings: &ProxySettings,
    node_socks: &std::collections::HashMap<String, u16>,
    active_node_id: &str,
    exclude_pids: Vec<u32>,
) -> Result<(), anyhow::Error> {
    use crate::windivert::capture;
    use std::collections::HashMap;
    use std::net::SocketAddr;

    if settings.tun_mode != TunMode::Windivert {
        return Ok(());
    }

    let (mut rules, baseline) = {
        let store = state.store.read().await;
        let catalog = state.catalog.read().await;
        let rules = capture::build_rule_set(&store, &catalog, node_socks, active_node_id);
        let baseline = store
            .app_rules
            .iter()
            .map(|(id, r)| (id.clone(), (r.bytes_up, r.bytes_down)))
            .collect();
        (rules, baseline)
    };

    // The cores are already up here, so resolve the domain-based services
    // to real IPs through the tunnel before the engine starts.
    inject_domain_ips(
        &mut rules,
        &format!("http://127.0.0.1:{}", settings.local_port),
    )
    .await;

    // Fallback SOCKS for unassigned/full-mode traffic: the active node's
    // own port. Per-app rules carry their assigned node's address.
    let active_port = node_socks
        .get(active_node_id)
        .copied()
        .unwrap_or(settings.local_port);
    let socks_addr: SocketAddr = (std::net::Ipv4Addr::LOCALHOST, active_port).into();
    // Captured for the flush task's service attribution; rebuilding rules
    // there must not take the tunnel lock (lock order engine -> store).
    let flush_node_socks = node_socks.clone();
    let flush_active = active_node_id.to_string();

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
        exclude_pids,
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
            let baseline = &session.baseline;
            let mut store = state.store.write().await;
            // Count against the service whose rule is routing the exe.
            let rules = capture::build_rule_set(
                &store,
                &*state.catalog.read().await,
                &flush_node_socks,
                &flush_active,
            );
            let mut by_service: HashMap<String, (u64, u64)> = HashMap::new();
            for pt in &stats.per_process {
                if let Some(sid) = rules.exes.get(&pt.exe).and_then(|r| r.service.as_ref()) {
                    let e = by_service.entry(sid.clone()).or_default();
                    e.0 += pt.bytes_up;
                    e.1 += pt.bytes_down;
                }
            }
            for (sid, (up, down)) in by_service {
                let (bu, bd) = baseline.get(&sid).copied().unwrap_or((0, 0));
                // Never create a rule here: a byte counter must not change routing.
                if let Some(rule) = store.app_rules.get_mut(&sid) {
                    rule.bytes_up = bu + up;
                    rule.bytes_down = bd + down;
                }
            }
        }
    });

    *state.engine.lock().await = Some(crate::state::EngineSession {
        engine,
        baseline,
        flush_task,
    });
    logs::record(
        LogLevel::Info,
        "engine",
        format!(
            "per-app engine active (mode: {})",
            if settings.routing_mode == RoutingMode::Full {
                "full"
            } else {
                "split"
            }
        ),
    );
    Ok(())
}

#[cfg(not(windows))]
async fn maybe_start_wd_engine(
    _app: &tauri::AppHandle,
    _state: &State<'_, AppState>,
    _settings: &ProxySettings,
    _node_socks: &std::collections::HashMap<String, u16>,
    _active_node_id: &str,
    _exclude_pids: Vec<u32>,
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
    // Domain-service IPs proxy for everyone; shunt-domain IPs only feed
    // shunt apps' selective verdicts — keep the two sets apart.
    let mut domains: Vec<String> = rules.domain_names.iter().cloned().collect();
    domains.extend(rules.shunt_domain_names.iter().cloned());
    if domains.is_empty() {
        return;
    }
    domains.sort();
    domains.dedup();
    let resolved = crate::doh::resolve_all(proxy, &domains).await;
    for (domain, ips) in &resolved {
        for ip in ips {
            if rules.domain_names.contains(domain) {
                rules
                    .domain_ips
                    .insert(*ip, crate::windivert::capture::Action::Proxy);
            }
            if rules.shunt_domain_names.contains(domain) {
                rules.shunt_domain_ips.insert(*ip);
            }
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
    // Read the running node map before taking the engine lock (lock order).
    let (node_socks, active_id) = state.running_node_socks().await;
    let mut rules = {
        let store = state.store.read().await;
        let catalog = state.catalog.read().await;
        capture::build_rule_set(&store, &catalog, &node_socks, &active_id)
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
        (
            up,
            s.settings.health_check_host.clone(),
            s.settings.local_port,
        )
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
        store.ensure_node_socks_ports();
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
            store.active_node_id = store
                .nodes
                .first()
                .map(|n| n.id.clone())
                .unwrap_or_default();
        }
        store.prune_node_refs();
        store.ensure_node_socks_ports();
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
        store.ensure_node_socks_ports();
    }
    state.save_store().await.map_err(err)?;
    logs::record(
        LogLevel::Info,
        "import",
        format!("imported {count} config(s)"),
    );
    Ok(ImportResult {
        nodes,
        subscription: None,
        skipped,
        warnings: vec![],
    })
}

#[tauri::command]
pub async fn import_file(state: State<'_, AppState>, path: String) -> Result<ImportResult, String> {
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
            store.ensure_node_socks_ports();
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
        store.ensure_node_socks_ports();
    }
    state.save_store().await.map_err(err)?;
    logs::record(
        LogLevel::Info,
        "import",
        format!("imported {count} config(s) from file"),
    );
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
        store.ensure_node_socks_ports();
    }
    state.save_store().await.map_err(err)?;
    logs::record(
        LogLevel::Info,
        "sub",
        format!("added subscription \"{}\" ({count} nodes)", source.name),
    );
    Ok(ImportResult {
        nodes,
        subscription: Some(source),
        skipped: 0,
        warnings,
    })
}

#[tauri::command]
pub async fn sync_subscription(
    state: State<'_, AppState>,
    sub_id: String,
) -> Result<ImportResult, String> {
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

    let outcome = import::sync_subscription(&url, ua, &existing)
        .await
        .map_err(err)?;
    let removed = outcome.removed_ids.len();
    let new_count = outcome.nodes.len();

    // Apply the reconciliation to the store.
    {
        let mut store = state.store.write().await;
        store
            .nodes
            .retain(|n| n.subscription_id.as_deref() != Some(sub_id.as_str()));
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
            store.active_node_id = store
                .nodes
                .first()
                .map(|n| n.id.clone())
                .unwrap_or_default();
        }
        // Surviving ids keep their SOCKS port; removed ids lose theirs and
        // any app assignment pointing at them falls back to the active node.
        store.prune_node_refs();
        store.ensure_node_socks_ports();
    }
    state.save_store().await.map_err(err)?;
    logs::record(
        LogLevel::Info,
        "sub",
        format!("synced {sub_id}: +{new_count} nodes, -{removed} removed"),
    );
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
pub async fn delete_subscription(
    state: State<'_, AppState>,
    sub_id: String,
) -> Result<FullState, String> {
    {
        let mut store = state.store.write().await;
        store.subscriptions.retain(|s| s.id != sub_id);
        store
            .nodes
            .retain(|n| n.subscription_id.as_deref() != Some(sub_id.as_str()));
        if store.nodes.iter().all(|n| n.id != store.active_node_id) {
            store.active_node_id = store
                .nodes
                .first()
                .map(|n| n.id.clone())
                .unwrap_or_default();
        }
        store.prune_node_refs();
        store.ensure_node_socks_ports();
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

    // Tear down any existing sessions first (main sing-box + external cores).
    if let Some(old) = tunnel.take() {
        stop_sessions(old.sessions).await;
    }
    stop_wd_engine(&state).await;
    *state.upstream.write().await = Upstream::Direct;

    // Resolve the active node, allocate stable per-node SOCKS ports for
    // every config, and snapshot everything the cores need.
    let (node, settings, store_snapshot, catalog_snapshot) = {
        let mut store = state.store.write().await;
        let catalog = state.catalog.read().await;
        let node = match &node_id {
            Some(id) => store.nodes.iter().find(|n| n.id == *id).cloned(),
            None => store
                .nodes
                .iter()
                .find(|n| n.id == store.active_node_id)
                .cloned()
                .or_else(|| store.nodes.first().cloned()),
        };
        let Some(node) = node else {
            *state.status.write().await = ConnStatusPayload {
                status: ConnStatus::Error,
                error: Some("no node to connect".to_string()),
                ..Default::default()
            };
            return Err("no node to connect".to_string());
        };
        store.active_node_id = node.id.clone();
        store.prune_node_refs();
        store.ensure_node_socks_ports();
        let snapshot = (node, store.settings.clone(), store.clone(), catalog.clone());
        drop(catalog);
        drop(store);
        state.save_store().await.map_err(err)?;
        snapshot
    };
    let active_id = node.id.clone();
    let ports = store_snapshot.node_socks_ports.clone();

    *state.status.write().await = ConnStatusPayload {
        status: ConnStatus::Connecting,
        node_id: Some(node.id.clone()),
        node_name: Some(node.name.clone()),
        core: Some(format!("{:?}", node.core)),
        ..Default::default()
    };
    logs::record(
        LogLevel::Info,
        "tunnel",
        format!(
            "connecting — active {} ({}), starting {} config(s), each on its own SOCKS port",
            node.name,
            node.protocol,
            store_snapshot.nodes.len()
        ),
    );

    ensure_proxy(&state).await?;
    let started_at = crate::models::now_ms();
    let rdir = resource_dir(&app);

    // Classify: sing-box-family nodes share one process; Xray/PattN/Aether
    // each run as their own process on their assigned port.
    let mut singbox_nodes: Vec<(ProxyNode, u16)> = Vec::new();
    let mut external_nodes: Vec<(ProxyNode, u16)> = Vec::new();
    for n in &store_snapshot.nodes {
        let Some(&port) = ports.get(&n.id) else {
            continue;
        };
        if crate::config::is_singbox_family(n) {
            singbox_nodes.push((n.clone(), port));
        } else {
            external_nodes.push((n.clone(), port));
        }
    }

    let mut sessions: Vec<crate::state::CoreSession> = Vec::new();
    let mut node_socks: std::collections::HashMap<String, u16> = std::collections::HashMap::new();
    let mut failures: std::collections::HashMap<String, String> = std::collections::HashMap::new();

    // External cores first, in parallel — sequential 20s waits per node
    // would make connecting with several configs unusable. Individual
    // failures are logged and excluded; only the active node's failure is
    // fatal (checked below).
    {
        let mut handles = Vec::new();
        for (n, port) in &external_nodes {
            let (n, port) = (n.clone(), *port);
            let settings = settings.clone();
            let data_dir = state.data_dir.clone();
            let rdir = rdir.clone();
            handles.push(tokio::spawn(async move {
                let r =
                    engine::start_external_node(&n, &settings, &data_dir, rdir.as_deref(), port)
                        .await;
                (n, port, r)
            }));
        }
        for h in handles {
            match h.await {
                Ok((n, port, Ok(started))) => {
                    logs::record(
                        LogLevel::Info,
                        "tunnel",
                        format!(
                            "{} ({:?}) SOCKS5 on 127.0.0.1:{port}",
                            n.name, started.engine
                        ),
                    );
                    node_socks.insert(n.id.clone(), port);
                    sessions.push(crate::state::CoreSession {
                        node_id: Some(n.id.clone()),
                        core: format!("{:?}", started.engine),
                        child: Some(started.child),
                        socks_port: Some(started.socks_port),
                        http_port: Some(started.http_port),
                        log_tail: started.log_tail,
                    });
                }
                Ok((n, _, Err(e))) => {
                    let msg = err(e);
                    logs::record(
                        LogLevel::Warn,
                        "tunnel",
                        format!("node {} failed to start: {msg}", n.name),
                    );
                    failures.insert(n.id.clone(), msg);
                }
                Err(e) => {
                    logs::record(
                        LogLevel::Warn,
                        "tunnel",
                        format!("external core task failed: {e}"),
                    );
                }
            }
        }
    }

    // The main sing-box: needed when there are sing-box nodes, and always in
    // Wintun mode (it owns the TUN and reaches external cores via socks
    // outbounds) — even with zero sing-box nodes.
    let tun_mode = settings.tun_mode;
    let mut active_in_main = false;
    if !singbox_nodes.is_empty() || tun_mode == TunMode::Wintun {
        let external_running: Vec<(String, u16)> = node_socks
            .iter()
            .filter(|(id, _)| external_nodes.iter().any(|(n, _)| &n.id == *id))
            .map(|(id, p)| (id.clone(), *p))
            .collect();
        match engine::start_singbox_multi(
            &singbox_nodes,
            &external_running,
            &active_id,
            &settings,
            &state.data_dir,
            rdir.as_deref(),
            &store_snapshot,
            &catalog_snapshot,
        )
        .await
        {
            Ok((started, included, skipped)) => {
                for (id, why) in skipped {
                    let name = store_snapshot
                        .nodes
                        .iter()
                        .find(|n| n.id == id)
                        .map(|n| n.name.clone())
                        .unwrap_or_else(|| id.clone());
                    logs::record(
                        LogLevel::Warn,
                        "tunnel",
                        format!("node {name} skipped: {why}"),
                    );
                    failures.insert(id, why);
                }
                for id in &included {
                    if let Some(&port) = ports.get(id) {
                        node_socks.insert(id.clone(), port);
                    }
                }
                active_in_main = included.contains(&active_id);
                logs::record(
                    LogLevel::Info,
                    "tunnel",
                    format!(
                        "sing-box up — {} config(s) with their own SOCKS port{}",
                        included.len(),
                        if tun_mode == TunMode::Wintun {
                            ", TUN active"
                        } else {
                            ""
                        }
                    ),
                );
                if included.is_empty() && tun_mode != TunMode::Wintun {
                    // Nothing for sing-box to serve; don't keep it running.
                    engine::stop_core(started.child).await;
                } else {
                    sessions.push(crate::state::CoreSession {
                        node_id: None,
                        core: "SingBox".to_string(),
                        child: Some(started.child),
                        socks_port: None,
                        http_port: None,
                        log_tail: started.log_tail,
                    });
                }
            }
            Err(e) => {
                let msg = err(e);
                let active_is_singbox = singbox_nodes.iter().any(|(n, _)| n.id == active_id);
                if active_is_singbox || tun_mode == TunMode::Wintun {
                    // The active node or the TUN capture itself is gone:
                    // fail honestly instead of pretending to be connected.
                    stop_sessions(sessions).await;
                    *state.status.write().await = ConnStatusPayload {
                        status: ConnStatus::Error,
                        node_id: Some(node.id.clone()),
                        node_name: Some(node.name.clone()),
                        error: Some(msg.clone()),
                        ..Default::default()
                    };
                    return Err(msg);
                }
                logs::record(
                    LogLevel::Warn,
                    "tunnel",
                    format!("sing-box failed to start: {msg}"),
                );
                for (n, _) in &singbox_nodes {
                    failures.insert(n.id.clone(), msg.clone());
                }
            }
        }
    }

    // The active node must actually be running.
    let Some(&active_port) = node_socks.get(&active_id) else {
        let msg = failures
            .get(&active_id)
            .cloned()
            .unwrap_or_else(|| format!("active node {} did not start", node.name));
        stop_sessions(sessions).await;
        *state.status.write().await = ConnStatusPayload {
            status: ConnStatus::Error,
            node_id: Some(node.id.clone()),
            node_name: Some(node.name.clone()),
            error: Some(msg.clone()),
            ..Default::default()
        };
        return Err(msg);
    };

    // The internal mixed proxy (local_port) now chains to the ACTIVE node's
    // own SOCKS port. It serves manually-configured apps only; captured
    // game traffic bypasses it and goes straight to each app's node.
    *state.upstream.write().await = Upstream::Core {
        host: "127.0.0.1".into(),
        port: active_port,
    };
    set_core_pids(sessions.iter().filter_map(|s| s.pid()).collect());

    // WinDivert per-app enforcement (Windivert mode only; Wintun is captured
    // by sing-box, SystemProxy captures nothing). Failure is honest and
    // fatal: the app's promise is enforcement, so a tunnel without it is an
    // error, not a silent downgrade.
    let exclude_pids: Vec<u32> = sessions.iter().filter_map(|s| s.pid()).collect();
    if let Err(e) = maybe_start_wd_engine(
        &app,
        &state,
        &settings,
        &node_socks,
        &active_id,
        exclude_pids,
    )
    .await
    {
        stop_sessions(sessions).await;
        *state.upstream.write().await = Upstream::Direct;
        let msg = err(e);
        *state.status.write().await = ConnStatusPayload {
            status: ConnStatus::Error,
            node_id: Some(node.id.clone()),
            node_name: Some(node.name.clone()),
            error: Some(msg.clone()),
            ..Default::default()
        };
        logs::record(
            LogLevel::Error,
            "engine",
            format!("per-app engine failed: {msg}"),
        );
        return Err(msg);
    }

    *tunnel = Some(crate::state::TunnelState {
        active_node_id: active_id.clone(),
        node_socks: node_socks.clone(),
        sessions,
        active_in_main,
        started_at_ms: started_at,
    });
    drop(tunnel);

    // NOT Connected yet: cores being up (or a SOCKS port accepting a
    // handshake — Aether binds before WARP registration finishes) does not
    // mean traffic flows. Stay in Connecting until the gate probe passes
    // end-to-end through the active node's own SOCKS; the UI polls
    // get_status and shows Connecting, then Connected with the real
    // latency, or Error with the reason. Never a silent/fake Connected.
    let status = ConnStatusPayload {
        status: ConnStatus::Connecting,
        node_id: Some(node.id.clone()),
        node_name: Some(node.name.clone()),
        core: Some(format!("{:?}", node.core)),
        started_at_ms: Some(started_at),
        error: None,
        exit_ip: None,
        exit_country: None,
        local_socks: Some(settings.local_port),
        local_http: Some(settings.local_port),
        node_socks: node_socks.clone(),
        latency_ms: None,
    };
    *state.status.write().await = status.clone();
    logs::record(
        LogLevel::Info,
        "tunnel",
        format!(
            "cores up — active {} via {}, {} config(s) running; verifying the tunnel actually carries traffic…",
            node.name,
            node.protocol,
            node_socks.len()
        ),
    );

    {
        let app2 = app.clone();
        let active_port_gate = active_port;
        tauri::async_runtime::spawn(async move {
            let state = app2.state::<AppState>();
            let timeout = std::time::Duration::from_secs(8);
            // Early checkpoints catch dead cores; the tail covers slow
            // Aether/WARP registration on filtered networks.
            let checkpoints = [0.0f64, 2.0, 6.0, 15.0, 30.0, 60.0, 90.0];
            let mut prev = 0.0;
            let mut passed_ms: Option<f64> = None;
            for cp in checkpoints {
                if cp > prev {
                    tokio::time::sleep(std::time::Duration::from_secs_f64(cp - prev)).await;
                    prev = cp;
                }
                // User disconnected / reconnected meanwhile: abandon.
                {
                    let st = state.status.read().await;
                    if st.started_at_ms != Some(started_at)
                        || !matches!(st.status, ConnStatus::Connecting)
                    {
                        return;
                    }
                }
                if core_died(&state).await {
                    let words = core_last_words(&state).await;
                    gate_fail(
                        &state,
                        started_at,
                        format!("the core exited before the tunnel carried traffic{words}"),
                    )
                    .await;
                    return;
                }
                match crate::health::probe_via_socks(active_port_gate, timeout).await {
                    Ok(ms) => {
                        passed_ms = Some(ms);
                        break;
                    }
                    Err(e) => logs::record(
                        LogLevel::Warn,
                        "health",
                        format!("connect check at {cp:.0}s — not through yet: {e:#}"),
                    ),
                }
            }
            let Some(ms) = passed_ms else {
                let words = core_last_words(&state).await;
                gate_fail(
                    &state,
                    started_at,
                    format!(
                        "connection failed: the tunnel is not carrying traffic (no answer through the active config's SOCKS){words}"
                    ),
                )
                .await;
                return;
            };
            // Flip to Connected only if this is still the same session.
            {
                let mut st = state.status.write().await;
                if st.started_at_ms != Some(started_at)
                    || !matches!(st.status, ConnStatus::Connecting)
                {
                    return;
                }
                st.status = ConnStatus::Connected;
                st.latency_ms = Some(ms);
                st.error = None;
            }
            logs::record(
                LogLevel::Info,
                "health",
                format!("connected — verified end-to-end through the active config, {ms:.0} ms"),
            );
            match crate::proxy::socks5::udp_probe(
                active_port_gate,
                std::time::Duration::from_secs(5),
            )
            .await
            {
                Ok(d) => logs::record(
                    LogLevel::Info,
                    "health",
                    format!(
                        "UDP check ok — DNS round-trip through the active config in {:.0} ms",
                        d.as_secs_f64() * 1000.0
                    ),
                ),
                Err(e) => logs::record(
                    LogLevel::Warn,
                    "health",
                    format!("UDP is NOT carrying through the active config ({e:#}) — TCP works, but games/voice on this config will not"),
                ),
            }
            // Core-death watcher for the life of this session: if a core
            // the connection depends on dies later, flip to Error and tear
            // down instead of leaving a fake Connected; dead non-active
            // cores are pruned from the advertised SOCKS map.
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                {
                    let st = state.status.read().await;
                    if st.started_at_ms != Some(started_at)
                        || !matches!(st.status, ConnStatus::Connected)
                    {
                        return;
                    }
                }
                if core_died(&state).await {
                    let words = core_last_words(&state).await;
                    gate_fail(
                        &state,
                        started_at,
                        format!("connection lost: the core exited{words}"),
                    )
                    .await;
                    return;
                }
                prune_dead_sessions(&state).await;
            }
        });
    }

    Ok(status)
}

/// True when a core the connection depends on has exited: the active node's
/// external process, or the main sing-box when the active node lives in it
/// or it owns the TUN. A non-active node's core dying is not fatal here.
async fn core_died(state: &State<'_, AppState>) -> bool {
    let mut tunnel = state.tunnel.lock().await;
    let Some(t) = tunnel.as_mut() else {
        return false;
    };
    let tun = state.store.read().await.settings.tun_mode == TunMode::Wintun;
    for s in &mut t.sessions {
        let relevant = s.node_id.as_deref() == Some(t.active_node_id.as_str())
            || (s.is_main() && (t.active_in_main || tun));
        if relevant {
            if let Some(child) = s.child.as_mut() {
                if matches!(child.try_wait(), Ok(Some(_))) {
                    return true;
                }
            }
        }
    }
    false
}

/// The relevant cores' last stderr/stdout lines, for honest failure messages.
async fn core_last_words(state: &State<'_, AppState>) -> String {
    let tunnel = state.tunnel.lock().await;
    let Some(t) = tunnel.as_ref() else {
        return String::new();
    };
    let mut parts: Vec<String> = Vec::new();
    for s in &t.sessions {
        let relevant = s.node_id.as_deref() == Some(t.active_node_id.as_str())
            || (s.is_main() && t.active_in_main);
        if !relevant {
            continue;
        }
        let lines = s.log_tail.lock().await;
        let last: Vec<&str> = lines.iter().rev().take(3).map(|x| x.as_str()).collect();
        if !last.is_empty() {
            parts.push(last.join(" | "));
        }
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" — {}", parts.join(" ; "))
    }
}

/// Remove dead non-active core sessions and stop advertising their SOCKS
/// ports, so the UI never shows an endpoint that no longer exists.
async fn prune_dead_sessions(state: &State<'_, AppState>) {
    let mut dead: Vec<String> = Vec::new();
    {
        let mut tunnel = state.tunnel.lock().await;
        let Some(t) = tunnel.as_mut() else { return };
        let active = t.active_node_id.clone();
        t.sessions.retain_mut(|s| {
            let is_active = s.node_id.as_deref() == Some(active.as_str());
            if is_active || s.is_main() {
                return true;
            }
            let exited = s
                .child
                .as_mut()
                .is_some_and(|c| matches!(c.try_wait(), Ok(Some(_))));
            if exited {
                if let Some(id) = &s.node_id {
                    dead.push(id.clone());
                    t.node_socks.remove(id);
                }
                false
            } else {
                true
            }
        });
    }
    if !dead.is_empty() {
        let mut st = state.status.write().await;
        for id in &dead {
            st.node_socks.remove(id);
        }
        drop(st);
        logs::record(
            LogLevel::Warn,
            "tunnel",
            format!(
                "non-active core(s) exited and were removed: {}",
                dead.join(", ")
            ),
        );
    }
}

/// Flip a Connected session to Error and tear it down — but only while it is
/// still the same session (the user may have disconnected or reconnected).
async fn gate_fail(state: &State<'_, AppState>, started_at: i64, msg: String) {
    {
        let st = state.status.read().await;
        if !matches!(st.status, ConnStatus::Connected | ConnStatus::Connecting)
            || st.started_at_ms != Some(started_at)
        {
            return;
        }
    }
    logs::record(LogLevel::Error, "tunnel", format!("connection gate: {msg}"));
    let mut tunnel = state.tunnel.lock().await;
    if let Some(old) = tunnel.take() {
        stop_sessions(old.sessions).await;
    }
    drop(tunnel);
    stop_wd_engine(&state).await;
    *state.upstream.write().await = Upstream::Direct;
    *state.status.write().await = ConnStatusPayload {
        status: ConnStatus::Error,
        error: Some(msg),
        ..Default::default()
    };
}

#[tauri::command]
pub async fn disconnect(state: State<'_, AppState>) -> Result<ConnStatusPayload, String> {
    let mut tunnel = state.tunnel.lock().await;
    if let Some(old) = tunnel.take() {
        stop_sessions(old.sessions).await;
    }
    drop(tunnel);
    stop_wd_engine(&state).await;
    *state.upstream.write().await = Upstream::Direct;
    let status = ConnStatusPayload::default();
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
pub async fn probe_node_cmd(
    state: State<'_, AppState>,
    node_id: String,
) -> Result<ProbeResult, String> {
    let node = {
        let store = state.store.read().await;
        store
            .nodes
            .iter()
            .find(|n| n.id == node_id)
            .cloned()
            .ok_or("node not found")?
    };
    let (node_socks, _) = state.running_node_socks().await;
    let port = node_socks.get(&node_id).copied();
    Ok(scanner::probe_node(&node, port, std::time::Duration::from_secs(5)).await)
}

#[tauri::command]
pub async fn probe_all(state: State<'_, AppState>) -> Result<Vec<ProbeResult>, String> {
    let nodes = {
        let store = state.store.read().await;
        store.nodes.clone()
    };
    let (node_socks, _) = state.running_node_socks().await;
    let results =
        scanner::probe_all(&nodes, &node_socks, std::time::Duration::from_secs(4), 16).await;
    // Persist the measured latency/loss so the node list (and any reload) shows
    // real numbers instead of stale ones. gaming_ready means UDP really
    // round-tripped through the node's own SOCKS port — not mere TCP reach.
    {
        let mut store = state.store.write().await;
        for r in &results {
            if let Some(n) = store.nodes.iter_mut().find(|n| n.id == r.node_id) {
                n.latency_ms = r.latency_ms;
                n.loss_percent = r.loss_percent;
                n.gaming_ready = r.udp_ok;
            }
        }
    }
    Ok(results)
}

// ---------------------------------------------------------------------------
// App rules / catalog
// ---------------------------------------------------------------------------

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn set_app_rule(
    state: State<'_, AppState>,
    id: String,
    action: RoutingAction,
    udp_boost: Option<bool>,
    node_id: Option<String>,
    routing_mode: Option<AppRoutingMode>,
    tcp_route: Option<ProtocolRoute>,
    udp_route: Option<ProtocolRoute>,
    tcp_node_id: Option<String>,
    udp_node_id: Option<String>,
) -> Result<FullState, String> {
    {
        let mut store = state.store.write().await;
        // Start from the existing rule so byte counters and any field the
        // caller did not mention survive. Node ids: Some(id) assigns that
        // config, None = assigned/active default; callers pass the current
        // value through when they only change something else.
        let valid = |v: Option<String>, store: &Store| {
            v.map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty() && store.nodes.iter().any(|n| &n.id == v))
        };
        let node_id = valid(node_id, &store);
        let tcp_node_id = valid(tcp_node_id, &store);
        let udp_node_id = valid(udp_node_id, &store);
        let mut rule = store.app_rules.get(&id).cloned().unwrap_or_default();
        rule.action = action;
        if let Some(v) = udp_boost {
            rule.udp_boost = v;
        }
        rule.node_id = node_id;
        if let Some(v) = routing_mode {
            rule.routing_mode = v;
        }
        if let Some(v) = tcp_route {
            rule.tcp_route = v;
        }
        if let Some(v) = udp_route {
            rule.udp_route = v;
        }
        rule.tcp_node_id = tcp_node_id;
        rule.udp_node_id = udp_node_id;
        store.app_rules.insert(id, rule);
    }
    state.save_store().await.map_err(err)?;
    refresh_engine_rules(&state).await;
    full_state(&state).await
}

#[tauri::command]
pub async fn bulk_app_rule(
    state: State<'_, AppState>,
    ids: Vec<String>,
    action: RoutingAction,
) -> Result<FullState, String> {
    {
        let catalog = state.catalog.read().await;
        let mut store = state.store.write().await;
        for id in ids {
            // Bulk action changes preserve assignment and routing mode; a
            // brand-new rule takes the service preset (Overwatch full,
            // Fortnite/CS2/Dota 2/GTA V gameplay-direct).
            let mut rule = store
                .app_rules
                .get(&id)
                .cloned()
                .unwrap_or_else(|| AppRuleState {
                    routing_mode: catalog
                        .iter()
                        .find(|svc| svc.id == id)
                        .and_then(|svc| svc.default_routing_mode)
                        .unwrap_or_default(),
                    ..Default::default()
                });
            rule.action = action;
            store.app_rules.insert(id, rule);
        }
    }
    state.save_store().await.map_err(err)?;
    refresh_engine_rules(&state).await;
    full_state(&state).await
}

#[tauri::command]
pub async fn add_custom_app(
    state: State<'_, AppState>,
    app: ServiceApp,
) -> Result<FullState, String> {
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
pub async fn delete_custom_app(
    state: State<'_, AppState>,
    id: String,
) -> Result<FullState, String> {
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
pub async fn scan_folder(
    path: String,
    catalog: Vec<ServiceApp>,
) -> Result<Vec<DetectedApp>, String> {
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
pub async fn update_settings(
    state: State<'_, AppState>,
    patch: serde_json::Value,
) -> Result<FullState, String> {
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
        // A local_port change can collide with assigned node SOCKS ports;
        // repair assignments (running cores keep theirs until reconnect).
        store.ensure_node_socks_ports();
    }
    state.save_store().await.map_err(err)?;
    // Keep the engine in sync: listener port or tunnel mode changes need a
    // full engine restart (next connect); everything else hot-swaps.
    let (new_port, new_tun) = {
        let s = state.store.read().await;
        (s.settings.local_port, s.settings.tun_mode)
    };
    // The WinDivert session only exists on Windows; keep the condition
    // compiling (and false) elsewhere.
    #[cfg(windows)]
    let engine_running = state.engine.lock().await.is_some();
    #[cfg(not(windows))]
    let engine_running = false;
    if old_tun != TunMode::SystemProxy && (old_tun == TunMode::Windivert || engine_running) {
        if new_tun == old_tun && new_port == old_port {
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
        cur.prune_node_refs();
        cur.ensure_node_socks_ports();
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
pub async fn install_core_cmd(
    state: State<'_, AppState>,
    engine: CoreEngine,
) -> Result<String, String> {
    let spec = engine::spec_for(engine).ok_or("this engine has no downloadable core")?;
    let path = engine::install_core(&spec, &state.data_dir)
        .await
        .map_err(err)?;
    logs::record(
        LogLevel::Info,
        "core",
        format!("installed {} at {}", spec.bin_name, path.display()),
    );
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
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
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
pub async fn load_icon_cache(
    state: State<'_, AppState>,
) -> Result<std::collections::HashMap<String, String>, String> {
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
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let Some(url) = image_data_url(&bytes) else {
            continue;
        };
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
        format!(
            "cached {}/{} icon(s){}",
            out.len(),
            entries.len(),
            if force { " (refresh)" } else { "" }
        ),
    );
    Ok(out)
}
