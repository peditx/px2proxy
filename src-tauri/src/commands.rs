//! Tauri commands — the frontend ↔ backend surface.
use crate::engine;
use crate::import;
use crate::logs;
use crate::models::*;
use crate::proxy::{self, Upstream};
use crate::scanner;
use crate::state::{AppState, ProbeSession};
use anyhow::Result;
use serde::Serialize;
use tauri::{Manager, State};

/// Firewall kill switch. Declared here (not lib.rs) as a path module so
/// the file can live beside the other backend modules.
#[path = "firewall.rs"]
mod firewall;

// ---------------------------------------------------------------------------
// Auto-reconnect policy (pure, unit-tested below)
// ---------------------------------------------------------------------------

/// Max auto-reconnect attempts after a verified connection drops.
const MAX_RECONNECT_ATTEMPTS: u32 = 5;
/// Periodic end-to-end probe cadence while Connected. A network change
/// (Wi-Fi switch, cable pull, gateway change) surfaces as probe
/// failures, so no separate interface/gateway watcher is needed: two
/// consecutive failures declare the drop.
const RECONNECT_PROBE_INTERVAL_SECS: u64 = 15;
const RECONNECT_PROBE_FAILURES: u32 = 2;

/// Delay before reconnect attempt `attempt` (1-based): 2/5/10/20/30s,
/// capped at 30s for any higher attempt.
fn reconnect_backoff_secs(attempt: u32) -> u64 {
    match attempt {
        0 | 1 => 2,
        2 => 5,
        3 => 10,
        4 => 20,
        _ => 30,
    }
}

/// Whether a dropped session may auto-reconnect: only when the setting
/// is on, the user did not disconnect, no newer user intent superseded
/// this session, and the session had actually reached Connected (an
/// initial gate failure never reconnect-loops).
fn should_auto_reconnect(
    auto_reconnect: bool,
    user_disconnected: bool,
    generation_matches: bool,
    was_connected: bool,
) -> bool {
    auto_reconnect && !user_disconnected && generation_matches && was_connected
}

/// Who initiated a connect, which decides kill-switch handling on
/// failure: a manual/settings connect that fails removes the rules
/// (nothing is connected, nothing may stay blocked), while an
/// auto-reconnect attempt keeps them blocking between attempts (that
/// is the whole point of the kill switch) and only the final failure
/// or a user disconnect removes them.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ConnectKind {
    Manual,
    AutoReconnect { attempt: u32, reason: String },
}

impl ConnectKind {
    fn is_auto(&self) -> bool {
        matches!(self, ConnectKind::AutoReconnect { .. })
    }
    /// (status, attempt, reason) for status payloads during connect:
    /// an auto-reconnect attempt reports Reconnecting from the start,
    /// not a plain Connecting that hides the retry.
    fn status_fields(&self) -> (ConnStatus, Option<u32>, Option<String>) {
        match self {
            ConnectKind::Manual => (ConnStatus::Connecting, None, None),
            ConnectKind::AutoReconnect { attempt, reason } => (
                ConnStatus::Reconnecting,
                Some(*attempt),
                Some(reason.clone()),
            ),
        }
    }
}

/// Remove armed kill-switch rules (scanning netsh for leftovers only
/// when state says rules should exist, so a plain disconnect with no
/// kill switch never pays for a full rule scan).
async fn remove_kill_switch(state: &State<'_, AppState>) {
    let scan = state
        .kill_switch_active
        .load(std::sync::atomic::Ordering::SeqCst);
    firewall::remove(&state.data_dir, scan).await;
    state
        .kill_switch_active
        .store(false, std::sync::atomic::Ordering::SeqCst);
    *state.kill_switch_error.write().await = None;
}

/// Kill-switch rules PERSIST (blocking) after a drop / failed connect:
/// removing them on failure is exactly the leak the switch exists to
/// prevent. They come down only on explicit user disconnect, when the
/// setting is turned off, or at a verified gate pass (disabled, still
/// armed). This helper just re-asserts blocking + honest status.
async fn maybe_remove_kill_switch(state: &State<'_, AppState>, _kind: &ConnectKind) {
    if state
        .kill_switch_active
        .load(std::sync::atomic::Ordering::SeqCst)
    {
        if !firewall::set_blocking(&state.data_dir, true).await {
            *state.kill_switch_error.write().await =
                Some("could not re-enable kill-switch blocking after drop".into());
        }
    }
    let armed = state
        .kill_switch_active
        .load(std::sync::atomic::Ordering::SeqCst);
    let mut st = state.status.write().await;
    st.kill_switch_active = armed;
    st.kill_switch_error = state.kill_switch_error.read().await.clone();
}

/// Arm the kill switch EARLY in connect — before old sessions stop and
/// before cores start — so proxied apps cannot leak during teardown /
/// core startup / gate verification. Setting off removes leftover rules.
/// Arm failure is recorded in state and surfaced via the status payload
/// (killSwitchError), not only logged.
async fn arm_kill_switch_early(state: &State<'_, AppState>, kind: &ConnectKind) {
    let (store_snapshot, catalog_snapshot) = {
        let store = state.store.read().await.clone();
        let catalog = state.catalog.read().await.clone();
        (store, catalog)
    };
    if !store_snapshot.settings.kill_switch {
        if state
            .kill_switch_active
            .load(std::sync::atomic::Ordering::SeqCst)
            || firewall::backup_path(&state.data_dir).exists()
        {
            firewall::remove(&state.data_dir, true).await;
            state
                .kill_switch_active
                .store(false, std::sync::atomic::Ordering::SeqCst);
        }
        *state.kill_switch_error.write().await = None;
        return;
    }
    let reused = if kind.is_auto()
        && state
            .kill_switch_active
            .load(std::sync::atomic::Ordering::SeqCst)
    {
        firewall::armed_programs(&state.data_dir)
    } else {
        None
    };
    let programs = match reused {
        Some(programs) => programs,
        None => tokio::task::spawn_blocking(move || {
            firewall::collect_program_paths(&store_snapshot, &catalog_snapshot)
        })
        .await
        .unwrap_or_default(),
    };
    let outcome = firewall::apply(&state.data_dir, &programs).await;
    state
        .kill_switch_active
        .store(outcome.armed, std::sync::atomic::Ordering::SeqCst);
    *state.kill_switch_error.write().await = if outcome.armed {
        None
    } else {
        Some(
            outcome
                .note
                .clone()
                .unwrap_or_else(|| "kill switch could not arm".into()),
        )
    };
    if !outcome.armed {
        logs::record(
            LogLevel::Error,
            "kill-switch",
            format!(
                "kill switch requested but NOT armed{}",
                outcome
                    .note
                    .map(|n| format!(": {n}"))
                    .unwrap_or_default()
            ),
        );
    }
}

/// Honest per-app traffic limitation for modes that cannot attribute
/// bytes per service. WinDivert measures it; Wintun would need
/// sing-box's clash API (not configured in the generated config, and
/// enabling a secretless localhost control API just for counters is
/// not acceptable), SystemProxy sees only the mixed proxy.
fn app_traffic_note(settings: &ProxySettings) -> Option<String> {
    match settings.tun_mode {
        TunMode::Windivert if cfg!(windows) => None,
        TunMode::Windivert => Some(
            "per-app traffic is measured by the WinDivert engine, which is Windows-only".into(),
        ),
        TunMode::Wintun => Some(
            "per-app traffic is not measured in Wintun mode (sing-box clash API is not configured)"
                .into(),
        ),
        TunMode::SystemProxy => {
            Some("per-app traffic is not measured in System Proxy mode".into())
        }
    }
}

/// Aggregate engine per-process counters into per-service session
/// traffic using the same exe->service attribution as the flush task.
#[cfg(windows)]
fn aggregate_app_traffic(
    stats: &WdStats,
    rules: &crate::windivert::capture::RuleSet,
) -> Vec<AppTraffic> {
    let mut by_service: std::collections::HashMap<String, (u64, u64)> =
        std::collections::HashMap::new();
    for pt in &stats.per_process {
        if let Some(sid) = rules.exes.get(&pt.exe).and_then(|r| r.service.as_ref()) {
            let e = by_service.entry(sid.clone()).or_default();
            e.0 += pt.bytes_up;
            e.1 += pt.bytes_down;
        }
    }
    let mut out: Vec<AppTraffic> = by_service
        .into_iter()
        .map(|(service_id, (bytes_up, bytes_down))| AppTraffic {
            service_id,
            bytes_up,
            bytes_down,
        })
        .collect();
    out.sort_by(|a, b| {
        (b.bytes_up + b.bytes_down)
            .cmp(&(a.bytes_up + a.bytes_down))
            .then_with(|| a.service_id.cmp(&b.service_id))
    });
    out
}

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

/// Who owns a TCP port right now (Windows: netstat + process lookup).
#[derive(Debug, Clone, Default)]
struct PortOwner { pid: u32, name: String, path: String }
impl PortOwner {
    fn describe(&self) -> String {
        if self.pid == 0 { return "unknown process".into(); }
        if self.path.is_empty() { format!("{} (PID {})", self.name, self.pid) }
        else { format!("{} (PID {}, {})", self.name, self.pid, self.path) }
    }
    /// Ours to kill: a previous px2proxy instance, or a core binary
    /// running from our own data/install dirs. A foreign xray/sing-box
    /// the user runs themselves is NOT ours.
    fn is_own_orphan(&self, data_dir: &std::path::Path) -> bool {
        let name = self.name.to_ascii_lowercase();
        if name == "px2proxy.exe" && self.pid != std::process::id() { return true; }
        let cores = ["sing-box.exe","sing-box-extended.exe","xray.exe","xray-pattn.exe","aether.exe","psiphon-tunnel-core.exe","lyrebird.exe"];
        if !cores.contains(&name.as_str()) || self.path.is_empty() { return false; }
        let path = self.path.to_ascii_lowercase().replace('/', "\\");
        let data = data_dir.to_string_lossy().to_ascii_lowercase().replace('/', "\\");
        path.contains("px2proxy") || (!data.is_empty() && path.starts_with(&data))
    }
}

#[cfg(windows)]
async fn port_owner(port: u16) -> Option<PortOwner> {
    let out = crate::proc::tokio_command("netstat").args(["-ano","-p","TCP"]).output().await.ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let pid = parse_netstat_owner(&text, port)?;
    let mut owner = PortOwner { pid, ..Default::default() };
    // Name + executable path in one no-window PowerShell call.
    let script = format!("$p=Get-CimInstance Win32_Process -Filter \"ProcessId={pid}\"; if($p){{ \"$($p.Name)|$($p.ExecutablePath)\" }}");
    if let Ok(out) = crate::proc::tokio_command("powershell").args(["-NoProfile","-NonInteractive","-Command",&script]).output().await {
        let line = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if let Some((n, path)) = line.split_once('|') { owner.name = n.trim().into(); owner.path = path.trim().into(); }
    }
    if owner.name.is_empty() {
        if let Ok(out) = crate::proc::tokio_command("tasklist").args(["/FI",&format!("PID eq {pid}"),"/FO","CSV","/NH"]).output().await {
            let line = String::from_utf8_lossy(&out.stdout).trim().trim_matches('"').to_string();
            owner.name = line.split("\",\"").next().unwrap_or("").into();
        }
    }
    Some(owner)
}
#[cfg(not(windows))]
async fn port_owner(_port: u16) -> Option<PortOwner> { None }

/// Parse `netstat -ano` for the LISTENING pid on `port`.
fn parse_netstat_owner(text: &str, port: u16) -> Option<u32> {
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 5 && f[0].eq_ignore_ascii_case("TCP") && f[3].eq_ignore_ascii_case("LISTENING")
            && f[1].rsplit(':').next().and_then(|p| p.parse::<u16>().ok()) == Some(port) {
            return f[4].parse().ok();
        }
    }
    None
}

#[cfg(windows)]
async fn kill_pid(pid: u32) -> bool {
    crate::proc::tokio_command("taskkill").args(["/PID",&pid.to_string(),"/T","/F"]).output().await
        .map(|o| o.status.success()).unwrap_or(false)
}
#[cfg(not(windows))]
async fn kill_pid(_pid: u32) -> bool { false }

/// Fallback candidates after `port`, skipping reserved/node/remote ports.
fn fallback_candidates(port: u16, reserved: &[u16]) -> Vec<u16> {
    let mut out = Vec::new();
    let mut c = port;
    for _ in 0..400 {
        c = match c.checked_add(1) { Some(v) if v >= 1024 => v, _ => 12_080 };
        if c == port { break; }
        // candidate, its legacy core neighbours and node-port pairs must be clear
        if reserved.iter().any(|&r| r == c || r == c.saturating_add(100) || r == c.saturating_add(101)) { continue; }
        out.push(c);
        if out.len() >= 100 { break; }
    }
    out
}

fn is_addr_in_use(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.downcast_ref::<std::io::Error>()
        .map(|io| io.kind() == std::io::ErrorKind::AddrInUse).unwrap_or(false))
        || format!("{e:#}").to_ascii_lowercase().contains("address already in use")
        || format!("{e:#}").contains("10048")
}

/// Ensure the local mixed proxy is running with the CURRENT settings.
/// A local_host/local_port/udp change restarts the listener. If the
/// configured port is occupied: kill our own orphan core/previous
/// instance and retry; if a foreign process owns it, fall back to a
/// free port, persist it as the new local_port (UI + system proxy
/// follow), and only fail — naming the owner — if no port works.
async fn ensure_proxy(state: &State<'_, AppState>) -> Result<(), String> {
    let (host, port, udp) = {
        let s = state.store.read().await;
        (s.settings.local_host.clone(), s.settings.local_port, s.settings.udp_quic_forward)
    };
    let mut guard = state.proxy.lock().await;
    let mut cfg_guard = state.proxy_cfg.lock().await;
    if guard.is_some() && cfg_guard.as_ref() == Some(&(host.clone(), port, udp)) {
        return Ok(());
    }
    if let Some(mut old) = guard.take() {
        old.stop();
        logs::record(LogLevel::Info, "proxy", "mixed proxy restarting with new settings");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    *cfg_guard = None;
    let mk = |port: u16| proxy::ProxyConfig {
        host: host.clone(), port, username: None, password: None,
        udp_enabled: udp,
    };
    // Fast path + short retry for restart races.
    let mut last_err: Option<anyhow::Error> = None;
    for attempt in 0..3 {
        match proxy::start(mk(port), state.upstream.clone()).await {
            Ok(p) => {
                logs::record(LogLevel::Info, "proxy", format!("mixed proxy listening on {}", p.addr()));
                *guard = Some(p); *cfg_guard = Some((host, port, udp));
                return Ok(());
            }
            Err(e) if is_addr_in_use(&e) => {
                last_err = Some(e);
                if attempt < 2 { tokio::time::sleep(std::time::Duration::from_millis(300)).await; }
            }
            Err(e) => return Err(err(e)),
        }
    }
    // Occupied. Identify the owner; reclaim from our own orphan.
    let owner = port_owner(port).await;
    if let Some(owner) = &owner {
        logs::record(LogLevel::Warn, "proxy",
            format!("mixed proxy port {host}:{port} is occupied by {}", owner.describe()));
        if owner.is_own_orphan(&state.data_dir) {
            logs::record(LogLevel::Warn, "proxy",
                format!("killing orphaned own process {} to reclaim port {port}", owner.describe()));
            if kill_pid(owner.pid).await {
                for _ in 0..10 {
                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                    match proxy::start(mk(port), state.upstream.clone()).await {
                        Ok(p) => {
                            logs::record(LogLevel::Info, "proxy", format!("mixed proxy listening on {}", p.addr()));
                            *guard = Some(p); *cfg_guard = Some((host, port, udp));
                            return Ok(());
                        }
                        Err(e) if is_addr_in_use(&e) => last_err = Some(e),
                        Err(e) => return Err(err(e)),
                    }
                }
            }
        }
    }
    // Foreign owner (or reclaim failed): fall back to a free port and
    // persist it so UI, system proxy and status all show the real one.
    let reserved: Vec<u16> = {
        let s = state.store.read().await;
        let mut r: Vec<u16> = s.node_socks_ports.values().flat_map(|&p| [p, p.saturating_add(1)]).collect();
        r.push(s.settings.remote_port);
        r
    };
    for cand in fallback_candidates(port, &reserved) {
        match proxy::start(mk(cand), state.upstream.clone()).await {
            Ok(p) => {
                let owner_desc = owner.as_ref().map(|o| o.describe()).unwrap_or_else(|| "another process".into());
                logs::record(LogLevel::Warn, "proxy", format!(
                    "mixed proxy port {port} taken by {owner_desc}; using {cand} instead (saved as new local port)"));
                {
                    let mut store = state.store.write().await;
                    store.settings.local_port = cand;
                    store.ensure_node_socks_ports();
                }
                if let Err(e) = state.save_store().await {
                    logs::record(LogLevel::Warn, "proxy", format!("could not persist fallback port: {e}"));
                }
                *guard = Some(p); *cfg_guard = Some((host, cand, udp));
                return Ok(());
            }
            Err(e) if is_addr_in_use(&e) => { last_err = Some(e); continue; }
            Err(e) => return Err(err(e)),
        }
    }
    let owner_desc = owner.as_ref().map(|o| o.describe()).unwrap_or_else(|| "unknown process".into());
    Err(format!(
        "Connection failed: bind {host}:{port} for mixed proxy — port is held by {owner_desc} and no free fallback port was available{}",
        last_err.map(|e| format!(" ({e:#})")).unwrap_or_default()))
}

/// Restart the mixed proxy only if it is already running (settings change
/// while disconnected must not start a direct proxy nobody asked for).
async fn restart_proxy_if_running(state: &State<'_, AppState>) -> Result<(), String> {
    if state.proxy.lock().await.is_some() {
        ensure_proxy(state).await
    } else {
        Ok(())
    }
}

fn resource_dir(app: &tauri::AppHandle) -> Option<std::path::PathBuf> {
    app.path().resource_dir().ok()
}

// ---------------------------------------------------------------------------
// Windows system proxy (TunMode::SystemProxy)
// ---------------------------------------------------------------------------

fn system_proxy_backup_path(state: &State<'_, AppState>) -> std::path::PathBuf {
    state.data_dir.join("system-proxy-backup.json")
}

/// Tell WinINet/Explorer the Internet Settings changed so browsers pick
/// the new proxy up without a restart.
#[cfg(windows)]
fn notify_system_proxy_changed() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
    };
    let section: Vec<u16> = "Internet Settings"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut result: usize = 0;
    // SAFETY: NUL-terminated UTF-16 section name; broadcast setting-change
    // notification with a timeout, result written to a local.
    unsafe {
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            section.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            1000,
            &mut result,
        );
    }
}

/// Point the Windows system proxy at our mixed proxy, remembering the
/// previous values (in state + a backup file, so a crash can still be
/// undone on the next connect/disconnect) for exact restore.
#[cfg(windows)]
async fn apply_system_proxy(state: &State<'_, AppState>, server: &str) -> Result<(), String> {
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
    use winreg::RegKey;
    let key = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            KEY_READ | KEY_WRITE,
        )
        .map_err(err)?;

    let mut backup_guard = state.system_proxy_backup.lock().await;
    if backup_guard.is_none() {
        // A leftover backup file means a previous session died while it
        // owned the system proxy: those are the user's original values,
        // not the ones currently in the registry (which are ours).
        let from_file = std::fs::read_to_string(system_proxy_backup_path(state))
            .ok()
            .and_then(|t| serde_json::from_str::<crate::state::SystemProxyBackup>(&t).ok());
        let backup = from_file.unwrap_or_else(|| crate::state::SystemProxyBackup {
            proxy_enable: key.get_value("ProxyEnable").ok(),
            proxy_server: key.get_value("ProxyServer").ok(),
            proxy_override: key.get_value("ProxyOverride").ok(),
        });
        if let Ok(body) = serde_json::to_string(&backup) {
            let _ = std::fs::create_dir_all(&state.data_dir);
            let _ = std::fs::write(system_proxy_backup_path(state), body);
        }
        *backup_guard = Some(backup);
    }
    let keep_override = backup_guard
        .as_ref()
        .and_then(|b| b.proxy_override.clone())
        .filter(|s| !s.trim().is_empty());
    key.set_value("ProxyServer", &server.to_string())
        .map_err(err)?;
    key.set_value(
        "ProxyOverride",
        &keep_override.unwrap_or_else(|| "<local>".to_string()),
    )
    .map_err(err)?;
    key.set_value("ProxyEnable", &1u32).map_err(err)?;
    notify_system_proxy_changed();
    logs::record(
        LogLevel::Info,
        "tunnel",
        format!("Windows system proxy set to {server}"),
    );
    Ok(())
}

#[cfg(not(windows))]
async fn apply_system_proxy(_state: &State<'_, AppState>, _server: &str) -> Result<(), String> {
    Err("System Proxy mode is only supported on Windows".to_string())
}

/// Restore the system proxy values from before we took over. No-op when
/// we never applied it. Safe to call on every teardown path.
#[cfg(windows)]
async fn restore_system_proxy(state: &State<'_, AppState>) -> Result<(), String> {
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
    use winreg::RegKey;
    let backup = {
        let mut guard = state.system_proxy_backup.lock().await;
        match guard.take() {
            Some(b) => Some(b),
            None => std::fs::read_to_string(system_proxy_backup_path(state))
                .ok()
                .and_then(|t| serde_json::from_str::<crate::state::SystemProxyBackup>(&t).ok()),
        }
    };
    let Some(backup) = backup else {
        return Ok(());
    };
    let key = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            KEY_READ | KEY_WRITE,
        )
        .map_err(err)?;
    let restore = |name: &str, value: Option<String>| -> Result<(), String> {
        match value {
            Some(v) => key.set_value(name, &v).map_err(err),
            None => {
                let _ = key.delete_value(name);
                Ok(())
            }
        }
    };
    match backup.proxy_enable {
        Some(v) => key.set_value("ProxyEnable", &v).map_err(err)?,
        None => {
            let _ = key.delete_value("ProxyEnable");
        }
    }
    restore("ProxyServer", backup.proxy_server)?;
    restore("ProxyOverride", backup.proxy_override)?;
    notify_system_proxy_changed();
    let _ = std::fs::remove_file(system_proxy_backup_path(state));
    logs::record(LogLevel::Info, "tunnel", "Windows system proxy restored");
    Ok(())
}

#[cfg(not(windows))]
async fn restore_system_proxy(state: &State<'_, AppState>) -> Result<(), String> {
    *state.system_proxy_backup.lock().await = None;
    let _ = std::fs::remove_file(system_proxy_backup_path(state));
    Ok(())
}

// ---------------------------------------------------------------------------
// DNS status + Windows DNS cache
// ---------------------------------------------------------------------------

/// Fill the DNS fields of a status payload from the settings in effect,
/// describing the resolver path honestly per engine:
/// - Wintun: sing-box owns DNS (remote DoH detoured via the assigned/
///   active node, direct names via the direct resolver).
/// - WinDivert: captured apps' DNS follows their per-app route; domain
///   services are resolved by DoH through the tunnel and pinned per
///   domain (ipset-style); direct apps keep the system resolver.
/// - SystemProxy: proxied apps resolve at the mixed proxy (remote, via
///   the active node); bypassed/local names use the system resolver.
fn apply_dns_status(payload: &mut ConnStatusPayload, settings: &ProxySettings) {
    payload.dns_mode = Some(settings.dns_mode.as_str().to_string());
    payload.dns_remote = Some(settings.remote_dns.clone());
    payload.dns_direct = Some(format!(
        "{} ({})",
        settings.direct_dns,
        settings.direct_dns_strategy.as_str()
    ));
    payload.dns_path = Some(match settings.tun_mode {
        TunMode::Wintun => match settings.dns_mode {
            DnsMode::RemoteDns => format!(
                "Wintun/sing-box: all DNS via remote DoH {} through the tunnel",
                settings.remote_dns
            ),
            DnsMode::DirectDns => format!(
                "Wintun/sing-box: all DNS direct via {} ({})",
                settings.direct_dns,
                settings.direct_dns_strategy.as_str()
            ),
            DnsMode::SplitDns => format!(
                "Wintun/sing-box split: proxied names via remote DoH {} through their node, direct names via {} ({})",
                settings.remote_dns,
                settings.direct_dns,
                settings.direct_dns_strategy.as_str()
            ),
        },
        TunMode::Windivert => match settings.dns_mode {
            DnsMode::DirectDns => format!(
                "WinDivert: app DNS follows per-app route; domain services pinned via DoH through the tunnel; direct resolver {} ({}) is not enforced on system DNS",
                settings.direct_dns,
                settings.direct_dns_strategy.as_str()
            ),
            _ => format!(
                "WinDivert: proxied apps' DNS via their assigned node, domain services pinned per-domain via DoH through the tunnel (remote {}), direct apps via system resolver",
                settings.remote_dns
            ),
        },
        TunMode::SystemProxy => format!(
            "System proxy: proxied apps resolve remotely via the active node ({}), bypassed/local names via system resolver",
            settings.remote_dns
        ),
    });
}

/// Flush the Windows DNS client cache so stale/filtered answers from
/// before the tunnel (or after it) are not reused. Best-effort: failure
/// is logged, never fatal. No-op off Windows.
#[cfg(windows)]
async fn flush_dns_cache(reason: &str) {
    let mut cmd = crate::proc::tokio_command("ipconfig");
    cmd.arg("/flushdns");
    match tokio::time::timeout(std::time::Duration::from_secs(5), cmd.output()).await {
        Ok(Ok(out)) if out.status.success() => logs::record(
            LogLevel::Info,
            "dns",
            format!("Windows DNS cache flushed ({reason})"),
        ),
        Ok(Ok(out)) => logs::record(
            LogLevel::Warn,
            "dns",
            format!(
                "ipconfig /flushdns failed ({reason}): {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        ),
        Ok(Err(e)) => logs::record(
            LogLevel::Warn,
            "dns",
            format!("could not run ipconfig /flushdns ({reason}): {e}"),
        ),
        Err(_) => logs::record(
            LogLevel::Warn,
            "dns",
            format!("ipconfig /flushdns timed out ({reason})"),
        ),
    }
}

#[cfg(not(windows))]
async fn flush_dns_cache(_reason: &str) {}

// ---------------------------------------------------------------------------
// Safe reconnect after mutations while connected
// ---------------------------------------------------------------------------

/// Connection-relevant state captured BEFORE a mutation, so
/// `maybe_reconnect` can tell whether the mutation touched anything the
/// live tunnel depends on.
struct ConnSnapshot {
    was_active: bool,
    running: std::collections::HashSet<String>,
    needed: std::collections::HashSet<String>,
    active_id: String,
    /// node id -> full config identity (see import::subscription::node_key)
    fingerprints: std::collections::HashMap<String, String>,
}

async fn conn_snapshot(state: &State<'_, AppState>) -> ConnSnapshot {
    let (running, tunnel_active) = {
        let tunnel = state.tunnel.lock().await;
        match tunnel.as_ref() {
            Some(t) => (
                t.node_socks.keys().cloned().collect(),
                Some(t.active_node_id.clone()),
            ),
            None => (std::collections::HashSet::new(), None),
        }
    };
    let store = state.store.read().await;
    let status = state.status.read().await;
    let was_active = tunnel_active.is_some()
        || matches!(
            status.status,
            ConnStatus::Connecting | ConnStatus::Connected | ConnStatus::Reconnecting
        );
    let active_id = tunnel_active.unwrap_or_else(|| store.active_node_id.clone());
    ConnSnapshot {
        was_active,
        running,
        needed: store.needed_node_ids(&active_id).into_iter().collect(),
        active_id,
        fingerprints: store
            .nodes
            .iter()
            .map(|n| (n.id.clone(), import::subscription::node_key(n)))
            .collect(),
    }
}

/// After a mutation: if we were connected/connecting and the change affects
/// the live tunnel — a running node was edited/removed, the active node
/// changed, a now-needed node is not running, or `force` (settings the
/// cores baked in, Wintun rule changes) — tear down and reconnect through
/// the normal connect path (gate included), so the change actually
/// applies and a deleted node stops serving. Unrelated changes (adding an
/// unassigned node, renaming) just refresh the per-app engine rules.
/// Returns Ok(true) when a reconnect happened; Err carries a clear
/// message and the status payload already reflects Error.
async fn maybe_reconnect(
    app: &tauri::AppHandle,
    state: &State<'_, AppState>,
    before: &ConnSnapshot,
    force: bool,
    reason: &str,
) -> Result<bool, String> {
    if !before.was_active {
        refresh_engine_rules(state).await;
        return Ok(false);
    }
    let (nodes_empty, active_id, needed, fingerprints) = {
        let store = state.store.read().await;
        (
            store.nodes.is_empty(),
            store.active_node_id.clone(),
            store.needed_node_ids(&store.active_node_id),
            store
                .nodes
                .iter()
                .map(|n| (n.id.clone(), import::subscription::node_key(n)))
                .collect::<std::collections::HashMap<_, _>>(),
        )
    };
    let running_touched = before
        .running
        .iter()
        .any(|id| fingerprints.get(id) != before.fingerprints.get(id));
    // A node that became needed (new assignment / new active) or whose
    // config changed while needed-but-not-running (edit/sync of a failed
    // assigned node) must be (re)started. A permanently broken assigned
    // node alone does NOT retrigger reconnects on unrelated changes.
    let needed_gained_or_changed = needed.iter().any(|id| {
        !before.needed.contains(id) || fingerprints.get(id) != before.fingerprints.get(id)
    });
    let active_changed = !active_id.is_empty() && active_id != before.active_id;
    if !(force || running_touched || needed_gained_or_changed || active_changed) {
        // Connected rule refresh: answers cached under the old rules
        // (direct/poisoned/foreign-geo) must not outlive the change —
        // apps re-resolve through the new path, and domain IPs are
        // re-pre-warmed via their assigned nodes (refresh_engine_rules
        // flushes after a WinDivert update; other modes flush here).
        // A reconnect flushes + pre-warms in the connect gate instead.
        if !refresh_engine_rules(state).await {
            flush_dns_cache("rule refresh while connected").await;
        }
        return Ok(false);
    }
    if nodes_empty || active_id.is_empty() {
        let msg = format!("disconnected: {reason} left no node to connect to");
        // Nothing to reconnect to: latch the disconnect intent so a
        // stale auto-reconnect loop cannot resurrect this session.
        state.note_user_disconnect();
        let _ = disconnect_inner(state).await;
        *state.status.write().await = ConnStatusPayload {
            status: ConnStatus::Error,
            error: Some(msg.clone()),
            ..Default::default()
        };
        logs::record(LogLevel::Error, "tunnel", msg.clone());
        return Err(msg);
    }
    logs::record(
        LogLevel::Info,
        "tunnel",
        format!("{reason} while connected — reconnecting so the change applies"),
    );
    // User-initiated reconnect: supersedes any auto-reconnect loop.
    state.note_user_connect();
    match connect_inner(app, state, Some(active_id), ConnectKind::Manual).await {
        Ok(_) => Ok(true),
        Err(e) => Err(format!("reconnect after {reason} failed: {e}")),
    }
}

/// Rename incoming nodes whose id already exists in the store (or earlier
/// in the same batch) so no two stored nodes ever share an id. Returns
/// true when anything was renamed.
fn uniquify_incoming(
    existing_ids: &std::collections::HashSet<String>,
    nodes: &mut [ProxyNode],
) -> bool {
    // Reserve existing + all incoming ids so a rename never steals the id
    // of a later node in the same batch.
    let mut reserved: std::collections::HashSet<String> = existing_ids.clone();
    reserved.extend(nodes.iter().map(|n| n.id.clone()));
    let mut seen = existing_ids.clone();
    let mut changed = false;
    for n in nodes.iter_mut() {
        if n.id.trim().is_empty() {
            n.id = format!("n-{}", uuid::Uuid::new_v4());
            reserved.insert(n.id.clone());
            changed = true;
        }
        if seen.insert(n.id.clone()) {
            continue;
        }
        let base = n.id.clone();
        let mut suffix = 2u32;
        loop {
            let candidate = format!("{base}-{suffix}");
            if reserved.insert(candidate.clone()) {
                seen.insert(candidate.clone());
                n.id = candidate;
                break;
            }
            suffix += 1;
        }
        changed = true;
    }
    changed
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
    // Crash recovery, once the UI first polls after a restart: leftover
    // kill-switch rules from a dead session are removed. Guarded so a
    // live session's armed rules are never touched (armed in state, or
    // any non-terminal status, means a session owns them).
    let (status_kind, ks_armed) = {
        let st = state.status.read().await;
        (
            st.status,
            state
                .kill_switch_active
                .load(std::sync::atomic::Ordering::SeqCst),
        )
    };
    if !ks_armed && matches!(status_kind, ConnStatus::Idle | ConnStatus::Error) {
        // Once per process only: if removal keeps failing (no admin),
        // retrying on every status poll would spam netsh. Connect and
        // disconnect retry cleanup on their own paths.
        static LEFTOVER_SCANNED: std::sync::atomic::AtomicBool =
            std::sync::atomic::AtomicBool::new(false);
        if !LEFTOVER_SCANNED.swap(true, std::sync::atomic::Ordering::SeqCst) {
            firewall::cleanup_leftover(&state.data_dir).await;
        }
    }
    refresh_app_traffic(&state).await;
    Ok(state.status.read().await.clone())
}

/// Refresh `status.app_traffic` from the WinDivert engine counters
/// (session totals; the engine restarts each connect, so they reset).
/// No-op in other modes/platforms, where the note field explains why.
#[cfg(windows)]
async fn refresh_app_traffic(state: &State<'_, AppState>) {
    use crate::windivert::capture;
    {
        let st = state.status.read().await;
        if !matches!(
            st.status,
            ConnStatus::Connecting | ConnStatus::Connected | ConnStatus::Reconnecting
        ) {
            return;
        }
    }
    let stats = {
        let guard = state.engine.lock().await;
        match guard.as_ref() {
            Some(session) => session.engine.stats(),
            None => return,
        }
    };
    let (node_socks, active_id) = state.running_node_socks().await;
    let rules = {
        let store = state.store.read().await;
        let catalog = state.catalog.read().await;
        capture::build_rule_set(&store, &catalog, &node_socks, &active_id)
    };
    let traffic = aggregate_app_traffic(&stats, &rules);
    let mut st = state.status.write().await;
    if matches!(
        st.status,
        ConnStatus::Connecting | ConnStatus::Connected | ConnStatus::Reconnecting
    ) {
        st.app_traffic = traffic;
    }
}

#[cfg(not(windows))]
async fn refresh_app_traffic(_state: &State<'_, AppState>) {}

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

    let (mut rules, baseline, store_snapshot) = {
        let store = state.store.read().await;
        let catalog = state.catalog.read().await;
        let rules = capture::build_rule_set(&store, &catalog, node_socks, active_node_id);
        let baseline = store
            .app_rules
            .iter()
            .map(|(id, r)| (id.clone(), (r.bytes_up, r.bytes_down)))
            .collect();
        (rules, baseline, store.clone())
    };

    // Pre-warm before the engine starts: resolve domain-based services
    // (Blizzard/Battle.net included) through each service's ASSIGNED
    // node — not the active node — so first-entry answers already carry
    // the right region. The gate re-runs this after verification, in
    // case the tunnel was not carrying traffic yet here.
    inject_domain_ips(&mut rules, &store_snapshot).await;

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
            // Session per-app traffic for the status payload (engine
            // counters start at zero each connect, so this resets).
            let traffic = aggregate_app_traffic(&stats, &rules);
            drop(store);
            drop(guard);
            let mut st = state.status.write().await;
            if matches!(
                st.status,
                ConnStatus::Connecting | ConnStatus::Connected | ConnStatus::Reconnecting
            ) {
                st.app_traffic = traffic;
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

/// HTTP proxy URL for resolving through one specific node: sing-box
/// family nodes serve HTTP on their mixed (SOCKS) port; external cores
/// (Xray/PattN/Aether) serve HTTP on the reserved socks+1 neighbour.
/// Unassigned/custom traffic resolves via the internal mixed proxy
/// (active node). Resolving a service's domains through the wrong node
/// geolocates the answers to that node's region — the first-entry
/// far-server shape — so pre-warm always goes through the assigned one.
fn node_http_proxy_url(
    store: &Store,
    node_id: Option<&str>,
    socks: Option<std::net::SocketAddr>,
) -> String {
    if let (Some(id), Some(socks)) = (node_id, socks) {
        if let Some(node) = store.nodes.iter().find(|n| n.id == id) {
            let port = if crate::config::is_singbox_family(node) {
                socks.port()
            } else {
                socks.port().saturating_add(1)
            };
            return format!("http://127.0.0.1:{port}");
        }
    }
    format!("http://127.0.0.1:{}", store.settings.local_port)
}

/// True for Blizzard/Battle.net region domains (first-entry logging).
fn is_region_domain(domain: &str) -> bool {
    domain.contains("battle.net")
        || domain.contains("blizzard")
        || domain.contains("battlenet")
        || domain.starts_with("blz")
        || domain.starts_with("bnet")
}

/// Resolves the domains of selected proxy services to real IPs through
/// the tunnel (DNS-over-HTTPS via each domain route's assigned node)
/// and injects them as Proxy rules. Domain-based services (YouTube,
/// Instagram, AI sites) have no executable, so their traffic can only
/// be matched by destination IP; Blizzard/Battle.net domains are
/// pre-warmed the same way so the first game entry already has
/// assigned-node answers pinned. No-op — and never panics or stalls
/// the caller — when there are no domain services or resolution
/// fails; the engine then simply falls back to exe/CIDR rules.
#[cfg(windows)]
async fn inject_domain_ips(
    rules: &mut crate::windivert::capture::RuleSet,
    store: &Store,
) {
    use std::collections::HashMap;
    // Group domains by the node that must answer for them.
    // (label, proxy url) -> domains. Shunt-list domains not claimed by
    // a domain route resolve via the active node (they only feed shunt
    // apps' selective verdicts); a claimed domain resolves once, via
    // its route, and the answer is reused for the shunt set.
    let mut groups: Vec<((String, String), Vec<String>)> = Vec::new();
    let mut push_group = |label: String, proxy: String, domain: String,
                          groups: &mut Vec<((String, String), Vec<String>)>| {
        match groups.iter_mut().find(|(k, _)| k.0 == label && k.1 == proxy) {
            Some((_, ds)) => ds.push(domain),
            None => groups.push(((label, proxy), vec![domain])),
        }
    };
    for (domain, route) in &rules.domain_routes {
        let label = route
            .node_id
            .clone()
            .unwrap_or_else(|| "active".to_string());
        let proxy = node_http_proxy_url(store, route.node_id.as_deref(), route.socks_tcp);
        push_group(label, proxy, domain.clone(), &mut groups);
    }
    for domain in &rules.shunt_domain_names {
        if !rules.domain_names.contains(domain) {
            push_group(
                "shunt/active".to_string(),
                format!("http://127.0.0.1:{}", store.settings.local_port),
                domain.clone(),
                &mut groups,
            );
        }
    }
    if groups.is_empty() {
        return;
    }
    let mut domains: Vec<String> = groups.iter().flat_map(|(_, ds)| ds.iter().cloned()).collect();
    domains.sort();
    domains.dedup();
    let mut resolved: HashMap<String, Vec<crate::doh::DohRecord>> = HashMap::new();
    for ((label, proxy), mut group_domains) in groups {
        group_domains.sort();
        group_domains.dedup();
        let got = crate::doh::resolve_all_detailed(&proxy, &group_domains, &store.settings.remote_dns).await;
        // First-entry region log: which node answered for Blizzard
        // domains, and with what IPs.
        for domain in &group_domains {
            if is_region_domain(domain) {
                match got.get(domain) {
                    Some(records) => logs::record(
                        LogLevel::Info,
                        "dns",
                        format!(
                            "region pre-warm: {domain} via node {label} -> {}",
                            records
                                .iter()
                                .map(|r| r.ip.to_string())
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                    ),
                    None => logs::record(
                        LogLevel::Warn,
                        "dns",
                        format!(
                            "region pre-warm: {domain} via node {label} FAILED — first entry may region-split"
                        ),
                    ),
                }
            }
        }
        logs::record(
            LogLevel::Info,
            "dns",
            format!(
                "pre-warm: resolved {}/{} domain(s) via node {label}",
                got.len(),
                group_domains.len()
            ),
        );
        resolved.extend(got);
    }
    // Log DNS failures explicitly: an unresolved domain service silently
    // falling back to exe/CIDR rules is exactly the kind of invisible
    // DNS breakage that looks like "the tunnel does not work".
    let unresolved: Vec<&str> = domains
        .iter()
        .map(|d| d.as_str())
        .filter(|d| !resolved.contains_key(*d))
        .collect();
    if !unresolved.is_empty() {
        logs::record(
            LogLevel::Warn,
            "dns",
            format!(
                "DoH through the tunnel failed for {} domain(s): {} — their traffic falls back to exe/CIDR rules",
                unresolved.len(),
                unresolved.join(", ")
            ),
        );
    }
    let mut pinned = 0usize;
    for (domain, ips) in &resolved {
        // Per-domain route attribution (ipset-style): the answer IPs
        // inherit THIS domain's route/node, so two domain services on
        // different nodes coexist. Guarded by domain_names so shunt-only
        // domains never become global proxy rules.
        if rules.domain_names.contains(domain)
            && !rules.insert_domain_ips_ttl(
                domain,
                ips.iter()
                    .map(|r| {
                        (
                            r.ip,
                            std::time::Duration::from_secs(u64::from(r.ttl_secs.unwrap_or(300))),
                        )
                    }),
            )
        {
            logs::record(
                LogLevel::Warn,
                "dns",
                format!("resolved {domain} but it has no domain route to pin IPs to"),
            );
        } else if rules.domain_names.contains(domain) {
            pinned += ips.len();
        }
        if rules.shunt_domain_names.contains(domain) {
            for record in ips {
                rules.shunt_domain_ips.insert(record.ip);
            }
        }
    }
    if pinned > 0 {
        logs::record(
            LogLevel::Info,
            "dns",
            format!(
                "pinned {pinned} IP(s) from {} resolved domain(s) to their per-domain routes",
                resolved.len()
            ),
        );
    }
}

/// Rebuilds the engine's rule set from the current store + catalog,
/// re-pre-warms domain IPs via their assigned nodes, then flushes the
/// Windows DNS cache so no pre-change answer survives. Returns true
/// when the WinDivert engine was running and updated (flush included).
/// Call after every command that changes what the engine enforces.
/// The store guard must NOT be held by the caller: the lock order
/// everywhere is engine → store (the flush task relies on it).
#[cfg(windows)]
async fn refresh_engine_rules(state: &State<'_, AppState>) -> bool {
    use crate::windivert::capture;
    // Bail early when the engine isn't running (avoids a pointless DoH round).
    {
        let guard = state.engine.lock().await;
        if guard.is_none() {
            return false;
        }
    }
    // Read the running node map before taking the engine lock (lock order).
    let (node_socks, active_id) = state.running_node_socks().await;
    let (mut rules, store_snapshot) = {
        let store = state.store.read().await;
        let catalog = state.catalog.read().await;
        (
            capture::build_rule_set(&store, &catalog, &node_socks, &active_id),
            store.clone(),
        )
    };
    // Resolve domain-based services through their assigned nodes
    // WITHOUT holding the engine lock: the flush task locks it every
    // 2s and DoH can take seconds.
    inject_domain_ips(&mut rules, &store_snapshot).await;
    let updated = {
        let guard = state.engine.lock().await;
        match guard.as_ref() {
            Some(session) => {
                session.engine.update_rules(rules);
                true
            }
            None => false,
        }
    };
    if updated {
        // Flush AFTER the new rules + pre-warmed IPs are live, so the
        // next query re-resolves through the new path instead of
        // reusing a direct/foreign-geo cached answer.
        flush_dns_cache("engine rules refreshed").await;
    }
    updated
}

#[cfg(not(windows))]
async fn refresh_engine_rules(_state: &State<'_, AppState>) -> bool {
    false
}

/// First-entry region pre-warm, run by the connect gate after the
/// tunnel is verified and BEFORE status flips to Connected — so
/// "Connected" means Blizzard/Battle.net names already resolve via
/// their assigned node and the Windows DNS cache holds no stale
/// direct/foreign answer. WinDivert: refresh_engine_rules re-resolves
/// and pins domain IPs via assigned nodes + flushes. Wintun/
/// SystemProxy: sing-box DNS rules already point region domains at
/// the assigned node's remote DNS (ECS stripped); resolve them here
/// through that node anyway to warm the upstream and log the answers,
/// then flush.
async fn prewarm_region_domains(state: &State<'_, AppState>) {
    if refresh_engine_rules(state).await {
        return;
    }
    let (store, catalog) = {
        let store = state.store.read().await.clone();
        let catalog = state.catalog.read().await.clone();
        (store, catalog)
    };
    let (node_socks, active_id) = state.running_node_socks().await;
    // Group region domains by assigned node (active when unassigned).
    let mut groups: Vec<(String, Vec<String>)> = Vec::new();
    for svc in catalog
        .iter()
        .filter(|svc| svc.id == "overwatch2" || svc.id == "battlenet")
    {
        let Some(rule) = store.app_rules.get(&svc.id) else {
            continue;
        };
        if rule.action != RoutingAction::Proxy {
            continue;
        }
        let node_id = rule.node_id.clone().unwrap_or_else(|| active_id.clone());
        match groups.iter_mut().find(|(id, _)| *id == node_id) {
            Some((_, ds)) => ds.extend(svc.domains.iter().cloned()),
            None => groups.push((node_id, svc.domains.clone())),
        }
    }
    if groups.is_empty() {
        flush_dns_cache("connected").await;
        return;
    }
    for (node_id, mut domains) in groups {
        domains.sort();
        domains.dedup();
        let Some(&socks_port) = node_socks.get(&node_id) else {
            logs::record(
                LogLevel::Warn,
                "dns",
                format!(
                    "region pre-warm: assigned node {node_id} is not running — Blizzard domains not pre-warmed"
                ),
            );
            continue;
        };
        let socks = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, socks_port));
        let proxy = node_http_proxy_url(&store, Some(&node_id), Some(socks));
        let got = crate::doh::resolve_all_detailed(&proxy, &domains, &store.settings.remote_dns).await;
        for domain in &domains {
            match got.get(domain) {
                Some(records) => logs::record(
                    LogLevel::Info,
                    "dns",
                    format!(
                        "region pre-warm: {domain} via node {node_id} -> {}",
                        records
                            .iter()
                            .map(|r| r.ip.to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                ),
                None => logs::record(
                    LogLevel::Warn,
                    "dns",
                    format!(
                        "region pre-warm: {domain} via node {node_id} FAILED — first entry may region-split"
                    ),
                ),
            }
        }
    }
    flush_dns_cache("connected: region pre-warm").await;
}

/// The UI pushes its catalog (built-in + custom services) so the engine can
/// map exe names back to service ids for rules and traffic counters.
#[tauri::command]
pub async fn set_catalog(
    state: State<'_, AppState>,
    services: Vec<ServiceApp>,
) -> Result<(), String> {
    {
        let mut cat = state.catalog.write().await;
        if *cat == services {
            return Ok(());
        }
        *cat = services;
    }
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

/// Live reference ping in ms — what the Overview "Ping" readout shows
/// (never a stored value). Connected: the canonical warm RTT through
/// the active upstream (median of 3 keep-alive generate_204 round
/// trips, dial excluded — the same definition as diagnostics and the
/// connect gate, so the numbers agree). Disconnected: median direct
/// TCP connect RTT to the first configured health-check host.
/// A failed/timed-out probe is None (shown as —), never a huge ping.
///
/// The old connected ping was one cold HTTPS request through the mixed
/// proxy (CONNECT + TCP + TLS + HTTP = 3-4 stacked round trips), which
/// showed 423/1894 ms on a ~100 ms tunnel. That was a page-load time,
/// not a ping.
#[tauri::command]
pub async fn ping_reference(state: State<'_, AppState>) -> Result<Option<f64>, String> {
    let (up, host) = {
        let up = state.upstream.read().await.clone();
        let s = state.store.read().await;
        (up, s.settings.health_check_host.clone())
    };
    let timeout = std::time::Duration::from_secs(4);
    let ms = match &up {
        Upstream::Direct => {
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
            crate::health::tcp_probe(&h, p, timeout).await.ok()
        }
        _ => crate::health::probe_upstream_rtt(&up, timeout)
            .await
            .ok()
            .map(|s| s.median_ms),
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
        .no_proxy()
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
pub async fn save_node(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    node: ProxyNode,
) -> Result<FullState, String> {
    // Manual/UI saves validate Reality material like imports do.
    crate::config::validate_reality(&node)?;
    let before = conn_snapshot(&state).await;
    let mut node = node;
    // Tor/Psiphon exits are TCP-only: never advertise gaming/UDP.
    if node
        .aether
        .as_ref()
        .is_some_and(|a| a.tor == Some(true) || a.psiphon == Some(true))
    {
        node.gaming_ready = false;
    }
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
    // Editing a running/assigned node (or adding one that becomes needed)
    // reconnects so the new config is what actually serves traffic.
    if let Err(e) = maybe_reconnect(&app, &state, &before, false, "node change").await { state.status.write().await.error = Some(e.clone()); logs::record(LogLevel::Error, "tunnel", e); }
    crate::console::sync(app.clone()).await;
    full_state(&state).await
}

#[tauri::command]
pub async fn delete_node(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<FullState, String> {
    let before = conn_snapshot(&state).await;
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
    // A deleted active/assigned/running node must stop serving: reconnect
    // without it (to the replacement active), or disconnect with a clear
    // error when no node is left. Status payload carries the outcome.
    if let Err(e) = maybe_reconnect(&app, &state, &before, false, "node deletion").await { state.status.write().await.error = Some(e.clone()); logs::record(LogLevel::Error, "tunnel", e); }
    crate::console::sync(app.clone()).await;
    full_state(&state).await
}

#[tauri::command]
pub async fn set_active_node(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<FullState, String> {
    let before = conn_snapshot(&state).await;
    {
        let mut store = state.store.write().await;
        if !store.nodes.iter().any(|n| n.id == id) {
            return Err(format!("node not found: {id}"));
        }
        store.active_node_id = id;
    }
    state.save_store().await.map_err(err)?;
    // Switching the active node while connected restarts the tunnel on it.
    if let Err(e) = maybe_reconnect(&app, &state, &before, false, "active node change").await { state.status.write().await.error = Some(e.clone()); logs::record(LogLevel::Error, "tunnel", e); }
    crate::console::sync(app.clone()).await;
    full_state(&state).await
}

#[tauri::command]
pub async fn import_text(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    text: String,
) -> Result<ImportResult, String> {
    let before = conn_snapshot(&state).await;
    let (mut nodes, skipped) = import::import_text(&text).map_err(err)?;
    for n in &mut nodes {
        n.is_custom = true;
    }
    let count = nodes.len();
    {
        let mut store = state.store.write().await;
        let existing: std::collections::HashSet<String> =
            store.nodes.iter().map(|n| n.id.clone()).collect();
        uniquify_incoming(&existing, &mut nodes);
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
    // New nodes are unassigned, so a live tunnel needs no restart; this
    // only reconnects if the import somehow changed the active/needed set.
    let mut warnings = vec![];
    if let Err(e) = maybe_reconnect(&app, &state, &before, false, "import").await {
        warnings.push(e);
    }
    Ok(ImportResult {
        nodes,
        subscription: None,
        skipped,
        warnings,
    })
}

#[tauri::command]
pub async fn import_file(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    path: String,
) -> Result<ImportResult, String> {
    let before = conn_snapshot(&state).await;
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
            let existing: std::collections::HashSet<String> =
                store.nodes.iter().map(|n| n.id.clone()).collect();
            uniquify_incoming(&existing, std::slice::from_mut(&mut node));
            store.nodes.push(node.clone());
            if store.active_node_id.is_empty() {
                store.active_node_id = node.id.clone();
            }
            store.ensure_node_socks_ports();
        }
        state.save_store().await.map_err(err)?;
        let mut warnings = vec![];
        if let Err(e) = maybe_reconnect(&app, &state, &before, false, "import").await {
            warnings.push(e);
        }
        return Ok(ImportResult {
            nodes: vec![node],
            subscription: None,
            skipped: 0,
            warnings,
        });
    }
    let (mut nodes, skipped) = import::import_text(&text).map_err(err)?;
    for n in &mut nodes {
        n.is_custom = true;
    }
    let count = nodes.len();
    {
        let mut store = state.store.write().await;
        let existing: std::collections::HashSet<String> =
            store.nodes.iter().map(|n| n.id.clone()).collect();
        uniquify_incoming(&existing, &mut nodes);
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
    let mut warnings = vec![];
    if let Err(e) = maybe_reconnect(&app, &state, &before, false, "import").await {
        warnings.push(e);
    }
    Ok(ImportResult {
        nodes,
        subscription: None,
        skipped,
        warnings,
    })
}

#[tauri::command]
pub async fn add_subscription(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    url: String,
    name: Option<String>,
    user_agent: UserAgentKind,
    interval_hours: Option<u32>,
) -> Result<ImportResult, String> {
    let before = conn_snapshot(&state).await;
    let (source, mut nodes, mut warnings) =
        import::add_subscription(&url, name, user_agent, interval_hours.unwrap_or(24))
            .await
            .map_err(err)?;
    let count = nodes.len();
    {
        let mut store = state.store.write().await;
        // Deterministic subscription ids can collide with a node already
        // stored from another subscription/manual import of the same
        // config: rename the newcomers, never duplicate an id.
        let existing: std::collections::HashSet<String> =
            store.nodes.iter().map(|n| n.id.clone()).collect();
        uniquify_incoming(&existing, &mut nodes);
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
    if let Err(e) = maybe_reconnect(&app, &state, &before, false, "subscription add").await {
        warnings.push(e);
    }
    Ok(ImportResult {
        nodes,
        subscription: Some(source),
        skipped: 0,
        warnings,
    })
}

#[tauri::command]
pub async fn sync_subscription(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    sub_id: String,
) -> Result<ImportResult, String> {
    let before = conn_snapshot(&state).await;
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
        // Merged ids are unique within the subscription; also keep them
        // unique against every other stored node.
        let other_ids: std::collections::HashSet<String> =
            store.nodes.iter().map(|n| n.id.clone()).collect();
        uniquify_incoming(&other_ids, &mut merged);
        store.nodes.extend(merged.iter().cloned());
        let node_count = store
            .nodes
            .iter()
            .filter(|n| n.subscription_id.as_deref() == Some(sub_id.as_str()))
            .count() as u32;
        if let Some(sub) = store.subscriptions.iter_mut().find(|s| s.id == sub_id) {
            sub.node_count = node_count;
            sub.last_updated = now_time();
            sub.last_updated_ms = now_ms();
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
    // If the sync changed/removed a running, active or assigned node,
    // reconnect so the old config stops serving; otherwise just refresh.
    let mut warnings = outcome.warnings;
    if let Err(e) = maybe_reconnect(&app, &state, &before, false, "subscription sync").await {
        warnings.push(e);
    }
    Ok(ImportResult {
        nodes,
        subscription: None,
        skipped: 0,
        warnings,
    })
}


/// Set/clear the user-chosen country for a whole subscription.
/// Applies to every profile in it that has no manual country of its
/// own; persisted in the store and honoured across syncs.
#[tauri::command]
pub async fn set_subscription_country(
    state: State<'_, AppState>,
    sub_id: String,
    country: Option<String>,
) -> Result<FullState, String> {
    {
        let mut store = state.store.write().await;
        let sub = store
            .subscriptions
            .iter_mut()
            .find(|s| s.id == sub_id)
            .ok_or_else(|| "subscription not found".to_string())?;
        sub.manual_country = country
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty());
        store.refresh_country_grouping();
    }
    state.save_store().await.map_err(err)?;
    full_state(&state).await
}

/// Pure due-check for the subscription auto-update scheduler.
/// Manual (interval 0) is never due; legacy subs with no epoch stamp
/// are due once (their interval was chosen but never honoured).
pub fn subscription_due(interval_hours: u32, last_updated_ms: i64, now_ms: i64) -> bool {
    if interval_hours == 0 {
        return false;
    }
    if last_updated_ms <= 0 {
        return true;
    }
    now_ms.saturating_sub(last_updated_ms) >= i64::from(interval_hours) * 3_600_000
}

/// One scheduler pass: sync every due subscription (sequentially, so a
/// reconnect from one sync settles before the next). Errors are logged
/// and do not stop other subscriptions; a failed sync keeps its old
/// stamp, so it retries on the next pass.
pub async fn run_due_subscription_updates(app: &tauri::AppHandle) {
    use tauri::Manager as _;
    let state = app.state::<AppState>();
    use std::sync::atomic::{AtomicBool, Ordering};
    static RUNNING: AtomicBool = AtomicBool::new(false);
    if RUNNING.swap(true, Ordering::SeqCst) {
        return;
    }
    let due: Vec<String> = {
        let store = state.store.read().await;
        store
            .subscriptions
            .iter()
            .filter(|s| subscription_due(s.update_interval_hours, s.last_updated_ms, now_ms()))
            .map(|s| s.id.clone())
            .collect()
    };
    for sub_id in due {
        logs::record(LogLevel::Info, "sub", format!("auto-update due: {sub_id}"));
        let st = app.state::<AppState>();
        if let Err(e) = sync_subscription(app.clone(), st, sub_id.clone()).await {
            logs::record(
                LogLevel::Warn,
                "sub",
                format!("subscription auto-update {sub_id} failed: {e}"),
            );
        }
    }
    RUNNING.store(false, Ordering::SeqCst);
}

#[tauri::command]
pub async fn delete_subscription(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    sub_id: String,
) -> Result<FullState, String> {
    let before = conn_snapshot(&state).await;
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
    if let Err(e) = maybe_reconnect(&app, &state, &before, false, "subscription deletion").await { state.status.write().await.error = Some(e.clone()); logs::record(LogLevel::Error, "tunnel", e); }
    full_state(&state).await
}

// ---------------------------------------------------------------------------
// Connection
// ---------------------------------------------------------------------------

fn connect_cancelled(state: &State<'_, AppState>, generation: u64) -> bool {
    state.user_disconnected() || state.generation() != generation
}

#[tauri::command]
pub async fn connect(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    node_id: Option<String>,
) -> Result<ConnStatusPayload, String> {
    // Manual connect (UI or tray): clear the disconnect latch and
    // supersede any auto-reconnect loop still backing off.
    state.note_user_connect();
    let result = connect_inner(&app, &state, node_id, ConnectKind::Manual).await;
    // Console follow-active must follow the node connect just made
    // active, not stay silently on the previous node's SOCKS port
    // until the next status poll.
    crate::console::sync(app.clone()).await;
    result
}

/// The one connect path — the command, tray, and every safe reconnect go
/// through here, so the honest gate (Connecting until the end-to-end
/// probe passes) applies identically to all of them.
async fn connect_inner(
    app: &tauri::AppHandle,
    state: &State<'_, AppState>,
    node_id: Option<String>,
    kind: ConnectKind,
) -> Result<ConnStatusPayload, String> {
    // Generation this session belongs to; its gate watcher and any
    // auto-reconnect it spawns abort when user intent moves past it.
    let generation = state.generation();
    let mut tunnel = state.tunnel.lock().await;
    if connect_cancelled(state, generation) {
        return Err("connect cancelled by user disconnect".into());
    }

    // Arm kill switch first: blocking before teardown/core start/gate.
    arm_kill_switch_early(state, &kind).await;

    // Tear down any existing sessions first (main sing-box + external cores).
    if let Some(old) = tunnel.take() {
        stop_sessions(old.sessions).await;
    }
    stop_wd_engine(state).await;
    *state.upstream.write().await = Upstream::Direct;
    // Kill-switch rules stay armed+blocking across a reconnect (manual
    // or auto) so proxied apps cannot leak while cores restart; they
    // are refreshed below once cores are up, disabled at gate pass,
    // and removed on failure (manual) / final failure / disconnect.
    // Rules left by a crashed previous run (not armed in this process)
    // are cleaned up here instead.
    if !state
        .kill_switch_active
        .load(std::sync::atomic::Ordering::SeqCst)
        && firewall::backup_path(&state.data_dir).exists()
    {
        firewall::cleanup_leftover(&state.data_dir).await;
    }
    // A previous SystemProxy session's registry values are restored before
    // anything new is applied (reconnect may switch mode/port).
    if let Err(e) = restore_system_proxy(state).await {
        logs::record(
            LogLevel::Warn,
            "tunnel",
            format!("could not restore previous system proxy: {e}"),
        );
    }

    // Resolve the active node, allocate stable per-node SOCKS ports for
    // every config, and snapshot everything the cores need.
    let (node, mut settings, store_snapshot, catalog_snapshot) = {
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
            maybe_remove_kill_switch(state, &kind).await;
            return Err("no node to connect".to_string());
        };
        store.active_node_id = node.id.clone();
        store.prune_node_refs();
        store.ensure_node_socks_ports();
        let snapshot = (node, store.settings.clone(), store.clone(), catalog.clone());
        drop(catalog);
        drop(store);
        if let Err(e) = state.save_store().await {
            maybe_remove_kill_switch(state, &kind).await;
            return Err(err(e));
        }
        snapshot
    };
    let active_id = node.id.clone();
    let ports = store_snapshot.node_socks_ports.clone();

    {
        let (status_kind, reconnect_attempt, reconnect_reason) = kind.status_fields();
        let mut payload = ConnStatusPayload {
            status: status_kind,
            node_id: Some(node.id.clone()),
            node_name: Some(node.name.clone()),
            core: Some(format!("{:?}", crate::config::engine_for_node(&node))),
            reconnect_attempt,
            reconnect_reason,
            kill_switch_active: state
                .kill_switch_active
                .load(std::sync::atomic::Ordering::SeqCst),
            kill_switch_error: state.kill_switch_error.read().await.clone(),
            app_traffic_note: app_traffic_note(&settings),
            ..Default::default()
        };
        apply_dns_status(&mut payload, &settings);
        *state.status.write().await = payload;
    }
    logs::record(
        LogLevel::Info,
        "tunnel",
        format!(
            "connecting — active {} ({}), starting {} needed config(s) of {} (active + app-assigned), each on its own SOCKS port",
            node.name,
            node.protocol,
            store_snapshot.needed_node_ids(&node.id).len(),
            store_snapshot.nodes.len()
        ),
    );

    if let Err(e) = ensure_proxy(state).await {
        *state.status.write().await = ConnStatusPayload {
            status: ConnStatus::Error,
            node_id: Some(node.id.clone()),
            node_name: Some(node.name.clone()),
            error: Some(e.clone()),
            ..Default::default()
        };
        maybe_remove_kill_switch(state, &kind).await;
        return Err(e);
    }
    // ensure_proxy may have fallen back to a free port and persisted it;
    // system proxy + status below must use the real listening port.
    settings.local_port = state.store.read().await.settings.local_port;
    let started_at = crate::models::now_ms();
    let rdir = resource_dir(app);

    // Only start nodes that are actually needed: the active node plus
    // nodes app rules route through. Unassigned subscription configs stay
    // off (they get started by a reconnect when assigned/activated).
    let needed: std::collections::HashSet<String> = store_snapshot
        .needed_node_ids(&active_id)
        .into_iter()
        .collect();
    // Classify: sing-box-family nodes share one process; Xray/PattN/Aether
    // each run as their own process on their assigned port.
    let mut singbox_nodes: Vec<(ProxyNode, u16)> = Vec::new();
    let mut external_nodes: Vec<(ProxyNode, u16)> = Vec::new();
    for n in store_snapshot
        .nodes
        .iter()
        .filter(|n| needed.contains(&n.id))
    {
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

    // External cores first, in parallel but capped: at most
    // MAX_CONCURRENT_EXTERNAL_CORES start at once (each start can wait
    // ~20s for its SOCKS port; spawning dozens of Xray/Aether processes
    // simultaneously is a resource spike). Individual failures are
    // recorded in `failures` (-> status.nodeErrors) and excluded; only
    // the active node's failure is fatal (checked below).
    const MAX_CONCURRENT_EXTERNAL_CORES: usize = 4;
    {
        let semaphore =
            std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_EXTERNAL_CORES));
        let mut handles = Vec::new();
        for (n, port) in &external_nodes {
            let (n, port) = (n.clone(), *port);
            let settings = settings.clone();
            let data_dir = state.data_dir.clone();
            let rdir = rdir.clone();
            let semaphore = semaphore.clone();
            let active_id_task = active_id.clone();
            handles.push(tokio::spawn(async move {
                let _permit = semaphore.acquire_owned().await;
                let is_active = n.id == active_id_task;
                let r = engine::start_external_node_capped(
                    &n,
                    &settings,
                    &data_dir,
                    rdir.as_deref(),
                    port,
                    is_active,
                )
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

    if connect_cancelled(state, generation) {
        stop_sessions(sessions).await;
        stop_wd_engine(state).await;
        *state.upstream.write().await = Upstream::Direct;
        remove_kill_switch(state).await;
        *state.status.write().await = ConnStatusPayload::default();
        return Err("connect cancelled by user disconnect".into());
    }
    // The main sing-box: needed when there are sing-box nodes, and always in
    // Wintun mode (it owns the TUN and reaches external cores via socks
    // outbounds) — even with zero sing-box nodes.
    let tun_mode = settings.tun_mode;
    let mut active_in_main = false;
    if !singbox_nodes.is_empty() || tun_mode == TunMode::Wintun {
        let external_running: Vec<(String, u16, String)> = node_socks
            .iter()
            .filter_map(|(id, p)| {
                external_nodes
                    .iter()
                    .find(|(n, _)| &n.id == id)
                    .map(|(n, _)| (id.clone(), *p, n.host.clone()))
            })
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
                        node_errors: failures.clone(),
                        ..Default::default()
                    };
                    maybe_remove_kill_switch(state, &kind).await;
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
            node_errors: failures.clone(),
            ..Default::default()
        };
        maybe_remove_kill_switch(state, &kind).await;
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
    if let Err(e) =
        maybe_start_wd_engine(app, state, &settings, &node_socks, &active_id, exclude_pids).await
    {
        stop_sessions(sessions).await;
        *state.upstream.write().await = Upstream::Direct;
        let msg = err(e);
        *state.status.write().await = ConnStatusPayload {
            status: ConnStatus::Error,
            node_id: Some(node.id.clone()),
            node_name: Some(node.name.clone()),
            error: Some(msg.clone()),
            node_errors: failures.clone(),
            ..Default::default()
        };
        logs::record(
            LogLevel::Error,
            "engine",
            format!("per-app engine failed: {msg}"),
        );
        maybe_remove_kill_switch(state, &kind).await;
        return Err(msg);
    }

    // SystemProxy mode: actually set the Windows system proxy to the
    // mixed proxy (restored on disconnect/gate failure/reconnect).
    // Failure is fatal and honest, like the WinDivert engine above.
    if tun_mode == TunMode::SystemProxy {
        let host = if matches!(settings.local_host.as_str(), "0.0.0.0" | "::" | "[::]") {
            "127.0.0.1".to_string()
        } else {
            settings.local_host.clone()
        };
        let server = format!("{host}:{}", settings.local_port);
        if let Err(e) = apply_system_proxy(state, &server).await {
            stop_sessions(sessions).await;
            stop_wd_engine(state).await;
            *state.upstream.write().await = Upstream::Direct;
            let msg = format!("could not set Windows system proxy: {e}");
            *state.status.write().await = ConnStatusPayload {
                status: ConnStatus::Error,
                node_id: Some(node.id.clone()),
                node_name: Some(node.name.clone()),
                error: Some(msg.clone()),
                node_errors: failures.clone(),
                ..Default::default()
            };
            logs::record(LogLevel::Error, "tunnel", msg.clone());
            maybe_remove_kill_switch(state, &kind).await;
            return Err(msg);
        }
    }

    // Kill switch was armed early (before teardown/core start); the
    // gate watcher disables blocking on Connected, re-enables on drop,
    // and rules persist blocking after a drop until user disconnect.

    if connect_cancelled(state, generation) {
        stop_sessions(sessions).await;
        stop_wd_engine(state).await;
        *state.upstream.write().await = Upstream::Direct;
        remove_kill_switch(state).await;
        *state.status.write().await = ConnStatusPayload::default();
        return Err("connect cancelled by user disconnect".into());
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
    // Drop stale/filtered cached answers so apps re-resolve through the
    // new DNS path (best-effort, logged).
    flush_dns_cache("connect").await;
    let (status_kind, reconnect_attempt, reconnect_reason) = kind.status_fields();
    let mut status = ConnStatusPayload {
        status: status_kind,
        reconnect_attempt,
        reconnect_reason,
        node_id: Some(node.id.clone()),
        node_name: Some(node.name.clone()),
        core: Some(format!("{:?}", crate::config::engine_for_node(&node))),
        started_at_ms: Some(started_at),
        error: None,
        exit_ip: None,
        exit_country: None,
        local_socks: Some(settings.local_port),
        local_http: Some(settings.local_port),
        node_socks: node_socks.clone(),
        latency_ms: None,
        node_errors: failures.clone(),
        kill_switch_active: state
            .kill_switch_active
            .load(std::sync::atomic::Ordering::SeqCst),
        kill_switch_error: state.kill_switch_error.read().await.clone(),
        app_traffic_note: app_traffic_note(&settings),
        ..Default::default()
    };
    apply_dns_status(&mut status, &settings);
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
        let active_id_gate = active_id.clone();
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
                // Reconnecting is accepted: an auto-reconnect attempt
                // relabels its own Connecting session.
                {
                    let st = state.status.read().await;
                    if st.started_at_ms != Some(started_at)
                        || !matches!(
                            st.status,
                            ConnStatus::Connecting | ConnStatus::Reconnecting
                        )
                    {
                        return;
                    }
                }
                if core_died(&state).await {
                    let words = core_last_words(&state).await;
                    // Initial gate failure (never Connected): no
                    // auto-reconnect loop, kill switch removed.
                    gate_fail(
                        &state,
                        started_at,
                        format!("the core exited before the tunnel carried traffic{words}"),
                        kind.clone(),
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
                    kind.clone(),
                )
                .await;
                return;
            };
            // Tunnel verified: unblock proxied apps BEFORE flipping to
            // Connected, so Connected means traffic can actually flow.
            // Rules stay armed for the next drop.
            if state
                .kill_switch_active
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                if !firewall::set_blocking(&state.data_dir, false).await {
                    logs::record(LogLevel::Error, "kill-switch", "could not unblock proxied apps after tunnel verification — they may stay blocked; disconnect to remove firewall rules");
                    state.status.write().await.error = Some("kill switch could not unblock proxied apps — disconnect to remove its firewall rules".into());
                }
            }
            // First-entry correctness: pre-warm region domains via
            // their assigned nodes + flush the Windows DNS cache
            // BEFORE Connected, so launching the game the moment the
            // UI says Connected cannot race a stale/foreign answer.
            prewarm_region_domains(&state).await;
            // Flip to Connected only if this is still the same session.
            {
                let mut st = state.status.write().await;
                if st.started_at_ms != Some(started_at)
                    || !matches!(
                        st.status,
                        ConnStatus::Connecting | ConnStatus::Reconnecting
                    )
                {
                    return;
                }
                st.status = ConnStatus::Connected;
                st.latency_ms = Some(ms);
                st.error = None;
                st.reconnect_attempt = None;
                st.reconnect_reason = None;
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
            // Session watcher for the life of this connection: core
            // death (3s cadence) and a periodic end-to-end probe
            // (every ~15s; two consecutive failures = drop, which is
            // also how a network/gateway change surfaces). A drop of
            // a verified session goes to handle_drop: auto-reconnect
            // with backoff when enabled, else honest Error teardown.
            // Dead non-active cores are pruned from the SOCKS map.
            let mut probe_failures: u32 = 0;
            let mut since_probe = std::time::Duration::ZERO;
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                since_probe += std::time::Duration::from_secs(3);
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
                    handle_drop(
                        &app2,
                        &state,
                        started_at,
                        generation,
                        &active_id_gate,
                        format!("connection lost: the core exited{words}"),
                    )
                    .await;
                    return;
                }
                prune_dead_sessions(&state).await;
                let health_enabled =
                    state.store.read().await.settings.health_check_enabled;
                if health_enabled
                    && since_probe
                        >= std::time::Duration::from_secs(RECONNECT_PROBE_INTERVAL_SECS)
                {
                    since_probe = std::time::Duration::ZERO;
                    match crate::health::probe_via_socks(
                        active_port_gate,
                        std::time::Duration::from_secs(6),
                    )
                    .await
                    {
                        Ok(ms) => {
                            probe_failures = 0;
                            let mut st = state.status.write().await;
                            if st.started_at_ms == Some(started_at)
                                && matches!(st.status, ConnStatus::Connected)
                            {
                                st.latency_ms = Some(ms);
                            }
                        }
                        Err(e) => {
                            probe_failures += 1;
                            logs::record(
                                LogLevel::Warn,
                                "health",
                                format!(
                                    "tunnel probe failed ({probe_failures}/{RECONNECT_PROBE_FAILURES}): {e:#}"
                                ),
                            );
                            if probe_failures >= RECONNECT_PROBE_FAILURES {
                                handle_drop(
                                    &app2,
                                    &state,
                                    started_at,
                                    generation,
                                    &active_id_gate,
                                    "connection lost: tunnel probe failed twice \
                                     (network change or node unreachable)"
                                        .to_string(),
                                )
                                .await;
                                return;
                            }
                        }
                    }
                }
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
        // Prefer the outbound failure over inbound "accepted" noise: the
        // Helsinki Reality+gRPC failure showed only accepted probe lines
        // while the real dial error sat earlier in the tail.
        let is_error = |l: &str| {
            let l = l.to_ascii_lowercase();
            ["error", "failed", "dial", "rejected", "timeout", "refused", "invalid", "EOF"]
                .iter()
                .any(|k| l.contains(&k.to_ascii_lowercase()))
        };
        let mut last: Vec<&str> = lines
            .iter()
            .rev()
            .filter(|l| is_error(l))
            .take(3)
            .map(|x| x.as_str())
            .collect();
        if last.is_empty() {
            last = lines
                .iter()
                .rev()
                .filter(|l| !l.contains("accepted"))
                .take(3)
                .map(|x| x.as_str())
                .collect();
        }
        last.reverse();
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
            st.node_errors
                .insert(id.clone(), "core exited while connected".to_string());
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

/// Tear down cores/engine/upstream/system-proxy without touching the
/// status payload or kill-switch rules. Returns the system-proxy
/// restore error, if any.
async fn teardown_session(state: &State<'_, AppState>, dns_reason: &str) -> Option<String> {
    teardown_session_checked(state, dns_reason, None).await
}

async fn teardown_session_checked(
    state: &State<'_, AppState>,
    dns_reason: &str,
    generation: Option<u64>,
) -> Option<String> {
    let mut tunnel = state.tunnel.lock().await;
    if generation.is_some_and(|g| state.generation() != g || !state.user_disconnected()) {
        return None; // a newer session owns the tunnel now
    }
    if let Some(old) = tunnel.take() {
        stop_sessions(old.sessions).await;
    }
    drop(tunnel);
    stop_wd_engine(state).await;
    *state.upstream.write().await = Upstream::Direct;
    let restore_err = restore_system_proxy(state).await.err();
    if let Some(e) = &restore_err {
        logs::record(
            LogLevel::Error,
            "tunnel",
            format!("could not restore system proxy: {e}"),
        );
    }
    flush_dns_cache(dns_reason).await;
    restore_err
}

/// Flip a session to Error and tear it down — but only while it is
/// still the same session (the user may have disconnected or
/// reconnected). Manual sessions lose their kill-switch rules; an
/// auto-reconnect attempt keeps them blocking for the next attempt
/// (the reconnect loop removes them on final failure).
async fn gate_fail(
    state: &State<'_, AppState>,
    started_at: i64,
    msg: String,
    kind: ConnectKind,
) {
    {
        let st = state.status.read().await;
        if !matches!(
            st.status,
            ConnStatus::Connected | ConnStatus::Connecting | ConnStatus::Reconnecting
        ) || st.started_at_ms != Some(started_at)
        {
            return;
        }
    }
    logs::record(LogLevel::Error, "tunnel", format!("connection gate: {msg}"));
    // Persist blocking after the drop (manual or auto): rules stay
    // armed until explicit disconnect / setting off / next gate pass.
    let _ = kind;
    if state
        .kill_switch_active
        .load(std::sync::atomic::Ordering::SeqCst)
    {
        if !firewall::set_blocking(&state.data_dir, true).await {
            *state.kill_switch_error.write().await =
                Some("could not re-enable kill-switch blocking".into());
        }
    }
    teardown_session(state, "connection failed").await;
    let prev = state.status.read().await.clone();
    *state.status.write().await = ConnStatusPayload {
        status: ConnStatus::Error,
        error: Some(msg),
        node_id: prev.node_id,
        node_name: prev.node_name,
        node_errors: prev.node_errors,
        dns_mode: prev.dns_mode,
        dns_remote: prev.dns_remote,
        dns_direct: prev.dns_direct,
        dns_path: prev.dns_path,
        reconnect_attempt: prev.reconnect_attempt,
        reconnect_reason: prev.reconnect_reason,
        kill_switch_active: state
            .kill_switch_active
            .load(std::sync::atomic::Ordering::SeqCst),
        kill_switch_error: state.kill_switch_error.read().await.clone(),
        app_traffic: prev.app_traffic,
        app_traffic_note: prev.app_traffic_note,
        ..Default::default()
    };
}

/// `connect_inner` as a boxed Send future (see call site in
/// `handle_drop` for why the boxing is load-bearing).
fn connect_inner_boxed<'a>(
    app: &'a tauri::AppHandle,
    state: &'a State<'_, AppState>,
    node_id: Option<String>,
    kind: ConnectKind,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<ConnStatusPayload, String>> + Send + 'a>,
> {
    Box::pin(connect_inner(app, state, node_id, kind))
}

/// A verified-connected session dropped (core death or repeated probe
/// failure). With auto-reconnect on and no newer user intent, retry
/// the same node through the normal connect path (gate included) with
/// 2/5/10/20/30s backoff, max 5 attempts; kill-switch rules block
/// proxied apps for the whole outage. Otherwise honest Error teardown.
/// Runs inline in the session watcher task; holds no locks across
/// connect_inner (which takes the tunnel lock itself).
async fn handle_drop(
    app: &tauri::AppHandle,
    state: &State<'_, AppState>,
    started_at: i64,
    generation: u64,
    node_id: &str,
    reason: String,
) {
    let prev = state.status.read().await.clone();
    if prev.started_at_ms != Some(started_at)
        || !matches!(prev.status, ConnStatus::Connected)
    {
        return;
    }
    let auto_reconnect = state.store.read().await.settings.auto_reconnect;
    if !should_auto_reconnect(
        auto_reconnect,
        state.user_disconnected(),
        state.generation() == generation,
        true, // caller only runs after Connected
    ) {
        gate_fail(state, started_at, reason, ConnectKind::Manual).await;
        return;
    }
    logs::record(
        LogLevel::Warn,
        "tunnel",
        format!("{reason} — auto-reconnecting to the same node"),
    );
    // Block proxied apps first, then tear the dead session down; the
    // rules stay armed+blocking until a gate pass or final failure.
    if state
        .kill_switch_active
        .load(std::sync::atomic::Ordering::SeqCst)
    {
        if !firewall::set_blocking(&state.data_dir, true).await {
            *state.kill_switch_error.write().await =
                Some("could not re-enable kill-switch blocking".into());
        }
    }
    teardown_session(state, "connection lost").await;

    let aborted = |state: &State<'_, AppState>| {
        state.user_disconnected() || state.generation() != generation
    };
    let mut last_reason = reason;
    let mut attempts_done: u32 = 0;
    for attempt in 1..=MAX_RECONNECT_ATTEMPTS {
        if aborted(state) {
            logs::record(
                LogLevel::Info,
                "tunnel",
                "auto-reconnect aborted by user action",
            );
            return;
        }
        if !state.store.read().await.settings.auto_reconnect {
            last_reason = "auto-reconnect was turned off".to_string();
            break;
        }
        if !state
            .store
            .read()
            .await
            .nodes
            .iter()
            .any(|n| n.id == node_id)
        {
            last_reason = "the node was deleted while reconnecting".to_string();
            break;
        }
        attempts_done = attempt;
        {
            let mut st = state.status.write().await;
            *st = ConnStatusPayload {
                status: ConnStatus::Reconnecting,
                node_id: prev.node_id.clone(),
                node_name: prev.node_name.clone(),
                core: prev.core.clone(),
                started_at_ms: prev.started_at_ms,
                dns_mode: prev.dns_mode.clone(),
                dns_remote: prev.dns_remote.clone(),
                dns_direct: prev.dns_direct.clone(),
                dns_path: prev.dns_path.clone(),
                reconnect_attempt: Some(attempt),
                reconnect_reason: Some(last_reason.clone()),
                kill_switch_active: state
                    .kill_switch_active
                    .load(std::sync::atomic::Ordering::SeqCst),
                app_traffic: prev.app_traffic.clone(),
                app_traffic_note: prev.app_traffic_note.clone(),
                ..Default::default()
            };
        }
        // Backoff before the attempt, in slices so a user disconnect
        // or manual connect aborts promptly instead of after 30s.
        let backoff = std::time::Duration::from_secs(reconnect_backoff_secs(attempt));
        logs::record(
            LogLevel::Info,
            "tunnel",
            format!(
                "auto-reconnect attempt {attempt}/{MAX_RECONNECT_ATTEMPTS} in {}s: {last_reason}",
                backoff.as_secs()
            ),
        );
        let mut waited = std::time::Duration::ZERO;
        while waited < backoff {
            if aborted(state) {
                logs::record(
                    LogLevel::Info,
                    "tunnel",
                    "auto-reconnect aborted by user action",
                );
                return;
            }
            let slice = std::time::Duration::from_millis(250).min(backoff - waited);
            tokio::time::sleep(slice).await;
            waited += slice;
        }
        if aborted(state) {
            return;
        }
        // Boxed to break the async recursion cycle
        // connect_inner -> gate watcher -> handle_drop -> connect_inner,
        // which otherwise makes the watcher future non-Send and
        // unspawnable.
        match connect_inner_boxed(
            app,
            state,
            Some(node_id.to_string()),
            ConnectKind::AutoReconnect {
                attempt,
                reason: last_reason.clone(),
            },
        )
        .await
        {
            Err(e) => {
                last_reason = e;
                logs::record(
                    LogLevel::Warn,
                    "tunnel",
                    format!("auto-reconnect attempt {attempt} failed to start: {last_reason}"),
                );
                continue;
            }
            Ok(payload) => {
                // Relabel the attempt's Connecting session so the UI
                // shows Reconnecting (attempt N) through the gate.
                {
                    let mut st = state.status.write().await;
                    if st.started_at_ms == payload.started_at_ms
                        && matches!(st.status, ConnStatus::Connecting)
                    {
                        st.status = ConnStatus::Reconnecting;
                        st.reconnect_attempt = Some(attempt);
                        st.reconnect_reason = Some(last_reason.clone());
                    }
                }
                // Wait for the gate verdict (checkpoints run to 90s).
                let deadline = std::time::Instant::now()
                    + std::time::Duration::from_secs(120);
                loop {
                    if aborted(state) {
                        return;
                    }
                    let st = state.status.read().await.clone();
                    match st.status {
                        ConnStatus::Connected => {
                            logs::record(
                                LogLevel::Info,
                                "tunnel",
                                format!(
                                    "auto-reconnect succeeded on attempt {attempt}"
                                ),
                            );
                            return;
                        }
                        ConnStatus::Error => {
                            last_reason = st
                                .error
                                .unwrap_or_else(|| "reconnect attempt failed".into());
                            break;
                        }
                        ConnStatus::Idle => return, // user disconnect won
                        _ => {}
                    }
                    if std::time::Instant::now() >= deadline {
                        last_reason =
                            "reconnect attempt timed out waiting for the connection gate"
                                .to_string();
                        teardown_session(state, "connection failed").await;
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                }
            }
        }
    }
    if aborted(state) {
        return;
    }
    // Final failure: teardown but kill-switch rules PERSIST blocking
    // (until explicit disconnect), then an honest Error.
    teardown_session(state, "connection lost").await;
    if state
        .kill_switch_active
        .load(std::sync::atomic::Ordering::SeqCst)
    {
        if !firewall::set_blocking(&state.data_dir, true).await {
            *state.kill_switch_error.write().await =
                Some("could not re-enable kill-switch blocking".into());
        }
    }
    let msg = format!(
        "auto-reconnect failed after {attempts_done} attempt(s): {last_reason}"
    );
    logs::record(LogLevel::Error, "tunnel", msg.clone());
    *state.status.write().await = ConnStatusPayload {
        status: ConnStatus::Error,
        error: Some(msg),
        node_id: prev.node_id,
        node_name: prev.node_name,
        dns_mode: prev.dns_mode,
        dns_remote: prev.dns_remote,
        dns_direct: prev.dns_direct,
        dns_path: prev.dns_path,
        reconnect_attempt: Some(attempts_done),
        reconnect_reason: Some(last_reason),
        kill_switch_active: state
            .kill_switch_active
            .load(std::sync::atomic::Ordering::SeqCst),
        kill_switch_error: state.kill_switch_error.read().await.clone(),
        app_traffic: prev.app_traffic,
        app_traffic_note: prev.app_traffic_note,
        ..Default::default()
    };
}

/// Tear the tunnel down, remove kill-switch rules and restore the
/// system proxy. Returns the restore error, if any (the tunnel is
/// down either way).
async fn disconnect_inner(state: &State<'_, AppState>) -> Option<String> {
    let restore_err = teardown_session(state, "disconnect").await;
    remove_kill_switch(state).await;
    *state.status.write().await = ConnStatusPayload::default();
    restore_err
}

async fn disconnect_inner_checked(
    state: &State<'_, AppState>,
    generation: u64,
) -> Option<String> {
    let restore_err = teardown_session_checked(state, "force disconnect", Some(generation)).await;
    if state.generation() == generation && state.user_disconnected() {
        remove_kill_switch(state).await;
        *state.status.write().await = ConnStatusPayload::default();
    }
    restore_err
}

async fn force_cleanup(state: &State<'_, AppState>, generation: u64) {
    // Teardown can wait behind connect_inner's tunnel lock while cores
    // start. Retry with a timeout until it lands, but never touch a
    // newer session the user started after the force disconnect.
    for _ in 0..120 {
        if state.generation() != generation || !state.user_disconnected() {
            return;
        }
        match tokio::time::timeout(
            std::time::Duration::from_secs(2),
            disconnect_inner_checked(state, generation),
        )
        .await
        {
            Ok(_) => {
                if state.generation() == generation {
                    *state.status.write().await = ConnStatusPayload::default();
                }
                return;
            }
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(250)).await,
        }
    }
    logs::record(LogLevel::Error, "tunnel", "force disconnect cleanup still pending");
}

/// Force disconnect: never waits for a stuck connect/reconnect. Latches
/// user intent (aborting backoff/gate/watchers), flips status to Idle
/// immediately, kills known core PIDs, and finishes teardown
/// (cores/TUN/WinDivert/kill-switch/system-proxy) in the background.
#[tauri::command]
pub async fn force_disconnect(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<ConnStatusPayload, String> {
    let generation = state.note_user_disconnect();
    *state.upstream.write().await = Upstream::Direct;
    *state.status.write().await = ConnStatusPayload::default();
    for pid in core_child_pids() {
        tokio::spawn(async move { kill_pid(pid).await; });
    }
    let app2 = app.clone();
    tauri::async_runtime::spawn(async move {
        let state = app2.state::<AppState>();
        force_cleanup(&state, generation).await;
    });
    logs::record(LogLevel::Info, "tunnel", "force disconnected");
    Ok(ConnStatusPayload::default())
}

#[tauri::command]
pub async fn disconnect(state: State<'_, AppState>) -> Result<ConnStatusPayload, String> {
    // Latch user intent FIRST so a backing-off auto-reconnect loop or
    // session watcher aborts instead of resurrecting the connection.
    state.note_user_disconnect();
    let restore_err = disconnect_inner(&state).await;
    logs::record(LogLevel::Info, "tunnel", "disconnected");
    match restore_err {
        Some(e) => Err(format!(
            "disconnected, but restoring the Windows system proxy failed: {e}"
        )),
        None => Ok(ConnStatusPayload::default()),
    }
}

#[cfg(test)]
mod reconnect_tests {
    use super::*;

    #[test]
    fn subscription_due_manual_never_and_interval_honoured() {
        let h = 3_600_000i64;
        assert!(!subscription_due(0, 0, 100 * h), "Manual never auto-updates");
        assert!(!subscription_due(0, 1, 100 * h));
        assert!(subscription_due(6, 0, 100 * h), "legacy stamp: due once");
        assert!(!subscription_due(6, 100 * h, 105 * h));
        assert!(subscription_due(6, 100 * h, 106 * h));
        assert!(!subscription_due(24, 100 * h, 100 * h));
    }

    #[test]
    fn user_disconnect_cancels_inflight_connect_generation() {
        let dir = std::env::temp_dir().join("px2proxy-force-disconnect-test");
        let state = AppState::new(dir);
        let generation = state.note_user_connect();
        // connect_cancelled takes State; assert the underlying latch
        // semantics it reads.
        assert!(!state.user_disconnected());
        assert_eq!(state.generation(), generation);
        state.note_user_disconnect();
        assert!(state.user_disconnected());
        assert_ne!(state.generation(), generation);
    }

    #[test]
    fn backoff_schedule_caps_at_30() {
        assert_eq!(reconnect_backoff_secs(1), 2);
        assert_eq!(reconnect_backoff_secs(2), 5);
        assert_eq!(reconnect_backoff_secs(3), 10);
        assert_eq!(reconnect_backoff_secs(4), 20);
        assert_eq!(reconnect_backoff_secs(5), 30);
        assert_eq!(reconnect_backoff_secs(9), 30);
    }

    #[test]
    fn auto_reconnect_decision() {
        assert!(should_auto_reconnect(true, false, true, true));
        // Setting off.
        assert!(!should_auto_reconnect(false, false, true, true));
        // User disconnected: never resurrect.
        assert!(!should_auto_reconnect(true, true, true, true));
        // Newer user intent superseded this session.
        assert!(!should_auto_reconnect(true, false, false, true));
        // Initial gate failure (never Connected): no reconnect loop.
        assert!(!should_auto_reconnect(true, false, true, false));
    }

    #[test]
    fn app_traffic_note_is_honest_per_mode() {
        let mut settings = ProxySettings::default();
        settings.tun_mode = TunMode::Wintun;
        assert!(app_traffic_note(&settings)
            .unwrap()
            .contains("not measured in Wintun"));
        settings.tun_mode = TunMode::SystemProxy;
        assert!(app_traffic_note(&settings)
            .unwrap()
            .contains("not measured in System Proxy"));
    }
}

#[tauri::command]
pub async fn health_check(state: State<'_, AppState>) -> Result<HealthSnapshot, String> {
    let (up, host, interval) = {
        let up = state.upstream.read().await.clone();
        let s = state.store.read().await;
        (
            up,
            s.settings.health_check_host.clone(),
            s.settings.health_check_interval_sec,
        )
    };
    let snap = crate::health::run_health_check(&up, &host, interval as u64).await;
    *state.health.write().await = snap.clone();
    if snap.exit_ip.is_some() || snap.exit_country.is_some() {
        let mut changed = false;
        {
            let mut store = state.store.write().await;
            let active = store.active_node_id.clone();
            if let Some(n) = store.nodes.iter_mut().find(|n| n.id == active) {
                if snap.exit_ip.is_some() && n.exit_ip != snap.exit_ip {
                    n.exit_ip = snap.exit_ip.clone();
                    changed = true;
                }
                if snap.exit_country.is_some() && n.detected_country != snap.exit_country {
                    n.detected_country = snap.exit_country.clone();
                    changed = true;
                }
            }
            if changed {
                store.refresh_country_grouping();
            }
        }
        if changed {
            let _ = state.save_store().await;
        }
    }
    Ok(snap)
}

fn probe_failure(node_id: &str, error: String, tcping_ms: Option<f64>) -> ProbeResult {
    ProbeResult {
        node_id: node_id.to_string(),
        latency_ms: 0.0,
        loss_percent: 100.0,
        ok: false,
        error: Some(error),
        udp_ok: false,
        stable: false,
        jitter_ms: 0.0,
        udp_loss_percent: 100.0,
        stability_rounds: 0,
        tcping_ms,
        exit_ip: None,
        detected_country: None,
    }
}

/// Real profile ping for every requested node. Running nodes are probed
/// through their live SOCKS port. Non-running sing-box-family nodes share
/// one ephemeral sing-box process; Xray/PattN/Aether nodes each get an
/// ephemeral external core (capped at 4). TCPing is returned separately
/// as a neutral reference and never makes a config look healthy.
async fn probe_nodes_e2e(
    app: &tauri::AppHandle,
    state: &State<'_, AppState>,
    nodes: Vec<ProxyNode>,
    bulk: bool,
    session: &ProbeSession,
) -> Vec<ProbeResult> {
    let (snapshot, catalog) = {
        let mut store = state.store.write().await;
        store.ensure_node_socks_ports();
        (store.clone(), state.catalog.read().await.clone())
    };
    let ports = snapshot.node_socks_ports.clone();
    let (running, active_id) = state.running_node_socks().await;
    let timeout = if bulk { std::time::Duration::from_millis(2500) } else { std::time::Duration::from_secs(5) };
    let mut by_id: std::collections::HashMap<String, ProbeResult> = std::collections::HashMap::new();

    // Never disturb the connected node with a bulk test: its live result
    // is left untouched and it is not returned/overwritten.
    let nodes: Vec<ProxyNode> = if bulk && running.contains_key(&active_id) {
        nodes.into_iter().filter(|n| n.id != active_id).collect()
    } else { nodes };
    let running_nodes: Vec<ProxyNode> = nodes
        .iter()
        .filter(|n| running.contains_key(&n.id))
        .cloned()
        .collect();
    for r in scanner::probe_all(&running_nodes, &running, timeout, if bulk { 2 } else { 8 }, bulk, session.cancel.clone(), session.done.clone()).await {
        by_id.insert(r.node_id.clone(), r);
    }

    let offline: Vec<ProxyNode> = nodes
        .iter()
        .filter(|n| !running.contains_key(&n.id))
        .cloned()
        .collect();
    let mut settings = snapshot.settings.clone();
    // An ephemeral probe core must never take over the TUN/system route.
    settings.tun_mode = TunMode::Windivert;
    let rdir = resource_dir(app);

    let singbox_nodes: Vec<(ProxyNode, u16)> = offline
        .iter()
        .filter(|n| crate::config::is_singbox_family(n))
        .filter_map(|n| ports.get(&n.id).map(|&port| (n.clone(), port)))
        .collect();
    if !singbox_nodes.is_empty() {
        let active_id = singbox_nodes[0].0.id.clone();
        match engine::start_singbox_multi(
            &singbox_nodes,
            &[],
            &active_id,
            &settings,
            &state.data_dir,
            rdir.as_deref(),
            &snapshot,
            &catalog,
        )
        .await
        {
            Ok((started, included, skipped)) => {
                let included_nodes: Vec<ProxyNode> = singbox_nodes
                    .iter()
                    .filter(|(n, _)| included.contains(&n.id))
                    .map(|(n, _)| n.clone())
                    .collect();
                let included_ports: std::collections::HashMap<String, u16> = singbox_nodes
                    .iter()
                    .filter(|(n, _)| included.contains(&n.id))
                    .map(|(n, port)| (n.id.clone(), *port))
                    .collect();
                for r in scanner::probe_all(&included_nodes, &included_ports, timeout, if bulk { 3 } else { 8 }, bulk, session.cancel.clone(), session.done.clone()).await {
                    by_id.insert(r.node_id.clone(), r);
                }
                for (id, why) in skipped {
                    if session.cancelled() { break; }
                    session.done.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if let Some(node) = singbox_nodes.iter().find(|(n, _)| n.id == id).map(|(n, _)| n) {
                        let tcping_ms = crate::health::tcp_probe(&node.host, node.port, timeout).await.ok();
                        by_id.insert(id.clone(), probe_failure(&id, why, tcping_ms));
                    }
                }
                engine::stop_core(started.child).await;
            }
            Err(e) => {
                let why = format!("ephemeral sing-box probe core failed: {e:#}");
                for (node, _) in &singbox_nodes {
                    if session.cancelled() { break; }
                    session.done.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let tcping_ms = crate::health::tcp_probe(&node.host, node.port, timeout).await.ok();
                    by_id.insert(node.id.clone(), probe_failure(&node.id, why.clone(), tcping_ms));
                }
            }
        }
    }

    let external_nodes: Vec<(ProxyNode, u16)> = offline
        .iter()
        .filter(|n| !crate::config::is_singbox_family(n))
        .filter_map(|n| ports.get(&n.id).map(|&port| (n.clone(), port)))
        .collect();
    let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(if bulk { 2 } else { 4 }));
    let mut handles = Vec::new();
    for (node, port) in external_nodes {
        let settings = settings.clone();
        let data_dir = state.data_dir.clone();
        let rdir = rdir.clone();
        let semaphore = semaphore.clone();
        let cancel = session.cancel.clone();
        let done = session.done.clone();
        handles.push(tokio::spawn(async move {
            let _permit = semaphore.acquire_owned().await.ok();
            if cancel.load(std::sync::atomic::Ordering::SeqCst) { return None; }
            match engine::start_external_node_capped(
                &node,
                &settings,
                &data_dir,
                rdir.as_deref(),
                port,
                false,
            )
            .await
            {
                Ok(started) => {
                    let result = scanner::probe_node_mode(&node, Some(port), timeout, bulk).await;
                    engine::stop_core(started.child).await;
                    if cancel.load(std::sync::atomic::Ordering::SeqCst) { return None; }
                    done.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Some(result)
                }
                Err(e) => {
                    if cancel.load(std::sync::atomic::Ordering::SeqCst) { return None; }
                    let tcping_ms = crate::health::tcp_probe(&node.host, node.port, timeout).await.ok();
                    done.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Some(probe_failure(
                        &node.id,
                        format!("ephemeral probe core failed: {e:#}"),
                        tcping_ms,
                    ))
                }
            }
        }));
    }
    for h in handles {
        if let Ok(Some(r)) = h.await {
            by_id.insert(r.node_id.clone(), r);
        }
    }

    if bulk || session.cancelled() {
        // Cancelled/skipped nodes return nothing, so their stored ping is
        // preserved instead of being overwritten with a fake timeout.
        // (Bulk keeps results that genuinely completed before cancel;
        // the single-probe caller discards everything when cancelled.)
        nodes.iter().filter_map(|n| by_id.remove(&n.id)).collect()
    } else {
        nodes.iter().map(|n| by_id.remove(&n.id).unwrap_or_else(|| probe_failure(&n.id, "real SOCKS probe did not run".into(), None))).collect()
    }
}

/// Claim the single probe gate (single and bulk share ephemeral cores
/// and stored SOCKS ports, so they must never overlap). Each session
/// gets fresh cancel/progress state.
fn begin_probe(state: &State<'_, AppState>, total: usize) -> Result<ProbeSession, String> {
    let mut gate = state
        .probe_gate
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    gate.try_begin(total)
        .ok_or_else(|| "a profile test is already running".to_string())
}

fn finish_probe(state: &State<'_, AppState>, session: &ProbeSession) {
    let mut gate = state
        .probe_gate
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    gate.finish(session);
}

/// A cancelled single probe persists nothing (its partial/absent result
/// is not a measurement). Bulk keeps only results that genuinely
/// completed before the cancel; cancelled/skipped nodes return nothing.
fn discard_cancelled_probe(bulk: bool, cancelled: bool) -> bool {
    cancelled && !bulk
}

#[tauri::command]
pub async fn probe_node_cmd(
    app: tauri::AppHandle,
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
    let session = begin_probe(&state, 1)?;
    let results = probe_nodes_e2e(&app, &state, vec![node], false, &session).await;
    if discard_cancelled_probe(false, session.cancelled()) {
        finish_probe(&state, &session);
        return Err("profile test cancelled".into());
    }
    let Some(result) = results.into_iter().next() else {
        finish_probe(&state, &session);
        return Err("probe produced no result".into());
    };
    let applied = apply_probe_results(&state, std::slice::from_ref(&result)).await;
    finish_probe(&state, &session);
    applied?;
    Ok(result)
}

/// Persist measured ping/loss/gaming_ready into the store AND to disk
/// (save_store): previously probe_all only mutated memory, so pings
/// vanished on restart, and single-node probe persisted nothing at all.
async fn apply_probe_results(
    state: &State<'_, AppState>,
    results: &[ProbeResult],
) -> Result<(), String> {
    {
        let mut store = state.store.write().await;
        for r in results {
            if let Some(n) = store.nodes.iter_mut().find(|n| n.id == r.node_id) {
                n.latency_ms = r.latency_ms;
                n.loss_percent = r.loss_percent;
                // This path always attempted a real SOCKS probe (live or
                // ephemeral core); TCPing is stored separately, neutrally.
                n.latency_e2e = true;
                n.tcping_ms = r.tcping_ms.unwrap_or(0.0);
                n.ping_stable = r.stable;
                n.jitter_ms = r.jitter_ms;
                n.udp_loss_percent = r.udp_loss_percent;
                n.stability_rounds = r.stability_rounds;
                if r.exit_ip.is_some() {
                    n.exit_ip = r.exit_ip.clone();
                }
                if r.detected_country.is_some() {
                    n.detected_country = r.detected_country.clone();
                }
                n.gaming_ready = r.stable && r.udp_ok
                    && !n
                        .aether
                        .as_ref()
                        .is_some_and(|a| a.tor == Some(true) || a.psiphon == Some(true));
            }
        }
        store.refresh_country_grouping();
    }
    state
        .save_store()
        .await
        .map_err(|e| format!("ping measured but could not be saved: {e}"))
}

#[tauri::command]
pub async fn probe_all(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<Vec<ProbeResult>, String> {
    let nodes = { state.store.read().await.nodes.clone() };
    let (running, active_id) = state.running_node_socks().await;
    let total = nodes.iter().filter(|n| !(running.contains_key(&active_id) && n.id == active_id)).count();
    let session = begin_probe(&state, total)?;
    let results = probe_nodes_e2e(&app, &state, nodes, true, &session).await;
    // Bulk: `results` holds only genuinely completed probes, even after
    // a cancel; cancelled/skipped nodes are absent and keep stored ping.
    let applied = apply_probe_results(&state, &results).await;
    finish_probe(&state, &session);
    applied?;
    Ok(results)
}

#[tauri::command]
pub async fn probe_progress(state: State<'_, AppState>) -> Result<crate::models::ProbeProgress, String> {
    let gate = state
        .probe_gate
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    Ok(gate.progress())
}

#[tauri::command]
pub async fn cancel_probe(state: State<'_, AppState>) -> Result<(), String> {
    let mut gate = state
        .probe_gate
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    gate.cancel();
    Ok(())
}

#[cfg(test)]
mod probe_cancel_tests {
    use super::discard_cancelled_probe;

    #[test]
    fn cancelled_single_probe_persists_nothing() {
        assert!(discard_cancelled_probe(false, true));
        assert!(!discard_cancelled_probe(false, false));
        // Bulk keeps genuinely completed results after a cancel.
        assert!(!discard_cancelled_probe(true, true));
        assert!(!discard_cancelled_probe(true, false));
    }
}

// ---------------------------------------------------------------------------
// App rules / catalog
// ---------------------------------------------------------------------------

/// Coerce a forced-Full service's rule (see `models::forced_full`) to
/// Full + both protocols via config, logging when that changes anything.
/// Battle.net is only coerced while Overwatch is proxied and Battle.net
/// itself is proxied — an explicit Battle.net direct/block is the user's
/// choice and is never overridden here.
fn coerce_forced_full(
    store: &mut Store,
    catalog: &[ServiceApp],
    id: &str,
) {
    let overwatch_proxied = store
        .app_rules
        .get("overwatch2")
        .is_some_and(|r| r.action == RoutingAction::Proxy);
    let region_blocked = catalog
        .iter()
        .find(|svc| svc.id == id)
        .and_then(|svc| svc.region_blocked);
    if !forced_full(id, region_blocked, overwatch_proxied) {
        return;
    }
    let Some(rule) = store.app_rules.get_mut(id) else {
        return;
    };
    if id == "battlenet" && rule.action != RoutingAction::Proxy {
        return;
    }
    if rule.routing_mode != AppRoutingMode::Full
        || rule.tcp_route != ProtocolRoute::Config
        || rule.udp_route != ProtocolRoute::Config
    {
        logs::record(
            LogLevel::Warn,
            "routing",
            format!(
                "{id} is region-blocked/linked: routing coerced to Full \
                 (shunt/gameplay-direct/custom-direct would leak gameplay or voice)"
            ),
        );
    }
    rule.routing_mode = AppRoutingMode::Full;
    rule.tcp_route = ProtocolRoute::Config;
    rule.udp_route = ProtocolRoute::Config;
}

/// Linked enable: Overwatch proxied => Battle.net proxied Full on the
/// same node, so login/voice exit where gameplay does. Called only on
/// the enable transition (or an Overwatch node change while proxied) —
/// never on disable, and a later explicit Battle.net direct stands
/// until the next Overwatch enable/node change.
fn link_battlenet_to_overwatch(store: &mut Store) {
    let node_id = store
        .app_rules
        .get("overwatch2")
        .and_then(|r| r.node_id.clone());
    let mut rule = store.app_rules.get("battlenet").cloned().unwrap_or_default();
    rule.action = RoutingAction::Proxy;
    rule.udp_boost = true;
    rule.node_id = node_id;
    rule.routing_mode = AppRoutingMode::Full;
    rule.tcp_route = ProtocolRoute::Config;
    rule.udp_route = ProtocolRoute::Config;
    rule.tcp_node_id = None;
    rule.udp_node_id = None;
    store.app_rules.insert("battlenet".to_string(), rule);
    logs::record(
        LogLevel::Info,
        "routing",
        "Battle.net linked to Overwatch: proxied Full on the same node (login/voice)".to_string(),
    );
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn set_app_rule(
    app: tauri::AppHandle,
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
    let before = conn_snapshot(&state).await;
    {
        // Unknown service ids were silently stored as dead rules.
        let catalog = state.catalog.read().await;
        // Custom apps are valid before the frontend re-pushes the catalog.
        let is_custom = state
            .store
            .read()
            .await
            .custom_services
            .iter()
            .any(|svc| svc.id == id);
        if !catalog.is_empty() && !is_custom && !catalog.iter().any(|svc| svc.id == id) {
            return Err(format!("unknown app/service: {id}"));
        }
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
        let prev = store.app_rules.get(&id).cloned();
        let mut rule = prev.clone().unwrap_or_default();
        rule.action = action;
        if let Some(v) = udp_boost {
            rule.udp_boost = v;
        }
        if action != RoutingAction::Proxy && udp_boost.is_none() {
            rule.udp_boost = false;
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
        // Linked-enable trigger, judged against the pre-change rule so
        // an explicit Battle.net direct set afterwards is not undone by
        // unrelated Overwatch saves (UDP toggle, mode re-pick, ...).
        let link_battlenet = id == "overwatch2"
            && action == RoutingAction::Proxy
            && (prev.as_ref().is_none_or(|p| p.action != RoutingAction::Proxy)
                || prev.as_ref().and_then(|p| p.node_id.clone()) != rule.node_id);
        store.app_rules.insert(id.clone(), rule);
        coerce_forced_full(&mut store, &catalog, &id);
        if link_battlenet {
            link_battlenet_to_overwatch(&mut store);
        }
    }
    state.save_store().await.map_err(err)?;
    // Assigning an app to a node that is not running starts it via a safe
    // reconnect; in Wintun mode the rules are baked into the sing-box
    // config, so any rule change reconnects. Otherwise hot-refresh.
    let force = state.store.read().await.settings.tun_mode == TunMode::Wintun;
    if let Err(e) = maybe_reconnect(&app, &state, &before, force, "app rule change").await { state.status.write().await.error = Some(e.clone()); logs::record(LogLevel::Error, "tunnel", e); }
    full_state(&state).await
}

#[tauri::command]
pub async fn bulk_app_rule(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    ids: Vec<String>,
    action: RoutingAction,
) -> Result<FullState, String> {
    let before = conn_snapshot(&state).await;
    {
        let catalog = state.catalog.read().await;
        if !catalog.is_empty() {
            if let Some(bad) = ids.iter().find(|id| !catalog.iter().any(|svc| &svc.id == *id)) {
                return Err(format!("unknown app/service: {bad}"));
            }
        }
        let mut store = state.store.write().await;
        // Linked enable in bulk too: proxying Overwatch pulls Battle.net
        // in (same node, Full); bulk direct never touches Battle.net.
        let link_battlenet =
            action == RoutingAction::Proxy && ids.iter().any(|id| id == "overwatch2");
        let mut ids = ids;
        if link_battlenet && !ids.iter().any(|id| id == "battlenet") {
            ids.push("battlenet".to_string());
        }
        for id in &ids {
            let id = id.clone();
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
            if action != RoutingAction::Proxy {
                rule.udp_boost = false;
            }
            if action == RoutingAction::Proxy
                && catalog
                    .iter()
                    .find(|svc| svc.id == id)
                    .is_some_and(|svc| svc.udp_recommended == Some(true))
            {
                rule.udp_boost = true;
            }
            store.app_rules.insert(id, rule);
        }
        for id in &ids {
            coerce_forced_full(&mut store, &catalog, id);
        }
        if link_battlenet {
            link_battlenet_to_overwatch(&mut store);
        }
    }
    state.save_store().await.map_err(err)?;
    let force = state.store.read().await.settings.tun_mode == TunMode::Wintun;
    if let Err(e) = maybe_reconnect(&app, &state, &before, force, "app rule change").await { state.status.write().await.error = Some(e.clone()); logs::record(LogLevel::Error, "tunnel", e); }
    full_state(&state).await
}

#[tauri::command]
pub async fn add_custom_app(
    state: State<'_, AppState>,
    app: ServiceApp,
) -> Result<FullState, String> {
    {
        let catalog = state.catalog.read().await.clone();
        let mut store = state.store.write().await;
        store.add_custom_service_with_catalog(app, &catalog);
    }
    state.save_store().await.map_err(err)?;
    refresh_engine_rules(&state).await;
    full_state(&state).await
}

#[tauri::command]
pub async fn delete_custom_app(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<FullState, String> {
    let before = conn_snapshot(&state).await;
    {
        let mut store = state.store.write().await;
        store.custom_services.retain(|a| a.id != id);
        store.app_rules.remove(&id);
    }
    state.save_store().await.map_err(err)?;
    let force = state.store.read().await.settings.tun_mode == TunMode::Wintun;
    if let Err(e) = maybe_reconnect(&app, &state, &before, force, "app removal").await { state.status.write().await.error = Some(e.clone()); logs::record(LogLevel::Error, "tunnel", e); }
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
        store.toggle_favorite(&id);
    }
    state.save_store().await.map_err(err)?;
    full_state(&state).await
}

#[tauri::command]
pub async fn toggle_node_favorite(state: State<'_, AppState>, id: String) -> Result<FullState, String> {
    { let mut store=state.store.write().await; store.toggle_node_favorite(&id); }
    state.save_store().await.map_err(err)?; full_state(&state).await
}
/// Add-only favorites for bulk organize (scanner): idempotent, so a
/// repeated/already-starred id can never toggle off or duplicate.
#[tauri::command]
pub async fn add_favorites(
    state: State<'_, AppState>,
    ids: Vec<String>,
) -> Result<FullState, String> {
    {
        let mut store = state.store.write().await;
        store.add_favorites(&ids);
    }
    state.save_store().await.map_err(err)?;
    full_state(&state).await
}

// ---------------------------------------------------------------------------
// Routing rules
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn add_rule(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    rule: CustomRule,
) -> Result<FullState, String> {
    let before = conn_snapshot(&state).await;
    {
        let mut store = state.store.write().await;
        store.custom_rules.retain(|r| r.id != rule.id);
        store.custom_rules.insert(0, rule);
    }
    state.save_store().await.map_err(err)?;
    let force = state.store.read().await.settings.tun_mode == TunMode::Wintun;
    if let Err(e) = maybe_reconnect(&app, &state, &before, force, "routing rule change").await { state.status.write().await.error = Some(e.clone()); logs::record(LogLevel::Error, "tunnel", e); }
    full_state(&state).await
}

#[tauri::command]
pub async fn delete_rule(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<FullState, String> {
    let before = conn_snapshot(&state).await;
    {
        let mut store = state.store.write().await;
        store.custom_rules.retain(|r| r.id != id);
    }
    state.save_store().await.map_err(err)?;
    let force = state.store.read().await.settings.tun_mode == TunMode::Wintun;
    if let Err(e) = maybe_reconnect(&app, &state, &before, force, "routing rule change").await { state.status.write().await.error = Some(e.clone()); logs::record(LogLevel::Error, "tunnel", e); }
    full_state(&state).await
}

// ---------------------------------------------------------------------------
// Settings / backup
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn update_settings(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    patch: serde_json::Value,
) -> Result<FullState, String> {
    let before = conn_snapshot(&state).await;
    let old = state.store.read().await.settings.clone();
    let new = {
        let mut store = state.store.write().await;
        // Merge patch into settings via JSON round-trip.
        let mut val = serde_json::to_value(&store.settings).map_err(err)?;
        let obj = patch
            .as_object()
            .ok_or_else(|| "settings patch must be an object".to_string())?;
        let target = val.as_object_mut().ok_or("settings not an object")?;
        for (k, v) in obj {
            if !target.contains_key(k) {
                return Err(format!("unknown setting: {k}"));
            }
            target.insert(k.clone(), v.clone());
        }
        let merged: ProxySettings = serde_json::from_value(val).map_err(err)?;
        // Validate BEFORE persisting: an invalid local_port / tun
        // address / mtu is rejected and the store keeps the old settings.
        merged.validate()?;
        store.settings = merged.clone();
        // A local_port change can collide with assigned node SOCKS ports;
        // repair assignments (the reconnect below restarts the cores).
        store.ensure_node_socks_ports();
        merged
    };
    state.save_store().await.map_err(err)?;

    // Settings the running cores/listener baked in: changing any of these
    // while connected forces a safe reconnect so it actually applies
    // (previously local_port/tunMode changes silently did nothing until
    // the user reconnected by hand, and the engine was just stopped).
    let listener_changed = new.local_port != old.local_port
        || new.local_host != old.local_host
        || new.udp_quic_forward != old.udp_quic_forward;
    let tunnel_changed = new.tun_mode != old.tun_mode
        || new.tun_mtu != old.tun_mtu
        || new.tun_address != old.tun_address;
    // In Wintun mode routing/DNS choices are baked into the sing-box
    // config; in WinDivert mode they hot-swap via refresh_engine_rules.
    let wintun_baked_changed = (new.tun_mode == TunMode::Wintun || old.tun_mode == TunMode::Wintun)
        && (new.routing_mode != old.routing_mode
            || new.dns_mode != old.dns_mode
            || new.remote_dns != old.remote_dns
            || new.lan_bypass != old.lan_bypass
            || new.ipv6_protection != old.ipv6_protection
            || new.kill_switch != old.kill_switch
            || new.strip_default_route_in_split != old.strip_default_route_in_split);
    // DNS is first-class (PassWall2-style): any resolver change while
    // connected reconnects so the new path is what actually resolves.
    let dns_changed = new.dns_mode != old.dns_mode
        || new.remote_dns != old.remote_dns
        || new.direct_dns != old.direct_dns
        || new.direct_dns_strategy != old.direct_dns_strategy;
    // Kill switch rules are armed at connect time in every mode, so
    // toggling it while connected reconnects to arm/remove them for
    // real instead of only flipping the stored setting. (Auto-reconnect
    // needs no reconnect: the session watcher reads it live, including
    // mid-backoff.)
    let kill_switch_changed = new.kill_switch != old.kill_switch;
    let force = listener_changed
        || tunnel_changed
        || wintun_baked_changed
        || dns_changed
        || kill_switch_changed;
    if before.was_active {
        if let Err(e) = maybe_reconnect(&app, &state, &before, force, "settings change").await { state.status.write().await.error = Some(e.clone()); logs::record(LogLevel::Error, "tunnel", e); }
    } else {
        if kill_switch_changed && !new.kill_switch {
            // Rules may persist blocking after a drop; turning the
            // setting off must actually unblock proxied apps.
            remove_kill_switch(&state).await;
            *state.kill_switch_error.write().await = None;
        }
        // Disconnected: keep an already-running mixed proxy on the new
        // listener settings; everything else applies at next connect.
        if listener_changed {
            restart_proxy_if_running(&state).await?;
        }
        refresh_engine_rules(&state).await;
    }
    // Remote enable/port/token changes apply immediately.
    crate::remote::sync(app.clone()).await;
    // Console changes apply immediately too, in its isolated child only.
    crate::console::sync(app.clone()).await;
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
pub async fn import_backup(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    path: String,
) -> Result<FullState, String> {
    let before = conn_snapshot(&state).await;
    let text = std::fs::read_to_string(&path).map_err(err)?;
    let mut store: Store = serde_json::from_str(&text).map_err(err)?;
    store.settings.validate()?;
    store.ensure_unique_node_ids();
    {
        let mut cur = state.store.write().await;
        *cur = store;
        cur.prune_node_refs();
        cur.ensure_node_socks_ports();
    }
    state.save_store().await.map_err(err)?;
    logs::record(LogLevel::Info, "backup", "imported backup");
    // The whole store was replaced: reconnect on the imported state (or
    // disconnect with a clear error if it has no node).
    if let Err(e) = maybe_reconnect(&app, &state, &before, true, "backup import").await { state.status.write().await.error = Some(e.clone()); logs::record(LogLevel::Error, "tunnel", e); }
    crate::remote::sync(app.clone()).await;
    crate::console::sync(app.clone()).await;
    full_state(&state).await
}

#[tauri::command]
pub async fn reset_defaults(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<FullState, String> {
    let before = conn_snapshot(&state).await;
    {
        let mut store = state.store.write().await;
        *store = Store::default();
    }
    state.save_store().await.map_err(err)?;
    // No nodes survive a reset: this disconnects with a clear error
    // instead of leaving the old tunnel serving deleted configs.
    if let Err(e) = maybe_reconnect(&app, &state, &before, true, "reset to defaults").await { state.status.write().await.error = Some(e.clone()); logs::record(LogLevel::Error, "tunnel", e); }
    crate::remote::sync(app.clone()).await;
    crate::console::sync(app.clone()).await;
    full_state(&state).await
}

// ---------------------------------------------------------------------------
// Core install
// ---------------------------------------------------------------------------

/// A core binary changed under a live tunnel: reconnect (forced) so the
/// new binary is what actually serves traffic, instead of the old process
/// running until some unrelated reconnect. Errors surface to the caller.
async fn reconnect_after_core_change(
    app: &tauri::AppHandle,
    state: &State<'_, AppState>,
    before: &ConnSnapshot,
    what: &str,
) -> Result<(), String> {
    maybe_reconnect(app, state, before, true, what).await.map(|_| ())
}

#[tauri::command]
pub async fn install_core_cmd(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    engine: CoreEngine,
) -> Result<String, String> {
    let spec = engine::spec_for(engine).ok_or("this engine has no downloadable core")?;
    let before = conn_snapshot(&state).await;
    // Explicit Settings reinstall = back to the pinned core (clears any
    // user-chosen update marker).
    let path = engine::install_core(&spec, &state.data_dir, true)
        .await
        .map_err(err)?;
    logs::record(
        LogLevel::Info,
        "core",
        format!("installed {} at {}", spec.bin_name, path.display()),
    );
    reconnect_after_core_change(&app, &state, &before, "core reinstall").await?;
    Ok(path.to_string_lossy().to_string())
}

/// Open an external http(s) URL in the system browser. Tauri webviews do
/// not navigate target=_blank links, so every hyperlink in the UI was
/// dead; the frontend intercepts clicks and calls this instead. Only
/// http/https is accepted, and the URL is passed as a single argv (never
/// through a shell) except on Windows where `start` needs cmd — there the
/// URL is validated to contain no shell metacharacters first.
#[tauri::command]
pub fn open_external_url(url: String) -> Result<(), String> {
    let parsed = url::Url::parse(&url).map_err(|e| format!("invalid url: {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("only http(s) urls can be opened".into());
    }
    #[cfg(windows)]
    {
        if url.chars().any(|c| matches!(c, '"' | '&' | '|' | '^' | '<' | '>' | '%')) {
            return Err("url contains characters that cannot be opened safely".into());
        }
        crate::proc::std_command("cmd")
            .args(["/C", "start", "", &url])
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    #[cfg(target_os = "macos")]
    crate::proc::std_command("open")
        .arg(&url)
        .spawn()
        .map_err(|e| e.to_string())?;
    #[cfg(all(unix, not(target_os = "macos")))]
    crate::proc::std_command("xdg-open")
        .arg(&url)
        .spawn()
        .map_err(|e| e.to_string())?;
    Ok(())
}


#[tauri::command]
pub async fn import_core_from_file(app: tauri::AppHandle, state: State<'_, AppState>, engine: CoreEngine, path: String) -> Result<String, String> {
    let spec = engine::spec_for(engine).ok_or("this engine has no downloadable core")?;
    let bytes = std::fs::read(&path).map_err(|e| format!("cannot read {path}: {e}"))?;
    let name = std::path::Path::new(&path).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or(path.clone());
    let before = conn_snapshot(&state).await;
    let dest = engine::import_core_bytes(&spec, &state.data_dir, &name, &bytes).await.map_err(err)?;
    reconnect_after_core_change(&app, &state, &before, "core import").await?;
    Ok(dest.to_string_lossy().to_string())
}

#[tauri::command]
pub async fn import_core_bytes(app: tauri::AppHandle, state: State<'_, AppState>, engine: CoreEngine, file_name: String, data_base64: String) -> Result<String, String> {
    use base64::Engine as _;
    let spec = engine::spec_for(engine).ok_or("this engine has no downloadable core")?;
    let bytes = base64::engine::general_purpose::STANDARD.decode(data_base64.trim())
        .map_err(|e| format!("invalid file data: {e}"))?;
    let before = conn_snapshot(&state).await;
    let dest = engine::import_core_bytes(&spec, &state.data_dir, &file_name, &bytes).await.map_err(err)?;
    reconnect_after_core_change(&app, &state, &before, "core import").await?;
    Ok(dest.to_string_lossy().to_string())
}

#[tauri::command]
pub async fn check_core_update(state: State<'_, AppState>, engine: CoreEngine) -> Result<serde_json::Value, String> {
    let spec = engine::spec_for(engine).ok_or("this engine has no downloadable core")?;
    let found = engine::find_core(&spec, &state.data_dir, None);
    let installed = match &found { Some(p) => engine::core_version(p, spec.engine).await, None => None };
    let latest = engine::latest_core_tag(&spec).await.map_err(err)?;
    let latest_num = latest.trim_start_matches('v');
    let update_available = installed.as_deref().is_none_or(|v| !v.contains(latest_num));
    Ok(serde_json::json!({
        "engine": format!("{:?}", spec.engine),
        "installedVersion": installed,
        "pinnedTag": spec.pinned_tag,
        "latestTag": latest,
        "updateAvailable": update_available,
    }))
}

#[tauri::command]
pub async fn update_core(app: tauri::AppHandle, state: State<'_, AppState>, engine: CoreEngine) -> Result<String, String> {
    let spec = engine::spec_for(engine).ok_or("this engine has no downloadable core")?;
    let before = conn_snapshot(&state).await;
    let dest = engine::update_core(&spec, &state.data_dir).await.map_err(err)?;
    reconnect_after_core_change(&app, &state, &before, "core update").await?;
    Ok(dest.to_string_lossy().to_string())
}

#[tauri::command]
pub async fn core_status(app: tauri::AppHandle, state: State<'_, AppState>) -> Result<Vec<serde_json::Value>, String> {
    let rdir = resource_dir(&app);
    engine::install_bundled_cores(&state.data_dir, rdir.as_deref());
    let mut out = Vec::new();
    for spec in [engine::XRAY, engine::SINGBOX, engine::AETHER, engine::PATTN] {
        let found = engine::find_core(&spec, &state.data_dir, rdir.as_deref());
        let version = match &found {
            Some(path) => engine::core_version(path, spec.engine).await,
            None => None,
        };
        out.push(serde_json::json!({
            "engine": format!("{:?}", spec.engine),
            "bin": spec.bin_name,
            "installed": found.is_some(),
            "path": found.map(|p| p.to_string_lossy().to_string()),
            "pinnedTag": spec.pinned_tag,
            "bundled": matches!(spec.engine, crate::models::CoreEngine::Xray | crate::models::CoreEngine::SingBox),
            "version": version,
            "versionOk": version
                .as_deref()
                .is_some_and(|v| engine::version_acceptable(&spec, &state.data_dir, v)),
            "userChosenVersion": engine::user_chosen_version(&spec, &state.data_dir),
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
        .no_proxy()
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


fn og_image(html: &str) -> Option<String> {
    for needle in ["og:image\" content=\"", "og:image' content='"] {
        if let Some(pos) = html.find(needle) {
            let rest = &html[pos + needle.len()..];
            let end = rest.find(['"', '\''])?;
            let u = &rest[..end];
            if u.starts_with("http") || u.starts_with("//") || u.starts_with('/') { return Some(u.to_string()); }
        }
    }
    // content-before-property ordering
    if let Some(pos) = html.find("og:image") {
        let start = html[..pos].rfind("content=\"")?;
        let rest = &html[start + 9..];
        let end = rest.find('"')?;
        return Some(rest[..end].to_string());
    }
    None
}

/// Artwork retry: the webview <img> load already tried one path (direct, or
/// via the Windows system proxy when that is on). When every candidate
/// failed there, fetch once more from the backend on BOTH paths — direct
/// (no_proxy) first, then through the mixed proxy / active node — so a CDN
/// blocked on one path still resolves on the other, and vice versa.
/// Success is cached on disk (banners/<id>.img) and returned as a data URL;
/// exactly one backend pass per call, no retry loop.
#[tauri::command]
pub async fn fetch_artwork(
    state: State<'_, AppState>,
    id: String,
    urls: Vec<String>,
    wiki_title: Option<String>,
    name: Option<String>,
    domain: Option<String>,
    steam_app_id: Option<u64>,
) -> Result<Option<String>, String> {
    // Throttle: max 4 artwork fetches in flight (startup stampede guard).
    static ART_SEM: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
    let _permit = ART_SEM.get_or_init(|| tokio::sync::Semaphore::new(4))
        .acquire().await.map_err(err)?;
    let dir = state.data_dir.join("banners");
    std::fs::create_dir_all(&dir).map_err(err)?;
    let cache_path = dir.join(format!("{}.img", safe_icon_key(&id)));
    if let Ok(bytes) = std::fs::read(&cache_path) {
        if let Some(u) = image_data_url(&bytes) { return Ok(Some(u)); }
    }
    let mut candidates: Vec<String> = urls.into_iter()
        .filter(|u| u.starts_with("https://")).collect();
    candidates.dedup();
    let local_port = state.store.read().await.settings.local_port;
    let connected = state.status.read().await.status == ConnStatus::Connected;
    let mut clients = vec![reqwest::Client::builder().no_proxy()
        .user_agent("px2proxy").timeout(std::time::Duration::from_secs(15))
        .build().map_err(err)?];
    if connected {
        if let Ok(proxy) = reqwest::Proxy::all(format!("http://127.0.0.1:{local_port}")) {
            if let Ok(c) = reqwest::Client::builder().proxy(proxy)
                .user_agent("px2proxy").timeout(std::time::Duration::from_secs(15)).build() {
                clients.push(c);
            }
        }
    }
    for client in &clients {
        let mut urls_try = candidates.clone();
        // Alternate DB lookup on the same path when no direct candidate.
        if let Some(title) = &wiki_title {
            let api = format!("https://en.wikipedia.org/api/rest_v1/page/summary/{}",
                title.replace(' ', "%20"));
            if let Ok(resp) = client.get(&api).header("accept", "application/json").send().await {
                if let Ok(j) = resp.json::<serde_json::Value>().await {
                    for k in ["originalimage", "thumbnail"] {
                        if let Some(u) = j[k]["source"].as_str() { urls_try.push(u.to_string()); }
                    }
                }
            }
        }
        // SteamDB page og:image (keyless; SteamGridDB API needs a key, so
        // it is only used when PX2PROXY_STEAMGRIDDB_KEY is set in env).
        if let Some(app_id) = steam_app_id {
            let page = format!("https://steamdb.info/app/{app_id}/");
            if let Ok(resp) = client.get(&page).send().await {
                if let Ok(html) = resp.text().await {
                    if let Some(u) = og_image(&html) { urls_try.push(u); }
                }
            }
            if let Ok(key) = std::env::var("PX2PROXY_STEAMGRIDDB_KEY") {
                if !key.trim().is_empty() {
                    let api = format!("https://www.steamgriddb.com/api/v2/grids/steam/{app_id}?dimensions=920x430,460x215&types=static");
                    if let Ok(resp) = client.get(&api).bearer_auth(key.trim()).send().await {
                        if let Ok(j) = resp.json::<serde_json::Value>().await {
                            if let Some(arr) = j["data"].as_array() {
                                for item in arr.iter().take(3) {
                                    if let Some(u) = item["url"].as_str() { urls_try.push(u.to_string()); }
                                }
                            }
                        }
                    }
                }
            }
        }
        // Official site og:image as poster source for non-game apps.
        if let Some(d) = &domain {
            let host = d.trim().trim_start_matches("https://").trim_start_matches("http://").split('/').next().unwrap_or("");
            if host.contains('.') {
                if let Ok(resp) = client.get(format!("https://{host}/")).send().await {
                    if let Ok(html) = resp.text().await {
                        if let Some(u) = og_image(&html) {
                            urls_try.push(if u.starts_with("https://") { u } else if u.starts_with("//") { format!("https:{u}") } else { format!("https://{host}/{}", u.trim_start_matches('/')) });
                        }
                    }
                }
            }
        }
        let _ = &name;
        for url in &urls_try {
            if !url.starts_with("https://") { continue; }
            let Ok(resp) = client.get(url.as_str()).send().await else { continue };
            if !resp.status().is_success() { continue; }
            if resp.content_length().map(|n| n > 4 * 1024 * 1024).unwrap_or(false) { continue; }
            let Ok(bytes) = resp.bytes().await else { continue };
            if bytes.len() > 4 * 1024 * 1024 { continue; }
            if let Some(data_url) = image_data_url(&bytes) {
                let _ = std::fs::write(&cache_path, &bytes[..]);
                return Ok(Some(data_url));
            }
        }
    }
    Ok(None)
}

// --- User custom icon/poster per app (stored in app data, Remote-safe) ---
#[derive(serde::Serialize, serde::Deserialize, Default, Clone)]
#[serde(rename_all="camelCase")]
pub struct CustomArtwork { #[serde(skip_serializing_if="Option::is_none")] pub icon: Option<String>, #[serde(skip_serializing_if="Option::is_none")] pub poster: Option<String> }
fn custom_art_path(state:&State<'_,AppState>,id:&str,kind:&str)->Result<std::path::PathBuf,String>{
 if kind!="icon"&&kind!="poster"{return Err("kind must be icon or poster".into())}
 let dir=state.data_dir.join("custom-art"); std::fs::create_dir_all(&dir).map_err(err)?;
 Ok(dir.join(format!("{}-{}.img",safe_icon_key(id),kind)))}
#[tauri::command]
pub async fn get_custom_artwork(state:State<'_,AppState>)->Result<std::collections::HashMap<String,CustomArtwork>,String>{
 let dir=state.data_dir.join("custom-art"); let mut out:std::collections::HashMap<String,CustomArtwork>=Default::default();
 if let Ok(rd)=std::fs::read_dir(&dir){for e in rd.flatten(){let name=e.file_name().to_string_lossy().to_string();
  for kind in ["icon","poster"]{if let Some(id)=name.strip_suffix(&format!("-{kind}.img")){
   if let Ok(b)=std::fs::read(e.path()){if let Some(u)=image_data_url(&b){let en=out.entry(id.to_string()).or_default();
    if kind=="icon"{en.icon=Some(u)}else{en.poster=Some(u)}}}}}}}
 Ok(out)}
#[tauri::command]
pub async fn set_custom_artwork(state:State<'_,AppState>,id:String,kind:String,data_base64:Option<String>,url:Option<String>)->Result<String,String>{
 let bytes:Vec<u8>=if let Some(b64)=data_base64.filter(|v|!v.trim().is_empty()){
   use base64::Engine; base64::engine::general_purpose::STANDARD.decode(b64.trim()).map_err(|e|format!("invalid image data: {e}"))?
 } else if let Some(u)=url.filter(|v|!v.trim().is_empty()){
   let u=u.trim().to_string(); if !u.starts_with("https://"){return Err("image URL must start with https://".into())}
   let local_port=state.store.read().await.settings.local_port;
   let connected=state.status.read().await.status==ConnStatus::Connected;
   let mut clients=vec![reqwest::Client::builder().no_proxy().user_agent("px2proxy").timeout(std::time::Duration::from_secs(20)).build().map_err(err)?];
   if connected{if let Ok(px)=reqwest::Proxy::all(format!("http://127.0.0.1:{local_port}")){
     if let Ok(c)=reqwest::Client::builder().proxy(px).user_agent("px2proxy").timeout(std::time::Duration::from_secs(20)).build(){clients.push(c)}}}
   let mut got=None; let mut last=String::new();
   for c in &clients{match c.get(&u).send().await{Ok(r) if r.status().is_success()=>{
      match r.bytes().await{Ok(b)=>{got=Some(b.to_vec());break}Err(e)=>last=e.to_string()}}
     Ok(r)=>last=format!("HTTP {}",r.status()),Err(e)=>last=e.to_string()}}
   got.ok_or_else(||format!("could not download image (direct and via proxy): {last}"))?
 } else {return Err("choose an image file or paste an https image URL".into())};
 if bytes.len()>8*1024*1024{return Err("image is larger than 8 MB".into())}
 let data_url=image_data_url(&bytes).ok_or("file is not a supported image (png/jpg/webp/gif/svg/ico)")?;
 std::fs::write(custom_art_path(&state,&id,&kind)?,&bytes).map_err(err)?;
 Ok(data_url)}
#[tauri::command]
pub async fn reset_custom_artwork(state:State<'_,AppState>,id:String,kind:Option<String>)->Result<(),String>{
 let kinds:Vec<&str>=match kind.as_deref(){Some("icon")=>vec!["icon"],Some("poster")=>vec!["poster"],_=>vec!["icon","poster"]};
 for k in kinds{let _=std::fs::remove_file(custom_art_path(&state,&id,k)?);}
 Ok(())}

// ---------------------------------------------------------------------------
// Diagnostics — per-node probes, DNS-path check, redacted support bundle
// (implementation in crate::diagnostics; appended here so the command
// surface stays in one file)
// ---------------------------------------------------------------------------

/// Run the full diagnostics report: every running node probed through its
/// own SOCKS port (latency / UDP / exit IP+country), direct exit for
/// comparison, and the remote-vs-direct DNS answer check.
#[tauri::command]
pub async fn run_diagnostics(
    state: State<'_, AppState>,
) -> Result<crate::diagnostics::DiagnosticsReport, String> {
    let status = state.status.read().await.clone();
    // The remote-DNS check queries through the local mixed proxy, whose
    // upstream is the active node. Make sure it is up with current
    // settings when connected; disconnected it must NOT be started here,
    // or the "remote" query would silently go direct.
    if status.status == ConnStatus::Connected {
        let _ = ensure_proxy(&state).await;
    }
    let store = state.store.read().await.clone();
    Ok(crate::diagnostics::run(&store, &status).await)
}

/// The redacted support bundle as JSON text (for copy-to-clipboard).
/// Node URIs/passwords/UUIDs/keys are omitted and logs are scrubbed;
/// see `diagnostics::bundle_json`.
#[tauri::command]
pub async fn get_diagnostics_bundle(state: State<'_, AppState>) -> Result<String, String> {
    let store = state.store.read().await.clone();
    let status = state.status.read().await.clone();
    Ok(crate::diagnostics::bundle_json(
        &store,
        &status,
        &logs::snapshot(),
    ))
}

/// Write the same redacted bundle to `path` (chosen via the save dialog).
#[tauri::command]
pub async fn export_diagnostics(state: State<'_, AppState>, path: String) -> Result<(), String> {
    let bundle = get_diagnostics_bundle(state).await?;
    std::fs::write(&path, bundle).map_err(err)?;
    // No path in the log line: it can contain the user's name, and this
    // log may itself end up in a shared bundle.
    logs::record(LogLevel::Info, "diagnostics", "diagnostics bundle exported");
    Ok(())
}

#[cfg(test)]
mod port_conflict_tests {
    use super::*;
    #[test]
    fn netstat_owner_parsed() {
        let t = "  TCP    127.0.0.1:2080       0.0.0.0:0              LISTENING       4242\n  TCP    127.0.0.1:2081       0.0.0.0:0              LISTENING       99\n";
        assert_eq!(parse_netstat_owner(t, 2080), Some(4242));
        assert_eq!(parse_netstat_owner(t, 9999), None);
    }
    #[test]
    fn own_orphan_only_ours() {
        let data = std::path::Path::new(r"C:\Users\x\AppData\Roaming\ir.peditx.px2proxy");
        let own = PortOwner { pid: 1, name: "xray.exe".into(), path: r"C:\Users\x\AppData\Roaming\ir.peditx.px2proxy\cores\xray.exe".into() };
        assert!(own.is_own_orphan(data));
        let foreign = PortOwner { pid: 2, name: "xray.exe".into(), path: r"D:\tools\xray.exe".into() };
        assert!(!foreign.is_own_orphan(data));
        let other = PortOwner { pid: 3, name: "v2rayN.exe".into(), path: r"D:\v2rayN.exe".into() };
        assert!(!other.is_own_orphan(data));
    }
    #[test]
    fn fallback_skips_reserved() {
        let c = fallback_candidates(2080, &[2081, 2182, 9191]);
        assert_eq!(c[0], 2083); // 2081 reserved, 2082+100=2182 reserved
        assert!(!c.contains(&9191));
    }
}
