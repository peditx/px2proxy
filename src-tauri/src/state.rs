//! Shared application state.
use crate::models::{ConnStatusPayload, HealthSnapshot, ServiceApp, Store};
use crate::proxy::{RunningProxy, UpstreamRef};
use crate::store::StoreFile;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::{broadcast, Mutex, RwLock};

/// One managed core child process.
///
/// The main sing-box process carries every sing-box-family node (plus the
/// TUN in Wintun mode) and has `node_id: None`; each Xray/PattN/Aether node
/// runs as its own process with `node_id: Some(id)`.
pub struct CoreSession {
    pub node_id: Option<String>,
    pub core: String,
    pub child: Option<tokio::process::Child>,
    /// This process's SOCKS5 inbound, when it serves exactly one node.
    /// The main sing-box serves many; see `TunnelState::node_socks`.
    pub socks_port: Option<u16>,
    pub http_port: Option<u16>,
    pub log_tail: Arc<Mutex<Vec<String>>>,
}

impl CoreSession {
    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().and_then(|c| c.id())
    }
    pub fn is_main(&self) -> bool {
        self.node_id.is_none()
    }
}

/// Everything live while connected: all core processes, the SOCKS port of
/// every node that actually started, and which node is the active/default.
pub struct TunnelState {
    pub active_node_id: String,
    /// Running nodes only: node id -> 127.0.0.1 SOCKS5 port.
    pub node_socks: HashMap<String, u16>,
    pub sessions: Vec<CoreSession>,
    /// True when the active node lives in the main sing-box process, so its
    /// death is fatal for the connection gate.
    pub active_in_main: bool,
    pub started_at_ms: i64,
}

impl TunnelState {
    pub fn core_pids(&self) -> Vec<u32> {
        self.sessions.iter().filter_map(|s| s.pid()).collect()
    }
}

/// The running WinDivert per-app engine + everything needed to attribute its
/// traffic back to catalog services.
#[cfg(windows)]
pub struct EngineSession {
    pub engine: crate::windivert::capture::WdEngine,
    /// Service id -> (bytes_up, bytes_down) when the engine started, so the
    /// flushed totals add to the user's historical counters instead of
    /// replacing them.
    pub baseline: std::collections::HashMap<String, (u64, u64)>,
    pub flush_task: tokio::task::JoinHandle<()>,
}

/// Windows system-proxy values as they were before we overwrote them
/// (SystemProxy tun mode), so disconnect can restore them exactly.
/// `None` fields mean the registry value did not exist.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemProxyBackup {
    pub proxy_enable: Option<u32>,
    pub proxy_server: Option<String>,
    pub proxy_override: Option<String>,
}

pub struct AppState {
    pub data_dir: PathBuf,
    pub store_file: StoreFile,
    pub store: RwLock<Store>,
    pub proxy: Mutex<Option<RunningProxy>>,
    /// (host, port, udp_enabled) the mixed proxy was started with, so a
    /// settings change can restart it instead of silently keeping the old
    /// listener. None when it has never run.
    pub proxy_cfg: Mutex<Option<(String, u16, bool)>>,
    pub upstream: UpstreamRef,
    pub tunnel: Mutex<Option<TunnelState>>,
    /// Catalog pushed by the UI (built-in services + custom ones).
    pub catalog: RwLock<Vec<ServiceApp>>,
    #[cfg(windows)]
    pub engine: Mutex<Option<EngineSession>>,
    pub status: RwLock<ConnStatusPayload>,
    /// Set while WE own the Windows system proxy; restored on disconnect.
    pub system_proxy_backup: Mutex<Option<SystemProxyBackup>>,
    pub health: RwLock<HealthSnapshot>,
    pub log_tx: broadcast::Sender<crate::models::LogEntry>,
    /// True after the user explicitly disconnects, until the next manual
    /// (or settings/mutation-triggered) connect. Auto-reconnect must
    /// never resurrect a connection the user just killed.
    pub user_disconnect: AtomicBool,
    /// Bumped on every user-intent change (manual connect, user
    /// disconnect, mutation-triggered reconnect). Gate watchers and the
    /// auto-reconnect loop capture it and abort when it moves, so a
    /// stale watcher can never fight the user's latest action.
    pub connect_generation: AtomicU64,
    /// Kill-switch firewall rules are created (armed) right now. Mirrors
    /// `ConnStatusPayload::kill_switch_active`; kept in state so cleanup
    /// paths can tell live rules from crash leftovers.
    pub kill_switch_active: AtomicBool,
    /// Last kill-switch arm failure, surfaced via status payload.
    pub kill_switch_error: RwLock<Option<String>>,
    pub probe_running: AtomicBool,
    pub probe_cancel: Arc<AtomicBool>,
    pub probe_done: Arc<AtomicUsize>,
    pub probe_total: AtomicUsize,
}

impl AppState {
    pub fn new(data_dir: PathBuf) -> Self {
        let store_file = StoreFile::new(&data_dir);
        let store = store_file.load().unwrap_or_default();
        let (log_tx, _) = broadcast::channel(256);
        crate::logs::init(log_tx.clone());
        Self {
            data_dir,
            store_file,
            store: RwLock::new(store),
            proxy: Mutex::new(None),
            proxy_cfg: Mutex::new(None),
            upstream: Arc::new(RwLock::new(crate::proxy::Upstream::Direct)),
            tunnel: Mutex::new(None),
            catalog: RwLock::new(Vec::new()),
            #[cfg(windows)]
            engine: Mutex::new(None),
            status: RwLock::new(ConnStatusPayload::default()),
            system_proxy_backup: Mutex::new(None),
            health: RwLock::new(HealthSnapshot::default()),
            log_tx,
            user_disconnect: AtomicBool::new(false),
            connect_generation: AtomicU64::new(0),
            kill_switch_active: AtomicBool::new(false),
            kill_switch_error: RwLock::new(None),
            probe_running: AtomicBool::new(false),
            probe_cancel: Arc::new(AtomicBool::new(false)),
            probe_done: Arc::new(AtomicUsize::new(0)),
            probe_total: AtomicUsize::new(0),
        }
    }

    /// Current user-intent generation (see `connect_generation`).
    pub fn generation(&self) -> u64 {
        self.connect_generation.load(Ordering::SeqCst)
    }

    /// Record a user-initiated connect intent: clears the disconnect
    /// latch and invalidates watchers/reconnect loops from before it.
    /// Returns the new generation.
    pub fn note_user_connect(&self) -> u64 {
        self.user_disconnect.store(false, Ordering::SeqCst);
        self.connect_generation.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Record a user-initiated disconnect: latches `user_disconnect` so
    /// auto-reconnect aborts, and invalidates stale watchers.
    pub fn note_user_disconnect(&self) -> u64 {
        self.user_disconnect.store(true, Ordering::SeqCst);
        self.connect_generation.fetch_add(1, Ordering::SeqCst) + 1
    }

    pub fn user_disconnected(&self) -> bool {
        self.user_disconnect.load(Ordering::SeqCst)
    }

    pub async fn save_store(&self) -> anyhow::Result<()> {
        let store = self.store.read().await;
        self.store_file.save(&store)
    }

    /// Running node SOCKS ports + active node id, for rule building/probes.
    /// Empty map when disconnected.
    pub async fn running_node_socks(&self) -> (HashMap<String, u16>, String) {
        match self.tunnel.lock().await.as_ref() {
            Some(t) => (t.node_socks.clone(), t.active_node_id.clone()),
            None => {
                let active = self.store.read().await.active_node_id.clone();
                (HashMap::new(), active)
            }
        }
    }
}
