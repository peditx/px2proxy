//! Shared application state.
use crate::models::{ConnStatusPayload, HealthSnapshot, ProbeProgress, ServiceApp, Store};
use crate::proxy::{RunningProxy, UpstreamRef};
use crate::store::StoreFile;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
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

/// Handle for the one profile-probe session allowed at a time.
///
/// Single-node and bulk probes share ephemeral cores and the same stored
/// SOCKS ports, so they must never overlap. Each admitted session gets
/// fresh cancel/progress atomics: a cancel left over from an earlier bulk
/// test can therefore never poison the next single probe (which used to
/// synthesize and persist a fake loss=100), and a rejected concurrent
/// probe cannot reset the running session's progress.
#[derive(Clone)]
pub struct ProbeSession {
    id: u64,
    pub cancel: Arc<AtomicBool>,
    pub done: Arc<AtomicUsize>,
}

impl ProbeSession {
    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }
}

struct ActiveProbe {
    id: u64,
    total: usize,
    cancel: Arc<AtomicBool>,
    done: Arc<AtomicUsize>,
}

#[derive(Default)]
pub struct ProbeGate {
    next_id: u64,
    active: Option<ActiveProbe>,
    /// Last finished session, kept only so progress polling can report
    /// its final done/total/cancelled state after it ends.
    last: Option<ActiveProbe>,
}

impl ProbeGate {
    /// Admit a probe session, or `None` when one is already running.
    pub fn try_begin(&mut self, total: usize) -> Option<ProbeSession> {
        if self.active.is_some() {
            return None;
        }
        self.next_id += 1;
        let session = ProbeSession {
            id: self.next_id,
            cancel: Arc::new(AtomicBool::new(false)),
            done: Arc::new(AtomicUsize::new(0)),
        };
        self.active = Some(ActiveProbe {
            id: session.id,
            total,
            cancel: session.cancel.clone(),
            done: session.done.clone(),
        });
        Some(session)
    }

    /// Release the gate. A stale session finishing late cannot release
    /// a newer session's gate.
    pub fn finish(&mut self, session: &ProbeSession) {
        if self.active.as_ref().is_some_and(|a| a.id == session.id) {
            self.last = self.active.take();
        }
    }

    pub fn cancel(&mut self) {
        if let Some(active) = &self.active {
            active.cancel.store(true, Ordering::SeqCst);
        }
    }

    pub fn progress(&self) -> ProbeProgress {
        match self.active.as_ref().or(self.last.as_ref()) {
            Some(p) => ProbeProgress {
                running: self.active.is_some(),
                done: p.done.load(Ordering::SeqCst),
                total: p.total,
                cancelled: p.cancel.load(Ordering::SeqCst),
            },
            None => ProbeProgress::default(),
        }
    }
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
    pub probe_gate: StdMutex<ProbeGate>,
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
            probe_gate: StdMutex::new(ProbeGate::default()),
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

#[cfg(test)]
mod probe_gate_tests {
    use super::*;

    #[test]
    fn single_and_bulk_probes_are_mutually_exclusive() {
        let mut gate = ProbeGate::default();
        let bulk = gate.try_begin(105).expect("first probe admitted");
        // A single probe (and a second bulk) must be rejected, not share
        // ephemeral cores/ports/cancel/progress with the running bulk.
        assert!(gate.try_begin(1).is_none());
        assert!(gate.try_begin(105).is_none());
        gate.finish(&bulk);
        assert!(gate.try_begin(1).is_some());
    }

    #[test]
    fn stale_cancel_never_poisons_next_probe() {
        let mut gate = ProbeGate::default();
        let bulk = gate.try_begin(105).unwrap();
        gate.cancel();
        assert!(bulk.cancelled());
        gate.finish(&bulk);
        // Regression: the next single probe starts un-cancelled, with
        // fresh progress, instead of inheriting loss=100.
        let single = gate.try_begin(1).unwrap();
        assert!(!single.cancelled());
        assert_eq!(single.done.load(Ordering::SeqCst), 0);
        let progress = gate.progress();
        assert!(progress.running && !progress.cancelled && progress.total == 1);
    }

    #[test]
    fn cancel_without_running_probe_is_noop_and_stale_finish_is_safe() {
        let mut gate = ProbeGate::default();
        gate.cancel();
        let first = gate.try_begin(1).unwrap();
        assert!(!first.cancelled());
        gate.finish(&first);
        let second = gate.try_begin(1).unwrap();
        gate.finish(&first); // stale: must not release second's gate
        assert!(gate.try_begin(1).is_none());
        gate.finish(&second);
        assert!(gate.try_begin(1).is_some());
    }
}
