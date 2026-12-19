//! Shared application state.
use crate::models::{ConnStatus, ConnStatusPayload, HealthSnapshot, Store};
use crate::proxy::{RunningProxy, UpstreamRef};
use crate::store::StoreFile;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::{broadcast, Mutex, RwLock};

/// A live tunnel: the managed core child process + its local ports.
pub struct TunnelSession {
    pub node_id: String,
    pub core: String,
    pub child: Option<tokio::process::Child>,
    /// Core's local SOCKS5 inbound (TCP+UDP) the mixed proxy chains to.
    pub socks_port: Option<u16>,
    /// Core's local HTTP inbound (TCP only).
    pub http_port: Option<u16>,
    pub started_at_ms: i64,
    pub log_tail: Arc<Mutex<Vec<String>>>,
}

pub struct AppState {
    pub data_dir: PathBuf,
    pub store_file: StoreFile,
    pub store: RwLock<Store>,
    pub proxy: Mutex<Option<RunningProxy>>,
    pub upstream: UpstreamRef,
    pub tunnel: Mutex<Option<TunnelSession>>,
    pub status: RwLock<ConnStatusPayload>,
    pub health: RwLock<HealthSnapshot>,
    pub log_tx: broadcast::Sender<crate::models::LogEntry>,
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
            upstream: Arc::new(RwLock::new(crate::proxy::Upstream::Direct)),
            tunnel: Mutex::new(None),
            status: RwLock::new(ConnStatusPayload {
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
            }),
            health: RwLock::new(HealthSnapshot::default()),
            log_tx,
        }
    }

    pub async fn save_store(&self) -> anyhow::Result<()> {
        let store = self.store.read().await;
        self.store_file.save(&store)
    }
}