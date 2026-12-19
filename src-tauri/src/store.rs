//! JSON persistence for the whole store (`store.json` in app data dir).
use crate::models::Store;
use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

pub struct StoreFile {
    pub path: PathBuf,
}

impl StoreFile {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            path: data_dir.join("store.json"),
        }
    }

    pub fn load(&self) -> Result<Store> {
        let mut store = if !self.path.exists() {
            Store::default()
        } else {
            let raw = fs::read_to_string(&self.path)
                .with_context(|| format!("read {}", self.path.display()))?;
            serde_json::from_str(&raw).context("parse store.json")?
        };
        if self.migrate(&mut store) {
            let _ = self.save(&store);
        }
        Ok(store)
    }

    /// One-time cleanup of demo data fabricated by early builds, plus seeding
    /// of the zero-config WARP node so the app works out of the box. Returns
    /// true when the store changed (and must be re-saved).
    fn migrate(&self, store: &mut Store) -> bool {
        let mut changed = false;
        // v0.3.0 shipped preset nodes/subscriptions pointing at
        // `px2proxy.net` — a domain that never resolved. Connecting to them
        // blackholed every routed app (it looked like a network hijack), so
        // they are removed from persisted stores.
        let n0 = store.nodes.len();
        store.nodes.retain(|n| !n.host.ends_with("px2proxy.net"));
        changed |= store.nodes.len() != n0;
        let s0 = store.subscriptions.len();
        store.subscriptions.retain(|s| !s.url.contains("px2proxy.net"));
        changed |= store.subscriptions.len() != s0;
        if !store.nodes.is_empty() && !store.nodes.iter().any(|n| n.id == store.active_node_id) {
            store.active_node_id = String::new();
            changed = true;
        }
        // An empty store gets the Cloudflare WARP (Aether) node: a real,
        // server-free option that works the moment the app is installed.
        if store.nodes.is_empty() {
            store.nodes.push(aether_warp_node());
            store.active_node_id = "aether-warp".to_string();
            changed = true;
        }
        changed
    }

    pub fn save(&self, store: &Store) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = self.path.with_extension("json.tmp");
        let body = serde_json::to_string_pretty(store)?;
        fs::write(&tmp, body)?;
        fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

/// The seeded out-of-the-box node: Aether is a standalone WARP client — no
/// server to configure, it registers an identity with Cloudflare and serves
/// SOCKS5 locally.
fn aether_warp_node() -> crate::models::ProxyNode {
    use crate::models::{CoreEngine, ImportSource, ProtocolType, ProxyNode, Region};
    ProxyNode {
        id: "aether-warp".to_string(),
        name: "Cloudflare WARP (Aether)".to_string(),
        country: "Cloudflare".to_string(),
        city: "WARP".to_string(),
        region: Region::Other,
        protocol: ProtocolType::Vless,
        core: CoreEngine::Aether,
        host: "warp.cloudflare.com".to_string(),
        port: 2408,
        latency_ms: 0.0,
        loss_percent: 0.0,
        load_percent: 0.0,
        gaming_ready: true,
        source: Some(ImportSource::Preset),
        subscription_id: None,
        uri: None,
        raw_config: None,
        manual_fields: None,
        is_custom: false,
    }
}