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

    /// One-time cleanup of demo data fabricated by early builds, and removal
    /// of the force-seeded WARP node (v0.3.1). Returns true when the store
    /// changed (and must be re-saved).
    fn migrate(&self, store: &mut Store) -> bool {
        let mut changed = false;
        let n0 = store.nodes.len();
        // v0.3.0 shipped preset nodes/subscriptions pointing at
        // `px2proxy.net` — a domain that never resolved. Connecting to them
        // blackholed every routed app (it looked like a network hijack), so
        // they are removed from persisted stores.
        store.nodes.retain(|n| !n.host.ends_with("px2proxy.net"));
        // v0.3.1 force-seeded a Cloudflare WARP (Aether) node into every empty
        // store. No single preset fits every network, so the seeded node is
        // removed; whoever wants WARP adds it explicitly — with full options —
        // from the Profiles tab. Only the exact seeded id is touched: nodes the
        // user added themselves (id `aether-<timestamp>`) are left alone.
        store.nodes.retain(|n| n.id != "aether-warp");
        changed |= store.nodes.len() != n0;
        let s0 = store.subscriptions.len();
        store.subscriptions.retain(|s| !s.url.contains("px2proxy.net"));
        changed |= store.subscriptions.len() != s0;
        if !store.nodes.is_empty() && !store.nodes.iter().any(|n| n.id == store.active_node_id) {
            store.active_node_id = String::new();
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