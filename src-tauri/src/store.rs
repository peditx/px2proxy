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
        // v0.3.25: Discord merged into one catalog service.
        changed |= store.migrate_legacy_service_ids();
        // Clean duplicate favorites persisted by bulk-organize races.
        changed |= store.dedupe_favorites();
        // Repair duplicate node ids persisted by the old subscription sync
        // (distinct configs collapsed onto one id): first keeps the id so
        // active/app assignments keep pointing at the same node.
        changed |= store.ensure_unique_node_ids();
        // v0.3.26: remote DNS default moved 1.1.1.1 -> 8.8.8.8 DoH.
        // Only the exact old default is migrated; a resolver the user
        // typed themselves is never overwritten.
        if store.settings.remote_dns.trim() == "https://1.1.1.1/dns-query" {
            store.settings.remote_dns = "https://8.8.8.8/dns-query".into();
            changed = true;
        }
        // Remote default port moved 9090 -> 9191 before first release;
        // migrate the exact old default so UI/QR show 9191 everywhere.
        if store.settings.remote_port == 9090 {
            store.settings.remote_port = 9191;
            changed = true;
        }
        // v0.4.3 Remote defaults repair: builds up to v0.4.2 shipped
        // Remote OFF and HTTPS ON as defaults and persisted both into
        // store.json on the first settings save, so the new defaults
        // (Remote on, HTTPS optional/off) never applied to existing
        // users and Remote simply did not connect. Apply the new
        // defaults exactly once; after that the user's toggles win.
        if !store.remote_defaults_v2_applied {
            store.settings.remote_enabled = true;
            store.settings.remote_https = false;
            store.remote_defaults_v2_applied = true;
            changed = true;
        }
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
        store
            .subscriptions
            .retain(|s| !s.url.contains("px2proxy.net"));
        changed |= store.subscriptions.len() != s0;
        if !store.nodes.is_empty() && !store.nodes.iter().any(|n| n.id == store.active_node_id) {
            store.active_node_id = String::new();
            changed = true;
        }
        // v0.3.7: XHTTP support. Nodes imported before this shipped were stored
        // with transport=tcp because the old parser mapped every unknown network
        // (xhttp included) to tcp. Re-parse the original share link and restore
        // the real transport (+ xhttp mode and ws/xhttp host/path). Only the
        // transport-related fields are touched; ids, latency and any user-edited
        // fields are preserved. Idempotent: once fixed it stops changing.
        for node in store.nodes.iter_mut() {
            let Some(uri) = node.uri.clone() else {
                continue;
            };
            let is_uri = uri.starts_with("vless://")
                || uri.starts_with("vmess://")
                || uri.starts_with("trojan://")
                || uri.starts_with("ss://");
            if !is_uri {
                continue;
            }
            let Ok(Some(fresh)) = crate::import::import_single(&uri) else {
                continue;
            };
            let (Some(new_f), Some(old_f)) = (fresh.manual_fields, node.manual_fields.as_mut())
            else {
                continue;
            };
            // Only repair the specific mis-parse: stored defaulted to tcp while
            // the link says otherwise. Never fights a deliberate non-tcp choice.
            if old_f.transport == Some(crate::models::TransportKind::Tcp)
                && new_f.transport != Some(crate::models::TransportKind::Tcp)
            {
                old_f.transport = new_f.transport;
                old_f.xhttp_mode = new_f.xhttp_mode;
                if matches!(
                    new_f.transport,
                    Some(crate::models::TransportKind::Ws)
                        | Some(crate::models::TransportKind::Xhttp)
                ) {
                    old_f.obfs = new_f.obfs;
                    old_f.obfs_password = new_f.obfs_password;
                }
                changed = true;
            }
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
