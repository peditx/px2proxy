//! JSON persistence for the whole store (`store.json` in app data dir).
use crate::models::Store;
use anyhow::{Context, Result};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub struct StoreFile {
    pub path: PathBuf,
}

impl StoreFile {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            path: data_dir.join("store.json"),
        }
    }

    fn backup_path(&self) -> PathBuf {
        self.path.with_extension("json.bak")
    }

    /// Move a corrupt store.json aside (never delete user data) and fall
    /// back to the last-good backup, or defaults when there is none.
    /// Previously a parse error made AppState start from defaults and the
    /// next save silently overwrote the (recoverable) corrupt file.
    fn recover_corrupt(&self, why: &str) -> Store {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let quarantine = self
            .path
            .with_extension(format!("json.corrupt-{stamp}-{}", std::process::id()));
        match fs::rename(&self.path, &quarantine) {
            Ok(()) => log::error!(
                "store.json is corrupt ({why}); quarantined to {}",
                quarantine.display()
            ),
            Err(e) => log::error!("store.json is corrupt ({why}) and quarantine failed: {e}"),
        }
        if let Ok(raw) = fs::read_to_string(self.backup_path()) {
            if let Ok(store) = serde_json::from_str::<Store>(&raw) {
                log::warn!("restored store from {}", self.backup_path().display());
                return store;
            }
        }
        Store::default()
    }

    pub fn load(&self) -> Result<Store> {
        let mut store = if !self.path.exists() {
            Store::default()
        } else {
            let raw = fs::read_to_string(&self.path)
                .with_context(|| format!("read {}", self.path.display()))?;
            match serde_json::from_str(&raw) {
                Ok(store) => store,
                Err(e) => self.recover_corrupt(&e.to_string()),
            }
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
        changed |= store.dedupe_custom_services();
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
        // Legacy profile ping was direct TCPing to the server for
        // non-running configs: it could show green for a dead config.
        // Only values explicitly marked end-to-end survive.
        for node in store.nodes.iter_mut() {
            // Legacy values were one-shot probes: they could be green while
            // Discord/Overwatch UDP died seconds later. Only a stored
            // repeated stability verdict survives an upgrade.
            if (!node.latency_e2e || node.stability_rounds == 0)
                && (node.latency_ms != 0.0 || node.loss_percent != 0.0 || node.gaming_ready || node.ping_stable)
            {
                node.latency_ms = 0.0;
                node.loss_percent = 0.0;
                node.gaming_ready = false;
                node.ping_stable = false;
                node.jitter_ms = 0.0;
                node.udp_loss_percent = 0.0;
                changed = true;
            }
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
        static SEQ: AtomicU64 = AtomicU64::new(0);
        // Unique tmp per save: concurrent save_store callers used to share
        // one store.json.tmp and could rename each other's half-written file.
        let tmp = self.path.with_extension(format!(
            "json.tmp-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let body = serde_json::to_string_pretty(store)?;
        let write_tmp = || -> Result<()> {
            let mut f = fs::File::create(&tmp)?;
            f.write_all(body.as_bytes())?;
            f.sync_all()?; // fsync before rename: a crash must not leave a torn store
            Ok(())
        };
        if let Err(e) = write_tmp() {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        // Keep the previous file as last-good backup for corrupt recovery.
        if self.path.exists() {
            let _ = fs::copy(&self.path, self.backup_path());
        }
        if let Err(e) = fs::rename(&tmp, &self.path) {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        // fsync the directory so the rename itself survives a crash
        // (best-effort: not supported on every platform).
        #[cfg(unix)]
        if let Some(parent) = self.path.parent() {
            if let Ok(dir) = fs::File::open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store(tag: &str) -> (PathBuf, StoreFile) {
        let dir = std::env::temp_dir().join(format!(
            "px2proxy-store-test-{tag}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = StoreFile::new(&dir);
        (dir, file)
    }

    #[test]
    fn corrupt_store_is_quarantined_and_backup_restored() {
        let (dir, file) = temp_store("corrupt");
        let mut store = Store::default();
        store.favorites = vec!["node-1".into()];
        file.save(&store).unwrap();
        store.favorites = vec!["node-2".into()];
        file.save(&store).unwrap(); // .bak now holds node-1
        fs::write(&file.path, "{not json").unwrap();
        let loaded = file.load().unwrap();
        assert_eq!(loaded.favorites, vec!["node-1".to_string()], "last-good backup wins");
        let quarantined: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains("corrupt"))
            .collect();
        assert_eq!(quarantined.len(), 1);
        assert_eq!(fs::read_to_string(quarantined[0].path()).unwrap(), "{not json");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_store_without_backup_defaults_and_keeps_file() {
        let (dir, file) = temp_store("nobak");
        fs::write(&file.path, "garbage").unwrap();
        let loaded = file.load().unwrap();
        assert!(loaded.nodes.is_empty());
        // The corrupt bytes are quarantined below; load() then runs
        // migrations on the defaults and re-saves, so store.json exists
        // again — but as valid JSON, never the corrupt content.
        let raw = fs::read_to_string(&file.path).unwrap();
        assert_ne!(raw, "garbage");
        assert!(serde_json::from_str::<Store>(&raw).is_ok());
        let quarantined: Vec<_> = fs::read_dir(&dir).unwrap().filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains("corrupt")).collect();
        assert_eq!(quarantined.len(), 1);
        assert_eq!(fs::read_to_string(quarantined[0].path()).unwrap(), "garbage");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_roundtrips_and_leaves_no_tmp() {
        let (dir, file) = temp_store("roundtrip");
        let mut store = Store::default();
        store.favorites = vec!["x".into()];
        file.save(&store).unwrap();
        file.save(&store).unwrap();
        assert_eq!(file.load().unwrap().favorites, vec!["x".to_string()]);
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        let _ = fs::remove_dir_all(&dir);
    }
}
