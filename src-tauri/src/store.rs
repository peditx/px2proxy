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
        if !self.path.exists() {
            return Ok(Store::default());
        }
        let raw = fs::read_to_string(&self.path)
            .with_context(|| format!("read {}", self.path.display()))?;
        let store: Store = serde_json::from_str(&raw).context("parse store.json")?;
        Ok(store)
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