//! Import orchestration: text/URI/file → nodes, and subscription add/sync.
pub mod subscription;
pub mod uri;

use crate::models::{ProxyNode, SubscriptionSource, UserAgentKind};
use anyhow::Result;
use std::collections::{HashMap, HashSet};

/// Parse a blob of share links (one per line, or base64-wrapped).
pub fn import_text(text: &str) -> Result<(Vec<ProxyNode>, u32)> {
    uri::parse_many(text)
}

/// Parse a single share link.
pub fn import_single(uri: &str) -> Result<Option<ProxyNode>> {
    uri::parse_uri(uri)
}

/// Fetch + parse a subscription URL, returning a ready `SubscriptionSource`.
pub async fn add_subscription(
    url: &str,
    name: Option<String>,
    ua: UserAgentKind,
    interval_hours: u32,
) -> Result<(SubscriptionSource, Vec<ProxyNode>, Vec<String>)> {
    let (body, meta) = subscription::fetch(url, ua).await?;
    let (mut nodes, skipped) = subscription::parse_body(&body)?;
    let sub_id = format!("sub-{}", uuid::Uuid::new_v4());
    let mut warnings = Vec::new();
    for n in &mut nodes {
        n.subscription_id = Some(sub_id.clone());
        if n.name.trim().is_empty() {
            n.name = format!("{}:{}", n.host, n.port);
        }
    }
    let source = SubscriptionSource {
        id: sub_id,
        name: name
            .filter(|s| !s.trim().is_empty())
            .or_else(|| meta.title.clone())
            .unwrap_or_else(|| url.to_string()),
        url: url.to_string(),
        user_agent: ua,
        update_interval_hours: interval_hours,
        last_updated: crate::models::now_time(),
        node_count: nodes.len() as u32,
        used_gb: meta.used_bytes.map(|b| b as f64 / 1e9).unwrap_or(0.0),
        total_gb: meta.total_bytes.map(|b| b as f64 / 1e9).unwrap_or(0.0),
    };
    if skipped > 0 {
        warnings.push(format!("{skipped} config(s) could not be parsed"));
    }
    Ok((source, nodes, warnings))
}

pub struct SyncOutcome {
    /// Merged node list for this subscription (stable ids preserved).
    pub nodes: Vec<ProxyNode>,
    /// Ids of nodes that disappeared from the subscription.
    pub removed_ids: Vec<String>,
    pub used_gb: f64,
    pub total_gb: f64,
    pub warnings: Vec<String>,
}

/// Re-fetch a subscription and reconcile with `existing` (its current nodes).
pub async fn sync_subscription(
    url: &str,
    ua: UserAgentKind,
    existing: &[ProxyNode],
) -> Result<SyncOutcome> {
    let (body, meta) = subscription::fetch(url, ua).await?;
    let (fresh, skipped) = subscription::parse_body(&body)?;

    let old_by_key: HashMap<String, ProxyNode> = existing
        .iter()
        .cloned()
        .map(|n| (subscription::node_key(&n), n))
        .collect();

    let mut merged = Vec::new();
    let mut seen_keys = HashSet::new();
    for mut n in fresh {
        let k = subscription::node_key(&n);
        seen_keys.insert(k.clone());
        if let Some(old) = old_by_key.get(&k) {
            // Keep the stable id + measured latency; refresh the rest.
            n.id = old.id.clone();
            n.latency_ms = old.latency_ms;
            n.loss_percent = old.loss_percent;
            n.gaming_ready = old.gaming_ready;
        }
        n.subscription_id = existing.first().and_then(|e| e.subscription_id.clone());
        if n.name.trim().is_empty() {
            n.name = format!("{}:{}", n.host, n.port);
        }
        merged.push(n);
    }

    let removed_ids: Vec<String> = old_by_key
        .iter()
        .filter(|(k, _)| !seen_keys.contains(*k))
        .map(|(_, n)| n.id.clone())
        .collect();

    let mut warnings = Vec::new();
    if skipped > 0 {
        warnings.push(format!("{skipped} config(s) could not be parsed"));
    }
    if merged.is_empty() {
        // Never apply an empty/invalid response over a good one.
        anyhow::bail!("subscription returned no valid configs — keeping existing nodes");
    }

    Ok(SyncOutcome {
        nodes: merged,
        removed_ids,
        used_gb: meta.used_bytes.map(|b| b as f64 / 1e9).unwrap_or(0.0),
        total_gb: meta.total_bytes.map(|b| b as f64 / 1e9).unwrap_or(0.0),
        warnings,
    })
}