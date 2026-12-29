//! Import orchestration: text/URI/file → nodes, and subscription add/sync.
pub mod subscription;
pub mod uri;

use crate::models::{ProxyNode, SubscriptionSource, UserAgentKind};
use anyhow::Result;
use std::collections::{HashMap, HashSet};

/// Drop nodes whose Reality material is invalid (counted as skipped,
/// with the reason in warnings where the caller collects them) instead
/// of importing configs that can only die inside Xray.
fn filter_invalid_reality(nodes: Vec<ProxyNode>, warnings: &mut Vec<String>) -> (Vec<ProxyNode>, u32) {
    let mut kept = Vec::new();
    let mut skipped = 0u32;
    for node in nodes {
        match crate::config::validate_reality(&node) {
            Ok(()) => kept.push(node),
            Err(e) => {
                skipped += 1;
                warnings.push(format!("skipped invalid Reality config: {e}"));
            }
        }
    }
    (kept, skipped)
}

/// Parse a blob of share links (one per line, or base64-wrapped).
pub fn import_text(text: &str) -> Result<(Vec<ProxyNode>, u32)> {
    let (nodes, skipped) = uri::parse_many(text)?;
    let mut warnings = Vec::new();
    let (nodes, invalid) = filter_invalid_reality(nodes, &mut warnings);
    for w in warnings {
        log::warn!("import: {w}");
    }
    Ok((nodes, skipped + invalid))
}

/// Parse a single share link.
pub fn import_single(uri: &str) -> Result<Option<ProxyNode>> {
    let node = uri::parse_uri(uri)?;
    if let Some(node) = &node {
        crate::config::validate_reality(node).map_err(anyhow::Error::msg)?;
    }
    Ok(node)
}

/// Fetch + parse a subscription URL, returning a ready `SubscriptionSource`.
pub async fn add_subscription(
    url: &str,
    name: Option<String>,
    ua: UserAgentKind,
    interval_hours: u32,
) -> Result<(SubscriptionSource, Vec<ProxyNode>, Vec<String>)> {
    let (body, meta) = subscription::fetch(url, ua).await?;
    let (nodes, skipped) = subscription::parse_body(&body)?;
    let mut reality_warnings = Vec::new();
    let (mut nodes, invalid) = filter_invalid_reality(nodes, &mut reality_warnings);
    let skipped = skipped + invalid;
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
        last_updated_ms: crate::models::now_ms(),
        node_count: nodes.len() as u32,
        used_gb: meta.used_bytes.map(|b| b as f64 / 1e9).unwrap_or(0.0),
        total_gb: meta.total_bytes.map(|b| b as f64 / 1e9).unwrap_or(0.0),
    };
    warnings.extend(reality_warnings);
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
    let mut reality_warnings = Vec::new();
    let (fresh, invalid) = filter_invalid_reality(fresh, &mut reality_warnings);
    let skipped = skipped + invalid;

    // Group existing nodes by FULL identity (see subscription::node_key).
    // A queue per key: pre-fix stores may hold several nodes that the old
    // coarse key collapsed onto one id — each fresh node may claim at most
    // one old node, and an old id may be reused at most once, so merged
    // ids are always unique.
    let mut old_by_key: HashMap<String, std::collections::VecDeque<ProxyNode>> = HashMap::new();
    for n in existing {
        old_by_key
            .entry(subscription::node_key(n))
            .or_default()
            .push_back(n.clone());
    }

    let mut merged = Vec::new();
    let mut used_ids: HashSet<String> = HashSet::new();
    let mut claimed_old: HashSet<usize> = HashSet::new();
    for mut n in fresh {
        let k = subscription::node_key(&n);
        let mut id_claimed = false;
        if let Some(old) = old_by_key.get_mut(&k).and_then(|q| q.pop_front()) {
            // Keep the stable id + measured latency; refresh the rest.
            // (Fresh nodes already carry a deterministic id; the old id
            // wins so SOCKS ports / app assignments survive the sync.)
            if used_ids.insert(old.id.clone()) {
                n.id = old.id.clone();
                id_claimed = true;
            }
            n.latency_ms = old.latency_ms;
            n.loss_percent = old.loss_percent;
            n.gaming_ready = old.gaming_ready;
            if let Some(pos) = existing.iter().position(|e| e.id == old.id) {
                claimed_old.insert(pos);
            }
        }
        // Guarantee uniqueness even against a claimed old id colliding
        // with another node's deterministic id.
        if !id_claimed && !used_ids.insert(n.id.clone()) {
            let base = n.id.clone();
            let mut suffix = 2u32;
            loop {
                let candidate = format!("{base}-{suffix}");
                if used_ids.insert(candidate.clone()) {
                    n.id = candidate;
                    break;
                }
                suffix += 1;
            }
        }
        n.subscription_id = existing.first().and_then(|e| e.subscription_id.clone());
        if n.name.trim().is_empty() {
            n.name = format!("{}:{}", n.host, n.port);
        }
        merged.push(n);
    }

    let merged_ids: HashSet<&str> = merged.iter().map(|n| n.id.as_str()).collect();
    let removed_ids: Vec<String> = existing
        .iter()
        .enumerate()
        .filter(|(i, n)| !claimed_old.contains(i) && !merged_ids.contains(n.id.as_str()))
        .map(|(_, n)| n.id.clone())
        .collect();

    let mut warnings = reality_warnings;
    if skipped > 0 {
        warnings.push(format!("{skipped} config(s) could not be parsed"));
    }
    if merged.is_empty() {
        // Never apply an empty/invalid response over a good one.
        anyhow::bail!("subscription returned no valid configs — keeping existing nodes");
    }
    // Partial-sync guard: a truncated/filtered response (e.g. 3 of 50
    // nodes) must not delete the rest. Require at least half when the
    // existing set is large enough for the ratio to be meaningful.
    if existing.len() >= 10 && merged.len() * 2 < existing.len() {
        anyhow::bail!(
            "subscription sync looks partial ({} of {} existing nodes) — keeping existing nodes",
            merged.len(),
            existing.len()
        );
    }

    Ok(SyncOutcome {
        nodes: merged,
        removed_ids,
        used_gb: meta.used_bytes.map(|b| b as f64 / 1e9).unwrap_or(0.0),
        total_gb: meta.total_bytes.map(|b| b as f64 / 1e9).unwrap_or(0.0),
        warnings,
    })
}
