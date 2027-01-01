//! Import orchestration: text/URI/file → nodes, and subscription add/sync.
pub mod subscription;
pub mod uri;

use crate::models::{ProxyNode, SubscriptionSource, UserAgentKind};
use anyhow::Result;
use std::collections::{HashMap, HashSet};

/// Smart import gate: every node that enters the store — manual paste,
/// file, subscription add or sync — passes through here first.
/// 1. Normalise: trim host/name/fields, drop empty optional fields,
///    default an empty WS/XHTTP/H2 path to "/".
/// 2. Validate: host/port sanity, the full sing-box node validation
///    (uuid/password/cipher/transport/TLS/Reality/WireGuard/…), Reality
///    material, and a dry-run config generation on the node's real
///    engine (Xray/PattN config builder) so a config the core would
///    reject at startup never imports silently.
/// 3. Dedupe exact duplicates (full identity, remark aside).
/// Invalid/duplicate nodes are counted as skipped with a clear reason
/// in warnings; valid siblings always survive (partial errors).
fn normalize_node(node: &mut ProxyNode) {
    node.host = node
        .host
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_string();
    node.name = node.name.trim().to_string();
    if node.name.is_empty() {
        node.name = format!("{}:{}", node.host, node.port);
    }
    if let Some(f) = node.manual_fields.as_mut() {
        let clean = |v: &mut Option<String>| {
            *v = v
                .take()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
        };
        clean(&mut f.uuid);
        clean(&mut f.sni);
        clean(&mut f.public_key);
        clean(&mut f.short_id);
        clean(&mut f.fingerprint);
        clean(&mut f.flow);
        clean(&mut f.cipher);
        clean(&mut f.alpn);
        clean(&mut f.spider_x);
        clean(&mut f.pin_sha256);
        clean(&mut f.plugin);
        clean(&mut f.server_ports);
        if let Some(sni) = f.sni.as_mut() {
            *sni = sni.trim_end_matches('.').to_string();
        }
        if let Some(fp) = f.fingerprint.as_mut() {
            *fp = fp.trim_end_matches('.').to_ascii_lowercase();
        }
        // WS/XHTTP/H2 with no path dials an empty path some CDNs 404 on.
        if matches!(
            f.transport,
            Some(crate::models::TransportKind::Ws)
                | Some(crate::models::TransportKind::Xhttp)
                | Some(crate::models::TransportKind::H2)
        ) && f
            .obfs_password
            .as_deref()
            .is_none_or(|p| p.trim().is_empty())
        {
            f.obfs_password = Some("/".to_string());
        }
    }
}

fn validate_node_gate(node: &ProxyNode) -> Result<(), String> {
    if node.host.is_empty() || node.host.contains(char::is_whitespace) {
        return Err(format!(
            "config {:?}: missing/invalid server host",
            node.name
        ));
    }
    if node.port == 0 {
        return Err(format!("config {:?}: missing server port", node.name));
    }
    // sing-box validation only for nodes that will actually run there:
    // Xray-only shapes (XHTTP, Reality) are rejected by the sing-box
    // builder by design and are dry-run through the Xray builder below.
    if crate::config::is_singbox_family(node) {
        crate::config::singbox::validate_node(node)
            .map_err(|e| format!("config {:?}: {e}", node.name))?;
    }
    crate::config::validate_reality(node)?;
    // Dry-run the real engine's config builder where it is pure.
    if matches!(
        crate::config::engine_for_node(node),
        crate::models::CoreEngine::Xray | crate::models::CoreEngine::PattN
    ) {
        // Import must keep IPv6-literal configs: protection is a runtime
        // setting the user can turn off, so only dry-run the shape here.
        crate::config::xray::config(
            node,
            &crate::models::ProxySettings { ipv6_protection: false, ..Default::default() },
            2080,
        )
            .map_err(|e| format!("config {:?}: {e}", node.name))?;
    }
    Ok(())
}

fn gate_nodes(nodes: Vec<ProxyNode>, warnings: &mut Vec<String>) -> (Vec<ProxyNode>, u32) {
    let mut kept = Vec::new();
    let mut skipped = 0u32;
    let mut seen = HashSet::new();
    for mut node in nodes {
        normalize_node(&mut node);
        if let Err(e) = validate_node_gate(&node) {
            skipped += 1;
            if warnings.len() < 20 {
                warnings.push(format!("skipped {e}"));
            }
            continue;
        }
        if !seen.insert(subscription::node_key(&node)) {
            skipped += 1;
            if warnings.len() < 20 {
                warnings.push(format!("skipped duplicate config {:?}", node.name));
            }
            continue;
        }
        kept.push(node);
    }
    (kept, skipped)
}

/// Parse a blob of share links (one per line, or base64-wrapped).
pub fn import_text(text: &str) -> Result<(Vec<ProxyNode>, u32)> {
    let (nodes, skipped) = uri::parse_many(text)?;
    let mut warnings = Vec::new();
    let (nodes, invalid) = gate_nodes(nodes, &mut warnings);
    for w in warnings {
        log::warn!("import: {w}");
    }
    Ok((nodes, skipped + invalid))
}

/// Parse a single share link.
pub fn import_single(uri: &str) -> Result<Option<ProxyNode>> {
    let mut node = uri::parse_uri(uri)?;
    if let Some(node) = node.as_mut() {
        normalize_node(node);
        validate_node_gate(node).map_err(anyhow::Error::msg)?;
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
    let (mut nodes, invalid) = gate_nodes(nodes, &mut reality_warnings);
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
        manual_country: None,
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
    let (fresh, invalid) = gate_nodes(fresh, &mut reality_warnings);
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
            n.latency_e2e = old.latency_e2e;
            n.tcping_ms = old.tcping_ms;
            n.ping_stable = old.ping_stable;
            n.jitter_ms = old.jitter_ms;
            n.udp_loss_percent = old.udp_loss_percent;
            n.stability_rounds = old.stability_rounds;
            n.loss_percent = old.loss_percent;
            n.gaming_ready = old.gaming_ready;
            n.exit_ip = old.exit_ip.clone();
            n.detected_country = old.detected_country.clone();
            n.manual_country = old.manual_country.clone();
            n.manual_region = old.manual_region;
            n.country = old.country.clone();
            n.region = old.region;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gate_rejects_bad_and_dedupes_keeps_valid_siblings() {
        let good = "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls&type=ws&host=cdn.example.com&sni=example.com#Good";
        let text = format!("{good}\n{good}\nvless://not-a-uuid@5.6.7.8:443?security=tls#Bad\ntrojan://@9.9.9.9:443#NoPass\ngarbage line");
        let (nodes, skipped) = import_text(&text).unwrap();
        assert_eq!(nodes.len(), 1, "only the valid sibling survives");
        assert!(
            skipped >= 3,
            "dup + bad uuid + no password + garbage: {skipped}"
        );
        // Empty WS path normalised to "/".
        assert_eq!(
            nodes[0]
                .manual_fields
                .as_ref()
                .unwrap()
                .obfs_password
                .as_deref(),
            Some("/")
        );
    }

    #[test]
    fn gate_single_clear_error() {
        let err = import_single("vless://nope@1.2.3.4:443?security=tls#X").unwrap_err();
        assert!(err.to_string().contains("uuid"), "{err}");
    }
}
