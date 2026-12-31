//! Clean DNS resolution via DNS-over-HTTPS **through the tunnel**.
//!
//! Why this exists: the system resolver is filtered for blocked domains (it
//! returns NXDOMAIN / fake IPs — verified live for youtube.com, discord.com,
//! instagram.com). DoH over HTTPS through the tunnel is proven to work, so
//! domain-based routing resolves the selected services' domains here to learn
//! their real IPs (which then feed `RuleSet::domain_ips`, the WinDivert
//! analogue of PassWall2's ipsets populated from DNS answers).
//!
//! Both A and AAAA are queried: a domain service reachable over IPv6 must
//! land in the IP set for both families, or v6 packets to it bypass the
//! domain verdict. Answers carry their TTL (`resolve_all_detailed`) so a
//! caller can expire IP-set entries instead of trusting a CDN address
//! forever; the legacy `resolve_all` keeps its signature for the current
//! caller in commands.rs, which re-resolves on connect/rule-change and
//! does not yet expire entries by TTL.
//!
//! Resolution is cached per (proxy, domain) for the answer TTL and
//! in-flight requests are de-duplicated: connect + rule-refresh +
//! pre-warm all ask for the same Blizzard/Discord names within seconds,
//! and without the cache each ask opened dozens of fresh HTTPS
//! connections through the tunnel (the dns.google flood in the log).
//! The endpoint is IP-based (8.8.8.8) so no hostname lookup for the
//! resolver itself ever rides — or loops through — the tunnel.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::Deserialize;

/// One A/AAAA answer: the address and its TTL in seconds, when the
/// resolver reported one (Google/Cloudflare JSON DoH always does).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DohRecord {
    pub ip: IpAddr,
    pub ttl_secs: Option<u32>,
}

impl DohRecord {
    /// True when this answer is older than its TTL. Answers without a
    /// TTL never expire by this check (the caller decides a cap).
    pub fn is_expired(&self, age: Duration) -> bool {
        self.ttl_secs
            .is_some_and(|ttl| age >= Duration::from_secs(u64::from(ttl)))
    }
}

/// Shortest TTL in a record set — how long the whole IP set for a domain
/// may be trusted before re-resolving. `None` when no record has a TTL.
pub fn min_ttl_secs(records: &[DohRecord]) -> Option<u32> {
    records.iter().filter_map(|r| r.ttl_secs).min()
}

#[derive(Debug, Deserialize)]
struct DohBody {
    // Google/Cloudflare JSON DoH spells these "Status"/"Answer"
    // (capitalised); the lowercase aliases keep other resolvers working.
    #[serde(default, rename = "Status", alias = "status")]
    status: u16,
    #[serde(default, rename = "Answer", alias = "answer")]
    answer: Vec<RawAnswer>,
}

#[derive(Debug, Deserialize)]
struct RawAnswer {
    /// DNS record type: 1 = A (IPv4), 28 = AAAA (IPv6), 5 = CNAME.
    #[serde(rename = "type")]
    rtype: u16,
    #[serde(rename = "TTL", default)]
    ttl: Option<u32>,
    data: String,
}

/// Normalise a domain for querying: trimmed, lower-cased, trailing dot
/// and a leading `*.` stripped. `None` for anything that is not a plain
/// DNS name — such a string must never be interpolated into the DoH URL
/// (query-string injection via a crafted catalog/custom domain).
fn normalize_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('.');
    let domain = trimmed
        .strip_prefix("*.")
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    if domain.is_empty()
        || domain.len() > 253
        || domain.starts_with('.')
        || domain.contains("..")
        || !domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_')
        || domain
            .split('.')
            .any(|label| label.is_empty() || label.len() > 63)
    {
        return None;
    }
    Some(domain)
}

/// Extract A/AAAA records of `rtype` from a JSON DoH body. CNAME and
/// other types are ignored (the final A/AAAA records ride in the same
/// answer), an address whose family does not match the record type is
/// dropped, and duplicate addresses keep the shortest TTL.
fn parse_records(body: DohBody, rtype: u16) -> Vec<DohRecord> {
    // status 0 = NOERROR; anything else (NXDOMAIN, SERVFAIL) has no
    // usable answer.
    if body.status != 0 {
        return Vec::new();
    }
    let mut out: Vec<DohRecord> = Vec::new();
    for answer in body.answer {
        if answer.rtype != rtype {
            continue;
        }
        let Ok(ip) = answer.data.trim().trim_end_matches('.').parse::<IpAddr>() else {
            continue;
        };
        if (rtype == 1) != ip.is_ipv4() {
            continue;
        }
        match out.iter_mut().find(|r| r.ip == ip) {
            Some(existing) => {
                existing.ttl_secs = match (existing.ttl_secs, answer.ttl) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (ttl, None) => ttl,
                    (None, ttl) => ttl,
                };
            }
            None => out.push(DohRecord {
                ip,
                ttl_secs: answer.ttl,
            }),
        }
    }
    out
}

/// Resolve every domain in `domains` to its A records, in parallel, through
/// the mixed proxy at `proxy` (e.g. `http://127.0.0.1:2080`). Domains that
/// fail to resolve are simply absent from the returned map.
///
/// Kept for the existing caller; new callers should use
/// `resolve_all_detailed` (A+AAAA with TTLs). Note this still returns
/// AAAA addresses too — the IP set must cover both families — despite
/// the historical name of the map value.
pub async fn resolve_all(proxy: &str, domains: &[String]) -> HashMap<String, Vec<IpAddr>> {
    resolve_all_detailed(proxy, domains, "https://8.8.8.8/dns-query")
        .await
        .into_iter()
        .map(|(domain, records)| {
            (
                domain,
                records.into_iter().map(|record| record.ip).collect(),
            )
        })
        .collect()
}

/// Resolve every domain to its A+AAAA records (with TTLs), in parallel,
/// through the mixed proxy at `proxy`. Keys are the domains as passed in
/// (so callers can match them against their own sets); invalid or
/// unresolvable domains are absent. Concurrency is bounded so a large
/// catalog cannot open hundreds of tunnel connections at once.
/// IP-based DoH endpoints (Google JSON API; the certificate covers the
/// IP). A hostname endpoint (dns.google) forces a lookup of the
/// resolver through the very tunnel being warmed — slow, and it floods
/// the log with CONNECTs. Fallback is the secondary anycast address.
/// JSON DoH endpoints for the configured remote DNS. Google's
/// /dns-query is wireformat-only, its JSON API lives at /resolve;
/// Cloudflare-style endpoints answer JSON on /dns-query itself.
/// Previously this was hardcoded to Google, silently ignoring the
/// user's Remote DNS setting in pre-warm.
fn doh_endpoints(remote_dns: &str) -> Vec<String> {
    let url = remote_dns.trim().trim_end_matches(['?', '&']);
    let google = || {
        vec![
            "https://8.8.8.8/resolve".to_string(),
            "https://8.8.4.4/resolve".to_string(),
        ]
    };
    let Some((scheme, rest)) = url.split_once("://") else {
        return google();
    };
    if scheme != "https" && scheme != "http" {
        return google();
    }
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, String::new()),
    };
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        match v6.split_once(']') {
            Some((h, tail)) => (h, tail.strip_prefix(':')),
            None => (authority, None),
        }
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) if p.parse::<u16>().is_ok() => (h, Some(p)),
            _ => (authority, None),
        }
    };
    let host_l = host.to_ascii_lowercase();
    let default_path = path.is_empty() || path == "/dns-query";
    if host_l == "dns.google" && port.is_none() && default_path {
        return google();
    }
    if (host_l == "8.8.8.8" || host_l == "8.8.4.4") && port.is_none() && default_path {
        return google();
    }
    // Custom port/path (e.g. https://8.8.8.8:8443/custom) is preserved
    // verbatim; a hostname endpoint also gets the IP fallback so a
    // failed resolver-name lookup does not kill pre-warm entirely.
    let mut endpoints = vec![url.to_string()];
    if host.parse::<std::net::IpAddr>().is_err() {
        endpoints.extend(google());
    } else if host_l == "8.8.8.8" || host_l == "8.8.4.4" {
        let other = if host_l == "8.8.8.8" { "8.8.4.4" } else { "8.8.8.8" };
        let port_part = port.map(|p| format!(":{p}")).unwrap_or_default();
        endpoints.push(format!("{scheme}://{other}{port_part}{path}"));
    }
    endpoints
}
const MAX_CONCURRENT: usize = 4;
const NEGATIVE_TTL: Duration = Duration::from_secs(30);

struct CacheEntry {
    at: Instant,
    ttl: Duration,
    records: Vec<DohRecord>,
}

fn cache() -> &'static Mutex<HashMap<(String, String), CacheEntry>> {
    static CACHE: OnceLock<Mutex<HashMap<(String, String), CacheEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Pooled client per proxy URL, so repeat batches reuse the tunnel
/// connection instead of a fresh CONNECT+TLS per domain per call.
fn client_for(proxy: &str) -> Option<reqwest::Client> {
    static CLIENTS: OnceLock<Mutex<HashMap<String, reqwest::Client>>> = OnceLock::new();
    let clients = CLIENTS.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(c) = clients.lock().ok()?.get(proxy) {
        return Some(c.clone());
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(6))
        .pool_max_idle_per_host(4)
        .proxy(reqwest::Proxy::all(proxy).ok()?)
        .build()
        .ok()?;
    clients
        .lock()
        .ok()?
        .insert(proxy.to_string(), client.clone());
    Some(client)
}

fn cache_ttl(records: &[DohRecord]) -> Duration {
    if records.is_empty() {
        return NEGATIVE_TTL;
    }
    // Trust CDN answers at least a minute (pre-warm repeats), never
    // more than an hour.
    Duration::from_secs(u64::from(min_ttl_secs(records).unwrap_or(300)).clamp(60, 3600))
}

pub async fn resolve_all_detailed(
    proxy: &str,
    domains: &[String],
    remote_dns: &str,
) -> HashMap<String, Vec<DohRecord>> {
    let endpoints = doh_endpoints(remote_dns);
    let cache_scope = format!("{proxy}|{}", endpoints.join(","));
    let mut out = HashMap::new();
    // De-duplicate by normalised name first: callers pass overlapping
    // Blizzard/Discord sets from several services.
    let mut wanted: Vec<(String, String)> = Vec::new(); // (as-passed, normalised)
    for domain in domains {
        if let Some(normalized) = normalize_domain(domain) {
            if !wanted.iter().any(|(_, n)| *n == normalized) {
                wanted.push((domain.clone(), normalized));
            }
        }
    }
    if wanted.is_empty() {
        return out;
    }
    let mut misses: Vec<(String, String)> = Vec::new();
    {
        let mut guard = match cache().lock() {
            Ok(g) => g,
            Err(_) => return out,
        };
        let now = Instant::now();
        guard.retain(|_, e| now.duration_since(e.at) < e.ttl);
        for (passed, normalized) in wanted {
            match guard.get(&(cache_scope.clone(), normalized.clone())) {
                Some(entry) if !entry.records.is_empty() => {
                    out.insert(passed, entry.records.clone());
                }
                Some(_) => {} // negative-cached: recently failed, do not flood
                None => misses.push((passed, normalized)),
            }
        }
    }
    if misses.is_empty() {
        return out;
    }
    let Some(client) = client_for(proxy) else {
        return out;
    };
    let semaphore = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT));
    let mut set = tokio::task::JoinSet::new();
    for (passed, normalized) in misses {
        let client = client.clone();
        let endpoints = endpoints.clone();
        let semaphore = semaphore.clone();
        set.spawn(async move {
            let _permit = semaphore.acquire_owned().await.ok();
            let mut records = resolve_both(&client, &endpoints, &normalized).await;
            if records.is_empty() {
                // One backed-off retry, not a flood: a cold tunnel
                // often answers the second attempt.
                tokio::time::sleep(Duration::from_millis(400)).await;
                records = resolve_both(&client, &endpoints, &normalized).await;
            }
            (passed, normalized, records)
        });
    }
    while let Some(joined) = set.join_next().await {
        if let Ok((passed, normalized, records)) = joined {
            if let Ok(mut guard) = cache().lock() {
                guard.insert(
                    (cache_scope.clone(), normalized),
                    CacheEntry {
                        at: Instant::now(),
                        ttl: cache_ttl(&records),
                        records: records.clone(),
                    },
                );
            }
            if !records.is_empty() {
                out.insert(passed, records);
            }
        }
    }
    out
}

async fn resolve_both(
    client: &reqwest::Client,
    endpoints: &[String],
    domain: &str,
) -> Vec<DohRecord> {
    let (a, aaaa) = tokio::join!(
        resolve_one(client, endpoints, domain, 1),
        resolve_one(client, endpoints, domain, 28),
    );
    let mut records = a;
    records.extend(aaaa);
    records
}

/// One domain + record type via the IP-based DoH endpoint. Empty on any
/// error. `domain` must already be `normalize_domain`d.
async fn resolve_one(
    client: &reqwest::Client,
    endpoints: &[String],
    domain: &str,
    rtype: u16,
) -> Vec<DohRecord> {
    let qtype = if rtype == 28 { "AAAA" } else { "A" };
    for endpoint in endpoints {
        let sep = if endpoint.contains('?') { '&' } else { '?' };
        let url = format!("{endpoint}{sep}name={domain}&type={qtype}");
        let Ok(resp) = client
            .get(&url)
            .header("accept", "application/dns-json")
            .send()
            .await
        else {
            continue;
        };
        let Ok(resp) = resp.error_for_status() else {
            continue;
        };
        if let Ok(body) = resp.json::<DohBody>().await {
            return parse_records(body, rtype);
        }
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(json: serde_json::Value) -> DohBody {
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn parses_a_and_aaaa_with_ttl_and_skips_cname() {
        let a = parse_records(
            body(serde_json::json!({
                "Status": 0,
                "Answer": [
                    {"name": "www.youtube.com.", "type": 5, "TTL": 300, "data": "youtube-ui.l.google.com."},
                    {"name": "youtube-ui.l.google.com.", "type": 1, "TTL": 120, "data": "142.250.1.1"},
                    {"name": "youtube-ui.l.google.com.", "type": 1, "TTL": 60, "data": "142.250.1.1"},
                    {"name": "youtube-ui.l.google.com.", "type": 1, "TTL": 120, "data": "142.250.1.2"},
                    {"name": "youtube-ui.l.google.com.", "type": 28, "TTL": 120, "data": "2607:f8b0::1"}
                ]
            })),
            1,
        );
        // CNAME and the AAAA record are not A answers; the duplicate
        // keeps the shortest TTL.
        assert_eq!(a.len(), 2);
        assert_eq!(a[0].ip.to_string(), "142.250.1.1");
        assert_eq!(a[0].ttl_secs, Some(60));
        assert_eq!(min_ttl_secs(&a), Some(60));
        assert!(a[0].is_expired(Duration::from_secs(61)));
        assert!(!a[0].is_expired(Duration::from_secs(59)));

        let aaaa = parse_records(
            body(serde_json::json!({
                "Status": 0,
                "Answer": [
                    {"name": "x.example.", "type": 28, "TTL": 30, "data": "2607:f8b0::1"},
                    {"name": "x.example.", "type": 28, "TTL": 30, "data": "192.0.2.1"}
                ]
            })),
            28,
        );
        // Family-mismatched answer dropped.
        assert_eq!(aaaa.len(), 1);
        assert!(aaaa[0].ip.is_ipv6());
    }

    #[test]
    fn error_status_and_missing_ttl() {
        assert!(parse_records(
            body(serde_json::json!({"Status": 3, "Answer": [
                {"name": "x.example.", "type": 1, "TTL": 30, "data": "192.0.2.1"}
            ]})),
            1,
        )
        .is_empty());
        let no_ttl = parse_records(
            body(serde_json::json!({"Status": 0, "Answer": [
                {"name": "x.example.", "type": 1, "data": "192.0.2.1"}
            ]})),
            1,
        );
        assert_eq!(no_ttl[0].ttl_secs, None);
        assert_eq!(min_ttl_secs(&no_ttl), None);
        assert!(!no_ttl[0].is_expired(Duration::from_secs(86_400)));
    }

    #[test]
    fn cache_ttl_clamps_and_negative_caches() {
        assert_eq!(cache_ttl(&[]), NEGATIVE_TTL);
        let rec = |ttl| DohRecord {
            ip: "192.0.2.1".parse().unwrap(),
            ttl_secs: Some(ttl),
        };
        assert_eq!(cache_ttl(&[rec(5)]), Duration::from_secs(60));
        assert_eq!(cache_ttl(&[rec(300)]), Duration::from_secs(300));
        assert_eq!(cache_ttl(&[rec(99999)]), Duration::from_secs(3600));
        assert!(doh_endpoints("https://8.8.8.8/dns-query")
            .iter()
            .all(|e| !e.contains("dns.google")));
    }

    #[test]
    fn doh_endpoints_hostname_fallback_and_custom_port_path() {
        assert_eq!(
            doh_endpoints("https://dns.example.net/dns-query"),
            vec![
                "https://dns.example.net/dns-query".to_string(),
                "https://8.8.8.8/resolve".to_string(),
                "https://8.8.4.4/resolve".to_string(),
            ]
        );
        assert_eq!(
            doh_endpoints("https://8.8.8.8:8443/custom"),
            vec![
                "https://8.8.8.8:8443/custom".to_string(),
                "https://8.8.4.4:8443/custom".to_string(),
            ]
        );
        assert_eq!(
            doh_endpoints("https://8.8.8.8/dns-query"),
            vec![
                "https://8.8.8.8/resolve".to_string(),
                "https://8.8.4.4/resolve".to_string(),
            ]
        );
    }

    #[test]
    fn domain_normalisation_rejects_url_injection() {
        assert_eq!(
            normalize_domain("*.YouTube.COM.").as_deref(),
            Some("youtube.com")
        );
        assert_eq!(
            normalize_domain("battle.net").as_deref(),
            Some("battle.net")
        );
        for bad in [
            "",
            "a.com&type=TXT",
            "a.com#x",
            "https://a.com",
            "a b.com",
            ".a.com",
            "a..com",
            "a.com/path",
        ] {
            assert_eq!(normalize_domain(bad), None, "{bad}");
        }
    }
}
