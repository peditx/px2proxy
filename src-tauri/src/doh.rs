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
//! `ponytail:` single resolver (dns.google), no cache — the caller
//! re-resolves on connect/rule-change (not per packet). Add a TTL cache +
//! cloudflare fallback if resolution ever lands on a hot path.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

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
    resolve_all_detailed(proxy, domains)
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
pub async fn resolve_all_detailed(
    proxy: &str,
    domains: &[String],
) -> HashMap<String, Vec<DohRecord>> {
    let mut out = HashMap::new();
    if domains.is_empty() {
        return out;
    }
    let Ok(proxy_cfg) = reqwest::Proxy::all(proxy) else {
        return out;
    };
    let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .proxy(proxy_cfg)
        .build()
    else {
        return out;
    };
    let semaphore = Arc::new(tokio::sync::Semaphore::new(16));
    let mut set = tokio::task::JoinSet::new();
    for domain in domains {
        let Some(normalized) = normalize_domain(domain) else {
            continue;
        };
        let client = client.clone();
        let semaphore = semaphore.clone();
        let domain = domain.clone();
        set.spawn(async move {
            let _permit = semaphore.acquire_owned().await.ok();
            // A and AAAA concurrently: one slow family must not serialise
            // behind the other (each has its own 8s client timeout).
            let (a, aaaa) = tokio::join!(
                resolve_one(&client, &normalized, 1),
                resolve_one(&client, &normalized, 28),
            );
            let mut records = a;
            records.extend(aaaa);
            (domain, records)
        });
    }
    while let Some(joined) = set.join_next().await {
        if let Ok((domain, records)) = joined {
            if !records.is_empty() {
                out.insert(domain, records);
            }
        }
    }
    out
}

/// One domain + record type via `https://dns.google/resolve`. Returns
/// empty on any error (a blocked/unreachable resolver must never panic
/// or stall the caller). `domain` must already be `normalize_domain`d,
/// so interpolating it into the query string is safe.
async fn resolve_one(client: &reqwest::Client, domain: &str, rtype: u16) -> Vec<DohRecord> {
    let qtype = if rtype == 28 { "AAAA" } else { "A" };
    let url = format!("https://dns.google/resolve?name={domain}&type={qtype}");
    let Ok(resp) = client
        .get(&url)
        .header("accept", "application/dns-json")
        .send()
        .await
    else {
        return Vec::new();
    };
    let Ok(resp) = resp.error_for_status() else {
        return Vec::new();
    };
    let Ok(body) = resp.json::<DohBody>().await else {
        return Vec::new();
    };
    parse_records(body, rtype)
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
