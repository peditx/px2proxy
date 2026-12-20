//! Clean DNS resolution via DNS-over-HTTPS **through the tunnel**.
//!
//! Why this exists: the system resolver is filtered for blocked domains (it
//! returns NXDOMAIN / fake IPs — verified live for youtube.com, discord.com,
//! instagram.com). DoH over HTTPS through the tunnel is proven to work, so
//! domain-based routing resolves the selected services' domains here to learn
//! their real IPs (which then feed `RuleSet::domain_ips`).
//!
//! `ponytail:` single resolver (dns.google), A records only, no cache — the
//! caller re-resolves on connect/rule-change (not per packet). Add a TTL cache +
//! cloudflare fallback if resolution ever lands on a hot path.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct DohBody {
    #[serde(default)]
    status: u16,
    #[serde(default)]
    answer: Vec<DohAnswer>,
}

#[derive(Debug, Deserialize)]
struct DohAnswer {
    /// DNS record type: 1 = A (IPv4), 28 = AAAA (IPv6).
    #[serde(rename = "type")]
    rtype: u16,
    data: String,
}

/// Resolve every domain in `domains` to its A records, in parallel, through the
/// mixed proxy at `proxy` (e.g. `http://127.0.0.1:2080`). Domains that fail to
/// resolve are simply absent from the returned map.
pub async fn resolve_all(proxy: &str, domains: &[String]) -> HashMap<String, Vec<IpAddr>> {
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
    let mut set = tokio::task::JoinSet::new();
    for d in domains {
        let client = client.clone();
        let d = d.clone();
        set.spawn(async move {
            let ips = resolve_one(&client, &d).await;
            (d, ips)
        });
    }
    while let Some(j) = set.join_next().await {
        if let Ok((d, ips)) = j {
            if !ips.is_empty() {
                out.insert(d, ips);
            }
        }
    }
    out
}

/// One domain → A records via `https://dns.google/resolve`. Returns empty on any
/// error (a blocked/unreachable resolver must never panic or stall the caller).
async fn resolve_one(client: &reqwest::Client, domain: &str) -> Vec<IpAddr> {
    let url = format!("https://dns.google/resolve?name={domain}&type=A");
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
    // status 0 = NOERROR; anything else (NXDOMAIN, SERVFAIL) has no usable answer.
    if body.status != 0 {
        return Vec::new();
    }
    body.answer
        .into_iter()
        .filter(|a| a.rtype == 1)
        .filter_map(|a| a.data.parse::<IpAddr>().ok())
        .collect()
}
