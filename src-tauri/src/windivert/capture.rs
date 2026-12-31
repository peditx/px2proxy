//! Per-app packet capture and enforcement via WinDivert.
//!
//! Each program may be assigned its own node; every node exposes a local
//! SOCKS5 endpoint, and a program's traffic is carried by its assigned node's
//! endpoint (unassigned programs and assignment-less rules follow the active
//! node). A proxy verdict whose node is not running blocks instead of
//! leaking direct.
//!
//! Outbound TCP/UDP datagrams of selected programs are taken off the network layer:
//! - **proxy** — UDP payloads travel through the program's node over SOCKS5 UDP
//!   ASSOCIATE; answers are injected back as inbound packets that look like they came
//!   from the server itself. TCP connections are redirected to a local listener by
//!   rewriting packets (the WinDivert "streamdump" trick); the listener opens the
//!   real connection through the same node's SOCKS5 and copies bytes both ways.
//! - **direct** — the packet is reinjected unchanged.
//! - **block** — the packet is dropped; TCP gets an injected RST so the program sees
//!   the block at once instead of hanging.
//!
//! Rule precedence in [`RuleSet::decide_port`]: an explicit per-app rule
//! (block, assigned node, shunt, direct) always wins — custom process/CIDR
//! rules and domain-IP matches must not bypass it, and a helper process
//! inherits its parent app's decision before custom rules are consulted.
//! Then custom process rules, custom CIDRs, domain-service IPs (carrying
//! the service's own assigned node, never the active node as a fallback),
//! and finally the mode default. A proxy verdict whose node is down blocks
//! with or without the kill switch; the kill switch additionally turns
//! proxied/blocked traffic into a drop while the engine is stopping
//! instead of letting it fall back to direct. Once the WinDivert handles
//! are closed the engine cannot block anything — a kill switch that must
//! outlive the engine needs a blocking handle or firewall rule held by the
//! caller, which is outside this module.
//!
//! DNS is first-class, PassWall2-style (see [`RuleSet::dns_decision`]):
//! UDP+TCP port 53, IPv4 and IPv6, is decided per program — a proxied
//! program's query is relayed as DNS-over-TCP to a clean resolver
//! (the configured remote DNS host, default 8.8.8.8:53) through its assigned node's SOCKS5 and the answer is
//! injected back as if from the program's own resolver; a direct (or
//! shunt-direct-domain) program's query goes direct untouched; a blocked
//! program's query is dropped (TCP gets RST). Unattributed DNS follows
//! the mode default (Full = proxy via the active node, Split = direct),
//! and the kill switch turns proxied DNS into a drop while stopping.
//! A query whose name matches a domain route is hijacked for that
//! route's node even when the asking program has no rule of its own
//! (a browser resolving a selected site), unless the program has an
//! explicit rule, which always wins. Hijacked answers are learned into
//! the domain->IP map with their TTL (like PassWall2 ipsets), so later
//! flows match the domain/shunt rules by IP; AAAA answers are stripped
//! for programs whose TCP is proxied/blocked (IPv6 TCP cannot be
//! redirected and is dropped by the leak guard, so handing out AAAA
//! would only buy a failed v6 attempt). Hardcoded DoH/DoT endpoints
//! (known resolver IPs on 443/853) are forced through the assigned
//! config — or blocked — for proxied/blocked/shunt programs instead of
//! leaking direct in modes whose generic verdict for 443 is direct
//! (shunt, gameplay-direct, custom); explicitly direct programs are
//! untouched. Known limitations: TCP/53 answers ride the opaque TCP
//! redirect, so they are neither learned nor AAAA-stripped; fragmented
//! DNS is dropped for proxied/blocked programs (the resolver retries
//! unfragmented or over TCP); IPv6 TCP/53 cannot be redirected and is
//! RST for proxied/blocked programs, which fall back to UDP/IPv4.
//!
//! Adapted from pingless (MIT License, (c) 2026 Del-Iternenko),
//! https://github.com/Del-Iternenko/pingless — `openlag-capture/src/capture.rs`.

use crate::logs;
use crate::models::{
    AppRoutingMode, LogLevel, ProcessTraffic, ProtocolRoute, RoutingAction, RoutingMode, RuleListType,
    RuleType, ServiceApp, Store, WdStats,
};
use crate::windivert::packet::{
    attribute_l4, build_tcp_rst_v4, build_udp, empty_dns_response, is_local_scope,
    parse_dns_question, parse_dns_response, parse_tcp_v4, parse_udp, rewrite_tcp_v4,
    strip_dns_aaaa, strip_dns_client_subnet, tcp_payload_len, L4Attribution, DNS_TYPE_AAAA,
    PROTO_TCP, PROTO_UDP,
};
use crate::windivert::procmap::{self, ProcessMap, TCP, UDP};
use crate::windivert::pump::{self, Table};
use crate::windivert::socks::{self, Association};
use crate::windivert::wd::{self, Address, Handle};
use anyhow::{Context, Result};
use parking_lot::{Mutex, RwLock};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;

/// Packets queued per UDP flow while its SOCKS association is being set
/// up (and while it drains). Small + drop-oldest (see [`FlowQueue`]):
/// game/voice packets are worthless stale, so a deep queue only adds
/// latency; the newest packet is the one that matters.
const PROXY_QUEUE: usize = 16;
/// A UDP flow that stays quiet this long is torn down. 900s, matching
/// the Xray connIdle policy: voice/game associations idle through
/// menus and queues, and tearing one down at 180s killed in-game voice
/// (the re-opened association exits on a new port the peer rejects).
const FLOW_IDLE: Duration = Duration::from_secs(900);
/// Standard DNS port. Port-53 queries (UDP+TCP, IPv4+IPv6) of proxied
/// programs are hijacked to a clean resolver through the tunnel
/// (see [`RuleSet::dns_decision`] and `Shared::hijack_dns`).
const DNS_PORT: u16 = 53;
/// Fallback clean resolver when the configured remote DoH host is a
/// hostname (its IP cannot be known without resolving it first).
/// The configured remote DNS host IP is used whenever it is a bare IP,
/// which is the default and the recommended shape.
const CLEAN_RESOLVER: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);

/// Resolver hijacked DNS is relayed to through the assigned node,
/// derived from the user's remote DNS (DoH) setting. Previously this
/// was hardcoded to 1.1.1.1, so the Remote DNS setting was silently
/// ignored in WinDivert mode and answers came from a different
/// resolver than the one shown in Settings / used by sing-box.
pub fn remote_dns_resolver(remote_dns: &str) -> SocketAddr {
    let host = remote_dns
        .trim()
        .strip_prefix("https://")
        .or_else(|| remote_dns.trim().strip_prefix("http://"))
        .map(|rest| rest.split(['/', '?', '#']).next().unwrap_or(""))
        .unwrap_or("");
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.split(']').next())
        .unwrap_or_else(|| host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host));
    let ip = host
        .parse::<IpAddr>()
        .unwrap_or(IpAddr::V4(CLEAN_RESOLVER));
    SocketAddr::new(ip, DNS_PORT)
}
/// Well-known hardcoded DoH/DoT resolver IPs (Google, Cloudflare, Quad9).
/// Traffic to these on 443 (DoH/DoQ) or 853 (DoT/DoQ) from a
/// proxied/blocked/shunt program is forced through its config (or
/// blocked) instead of leaking direct; see [`RuleSet::doh_decision`].
const DOH_IPS: [Ipv4Addr; 6] = [
    Ipv4Addr::new(8, 8, 8, 8),
    Ipv4Addr::new(8, 8, 4, 4),
    Ipv4Addr::new(1, 1, 1, 1),
    Ipv4Addr::new(1, 0, 0, 1),
    Ipv4Addr::new(9, 9, 9, 9),
    Ipv4Addr::new(149, 112, 112, 112),
];

/// True for a hardcoded DoH/DoT endpoint: known resolver IP, port 443/853.
pub fn is_doh_endpoint(dst: IpAddr, dst_port: u16) -> bool {
    matches!(dst_port, 443 | 853) && matches!(dst, IpAddr::V4(v4) if DOH_IPS.contains(&v4))
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    /// Only programs explicitly set to proxy are captured; the rest goes direct.
    #[default]
    Split,
    /// Everything that is not excluded goes through the tunnel.
    Full,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Action {
    #[default]
    Proxy,
    Direct,
    Block,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Proxy => "proxy",
            Action::Direct => "direct",
            Action::Block => "block",
        }
    }
}

/// The outcome of evaluating the rules for one packet/flow: what to do, and —
/// for [`Action::Proxy`] — which node's local SOCKS5 endpoint carries it.
/// Invariant: `action == Proxy` always has `socks: Some(..)`. A proxy verdict
/// with no running node to carry it is downgraded to [`Action::Block`] at
/// construction, so proxied traffic can never fall back to a direct leak.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    pub action: Action,
    pub socks: Option<SocketAddr>,
}

impl Decision {
    pub fn new(action: Action, socks: Option<SocketAddr>) -> Decision {
        match action {
            Action::Proxy => match socks {
                Some(s) => Decision {
                    action,
                    socks: Some(s),
                },
                None => Decision::block(),
            },
            _ => Decision {
                action,
                socks: None,
            },
        }
    }

    pub fn direct() -> Decision {
        Decision {
            action: Action::Direct,
            socks: None,
        }
    }

    pub fn block() -> Decision {
        Decision {
            action: Action::Block,
            socks: None,
        }
    }
}

impl Default for Decision {
    fn default() -> Self {
        Decision::direct()
    }
}

/// Per-program rule built from the catalog + app rules. `udp_boost` routes only the
/// program's UDP through the tunnel (games) while its TCP stays direct.
/// `node_id` is the node the user assigned this program to (None = follow the
/// active node); `socks` is that assignment resolved against the nodes that
/// are actually running — None when the assigned node (or, unassigned, the
/// active node) is not running, which turns a proxy verdict into a block.
#[derive(Debug, Clone)]
pub struct ExeRule {
    pub tcp: Action,
    pub udp: Action,
    /// PC-Shunt selective routing (only with action Proxy): per-flow
    /// verdicts come from `crate::shunt` instead of tcp/udp above.
    pub shunt: bool,
    pub service: Option<String>,
    pub node_id: Option<String>,
    /// Assigned node's endpoint (shunt verdicts and diagnostics).
    pub socks: Option<SocketAddr>,
    /// Endpoint for config-routed TCP (Custom may pick its own config).
    pub socks_tcp: Option<SocketAddr>,
    /// Endpoint for config-routed UDP (Custom may pick its own config).
    pub socks_udp: Option<SocketAddr>,
}

impl ExeRule {
    /// Which rule wins when several services list the same exe.
    fn rank(&self) -> u8 {
        // A shared exe follows the strongest rule: block > full proxy >
        // shunt (selective proxy) > udp-only proxy > direct.
        match (self.tcp, self.udp, self.shunt) {
            (Action::Block, _, _) => 4,
            (Action::Proxy, _, false) => 3,
            (Action::Proxy, _, true) => 2,
            (_, Action::Proxy, _) => 1,
            _ => 0,
        }
    }
}

fn action_rank(a: Action) -> u8 {
    match a {
        Action::Block => 2,
        Action::Proxy => 1,
        Action::Direct => 0,
    }
}

/// How traffic to one domain (a catalog domain service, or a custom
/// domain/geosite rule) is routed, resolved at rule-build time. Carries the
/// service's assigned node endpoint per protocol exactly like [`ExeRule`]:
/// `socks_tcp`/`socks_udp` are `None` when that node is not running, which
/// turns the proxy verdict into Block — domain traffic must never fall
/// back to the active node or leak direct because its own node is down.
/// Custom domain rules have no assignment, so they carry the active node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainRoute {
    pub tcp: Action,
    pub udp: Action,
    pub socks_tcp: Option<SocketAddr>,
    pub socks_udp: Option<SocketAddr>,
    pub node_id: Option<String>,
    pub service: Option<String>,
}

impl DomainRoute {
    pub fn decision(&self, udp: bool) -> Decision {
        if udp {
            Decision::new(self.udp, self.socks_udp)
        } else {
            Decision::new(self.tcp, self.socks_tcp)
        }
    }

    fn rank(&self) -> u8 {
        action_rank(self.tcp).max(action_rank(self.udp))
    }
}

/// One learned domain->IP entry. `domain` is the route key the IP was
/// learned for (None for caller inserts that only named a route);
/// `expires` is the DNS TTL deadline (None = no expiry, the DoH caller's
/// entries, refreshed by the caller itself).
#[derive(Debug, Clone)]
struct DomainIpEntry {
    route: DomainRoute,
    domain: Option<String>,
    expires: Option<Instant>,
}

impl DomainIpEntry {
    fn live(&self, now: Instant) -> bool {
        self.expires.is_none_or(|e| e > now)
    }
}

/// Destination IPs learned for domain routes (filled through DoH by the
/// caller, see [`RuleSet::insert_domain_ip`], and from hijacked DNS
/// answers with their TTL, see [`RuleSet::insert_domain_ips_ttl`] —
/// the PassWall2-ipset half of the DNS hijack). Expired entries stop
/// matching immediately and are swept by [`DomainIpMap::sweep_expired`].
///
/// `insert(ip, action)` is the legacy shape the caller used before domain
/// routes carried a node: it records only that the IP belongs to *some*
/// domain route. Such an entry resolves through the route table only when
/// every route agrees on the decision for that protocol; when services on
/// different nodes are mixed it blocks rather than guessing a node (and
/// never rides the active node). Callers should prefer
/// [`RuleSet::insert_domain_ip`], which attributes the IP to its domain.
#[derive(Debug, Clone, Default)]
pub struct DomainIpMap {
    routes: HashMap<IpAddr, DomainIpEntry>,
    legacy: HashMap<IpAddr, (Action, Option<Instant>)>,
}

/// Cap on learned entries; beyond it expired entries are swept and new
/// DNS-learned inserts are skipped rather than growing without bound.
const DOMAIN_IP_CAP: usize = 16_384;

impl DomainIpMap {
    /// Legacy insert: IP with no domain attribution (see the type docs).
    pub fn insert(&mut self, ip: IpAddr, action: Action) -> Option<Action> {
        self.legacy.insert(ip, (action, None)).map(|(a, _)| a)
    }

    /// Attribute `ip` to a concrete route. The same IP can serve several
    /// domains (shared CDN address): the stronger action wins, and ties
    /// go to the lexicographically smaller service id so the outcome does
    /// not depend on DoH result iteration order.
    pub fn insert_route(&mut self, ip: IpAddr, route: DomainRoute) {
        self.insert_entry(ip, route, None, None);
    }

    /// Like [`DomainIpMap::insert_route`], learned from a DNS answer for
    /// `domain` and expiring after `ttl`. A live stronger entry for the
    /// same IP is kept (shared CDN address), but its expiry is extended
    /// to at least this answer's — the IP is demonstrably still in use.
    pub fn insert_route_ttl(
        &mut self,
        ip: IpAddr,
        route: DomainRoute,
        domain: &str,
        ttl: Duration,
    ) {
        let expires = Instant::now() + ttl;
        if self.routes.len() >= DOMAIN_IP_CAP && !self.routes.contains_key(&ip) {
            self.sweep_expired(Instant::now());
            if self.routes.len() >= DOMAIN_IP_CAP {
                return;
            }
        }
        self.insert_entry(ip, route, Some(domain.to_string()), Some(expires));
    }

    fn insert_entry(
        &mut self,
        ip: IpAddr,
        route: DomainRoute,
        domain: Option<String>,
        expires: Option<Instant>,
    ) {
        self.legacy.remove(&ip);
        let now = Instant::now();
        match self.routes.get_mut(&ip) {
            Some(cur)
                if cur.live(now)
                    && (cur.route.rank() > route.rank()
                        || (cur.route.rank() == route.rank()
                            && cur.route.service.as_deref().unwrap_or("")
                                <= route.service.as_deref().unwrap_or(""))) =>
            {
                // Keep the winning route; refresh attribution/expiry so a
                // still-answering IP does not expire under the winner.
                if cur.domain.is_none() {
                    cur.domain = domain;
                }
                cur.expires = match (cur.expires, expires) {
                    (None, _) | (_, None) => None,
                    (Some(a), Some(b)) => Some(a.max(b)),
                };
            }
            _ => {
                self.routes.insert(
                    ip,
                    DomainIpEntry {
                        route,
                        domain,
                        expires,
                    },
                );
            }
        }
    }

    pub fn get(&self, ip: &IpAddr) -> Option<&DomainRoute> {
        self.routes
            .get(ip)
            .filter(|e| e.live(Instant::now()))
            .map(|e| &e.route)
    }

    /// Live legacy action for `ip`, if any (see the type docs).
    pub fn legacy_action(&self, ip: &IpAddr) -> Option<Action> {
        self.legacy
            .get(ip)
            .filter(|(_, e)| e.is_none_or(|e| e > Instant::now()))
            .map(|(a, _)| *a)
    }

    /// Drops every expired entry. Returns how many were removed.
    pub fn sweep_expired(&mut self, now: Instant) -> usize {
        let before = self.routes.len() + self.legacy.len();
        self.routes.retain(|_, e| e.live(now));
        self.legacy.retain(|_, (_, e)| e.is_none_or(|e| e > now));
        before - (self.routes.len() + self.legacy.len())
    }

    /// Live DNS-learned entries as (domain, ip, remaining TTL), for
    /// carrying the ipset across a rule-set rebuild (the route itself is
    /// re-resolved against the new rule set by the caller).
    fn learned_entries(&self, now: Instant) -> Vec<(String, IpAddr, Duration)> {
        self.routes
            .iter()
            .filter_map(|(ip, e)| match (&e.domain, e.expires) {
                (Some(domain), Some(expires)) if expires > now => {
                    Some((domain.clone(), *ip, expires - now))
                }
                _ => None,
            })
            .collect()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn len(&self) -> usize {
        let now = Instant::now();
        self.routes.values().filter(|e| e.live(now)).count()
            + self
                .legacy
                .iter()
                .filter(|(ip, (_, e))| {
                    e.is_none_or(|e| e > now) && !self.routes.get(ip).is_some_and(|r| r.live(now))
                })
                .count()
    }
}

/// One parsed CIDR pattern.
#[derive(Debug, Clone, Copy)]
pub struct CidrPat {
    net4: Option<u32>,
    len4: u8,
    net6: Option<u128>,
    len6: u8,
}

fn mask4(len: u8) -> u32 {
    if len == 0 {
        0
    } else {
        u32::MAX << (32 - len)
    }
}

fn mask6(len: u8) -> u128 {
    if len == 0 {
        0
    } else {
        u128::MAX << (128 - len)
    }
}

impl CidrPat {
    pub fn parse(s: &str) -> Option<CidrPat> {
        let (addr, plen) = s.split_once('/')?;
        let len: u8 = plen.trim().parse().ok()?;
        let addr = addr.trim();
        if let Ok(ip) = addr.parse::<std::net::Ipv4Addr>() {
            if len > 32 {
                return None;
            }
            return Some(CidrPat {
                net4: Some(u32::from(ip) & mask4(len)),
                len4: len,
                net6: None,
                len6: 0,
            });
        }
        if let Ok(ip) = addr.parse::<std::net::Ipv6Addr>() {
            if len > 128 {
                return None;
            }
            return Some(CidrPat {
                net4: None,
                len4: 0,
                net6: Some(u128::from(ip) & mask6(len)),
                len6: len,
            });
        }
        None
    }

    pub fn matches(&self, ip: IpAddr) -> bool {
        match (ip, self.net4, self.net6) {
            (IpAddr::V4(v4), Some(net), _) => u32::from(v4) & mask4(self.len4) == net,
            (IpAddr::V6(v6), _, Some(net)) => u128::from(v6) & mask6(self.len6) == net,
            _ => false,
        }
    }
}

/// Glob-ish pattern match for process rules: exact name, or `*` wildcards
/// (`*discord*`, `steam*`, `*.exe`). Case-insensitive.
pub fn pat_match(pat: &str, name: &str) -> bool {
    let pat = pat.trim().to_ascii_lowercase();
    if pat.is_empty() {
        return false;
    }
    let name = name.to_ascii_lowercase();
    if !pat.contains('*') {
        return pat == name;
    }
    let parts: Vec<&str> = pat.split('*').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() {
        return true;
    }
    let mut pos = 0usize;
    for p in parts {
        match name[pos..].find(p) {
            Some(i) => pos += i + p.len(),
            None => return false,
        }
    }
    true
}

fn list_action(lt: RuleListType) -> Action {
    match lt {
        RuleListType::Include => Action::Proxy,
        RuleListType::Exclude => Action::Direct,
        RuleListType::Block => Action::Block,
    }
}

/// The evaluated rule set. Hot-swapped while the engine runs (`update_rules`).
#[derive(Debug, Clone, Default)]
pub struct RuleSet {
    pub mode: Mode,
    /// Lower-case exe name -> rule.
    pub exes: HashMap<String, ExeRule>,
    /// Custom process patterns, in user order; first match wins. Consulted
    /// only when the program has no per-app rule (and no inherited one):
    /// a custom include must not bypass an explicit app block/assignment.
    pub proc_rules: Vec<(String, RuleListType)>,
    /// Custom CIDR rules, in user order; first match wins. Same
    /// precedence as `proc_rules`.
    pub cidrs: Vec<(CidrPat, RuleListType)>,
    /// Real IPs of domain routes, attributed to the route that resolved
    /// them. Domain-based services (YouTube, Instagram, AI sites) have no
    /// executable, so their traffic is matched by destination IP and
    /// carried by the service's assigned node. Filled by the app through
    /// DoH resolution (see `crate::doh` and [`RuleSet::insert_domain_ip`]);
    /// checked after per-app and custom rules, before the mode default.
    pub domain_ips: DomainIpMap,
    /// Lower-cased domains with a route. Source for DoH resolution and
    /// (for the DNS hijack) the set of names that must get a clean answer.
    pub domain_names: HashSet<String>,
    /// Domain -> route, built by [`build_rule_set`]: catalog domain
    /// services with their assigned node, plus custom domain/geosite
    /// rules on the active node.
    pub domain_routes: HashMap<String, DomainRoute>,
    /// Shunt domain list (crate::shunt) to resolve via DoH when any app is
    /// in shunt mode; results land in `shunt_domain_ips`. Kept separate from
    /// `domain_names`: shunt domains must only proxy for shunt apps, never
    /// for every program that touches the same IP.
    pub shunt_domain_names: HashSet<String>,
    /// IPs the shunt domains resolved to. WinDivert sees packets, not
    /// hostnames, so shunt TCP domain matching is best-effort via this
    /// cache: CDN IPs shared with unlisted hosts can over-match, and a
    /// listed host on an uncached IP under-matches (port rules still apply).
    pub shunt_domain_ips: HashSet<IpAddr>,
    /// Shunt-domain IPs learned from hijacked DNS answers, with the
    /// queried name and the answer's TTL deadline. Kept apart from
    /// `shunt_domain_ips` (the caller's DoH cache, refreshed by the
    /// caller) so expiry here cannot delete a DoH entry.
    pub shunt_domain_ips_ttl: HashMap<IpAddr, (String, Instant)>,
    /// DNS-only routes for shunt services' own domains: svchost queries
    /// for them resolve via the assigned node (see
    /// [`RuleSet::dns_decision`]), but the domains claim no global
    /// traffic route — the connection still follows the per-app shunt
    /// verdict. Mirrors the sing-box shunt DNS rules.
    pub shunt_dns_routes: HashMap<String, DomainRoute>,
    /// Drop proxied/blocked traffic instead of letting it go direct when
    /// the tunnel is unavailable. Proxy verdicts with no running node
    /// already block unconditionally ([`Decision::new`]); the kill switch
    /// additionally covers the engine-stopping window (see
    /// [`RuleSet::stopping_decision`]). Explicitly direct traffic (a
    /// direct app, shunt gameplay categories) stays direct either way.
    pub kill_switch: bool,
    /// SOCKS5 endpoint of the active node, if it is running. Custom
    /// process/CIDR/domain rules and the Full-mode default carry no
    /// per-program node assignment, so they ride the active node. Domain
    /// *services* do not: they carry their assigned node in their route.
    pub active_socks: Option<SocketAddr>,
    /// Id of the active node (for logging/diagnostics).
    pub active_node_id: String,
    /// Server IPs of running nodes. Traffic to them is the core's own
    /// outbound (or a probe of it): always direct, never proxied into
    /// itself, and not logged as an unknown flow.
    pub core_server_ips: HashSet<IpAddr>,
    /// Remote resolver (from Settings remote DNS) hijacked queries are
    /// relayed to through the assigned node. None = fallback resolver.
    pub remote_dns: Option<SocketAddr>,
}

impl RuleSet {
    pub fn remote_dns_resolver(&self) -> SocketAddr {
        self.remote_dns
            .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(CLEAN_RESOLVER), DNS_PORT))
    }
}

/// Where a hijacked DNS answer's IPs should be learned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsRecord {
    /// Into the domain->IP map under this route key (longest suffix match).
    Domain(String),
    /// Into the shunt IP set (the name matches the shunt domain list).
    Shunt,
}

/// Verdict for one DNS query: the decision, whether AAAA answers must be
/// stripped (the program's TCP is proxied/blocked, so an AAAA would only
/// send it into the IPv6-TCP leak guard), and where answers are learned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsVerdict {
    pub decision: Decision,
    pub strip_aaaa: bool,
    pub record: Option<DnsRecord>,
}

impl RuleSet {
    /// Evaluates the rules for one packet. The returned [`Decision`] carries
    /// the SOCKS5 endpoint to use: a per-app rule resolves to its assigned
    /// node's endpoint, a domain-service IP to that service's assigned
    /// node, and every other proxy verdict to the active node's. A proxy
    /// verdict with no running endpoint becomes Block (no leaks, no
    /// fallback to another node).
    pub fn decide(&self, exe: Option<&str>, dst: IpAddr, udp: bool) -> Decision {
        self.decide_port(exe, dst, 0, udp)
    }

    /// Like `decide`, with the destination port — shunt mode needs it
    /// (game TCP ports, excluded UDP ranges).
    ///
    /// Precedence: explicit per-app rule first (block / assignment /
    /// shunt / direct — custom rules must not bypass it), then custom
    /// process, custom CIDR, domain-route IP, mode default. Callers with
    /// a pid layer process-tree inheritance on top of this: an inherited
    /// app decision also beats custom rules (see `Shared::decide_owner`).
    pub fn decide_port(
        &self,
        exe: Option<&str>,
        dst: IpAddr,
        dst_port: u16,
        udp: bool,
    ) -> Decision {
        // 0. The core's own server: direct, unconditionally.
        if self.core_server_ips.contains(&dst) {
            return Decision::direct();
        }
        // 1. Per-app rule (its own assigned node, shunt included). This is
        //    the user's explicit verdict for the program; nothing below
        //    may resurrect a blocked app or reroute an assigned one.
        if let Some(name) = exe {
            if let Some(r) = self.exes.get(name) {
                if r.shunt {
                    // Selective PC-Shunt verdict for this flow. Proxied
                    // categories block when the assigned node is down
                    // (Decision::new with no endpoint); direct categories
                    // stay direct regardless.
                    let domain_known = self.shunt_ip_known(dst);
                    let proxies = crate::shunt::shunt_proxies(
                        udp,
                        dst_port,
                        // Domain knowledge is IP-cache based here: a hit
                        // means "a listed domain", a miss means unknown.
                        if domain_known {
                            Some("discord.com")
                        } else {
                            None
                        },
                    );
                    return if proxies {
                        Decision::new(Action::Proxy, if udp { r.socks_udp } else { r.socks_tcp })
                    } else {
                        Decision::direct()
                    };
                }
                return Decision::new(
                    if udp { r.udp } else { r.tcp },
                    if udp { r.socks_udp } else { r.socks_tcp },
                );
            }
        }
        // 2. Custom process rules (ordered).
        if let Some(name) = exe {
            for (pat, lt) in &self.proc_rules {
                if pat_match(pat, name) {
                    return Decision::new(list_action(*lt), self.active_socks);
                }
            }
        }
        // 3. Custom CIDR rules (ordered).
        for (cidr, lt) in &self.cidrs {
            if cidr.matches(dst) {
                return Decision::new(list_action(*lt), self.active_socks);
            }
        }
        // 4. Domain routes (no executable, or a custom domain rule):
        //    match the destination IP and ride that route's own node.
        //    This is what routes a browser visiting a selected site
        //    (YouTube, Instagram, an AI service) through the tunnel while
        //    the rest of the machine stays direct.
        if let Some(d) = self.domain_decision(dst, udp) {
            return d;
        }
        // 5. Mode default.
        match self.mode {
            Mode::Full => Decision::new(Action::Proxy, self.active_socks),
            Mode::Split => Decision::direct(),
        }
    }

    /// True only for an explicit per-app UDP Direct verdict (user set
    /// the app Direct / gameplay-direct / custom UDP direct). A shunt
    /// selective-Direct verdict for one destination is NOT explicit:
    /// the same socket talks to many servers and its live association
    /// must stay pinned across rule refreshes.
    pub fn explicit_udp_direct(&self, exe: Option<&str>) -> bool {
        exe.and_then(|name| self.exes.get(name))
            .is_some_and(|r| !r.shunt && r.udp == Action::Direct)
    }

    /// Decision for a destination IP learned from a domain route, if any.
    /// Attributed entries use their route directly. Legacy unattributed
    /// entries (see [`DomainIpMap`]) resolve only when every route agrees;
    /// otherwise they block — guessing could exit through the wrong node.
    pub fn domain_decision(&self, dst: IpAddr, udp: bool) -> Option<Decision> {
        if let Some(route) = self.domain_ips.get(&dst) {
            return Some(route.decision(udp));
        }
        let legacy = self.domain_ips.legacy_action(&dst)?;
        if legacy != Action::Proxy {
            return Some(Decision::new(legacy, None));
        }
        let mut agreed: Option<Decision> = None;
        for route in self.domain_routes.values() {
            let d = route.decision(udp);
            match agreed {
                None => agreed = Some(d),
                Some(prev) if prev == d => {}
                Some(_) => return Some(Decision::block()),
            }
        }
        // No route at all (hand-built rule set): block, never active.
        Some(agreed.unwrap_or_else(Decision::block))
    }

    /// Attribute a DoH-resolved IP to its domain's route. Returns false
    /// when the domain has no route (not a domain service / custom rule).
    /// This is the insert the DoH caller should use; it is what lets two
    /// domain services on different nodes coexist.
    pub fn insert_domain_ip(&mut self, domain: &str, ip: IpAddr) -> bool {
        let domain = domain.trim().to_ascii_lowercase();
        match self.domain_routes.get(&domain).cloned() {
            Some(route) => {
                self.domain_ips.insert_route(ip, route);
                true
            }
            None => false,
        }
    }

    /// Attribute every DoH-resolved IP of `domain` to its route.
    pub fn insert_domain_ips(
        &mut self,
        domain: &str,
        ips: impl IntoIterator<Item = IpAddr>,
    ) -> bool {
        let domain = domain.trim().to_ascii_lowercase();
        match self.domain_routes.get(&domain).cloned() {
            Some(route) => {
                for ip in ips {
                    self.domain_ips.insert_route(ip, route.clone());
                }
                true
            }
            None => false,
        }
    }

    /// Longest-suffix domain route for a queried name
    /// (`www.youtube.com` -> the `youtube.com` route), if any.
    pub fn domain_route_for<'a>(&'a self, qname: &str) -> Option<(&'a str, &'a DomainRoute)> {
        let qname = qname.trim().trim_end_matches('.').to_ascii_lowercase();
        self.domain_routes
            .iter()
            .filter(|(domain, _)| {
                qname == **domain
                    || qname
                        .strip_suffix(domain.as_str())
                        .is_some_and(|prefix| prefix.ends_with('.'))
            })
            .max_by_key(|(domain, _)| domain.len())
            .map(|(domain, route)| (domain.as_str(), route))
    }

    /// Longest-suffix shunt DNS-only route for a queried name, if any.
    pub fn shunt_dns_route_for(&self, qname: &str) -> Option<&DomainRoute> {
        let qname = qname.trim().trim_end_matches('.').to_ascii_lowercase();
        self.shunt_dns_routes
            .iter()
            .filter(|(domain, _)| {
                qname == **domain
                    || qname
                        .strip_suffix(domain.as_str())
                        .is_some_and(|prefix| prefix.ends_with('.'))
            })
            .max_by_key(|(domain, _)| domain.len())
            .map(|(_, route)| route)
    }

    /// Learn DNS-answer IPs for `domain` (a queried name; suffix-matched
    /// to its route) with per-record TTLs, PassWall2-ipset style, so
    /// subsequent flows to those IPs match the domain route. Returns
    /// false when the name has no domain route.
    pub fn insert_domain_ips_ttl(
        &mut self,
        domain: &str,
        ips: impl IntoIterator<Item = (IpAddr, Duration)>,
    ) -> bool {
        let Some((key, route)) = self
            .domain_route_for(domain)
            .map(|(k, r)| (k.to_string(), r.clone()))
        else {
            return false;
        };
        for (ip, ttl) in ips {
            self.domain_ips
                .insert_route_ttl(ip, route.clone(), &key, ttl);
        }
        true
    }

    /// True when `dst` is a known shunt-domain IP (DoH cache or a live
    /// DNS-learned entry).
    pub fn shunt_ip_known(&self, dst: IpAddr) -> bool {
        self.shunt_domain_ips.contains(&dst)
            || self
                .shunt_domain_ips_ttl
                .get(&dst)
                .is_some_and(|(_, expires)| *expires > Instant::now())
    }

    /// Learn one shunt-domain answer IP with its TTL.
    pub fn record_shunt_ip(&mut self, qname: &str, ip: IpAddr, ttl: Duration) {
        if self.shunt_domain_ips_ttl.len() >= DOMAIN_IP_CAP
            && !self.shunt_domain_ips_ttl.contains_key(&ip)
        {
            self.sweep_expired();
            if self.shunt_domain_ips_ttl.len() >= DOMAIN_IP_CAP {
                return;
            }
        }
        self.shunt_domain_ips_ttl
            .insert(ip, (qname.to_string(), Instant::now() + ttl));
    }

    /// Drops expired DNS-learned entries (domain map + shunt set).
    pub fn sweep_expired(&mut self) -> usize {
        let now = Instant::now();
        let mut removed = self.domain_ips.sweep_expired(now);
        let before = self.shunt_domain_ips_ttl.len();
        self.shunt_domain_ips_ttl.retain(|_, (_, e)| *e > now);
        removed += before - self.shunt_domain_ips_ttl.len();
        removed
    }

    /// Carries live DNS-learned entries over from the previous rule set
    /// (a rebuild must not empty the ipset), re-resolving each domain
    /// against this set's routes: an entry whose domain no longer has a
    /// route — or whose shunt list is gone — is dropped, and a moved
    /// assignment takes effect for the learned IPs too.
    pub fn absorb_learned(&mut self, old: &RuleSet) {
        let now = Instant::now();
        for (domain, ip, remaining) in old.domain_ips.learned_entries(now) {
            if let Some(route) = self.domain_routes.get(&domain).cloned() {
                self.domain_ips
                    .insert_route_ttl(ip, route, &domain, remaining);
            }
        }
        if !self.shunt_domain_names.is_empty() {
            for (ip, (qname, expires)) in &old.shunt_domain_ips_ttl {
                if *expires > now && crate::shunt::domain_matches(qname) {
                    self.shunt_domain_ips_ttl
                        .insert(*ip, (qname.clone(), *expires));
                }
            }
        }
    }

    /// Per-program DNS verdict (PassWall2-style). `exe` is the attributed
    /// program (or its rule-bearing ancestor); `qname` is the parsed
    /// question when readable (UDP queries; TCP/53 and fragments pass
    /// None and fail closed for shunt programs).
    ///
    /// Precedence mirrors [`RuleSet::decide_port`] with DNS as the
    /// control plane: an explicit per-app rule wins (block drops, any
    /// proxied protocol hijacks — a gameplay-direct program's poisoned
    /// answer would break its proxied TCP — both-direct stays direct,
    /// shunt hijacks only shunt-listed names and lets the rest resolve
    /// direct); then custom process rules; then the queried name's
    /// domain route (a browser resolving a selected site gets the clean
    /// answer through that service's node); then custom CIDRs on the
    /// resolver address; finally the mode default, which is also the
    /// unattributed verdict (Full = proxy via active, Split = direct).
    /// The kill switch is applied by the caller while stopping.
    pub fn dns_decision(
        &self,
        exe: Option<&str>,
        qname: Option<&str>,
        dst: IpAddr,
        udp: bool,
    ) -> DnsVerdict {
        let record = qname.and_then(|q| {
            if let Some((key, _)) = self.domain_route_for(q) {
                Some(DnsRecord::Domain(key.to_string()))
            } else if !self.shunt_domain_names.is_empty() && crate::shunt::domain_matches(q) {
                Some(DnsRecord::Shunt)
            } else {
                None
            }
        });
        let verdict = |decision: Decision, strip_aaaa: bool| DnsVerdict {
            decision,
            strip_aaaa,
            record: record.clone(),
        };
        // 0. svchost.exe is the shared Windows DNS Client, not the
        // originating app: a generic direct/custom verdict for it must
        // not override a proxied domain/shunt route (field regression:
        // updates.discord.com resolved Direct while Discord was Full).
        if exe == Some("svchost.exe") {
            // Explicit custom process Block/Direct for svchost itself wins;
            // only a generic app rule is overridden by the domain route.
            for (pat, lt) in &self.proc_rules {
                if pat_match(pat, "svchost.exe") {
                    let action = list_action(*lt);
                    if action == Action::Block || action == Action::Direct {
                        return verdict(Decision::new(action, None), false);
                    }
                    break;
                }
            }
            if let Some(r) = self.exes.get("svchost.exe") {
                if r.tcp == Action::Block || r.udp == Action::Block {
                    return verdict(Decision::block(), false);
                }
            }
            if let Some(q) = qname {
                if let Some((_, route)) = self.domain_route_for(q) {
                    if route.tcp == Action::Proxy || route.udp == Action::Proxy {
                        let socks = if udp && route.udp == Action::Proxy { route.socks_udp } else if route.tcp == Action::Proxy { route.socks_tcp } else { route.socks_udp };
                        return verdict(Decision::new(Action::Proxy, socks), route.tcp != Action::Direct);
                    }
                }
                if let Some(route) = self.shunt_dns_route_for(q) {
                    let socks = if udp && route.udp == Action::Proxy { route.socks_udp } else if route.tcp == Action::Proxy { route.socks_tcp } else { route.socks_udp };
                    return verdict(Decision::new(Action::Proxy, socks), true);
                }
            }
        }
        // 1. Explicit per-app rule.
        if let Some(name) = exe {
            if let Some(r) = self.exes.get(name) {
                if r.shunt {
                    // Shunt-listed name (or unreadable question: fail
                    // closed) resolves through the assigned config and
                    // is learned; anything else is shunt-direct and
                    // resolves direct like the flow it precedes.
                    let listed = qname.is_none_or(crate::shunt::domain_matches);
                    return if listed {
                        verdict(
                            Decision::new(
                                Action::Proxy,
                                if udp { r.socks_udp } else { r.socks_tcp },
                            ),
                            true,
                        )
                    } else {
                        verdict(Decision::direct(), false)
                    };
                }
                if r.tcp == Action::Block || r.udp == Action::Block {
                    return verdict(Decision::block(), false);
                }
                if r.tcp == Action::Proxy || r.udp == Action::Proxy {
                    // DNS rides the proxied protocol's config (UDP config
                    // preferred for a UDP query, TCP config otherwise);
                    // a down config blocks instead of leaking direct.
                    let socks = if udp && r.udp == Action::Proxy {
                        r.socks_udp
                    } else if !udp && r.tcp == Action::Proxy {
                        r.socks_tcp
                    } else if r.udp == Action::Proxy {
                        r.socks_udp
                    } else {
                        r.socks_tcp
                    };
                    // AAAA only harms when TCP cannot go direct: IPv6 TCP
                    // of a proxied program is dropped by the leak guard.
                    return verdict(Decision::new(Action::Proxy, socks), r.tcp != Action::Direct);
                }
                return verdict(Decision::direct(), false);
            }
        }
        // 2. Custom process rules (ordered).
        if let Some(name) = exe {
            for (pat, lt) in &self.proc_rules {
                if pat_match(pat, name) {
                    let action = list_action(*lt);
                    return verdict(
                        Decision::new(action, self.active_socks),
                        action == Action::Proxy,
                    );
                }
            }
        }
        // 3. The queried name's domain route.
        if let Some(q) = qname {
            if let Some((_, route)) = self.domain_route_for(q) {
                if route.tcp == Action::Block || route.udp == Action::Block {
                    return verdict(Decision::block(), false);
                }
                if route.tcp == Action::Proxy || route.udp == Action::Proxy {
                    let socks = if udp && route.udp == Action::Proxy {
                        route.socks_udp
                    } else if !udp && route.tcp == Action::Proxy {
                        route.socks_tcp
                    } else if route.udp == Action::Proxy {
                        route.socks_udp
                    } else {
                        route.socks_tcp
                    };
                    return verdict(
                        Decision::new(Action::Proxy, socks),
                        route.tcp != Action::Direct,
                    );
                }
                return verdict(Decision::direct(), false);
            }
        }
        // 3b. Shunt service domains (DNS-only): the query usually comes
        //     from svchost.exe, which has no per-app rule, so without
        //     this the name resolves direct and the shunt flow that
        //     follows goes to a foreign-geo server. Explicit app/custom
        //     verdicts above still win; traffic routing is unchanged.
        if let Some(q) = qname {
            if let Some(route) = self.shunt_dns_route_for(q) {
                let socks = if udp && route.udp == Action::Proxy {
                    route.socks_udp
                } else if route.tcp == Action::Proxy {
                    route.socks_tcp
                } else {
                    route.socks_udp
                };
                return verdict(Decision::new(Action::Proxy, socks), true);
            }
        }
        // 4. Custom CIDR rules on the resolver address (ordered).
        for (cidr, lt) in &self.cidrs {
            if cidr.matches(dst) {
                let action = list_action(*lt);
                return verdict(
                    Decision::new(action, self.active_socks),
                    action == Action::Proxy,
                );
            }
        }
        // 5. Mode default / unattributed.
        match self.mode {
            Mode::Full => verdict(Decision::new(Action::Proxy, self.active_socks), true),
            Mode::Split => verdict(Decision::direct(), false),
        }
    }

    /// Forced verdict for a hardcoded DoH/DoT endpoint
    /// ([`is_doh_endpoint`]), or None to keep the normal path. A
    /// proxied/blocked/shunt program must not resolve through a
    /// hardcoded resolver direct — in shunt/gameplay-direct/custom
    /// modes the generic 443/853 verdict can be direct, which is
    /// exactly the leak this closes — so it rides the assigned config
    /// (block stays block). Explicitly direct programs, custom-exclude
    /// matches and Split-mode unattributed traffic are untouched.
    pub fn doh_decision(
        &self,
        exe: Option<&str>,
        dst: IpAddr,
        dst_port: u16,
        udp: bool,
    ) -> Option<Decision> {
        if !is_doh_endpoint(dst, dst_port) {
            return None;
        }
        if let Some(name) = exe {
            if let Some(r) = self.exes.get(name) {
                if r.tcp == Action::Block || r.udp == Action::Block {
                    return Some(Decision::block());
                }
                if r.shunt || r.tcp == Action::Proxy || r.udp == Action::Proxy {
                    let socks = if udp && (r.shunt || r.udp == Action::Proxy) {
                        r.socks_udp
                    } else if !udp && (r.shunt || r.tcp == Action::Proxy) {
                        r.socks_tcp
                    } else if r.udp == Action::Proxy {
                        r.socks_udp
                    } else {
                        r.socks_tcp
                    };
                    return Some(Decision::new(Action::Proxy, socks));
                }
                return None; // explicitly direct: untouched
            }
            for (pat, lt) in &self.proc_rules {
                if pat_match(pat, name) {
                    return match list_action(*lt) {
                        Action::Direct => None,
                        action => Some(Decision::new(action, self.active_socks)),
                    };
                }
            }
        }
        match self.mode {
            Mode::Full => Some(Decision::new(Action::Proxy, self.active_socks)),
            Mode::Split => None,
        }
    }

    /// Kill-switch gate for the engine-stopping window: while stopping,
    /// traffic that should proxy (or is blocked) is dropped instead of
    /// being reinjected direct or queued to a dying flow. Explicitly
    /// direct traffic is unaffected. Outside the stopping window this is
    /// the identity — a down node already blocks at [`Decision::new`],
    /// and a live SOCKS failure drops at the flow/connection layer.
    pub fn stopping_decision(&self, decision: Decision, stopping: bool) -> Decision {
        if stopping && self.kill_switch && decision.action != Action::Direct {
            Decision::block()
        } else {
            decision
        }
    }

    /// Verdict for a packet whose owner could not be identified (no pid or no
    /// exe name). Full mode promises everything goes through the tunnel, so
    /// unattributed traffic is proxied via the active node (custom CIDR /
    /// domain-IP rules still apply); Split mode only captures known programs,
    /// so it stays direct — including with the kill switch on, since no
    /// proxy verdict exists for it. Own/core processes are filtered out by
    /// the caller before this is consulted.
    pub fn decide_unidentified(&self, dst: IpAddr, udp: bool) -> Decision {
        match self.mode {
            Mode::Full => self.decide(None, dst, udp),
            Mode::Split => Decision::direct(),
        }
    }

    /// Check if a process matches any per-app rule (for process-tree inheritance).
    pub fn matches_exe(&self, name: &str) -> bool {
        self.exes.contains_key(name)
    }

    /// The full decision (action + node endpoint) of an exe's per-app rule,
    /// if it has one. Process-tree inheritance uses this so a helper process
    /// follows its parent onto the parent's assigned node, not just its action.
    pub fn exe_decision(&self, name: &str, udp: bool) -> Option<Decision> {
        self.exe_decision_port(name, IpAddr::from(Ipv4Addr::UNSPECIFIED), 0, udp)
    }

    pub fn exe_decision_port(
        &self,
        name: &str,
        dst: IpAddr,
        dst_port: u16,
        udp: bool,
    ) -> Option<Decision> {
        if self.exes.contains_key(name) {
            Some(self.decide_port(Some(name), dst, dst_port, udp))
        } else {
            None
        }
    }

    pub fn has_exe_rule(&self, name: &str) -> bool {
        self.exes.contains_key(name)
    }

    /// Get the routing action for an exe, if it has a per-app rule.
    pub fn exe_action(&self, name: &str, udp: bool) -> Option<Action> {
        self.exe_decision(name, udp).map(|d| d.action)
    }
}

/// Insert a catalog domain route: stronger action wins, ties keep the
/// first service in catalog order (same precedence as shared exes).
/// Custom rules overwrite directly in `build_rule_set`.
fn insert_domain_route(
    routes: &mut HashMap<String, DomainRoute>,
    domain: String,
    route: DomainRoute,
) {
    match routes.get(&domain) {
        Some(cur) if cur.rank() >= route.rank() => {}
        _ => {
            routes.insert(domain, route);
        }
    }
}

/// Normalize a domain pattern (`*.Example.COM.`, `domain:example.com`) to
/// the bare lower-case suffix the DoH cache is keyed by. None when the
/// pattern is not a plain hostname.
fn normalize_domain(pattern: &str) -> Option<String> {
    let d = pattern.trim().to_ascii_lowercase();
    let d = d.strip_prefix("domain:").unwrap_or(&d);
    let d = d.strip_prefix("*.").unwrap_or(d);
    let d = d.trim_start_matches('.').trim_end_matches('.');
    if d.is_empty() || d.len() > 253 {
        return None;
    }
    let valid = d.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    });
    valid.then(|| d.to_string())
}

/// Apex-domain expansion for the geosite categories px2proxy already
/// knows (the same domains `crate::shunt` lists). px2proxy ships no
/// geosite database, so this is an approximation: a category contains
/// more hosts than its apexes, and the IP cache only matches addresses
/// the apexes resolve to. Unknown categories return None and are logged
/// as unsupported instead of silently doing nothing.
fn expand_geosite(pattern: &str) -> Option<&'static [&'static str]> {
    let cat = pattern.trim().to_ascii_lowercase();
    let cat = cat.strip_prefix("geosite:").unwrap_or(&cat);
    let cat = cat.split('@').next().unwrap_or(cat);
    Some(match cat {
        "discord" => &[
            "discord.com",
            "discord.gg",
            "discord.media",
            "discordapp.com",
            "discordapp.net",
            "updates.discord.com",
            "gateway.discord.gg",
            "discord-attachments-uploads-prd.storage.googleapis.com",
        ],
        "openai" => &["openai.com", "chatgpt.com"],
        // Exact Blizzard/Battle.net + CDN hosts, mirroring
        // crate::shunt's geosite:blizzard expansion (no broad Akamai).
        "blizzard" => &[
            "battle.net",
            "blizzard.com",
            "blizzard.net",
            "battlenet.com",
            "blz-contentstack.com",
            "blzddist1-a.akamaihd.net",
            "blzddistkr1-a.akamaihd.net",
            "bnetcmsus-a.akamaihd.net",
            "bnetproduct-a.akamaihd.net",
            "bnetshopus.akamaized.net",
            "blzmedia-a.akamaihd.net",
            "blznav.akamaized.net",
            "blizzcon-a.akamaihd.net",
        ],
        "rockstar" | "take-two" => &[
            "rockstargames.com",
            "rockstarnorth.com",
            "take2games.com",
            "2k.com",
        ],
        "youtube" => &["youtube.com", "ytimg.com", "googlevideo.com"],
        "google" => &["google.com", "googlevideo.com", "gvt1.com"],
        "instagram" => &["instagram.com"],
        "facebook" | "meta" => &["facebook.com", "meta.com"],
        "telegram" => &["telegram.org", "telegram.com", "t.me"],
        "spotify" => &["spotify.com"],
        "twitch" => &["twitch.tv"],
        "twitter" | "x" => &["twitter.com", "x.com"],
        "steam" => &[
            "store.steampowered.com",
            "steamcommunity.com",
            "steamstatic.com",
            "cdn.steamstatic.com",
        ],
        _ => return None,
    })
}

/// `build_rule_set` runs on every rule refresh (and every traffic flush),
/// so an unsupported custom pattern is warned about once per process,
/// not once per rebuild.
fn log_unsupported_once(pattern: &str, why: &str) {
    static LOGGED: std::sync::OnceLock<Mutex<HashSet<String>>> = std::sync::OnceLock::new();
    let logged = LOGGED.get_or_init(|| Mutex::new(HashSet::new()));
    if logged.lock().insert(pattern.to_string()) {
        log::warn!("custom rule {pattern:?} is not enforced in WinDivert mode: {why}");
    }
}

/// Builds the live rule set from the persisted store + the catalog pushed by
/// the UI.
///
/// Exe names listed by several catalog services share one entry: the engine
/// attributes traffic by exe name, so the highest rank wins and ties go to
/// the FIRST service in catalog order — the same precedence sing-box TUN
/// uses (`AppRuleState::shared_exe_rank`, first match wins), so a shared
/// exe (e.g. `cod.exe`) follows the same rule in both engines.
/// ponytail: per-service disambiguation of a shared exe is impossible from
/// socket events alone; upgrade path = per-connection attribution.
///
/// `node_socks` maps node id -> local SOCKS5 port for the nodes that are
/// currently running; `active_node_id` is the node unassigned programs and
/// rule types without an assignment follow. A program assigned to a node
/// that is not running resolves to no endpoint, so its proxy verdicts block
/// instead of silently riding another node (or leaking direct).
pub fn build_rule_set(
    store: &Store,
    catalog: &[ServiceApp],
    node_socks: &HashMap<String, u16>,
    active_node_id: &str,
) -> RuleSet {
    let socks_of = |node_id: &str| -> Option<SocketAddr> {
        node_socks
            .get(node_id)
            .map(|port| SocketAddr::from((Ipv4Addr::LOCALHOST, *port)))
    };
    let active_socks = socks_of(active_node_id);
    let mut exes: HashMap<String, ExeRule> = HashMap::new();
    let mut domain_routes: HashMap<String, DomainRoute> = HashMap::new();
    let mut shunt_dns_routes: HashMap<String, DomainRoute> = HashMap::new();
    let mut shunt_domain_names: HashSet<String> = HashSet::new();
    let overwatch_proxied = store
        .app_rules
        .get("overwatch2")
        .is_some_and(|r| r.action == RoutingAction::Proxy);
    // Critical-service fallback: the catalog is pushed by the UI, and
    // if that push fails/races the rule set silently has no Discord /
    // Overwatch exe or domain routes at all (field log: Discord DNS
    // verdict=Direct while Discord was set to proxy, 0 program
    // rules). When a stored rule exists for one of these ids but the
    // catalog lacks it, synthesize the minimal built-in entry so the
    // user's explicit rule is still enforced.
    let mut owned_catalog: Vec<ServiceApp> = Vec::new();
    for (id, name, exes, domains) in [
        (
            "discord",
            "Discord",
            &["Discord.exe", "DiscordPTB.exe", "DiscordCanary.exe", "updater_bootstrap.exe", "updater_launcher.exe"][..],
            &["discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media", "rtc.discord.gg", "updates.discord.com", "gateway.discord.gg", "cdn.discordapp.com", "media.discordapp.net", "discord-attachments-uploads-prd.storage.googleapis.com"][..],
        ),
        (
            "overwatch2",
            "Overwatch 2",
            &["Overwatch.exe"][..],
            &["blizzard.com", "blizzard.net", "battle.net", "overwatch.blizzard.com", "battlenet.com", "blz-contentstack.com"][..],
        ),
        (
            "battlenet",
            "Battle.net",
            &["Battle.net.exe", "Battle.net Helper.exe", "Battle.net Launcher.exe", "Agent.exe", "BlizzardError.exe"][..],
            &["battle.net", "blizzard.com", "blizzard.net", "battlenet.com", "blz-contentstack.com"][..],
        ),
    ] {
        if store.app_rules.contains_key(id) && !catalog.iter().any(|svc| svc.id == id) {
            owned_catalog.push(ServiceApp {
                id: id.to_string(),
                name: name.to_string(),
                category: crate::models::ServiceCategory::Games,
                logo_key: id.to_string(),
                brand_color: "#000000".to_string(),
                executables: exes.iter().map(|e| e.to_string()).collect(),
                domains: domains.iter().map(|d| d.to_string()).collect(),
                steam_app_id: None,
                icon_url: None,
                icon_slug: None,
                udp_recommended: Some(true),
                default_routing_mode: Some(AppRoutingMode::Full),
                region_blocked: Some(id == "overwatch2"),
                is_custom: Some(false),
                website_only: Some(false),
            });
        }
    }
    for svc in catalog.iter().chain(owned_catalog.iter()) {
        let Some(rule) = store.app_rules.get(&svc.id) else {
            continue;
        };
        // Per-protocol routes for proxied apps (presets + Custom). Most
        // games are region-blocked both sides -> Full; only a few enter
        // with direct UDP -> GameplayDirect; Custom picks each protocol.
        // Forced-Full services enforce Full whatever selective mode is
        // stored (see models::forced_full).
        let effective_mode = rule.effective_routing_mode(svc, overwatch_proxied);
        let (tcp, udp) = match rule.action {
            RoutingAction::Block => (Action::Block, Action::Block),
            RoutingAction::Proxy => match effective_mode {
                AppRoutingMode::Full | AppRoutingMode::Shunt => (Action::Proxy, Action::Proxy),
                AppRoutingMode::GameplayDirect => (Action::Proxy, Action::Direct),
                AppRoutingMode::Custom => (
                    if rule.tcp_route == ProtocolRoute::Config {
                        Action::Proxy
                    } else {
                        Action::Direct
                    },
                    if rule.udp_route == ProtocolRoute::Config {
                        Action::Proxy
                    } else {
                        Action::Direct
                    },
                ),
            },
            // udp_boost: UDP through the tunnel, TCP direct.
            RoutingAction::Direct if rule.udp_boost => (Action::Direct, Action::Proxy),
            RoutingAction::Direct => (Action::Direct, Action::Direct),
        };
        // Assigned node wins; unassigned follows the active node. An assigned
        // node that is not running resolves to None (-> Block, never a
        // silent reroute through the active node).
        let socks = match &rule.node_id {
            Some(node_id) => socks_of(node_id),
            None => active_socks,
        };
        // Custom mode may route a protocol through a specific config;
        // a down override resolves to None -> Block, never a reroute.
        let custom =
            rule.action == RoutingAction::Proxy && effective_mode == AppRoutingMode::Custom;
        let socks_tcp = if custom {
            rule.tcp_node_id.as_deref().map(socks_of).unwrap_or(socks)
        } else {
            socks
        };
        let socks_udp = if custom {
            rule.udp_node_id.as_deref().map(socks_of).unwrap_or(socks)
        } else {
            socks
        };
        let website_only = svc.website_only == Some(true) || svc.executables.is_empty();
        let shunt = rule.action == RoutingAction::Proxy
            && effective_mode == AppRoutingMode::Shunt
            && !website_only;
        if shunt {
            shunt_domain_names.extend(crate::shunt::SHUNT_DOMAINS.iter().map(|d| d.to_string()));
            // DNS-only domain routes for this shunt service (svchost).
            let route = DomainRoute {
                tcp: Action::Proxy,
                udp: Action::Proxy,
                socks_tcp,
                socks_udp,
                node_id: rule.node_id.clone(),
                service: Some(svc.id.clone()),
            };
            for d in &svc.domains {
                if let Some(d) = normalize_domain(d) {
                    insert_domain_route(&mut shunt_dns_routes, d, route.clone());
                }
            }
        }
        let exe_rule = ExeRule {
            tcp,
            udp,
            shunt,
            service: Some(svc.id.clone()),
            node_id: rule.node_id.clone(),
            socks,
            socks_tcp,
            socks_udp,
        };
        for exe in if website_only { &[][..] } else { &svc.executables[..] } {
            let exe = exe.to_lowercase();
            if exes
                .get(&exe)
                .is_none_or(|cur| exe_rule.rank() > cur.rank())
            {
                exes.insert(exe, exe_rule.clone());
            }
        }
        // Domain-based services are routed by destination IP, not exe. The
        // route carries this service's assigned node (per protocol), so a
        // browser visiting the site exits through the same node the app
        // rule chose — and blocks when that node is down instead of
        // falling back to the active node. The app resolves the domains
        // to real IPs via DoH (the system resolver is filtered) and
        // attributes them with `insert_domain_ip`.
        // Proxied services contribute domains for IP matching (a
        // gameplay-direct/custom service keeps its direct protocol direct
        // for domain traffic too); shunt services must not (their domains
        // are per-app selective only). A domain-only service set to block
        // or direct also gets a route, so the verdict applies in the
        // browser; with executables present, block/direct stays per-app
        // and does not punch a domain-wide hole in Full mode.
        let collect_domains = !shunt
            && (tcp == Action::Proxy
                || udp == Action::Proxy
                || (website_only && rule.action != RoutingAction::Proxy));
        if collect_domains {
            let route = DomainRoute {
                tcp,
                udp,
                socks_tcp,
                socks_udp,
                node_id: rule.node_id.clone(),
                service: Some(svc.id.clone()),
            };
            for d in &svc.domains {
                if let Some(d) = normalize_domain(d) {
                    insert_domain_route(&mut domain_routes, d, route.clone());
                }
            }
        }
    }
    let mut proc_rules: Vec<(String, RuleListType)> = Vec::new();
    let mut cidrs: Vec<(CidrPat, RuleListType)> = Vec::new();
    // Custom domain/geosite rules ride the domain-IP cache like domain
    // services, on the active node (custom rules have no node assignment;
    // an include with the active node down blocks). An explicit custom
    // rule for a domain beats the catalog service route for that domain;
    // among custom rules the first one for a domain wins.
    let mut custom_domains: HashSet<String> = HashSet::new();
    for r in &store.custom_rules {
        match r.rule_type {
            RuleType::Process => proc_rules.push((r.pattern.clone(), r.list_type)),
            RuleType::Cidr => {
                if let Some(pat) = CidrPat::parse(&r.pattern) {
                    cidrs.push((pat, r.list_type));
                } else {
                    log_unsupported_once(&r.pattern, "not a valid CIDR");
                }
            }
            RuleType::Domain | RuleType::Geosite => {
                let domains: Vec<String> = if r.rule_type == RuleType::Domain {
                    match normalize_domain(&r.pattern) {
                        Some(d) => vec![d],
                        None => {
                            log_unsupported_once(&r.pattern, "not a valid domain");
                            Vec::new()
                        }
                    }
                } else {
                    match expand_geosite(&r.pattern) {
                        Some(ds) => ds.iter().map(|d| d.to_string()).collect(),
                        None => {
                            log_unsupported_once(
                                &r.pattern,
                                "no geosite database in WinDivert mode and no known                                  apex expansion for this category",
                            );
                            Vec::new()
                        }
                    }
                };
                let action = list_action(r.list_type);
                let route = DomainRoute {
                    tcp: action,
                    udp: action,
                    socks_tcp: if action == Action::Proxy {
                        active_socks
                    } else {
                        None
                    },
                    socks_udp: if action == Action::Proxy {
                        active_socks
                    } else {
                        None
                    },
                    node_id: None,
                    service: None,
                };
                for d in domains {
                    if custom_domains.insert(d.clone()) {
                        domain_routes.insert(d, route.clone());
                    }
                }
            }
        }
    }
    let domain_names: HashSet<String> = domain_routes.keys().cloned().collect();
    RuleSet {
        mode: match store.settings.routing_mode {
            RoutingMode::Full | RoutingMode::SystemProxy => Mode::Full,
            _ => Mode::Split,
        },
        exes,
        proc_rules,
        cidrs,
        domain_ips: DomainIpMap::default(),
        domain_names,
        domain_routes,
        shunt_domain_names,
        shunt_dns_routes,
        shunt_domain_ips: HashSet::new(),
        shunt_domain_ips_ttl: HashMap::new(),
        kill_switch: store.settings.kill_switch,
        active_socks,
        active_node_id: active_node_id.to_string(),
        core_server_ips: store
            .nodes
            .iter()
            .filter(|n| node_socks.contains_key(&n.id))
            .filter_map(|n| n.host.trim().trim_matches(['[', ']']).parse::<IpAddr>().ok())
            .collect(),
        remote_dns: Some(remote_dns_resolver(&store.settings.remote_dns)),
    }
}

// ---------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct StartConfig {
    pub rules: RuleSet,
    /// The active node's local SOCKS5 endpoint, kept as a fallback/diagnostic.
    /// Per-flow and per-connection endpoints come from the rule decisions
    /// (each program's assigned node), not from this address.
    pub socks_addr: SocketAddr,
    /// Directories to search for `WinDivert.dll` (bundled resources first).
    pub dll_dirs: Vec<PathBuf>,
    /// PIDs that must never be captured (our own core children).
    pub exclude_pids: Vec<u32>,
}

/// A captured UDP flow, as the game sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub local: SocketAddr,
    pub remote: SocketAddr,
}

/// One association per program socket, so every server it talks to sees the
/// same exit port (games and voice chat depend on that). Port 53 stays per
/// server: those flows are relayed as DNS-over-TCP.
fn flow_key(local: SocketAddr, dst: SocketAddr) -> FlowKey {
    let remote = if dst.port() == DNS_PORT {
        dst
    } else if dst.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    };
    FlowKey { local, remote }
}

/// Attribution of a local socket, after exclusion rules.
enum Owner {
    Known(u32, String),
    /// Own process or a core child: never captured, always direct.
    Excluded,
    /// No pid, or a pid whose exe name could not be read (pid kept when
    /// known so process-tree inheritance can still apply).
    Unknown(Option<u32>),
}

/// Outcome of attributing an outbound TCP packet.
struct TcpOwner {
    decision: Decision,
    name: Option<String>,
    pid: Option<u32>,
    /// Own/core traffic: always direct, never torn down.
    excluded: bool,
}

/// Bounded per-flow packet queue with drop-oldest overflow: when the
/// SOCKS association stalls, stale game/voice packets are discarded in
/// favour of the newest instead of queueing 512 deep and adding
/// seconds of latency (or dropping the fresh packet, mpsc-style).
/// Closed explicitly when the owning [`FlowState`] is dropped
/// (replaced, swept, rule update, engine stop); the flow task drains
/// what is left and exits.
struct FlowQueueInner {
    queue: VecDeque<(SocketAddr, Vec<u8>)>,
    closed: bool,
}

#[derive(Clone)]
struct FlowTx {
    inner: Arc<(Mutex<FlowQueueInner>, Notify)>,
}

struct FlowRx {
    inner: Arc<(Mutex<FlowQueueInner>, Notify)>,
}

fn flow_channel() -> (FlowTx, FlowRx) {
    let inner = Arc::new((
        Mutex::new(FlowQueueInner {
            queue: VecDeque::new(),
            closed: false,
        }),
        Notify::new(),
    ));
    (
        FlowTx {
            inner: inner.clone(),
        },
        FlowRx { inner },
    )
}

impl FlowTx {
    /// Queues one packet, dropping the oldest when full. Ok(true) =
    /// an oldest packet was dropped; Err = queue closed (flow gone).
    fn push(&self, item: (SocketAddr, Vec<u8>)) -> Result<bool, ()> {
        let dropped = {
            let mut inner = self.inner.0.lock();
            if inner.closed {
                return Err(());
            }
            let dropped = if inner.queue.len() >= PROXY_QUEUE {
                inner.queue.pop_front();
                true
            } else {
                false
            };
            inner.queue.push_back(item);
            dropped
        };
        self.inner.1.notify_one();
        Ok(dropped)
    }

    fn close(&self) {
        self.inner.0.lock().closed = true;
        self.inner.1.notify_waiters();
    }
}

impl FlowRx {
    async fn recv(&mut self) -> Option<(SocketAddr, Vec<u8>)> {
        loop {
            let notified = self.inner.1.notified();
            tokio::pin!(notified);
            // Register before checking, so a push racing the check
            // cannot be missed.
            let _ = notified.as_mut().enable();
            {
                let mut inner = self.inner.0.lock();
                if let Some(item) = inner.queue.pop_front() {
                    return Some(item);
                }
                if inner.closed {
                    return None;
                }
            }
            notified.await;
        }
    }
}

struct FlowState {
    if_idx: u32,
    sub_if_idx: u32,
    tx: FlowTx,
    last_active: Instant,
    /// Owning exe, empty when the owner could not be identified (Full mode).
    exe: String,
    /// Owning pid when known, for process-tree inheritance on rule updates.
    pid: Option<u32>,
    /// First destination seen; rule updates re-evaluate against it.
    dst: IpAddr,
    dst_port: u16,
    /// The node endpoint this flow's association is opened to. Rule updates
    /// drop the flow when the desired endpoint moves to another node.
    socks: SocketAddr,
    /// DNS flows only: strip AAAA answers (see [`DnsVerdict::strip_aaaa`]).
    /// Refreshed on every hijacked query on this socket.
    dns_strip_aaaa: bool,
}

impl Drop for FlowState {
    fn drop(&mut self) {
        // End the flow task (it drains, then recv returns None).
        self.tx.close();
    }
}

/// An established direct TCP flow, remembered so a rule update can tear
/// it down when its decision changes (direct -> proxy/block) instead of
/// letting it leak for its whole lifetime. `generation` is the rule-set
/// generation the direct verdict was computed under; a mismatch forces
/// re-evaluation on the next packet even if `update_rules` missed it.
struct DirectTcpFlow {
    exe: Option<String>,
    pid: Option<u32>,
    /// Own/core flow: direct forever, never marked for teardown.
    excluded: bool,
    generation: u64,
    since: Instant,
}

struct Shared {
    rules: RwLock<RuleSet>,
    procs: ProcessMap,
    exclude_pids: RwLock<HashSet<u32>>,
    /// Exe names that must never be captured (our own proxy + core children),
    /// so the tunnel can never carry its own traffic in a loop.
    exclude_names: HashSet<String>,
    own_pid: u32,
    net: Arc<Handle>,
    stopping: AtomicBool,
    socks_addr: SocketAddr,
    listen_port: u16,
    table: Arc<Table>,
    flows: Mutex<HashMap<FlowKey, FlowState>>,
    /// Established direct TCP flows by (local, remote), for teardown when
    /// a rule update changes their decision. See [`DirectTcpFlow`].
    direct_tcp: Mutex<HashMap<(SocketAddrV4, SocketAddrV4), DirectTcpFlow>>,
    /// Flows marked for teardown: their next non-SYN packet gets an RST
    /// so the program reconnects under the new rules. Entries expire in
    /// the sweep loop; a fresh SYN to the same peer clears the mark.
    teardown_tcp: Mutex<HashMap<(SocketAddrV4, SocketAddrV4), Instant>>,
    /// Bumped on every `update_rules`; invalidates cached direct verdicts.
    rules_generation: AtomicU64,
    /// exe name -> (bytes up, bytes down) through the tunnel.
    traffic: Mutex<HashMap<String, (u64, u64)>>,
    rt: tokio::runtime::Handle,
    proxied_up: AtomicU64,
    proxied_down: AtomicU64,
    direct_packets: AtomicU64,
    blocked_packets: AtomicU64,
    injected: AtomicU64,
    inject_errors: AtomicU64,
    queue_drops: AtomicU64,
    tcp_redirected: AtomicU64,
    /// Rate limiter for DNS failure/event logs: (last logged, suppressed).
    dns_log: Mutex<(Option<Instant>, u64)>,
    flow_log: Mutex<(Option<Instant>, u64)>,
    /// First-entry region flows already logged for this rule generation.
    /// Cleared by `update_rules`, so connect/rule/node changes log the
    /// first Overwatch/Battle.net verdicts again without per-packet spam.
    region_first: Mutex<HashSet<String>>,
    /// Self-reference so capture threads (which own the Arc) can hand it to
    /// spawned UDP flow tasks. Set once in [`start`].
    me: std::sync::OnceLock<std::sync::Weak<Shared>>,
}

/// A running per-app enforcement engine.
pub struct WdEngine {
    shared: Arc<Shared>,
    sock: Arc<Handle>,
    threads: Vec<JoinHandle<()>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    shutdown_tx: tokio::sync::broadcast::Sender<()>,
}

/// Opens the WinDivert handles, binds the TCP redirect listener and starts the
/// capture threads. Requires Administrator rights and the bundled driver files.
pub async fn start(cfg: StartConfig) -> Result<WdEngine> {
    wd::init(&cfg.dll_dirs).context(
        "WinDivert.dll could not be loaded (bundle it with the app or run as Administrator)",
    )?;
    let net = Handle::open(
        "outbound and !loopback and (udp or tcp)",
        wd::LAYER_NETWORK,
        0,
        0,
    )
    .context("opening the WinDivert network handle")?;
    let sock = Handle::open(
        "udp or tcp",
        wd::LAYER_SOCKET,
        0,
        wd::FLAG_SNIFF | wd::FLAG_RECV_ONLY,
    )
    .context("opening the WinDivert socket handle")?;
    let (listener, listen_port) = pump::bind()
        .await
        .context("binding the TCP redirect listener")?;
    let rt = tokio::runtime::Handle::current();

    let mut exclude: HashSet<u32> = cfg.exclude_pids.iter().copied().collect();
    exclude.insert(std::process::id());
    let own_name = std::env::current_exe()
        .ok()
        .and_then(|p| {
            p.file_stem()
                .map(|s| format!("{}.exe", s.to_string_lossy().to_lowercase()))
        })
        .unwrap_or_else(|| "px2proxy.exe".to_string());
    let mut exclude_names: HashSet<String> = HashSet::new();
    exclude_names.insert(own_name.clone());
    for n in [
        "sing-box-extended.exe",
        "sing-box.exe",
        "xray.exe",
        "aether.exe",
        "xray-pattn.exe",
    ] {
        exclude_names.insert(n.to_string());
    }

    let table = Arc::new(Table::default());
    let shared = Arc::new(Shared {
        rules: RwLock::new(cfg.rules.clone()),
        procs: ProcessMap::default(),
        exclude_pids: RwLock::new(exclude),
        exclude_names,
        own_pid: std::process::id(),
        net: net.clone(),
        stopping: AtomicBool::new(false),
        socks_addr: cfg.socks_addr,
        listen_port,
        table: table.clone(),
        flows: Mutex::default(),
        direct_tcp: Mutex::default(),
        teardown_tcp: Mutex::default(),
        rules_generation: AtomicU64::new(0),
        traffic: Mutex::default(),
        rt: rt.clone(),
        proxied_up: AtomicU64::new(0),
        proxied_down: AtomicU64::new(0),
        direct_packets: AtomicU64::new(0),
        blocked_packets: AtomicU64::new(0),
        injected: AtomicU64::new(0),
        inject_errors: AtomicU64::new(0),
        queue_drops: AtomicU64::new(0),
        tcp_redirected: AtomicU64::new(0),
        dns_log: Mutex::new((None, 0)),
        flow_log: Mutex::new((None, 0)),
        region_first: Mutex::new(HashSet::new()),
        me: std::sync::OnceLock::new(),
    });
    let _ = shared.me.set(std::sync::Arc::downgrade(&shared));

    // Seed the process map from the system tables: sockets that were already open
    // must be attributable from the first packet.
    for proto in [TCP, UDP] {
        shared.procs.seed(proto, procmap::port_table(proto));
    }

    let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel(2);
    let tasks = vec![
        rt.spawn(pump::accept_loop(listener, table.clone(), shutdown_rx)),
        rt.spawn(sweep_loop(shared.clone(), shutdown_tx.subscribe())),
    ];

    let shared_net = shared.clone();
    let t_net = std::thread::Builder::new()
        .name("px2proxy-net".into())
        .spawn(move || shared_net.network_loop())
        .context("spawn network thread")?;
    let shared_sock = shared.clone();
    let sock_thread = sock.clone();
    let t_sock = std::thread::Builder::new()
        .name("px2proxy-sock".into())
        .spawn(move || shared_sock.socket_loop(&sock_thread))
        .context("spawn socket thread")?;

    let rules = shared.rules.read();
    log::info!(
        "per-app engine started: mode={}, {} program rule(s), {} custom process rule(s), {} cidr rule(s), kill_switch={}, active_node={} (socks {:?}, fallback {})",
        match rules.mode {
            Mode::Split => "split",
            Mode::Full => "full",
        },
        rules.exes.len(),
        rules.proc_rules.len(),
        rules.cidrs.len(),
        rules.kill_switch,
        rules.active_node_id,
        rules.active_socks,
        shared.socks_addr,
    );
    drop(rules);

    Ok(WdEngine {
        shared,
        sock,
        threads: vec![t_net, t_sock],
        tasks,
        shutdown_tx,
    })
}

impl WdEngine {
    /// Stops capturing. Packets flow normally again as soon as the handles close.
    pub fn stop(&mut self) {
        self.shared.stopping.store(true, Ordering::SeqCst);
        let _ = self.shutdown_tx.send(());
        self.shared.net.shutdown();
        self.sock.shutdown();
        // Cut every open relay task; apps reconnect (or fail) under the new state.
        self.shared.table.revoke(|_| true);
        self.shared.flows.lock().clear();
        self.shared.direct_tcp.lock().clear();
        self.shared.teardown_tcp.lock().clear();
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
        for t in self.tasks.drain(..) {
            t.abort();
        }
        log::info!("per-app engine stopped");
    }

    pub fn stats(&self) -> WdStats {
        let s = &self.shared;
        let rules = s.rules.read();
        let traffic = s.traffic.lock();
        WdStats {
            active: !s.stopping.load(Ordering::Relaxed),
            mode: match rules.mode {
                Mode::Split => "split",
                Mode::Full => "full",
            }
            .to_string(),
            proxied_up: s.proxied_up.load(Ordering::Relaxed),
            proxied_down: s.proxied_down.load(Ordering::Relaxed),
            direct_packets: s.direct_packets.load(Ordering::Relaxed),
            blocked_packets: s.blocked_packets.load(Ordering::Relaxed),
            injected_packets: s.injected.load(Ordering::Relaxed),
            inject_errors: s.inject_errors.load(Ordering::Relaxed),
            queue_drops: s.queue_drops.load(Ordering::Relaxed),
            tcp_redirected: s.tcp_redirected.load(Ordering::Relaxed),
            tcp_connections: s.table.open_count(),
            udp_flows: s.flows.lock().len(),
            per_process: traffic
                .iter()
                .map(|(exe, (up, down))| ProcessTraffic {
                    exe: exe.clone(),
                    bytes_up: *up,
                    bytes_down: *down,
                })
                .collect(),
        }
    }

    /// Hot-swap the rule set. Connections/flows whose desired decision is no
    /// longer Proxy — or whose program moved to a different node's endpoint —
    /// are cut so they reconnect under the new rules. Established *direct*
    /// TCP flows whose decision became Proxy/Block are marked for RST
    /// teardown on their next packet; without that they would leak direct
    /// for their whole lifetime.
    pub fn update_rules(&self, mut rules: RuleSet) {
        // The DNS-learned ipset survives the rebuild (re-resolved against
        // the new routes); without this every refresh would empty it and
        // domain/shunt flows would fall back to the mode default until
        // the next hijacked answer.
        rules.absorb_learned(&self.shared.rules.read());
        *self.shared.rules.write() = rules.clone();
        let generation = self.shared.rules_generation.fetch_add(1, Ordering::SeqCst) + 1;
        self.shared.region_first.lock().clear();
        // TCP: cut connections whose owner no longer proxies through the
        // same endpoint the connection was opened with.
        let still = |port: u16| -> bool {
            let orig = self.shared.table.original(port);
            let dst = orig
                .map(|o| o.ip())
                .unwrap_or(IpAddr::from(std::net::Ipv4Addr::UNSPECIFIED));
            let dst_port = orig.map(|o| o.port()).unwrap_or(0);
            let pid = self.shared.procs.pid_for_port(TCP, port);
            if let Some(pid) = pid {
                if self.shared.is_excluded(pid) {
                    return false;
                }
            }
            let name = pid.and_then(|pid| self.shared.procs.name(pid));
            if let Some(name) = &name {
                if self.shared.excluded_name(name) {
                    return false;
                }
            } else {
                // Pin the live flow's verdict: owner attribution was
                // lost, but this connection was proxied — cutting it
                // (or letting its next incarnation go direct) is the
                // region-split leak. It ends with the connection.
                return true;
            }
            let decision =
                self.shared
                    .decide_owner(&rules, pid, name.as_deref(), dst, dst_port, false);
            decision.action == Action::Proxy
                && decision.socks.is_some()
                && decision.socks == self.shared.table.socks_of(port)
        };
        let cut = self.shared.table.revoke(|port| !still(port));
        // Direct TCP: mark flows whose decision changed for RST teardown.
        let mut marked = 0usize;
        {
            let mut direct = self.shared.direct_tcp.lock();
            let mut teardown = self.shared.teardown_tcp.lock();
            direct.retain(|key, f| {
                if f.excluded {
                    f.generation = generation;
                    return true;
                }
                let decision = self.shared.decide_owner(
                    &rules,
                    f.pid,
                    f.exe.as_deref(),
                    IpAddr::V4(*key.1.ip()),
                    key.1.port(),
                    false,
                );
                if decision.action == Action::Direct {
                    f.generation = generation;
                    true
                } else {
                    teardown.insert(*key, Instant::now());
                    marked += 1;
                    false
                }
            });
        }
        // UDP: drop flows whose program no longer proxies, or moved node.
        let mut flows = self.shared.flows.lock();
        flows.retain(|_key, f| {
            // Pin unknown-owner live flows (see the TCP pin above).
            if f.exe.is_empty() && f.pid.is_none() {
                f.last_active = Instant::now();
                return true;
            }
            let name = (!f.exe.is_empty()).then_some(f.exe.as_str());
            let decision = self
                .shared
                .decide_owner(&rules, f.pid, name, f.dst, f.dst_port, true);
            // Pin live association on a shunt selective-Direct verdict
            // for last dst: one socket talks to many servers,
            // re-evaluating only last dst on refresh reset voice/game
            // exit port. But an explicit user Direct mid-call must cut
            // the proxied association at once, otherwise new packets go
            // direct while replies keep arriving via the tunnel
            // (split-brain RTP). Cut also on Block / node move.
            let keep = !rules.explicit_udp_direct(name)
                && decision.action != Action::Block
                && (decision.socks.is_none() || decision.socks == Some(f.socks));
            if keep {
                f.last_active = Instant::now();
            }
            keep
        });
        if cut > 0 {
            log::info!("cut {cut} TCP connection(s) no longer proxied via the same node");
        }
        if marked > 0 {
            log::info!("marked {marked} direct TCP flow(s) for RST teardown under the new rules");
        }
    }

}

impl Drop for WdEngine {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn sweep_loop(shared: Arc<Shared>, mut shutdown: tokio::sync::broadcast::Receiver<()>) {
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    loop {
        tokio::select! {
            _ = tick.tick() => {
                shared.table.sweep();
                // Expire DNS-learned ipset entries past their TTL.
                shared.rules.write().sweep_expired();
                let now = Instant::now();
                let mut flows = shared.flows.lock();
                flows.retain(|_, f| now - f.last_active < FLOW_IDLE);
                drop(flows);
                // Teardown marks and direct-flow records are best-effort
                // bookkeeping: expire them so the maps stay bounded. A
                // direct flow that outlives its record is re-evaluated
                // (and RST if needed) on its next packet anyway.
                shared
                    .teardown_tcp
                    .lock()
                    .retain(|_, at| now - *at < Duration::from_secs(60));
                shared
                    .direct_tcp
                    .lock()
                    .retain(|_, f| now - f.since < Duration::from_secs(3600));
            }
            _ = shutdown.recv() => break,
        }
    }
}

impl Shared {
    fn is_excluded(&self, pid: u32) -> bool {
        pid == self.own_pid || self.exclude_pids.read().contains(&pid)
    }

    fn excluded_name(&self, name: &str) -> bool {
        self.exclude_names.contains(name)
    }

    fn count_traffic(&self, exe: &str, up: u64, down: u64) {
        if exe.is_empty() || (up == 0 && down == 0) {
            return;
        }
        let mut t = self.traffic.lock();
        if let Some(e) = t.get_mut(exe) {
            e.0 += up;
            e.1 += down;
            return;
        }
        t.insert(exe.to_string(), (up, down));
    }

    /// Owner (exe name) of a local TCP port, if it is a tracked, non-excluded program.
    fn exe_for_port(&self, ip: IpAddr, port: u16) -> Option<String> {
        let pid = self.procs.pid_for(TCP, Some(ip), port)?;
        if self.is_excluded(pid) {
            return None;
        }
        let name = self.procs.name(pid)?;
        if self.excluded_name(&name) {
            return None;
        }
        Some(name)
    }

    /// Process-tree inheritance: the first ancestor with a per-app rule
    /// lends its verdict — action and assigned node's endpoint — so a
    /// helper process (e.g. Discord's Update.exe) follows its parent
    /// onto the same node.
    fn inherited_exe_name(&self, rules: &RuleSet, pid: u32) -> Option<String> {
        let mut current_pid = pid;
        for _ in 0..5 {
            // Max 5 levels to avoid infinite loops
            let parent_pid = self.procs.parent(current_pid)?;
            if self.is_excluded(parent_pid) {
                return None;
            }
            let parent_name = self.procs.name(parent_pid)?;
            if self.excluded_name(&parent_name) {
                return None;
            }
            if rules.has_exe_rule(&parent_name) {
                return Some(parent_name);
            }
            current_pid = parent_pid;
        }
        None
    }

    /// The decision for an identified-or-not owner, with process-tree
    /// inheritance layered over [`RuleSet::decide_port`]: a program with
    /// no rule of its own follows the first ancestor with a per-app rule
    /// (action and assigned node) *before* custom process/CIDR/domain
    /// rules are consulted, so a custom include cannot reroute a helper
    /// process away from its parent app's block/assignment either.
    /// Port 53 goes through [`RuleSet::dns_decision`] and hardcoded
    /// DoH/DoT endpoints through [`RuleSet::doh_decision`], so every
    /// path (UDP, TCP, leak guard, rule-update re-evaluation) enforces
    /// the same DNS policy.
    fn decide_owner(
        &self,
        rules: &RuleSet,
        pid: Option<u32>,
        name: Option<&str>,
        dst: IpAddr,
        dst_port: u16,
        udp: bool,
    ) -> Decision {
        self.decide_owner_qname(rules, pid, name, dst, dst_port, udp, None)
            .0
    }

    /// [`Shared::decide_owner`] with the parsed DNS question when the
    /// caller has it (UDP/53 hijack); also returns the full DNS verdict
    /// for port 53 so the hijack can strip/learn.
    fn decide_owner_qname(
        &self,
        rules: &RuleSet,
        pid: Option<u32>,
        name: Option<&str>,
        dst: IpAddr,
        dst_port: u16,
        udp: bool,
        qname: Option<&str>,
    ) -> (Decision, Option<DnsVerdict>) {
        // Effective rule-bearing name: own rule, else inherited ancestor.
        let inherited;
        let effective: Option<&str> = if name.is_some_and(|n| rules.has_exe_rule(n)) {
            name
        } else if let Some(ancestor) = pid.and_then(|pid| self.inherited_exe_name(rules, pid)) {
            inherited = ancestor;
            Some(&inherited)
        } else {
            name
        };
        if dst_port == DNS_PORT {
            let verdict = rules.dns_decision(effective, qname, dst, udp);
            return (verdict.decision, Some(verdict));
        }
        if let Some(decision) = rules.doh_decision(effective, dst, dst_port, udp) {
            return (decision, None);
        }
        let decision = match effective {
            // An inherited ancestor's rule decides as the ancestor.
            Some(n) => rules.decide_port(Some(n), dst, dst_port, udp),
            None => rules.decide_unidentified(dst, udp),
        };
        (decision, None)
    }

    /// Rate-limited DNS failure/event log (at most one line per 10s,
    /// with the suppressed count folded into the next line): a down
    /// tunnel must not turn every retried query into a log line.
    fn log_dns(&self, msg: String) {
        let now = Instant::now();
        let mut state = self.dns_log.lock();
        match state.0 {
            Some(last) if now - last < Duration::from_secs(10) => {
                state.1 += 1;
            }
            _ => {
                let suppressed = std::mem::take(&mut state.1);
                state.0 = Some(now);
                drop(state);
                if suppressed > 0 {
                    log::warn!("{msg} (+{suppressed} similar DNS event(s) suppressed)");
                } else {
                    log::warn!("{msg}");
                }
            }
        }
    }

    /// Rate-limited flow log; the message is formatted lazily, only
    /// when a line is actually emitted — this runs per UDP packet, so
    /// formatting suppressed lines is pure hot-path waste.
    fn log_flow(&self, msg: impl FnOnce() -> String) {
        let now = Instant::now();
        let mut state = self.flow_log.lock();
        match state.0 {
            Some(last) if now - last < Duration::from_millis(250) => { state.1 += 1; }
            _ => {
                let suppressed = std::mem::take(&mut state.1);
                state.0 = Some(now);
                drop(state);
                let msg = msg();
                if suppressed > 0 {
                    logs::record(LogLevel::Info, "flow", format!("{msg} (+{suppressed} flow decision(s) suppressed)"));
                } else {
                    logs::record(LogLevel::Info, "flow", msg);
                }
            }
        }
    }

    /// Pinned verdict for a UDP socket that already has a live proxied
    /// flow: when owner attribution is lost mid-flow (bind event
    /// missed, table race), the socket keeps proxying through the
    /// flow's node instead of falling to the Split direct default —
    /// a direct packet from a game/voice socket region-splits it.
    fn pinned_udp(&self, src: SocketAddr, dst: SocketAddr) -> Option<(Decision, String, Option<u32>)> {
        let flows = self.flows.lock();
        let flow = flows
            .get(&flow_key(src, dst))
            .or_else(|| {
                flows.get(&FlowKey {
                    local: src,
                    remote: dst,
                })
            })?;
        Some((
            Decision::new(Action::Proxy, Some(flow.socks)),
            flow.exe.clone(),
            flow.pid,
        ))
    }

    /// Region-relevant warning: an Overwatch/Battle.net flow judged
    /// direct should not happen while proxied (forced Full + linked
    /// Battle.net); when it does (explicit direct, attribution loss
    /// before any flow existed), say so loudly — that is the
    /// far-server / dead-voice shape. Rate-limited via log_dns.
    fn is_region_exe(exe: &str) -> bool {
        matches!(
            exe.to_ascii_lowercase().as_str(),
            "overwatch.exe"
                | "battle.net.exe"
                | "battle.net helper.exe"
                | "battle.net launcher.exe"
                | "blizzarderror.exe"
        )
    }

    fn warn_region_direct(&self, exe: &str, proto: &str, dst: SocketAddr) {
        if Self::is_region_exe(exe) {
            self.log_dns(format!(
                "region: {exe} {proto} -> {dst} verdict=direct (Overwatch/Battle.net must exit via the config; expect far servers / dead voice)"
            ));
        }
    }

    /// Log the first verdict for each Overwatch/Battle.net destination
    /// in this rule generation. This is the first-entry evidence trail:
    /// it shows whether region/login/voice flows left through the
    /// assigned SOCKS endpoint or leaked direct before caches warmed.
    fn log_region_first(
        &self,
        exe: &str,
        proto: &str,
        dst: SocketAddr,
        decision: Decision,
        detail: Option<&str>,
    ) {
        if !Self::is_region_exe(exe) {
            return;
        }
        let key = format!(
            "{}|{proto}|{dst}|{}",
            exe.to_ascii_lowercase(),
            detail.unwrap_or_default()
        );
        {
            let mut seen = self.region_first.lock();
            if seen.contains(&key) || seen.len() >= 512 {
                return;
            }
            seen.insert(key);
        }
        logs::record(
            LogLevel::Info,
            "region",
            format!(
                "first-entry: {exe} {proto} -> {dst}{} verdict={} socks={:?}",
                detail.map(|d| format!(" qname={d}")).unwrap_or_default(),
                decision.action.as_str(),
                decision.socks
            ),
        );
    }

    /// Kill-switch gate while the engine is stopping (see
    /// [`RuleSet::stopping_decision`]).
    fn stopping_guard(&self, rules: &RuleSet, decision: Decision) -> Decision {
        rules.stopping_decision(decision, self.stopping.load(Ordering::SeqCst))
    }

    /// Owner of a local socket, with the exclusion rules applied.
    /// `Excluded` is own/core traffic that must always go direct;
    /// `Unknown` could not be attributed at all. `ip` is the packet's
    /// source address when readable, so the exact (family, IP, port)
    /// owner wins over the wildcard. `recheck_first` re-reads the system
    /// table before trusting a cached owner — used at flow start (TCP
    /// SYN, first UDP datagram of a socket), where a reused port's stale
    /// owner would otherwise decide the whole flow.
    fn owner_of(&self, proto: u8, ip: Option<IpAddr>, port: u16, recheck_first: bool) -> Owner {
        let mut pid = self.procs.pid_for(proto, ip, port);
        if recheck_first || pid.is_none() {
            if let Some(fresh) = self.procs.recheck(proto, ip, port) {
                pid = Some(fresh);
            }
        }
        let Some(pid) = pid else {
            return Owner::Unknown(None);
        };
        if self.is_excluded(pid) {
            return Owner::Excluded;
        }
        match self.procs.name(pid) {
            Some(name) if self.excluded_name(&name) => Owner::Excluded,
            Some(name) => Owner::Known(pid, name),
            None => Owner::Unknown(Some(pid)),
        }
    }

    /// Owner of a UDP socket, rechecking the system table when this
    /// datagram starts a flow (no live flow for the socket, or the flow
    /// has been quiet long enough that the port may have been reused).
    /// Per-packet rechecks would rescan the table constantly under game
    /// traffic; the recheck itself is also rate-limited in procmap, and
    /// a rate-limited miss keeps the cached owner.
    fn owner_of_udp(&self, src: SocketAddr, dst: SocketAddr, dns: bool) -> Owner {
        let key = if dns {
            FlowKey {
                local: src,
                remote: dst,
            }
        } else {
            flow_key(src, dst)
        };
        let flow_fresh = self
            .flows
            .lock()
            .get(&key)
            .is_some_and(|f| f.last_active.elapsed() < Duration::from_secs(30));
        self.owner_of(UDP, Some(src.ip()), src.port(), !flow_fresh)
    }

    /// Attribution + decision for an outbound TCP packet. Unidentified
    /// owners proxy via the active node in Full mode and stay direct in
    /// Split; own/core processes always direct.
    fn tcp_owner_decision(&self, src: SocketAddrV4, dst: SocketAddrV4, is_syn: bool) -> TcpOwner {
        // A reused port can leave a stale owner in the live map; the
        // system table is the tie-breaker for new connections.
        match self.owner_of(TCP, Some(IpAddr::V4(*src.ip())), src.port(), is_syn) {
            Owner::Excluded => TcpOwner {
                decision: Decision::direct(),
                name: None,
                pid: None,
                excluded: true,
            },
            Owner::Known(pid, name) => {
                let rules = self.rules.read();
                let decision = self.decide_owner(
                    &rules,
                    Some(pid),
                    Some(&name),
                    IpAddr::V4(*dst.ip()),
                    dst.port(),
                    false,
                );
                TcpOwner {
                    decision: self.stopping_guard(&rules, decision),
                    name: Some(name),
                    pid: Some(pid),
                    excluded: false,
                }
            }
            Owner::Unknown(pid) => {
                let rules = self.rules.read();
                let decision =
                    self.decide_owner(&rules, pid, None, IpAddr::V4(*dst.ip()), dst.port(), false);
                TcpOwner {
                    decision: self.stopping_guard(&rules, decision),
                    name: None,
                    pid,
                    excluded: false,
                }
            }
        }
    }

    fn network_loop(&self) {
        let mut buf = vec![0u8; 65_535 + 1024];
        let mut addr = Address::default();
        loop {
            let len = match self.net.recv(&mut buf, &mut addr) {
                Ok(n) => n,
                Err(e) => {
                    if !self.stopping.load(Ordering::SeqCst) {
                        log::warn!("capture stopped: {e:#}");
                    }
                    return;
                }
            };
            let pkt = &mut buf[..len];
            // Attribute first: the IPv6 next-header byte names an extension
            // header, not TCP/UDP, and fragments need the guard below.
            let handled = match attribute_l4(pkt) {
                Some(attr) if attr.proto == PROTO_UDP || attr.proto == PROTO_TCP => {
                    let parseable = if attr.proto == PROTO_UDP {
                        parse_udp(pkt).is_some()
                    } else {
                        parse_tcp_v4(pkt).is_some()
                    };
                    if attr.fragmented || !parseable {
                        // IPv6 TCP, extension headers, fragments: cannot be
                        // redirected/relayed, so drop when they belong to a
                        // proxied/blocked program instead of leaking direct.
                        self.guard_unredirectable(pkt, &attr, &addr)
                    } else if attr.proto == PROTO_UDP {
                        self.try_udp(pkt, &addr)
                    } else {
                        self.try_tcp(pkt, &addr)
                    }
                }
                _ => false,
            };
            if handled {
                continue;
            }
            // Not ours, or direct: let the original packet go.
            if let Err(e) = self.net.send(pkt, &addr) {
                log::debug!("reinject failed: {e:#}");
            }
        }
    }

    fn socket_loop(&self, sock: &Handle) {
        let mut buf = [0u8; 16];
        let mut addr = Address::default();
        loop {
            if let Err(e) = sock.recv(&mut buf, &mut addr) {
                if !self.stopping.load(Ordering::SeqCst) {
                    log::warn!("socket events stopped: {e:#}");
                }
                return;
            }
            let proto = addr.protocol();
            if proto != UDP && proto != TCP {
                continue;
            }
            let (port, pid) = (addr.local_port(), addr.process_id());
            match addr.event() {
                wd::EVENT_SOCKET_BIND | wd::EVENT_SOCKET_CONNECT => {
                    self.procs.on_bind(proto, port, pid)
                }
                wd::EVENT_SOCKET_CLOSE => {
                    self.procs.on_close(proto, port, pid);
                }
                _ => {}
            }
        }
    }

    /// Leak guard for packets the engine cannot carry itself: IPv6 TCP (the
    /// redirect trick is IPv4-only), IP fragments (v4/v6, TCP/UDP) and IPv6
    /// extension-header chains the parsers reject. Reinjecting one that
    /// belongs to a proxied/blocked program would leak it direct, so those
    /// are dropped — the program falls back to a path the engine can carry
    /// (happy-eyeballs to IPv4, smaller datagrams, ...). TCP additionally
    /// gets an injected RST (IPv4 via packet.rs, IPv6 built locally) so
    /// the program fails over at once instead of retransmitting into a
    /// silent drop. Only a Direct verdict reinjects.
    ///
    /// Attribution needs the source port, which non-first fragments do not
    /// carry. Those are dropped in Full mode and reinjected in Split mode
    /// (unattributable); in Split the first fragment was already dropped for
    /// a proxied/blocked program, so the datagram never reassembles at the
    /// receiver anyway. Note the WinDivert filter only delivers what it
    /// classifies as tcp/udp, which may already exclude some fragments.
    fn guard_unredirectable(&self, pkt: &[u8], attr: &L4Attribution, addr: &Address) -> bool {
        if !addr.outbound() || addr.loopback() {
            return false;
        }
        // Local-scope destinations stay direct — except DNS (UDP+TCP),
        // mirroring the hijack: a proxied/blocked program's fragmented
        // or IPv6-TCP query to the local resolver must not leak either.
        if is_local_scope(attr.dst) && attr.dst_port != Some(DNS_PORT) {
            return false;
        }
        // Our own redirect listener's answers are IPv4 and handled in
        // try_tcp; never second-guess that port here.
        if attr.proto == PROTO_TCP && attr.src_port == Some(self.listen_port) {
            return false;
        }
        let udp = attr.proto == PROTO_UDP;
        let src_ip = packet_src_ip(pkt);
        let decision = match attr.src_port {
            Some(port) => match self.owner_of(attr.proto, src_ip, port, false) {
                Owner::Excluded => return false,
                Owner::Known(pid, name) => {
                    let rules = self.rules.read();
                    let d = self.decide_owner(
                        &rules,
                        Some(pid),
                        Some(&name),
                        attr.dst,
                        attr.dst_port.unwrap_or(0),
                        udp,
                    );
                    self.stopping_guard(&rules, d)
                }
                Owner::Unknown(pid) => {
                    // Pin: a live proxied flow on this socket (UDP) or
                    // a live redirected connection on this port (TCP)
                    // means proxy/drop, never a direct reinject.
                    if udp {
                        if let Some(src) = src_ip.map(|ip| SocketAddr::new(ip, port)) {
                            let dst = SocketAddr::new(attr.dst, attr.dst_port.unwrap_or(0));
                            if let Some((d, _, _)) = self.pinned_udp(src, dst) {
                                let rules = self.rules.read();
                                return match self.stopping_guard(&rules, d).action {
                                    Action::Direct => false,
                                    _ => {
                                        self.blocked_packets
                                            .fetch_add(1, Ordering::Relaxed);
                                        true
                                    }
                                };
                            }
                        }
                    } else if self.table.original(port).is_some() {
                        self.blocked_packets.fetch_add(1, Ordering::Relaxed);
                        return true;
                    }
                    let rules = self.rules.read();
                    let d = self.decide_owner(
                        &rules,
                        pid,
                        None,
                        attr.dst,
                        attr.dst_port.unwrap_or(0),
                        udp,
                    );
                    self.stopping_guard(&rules, d)
                }
            },
            None => {
                // No source port (non-first fragment): mode default,
                // still DNS/DoH-aware so a fragmented query cannot leak
                // in Full mode.
                let rules = self.rules.read();
                let d = self.decide_owner(
                    &rules,
                    None,
                    None,
                    attr.dst,
                    attr.dst_port.unwrap_or(0),
                    udp,
                );
                self.stopping_guard(&rules, d)
            }
        };
        match decision.action {
            Action::Direct => false,
            Action::Proxy | Action::Block => {
                self.blocked_packets.fetch_add(1, Ordering::Relaxed);
                if attr.dst_port == Some(DNS_PORT) {
                    // Fragmented or IPv6-TCP DNS of a proxied/blocked
                    // program: dropped (TCP also RST below), never
                    // reinjected direct. The resolver retries on a path
                    // the engine can hijack (unfragmented UDP, IPv4 TCP).
                    self.log_dns(format!(
                        "dns: dropped {} DNS to {} for proxied/blocked program (unredirectable)",
                        if attr.fragmented {
                            "fragmented"
                        } else {
                            "IPv6 TCP"
                        },
                        attr.dst
                    ));
                }
                if attr.proto == PROTO_TCP && !attr.fragmented {
                    // RST so the program sees the block at once. A first
                    // fragment still carries the TCP header, but answering
                    // fragments risks RSTing a flow whose remaining
                    // fragments we never saw; those stay a silent drop.
                    let rst = build_tcp_rst_v4(pkt).or_else(|| build_tcp_rst_v6(pkt));
                    if let Some(rst) = rst {
                        if let Err(e) = self.net.send(&rst, &addr.turned_inbound_tcp()) {
                            log::debug!("rst inject failed: {e:#}");
                        }
                    }
                }
                true
            }
        }
    }

    /// Returns true if the engine took the packet and the original must be dropped.
    fn try_udp(&self, pkt: &[u8], addr: &Address) -> bool {
        if !addr.outbound() || addr.loopback() {
            return false;
        }
        let Some(udp) = parse_udp(pkt) else {
            return false;
        };
        // DNS hijack runs before the local-scope skip: the local router DNS is
        // local scope, and poisoned answers for it must not reach proxied apps.
        // hijack_dns owns every port-53 verdict (proxy/block/direct/excluded),
        // so a direct verdict reinjects here instead of falling through to
        // the generic decision, which could disagree (shunt UDP).
        if udp.dst.port() == DNS_PORT {
            return self.hijack_dns(udp.src, udp.dst, udp.payload, addr);
        }
        if is_local_scope(udp.dst.ip()) {
            return false;
        }
        // A socket's first datagram can beat its bind event, and a reused
        // port can carry a stale owner: owner_of_udp rechecks the system
        // table at flow start. Unattributed traffic proxies via the
        // active node in Full mode and stays direct in Split; own/core
        // processes always stay direct.
        let (decision, name, pid) = match self.owner_of_udp(udp.src, udp.dst, false) {
            Owner::Excluded => return false,
            Owner::Known(pid, name) => {
                let rules = self.rules.read();
                let d = self.decide_owner(
                    &rules,
                    Some(pid),
                    Some(&name),
                    udp.dst.ip(),
                    udp.dst.port(),
                    true,
                );
                (self.stopping_guard(&rules, d), name, Some(pid))
            }
            Owner::Unknown(pid) => {
                // Pin the live flow's verdict (see pinned_udp).
                if let Some((d, exe, flow_pid)) = self.pinned_udp(udp.src, udp.dst) {
                    let rules = self.rules.read();
                    (self.stopping_guard(&rules, d), exe, flow_pid.or(pid))
                } else {
                    let rules = self.rules.read();
                    let d =
                        self.decide_owner(&rules, pid, None, udp.dst.ip(), udp.dst.port(), true);
                    (self.stopping_guard(&rules, d), String::new(), pid)
                }
            }
        };
        if decision.action != Action::Direct && is_doh_endpoint(udp.dst.ip(), udp.dst.port()) {
            self.log_dns(format!(
                "dns: hardcoded DoH/DoT endpoint {} from {} {}",
                udp.dst,
                if name.is_empty() {
                    "unknown program"
                } else {
                    &name
                },
                if decision.action == Action::Proxy {
                    "routed via config"
                } else {
                    "blocked"
                }
            ));
        }
        self.log_flow(|| {
            format!(
                "udp {} -> {} verdict={:?} socks={:?} pid={:?}",
                if name.is_empty() { "unknown" } else { &name },
                udp.dst,
                decision.action,
                decision.socks,
                pid
            )
        });
        self.log_region_first(&name, "udp", udp.dst, decision, None);
        match decision.action {
            Action::Direct => {
                self.warn_region_direct(&name, "udp", udp.dst);
                self.direct_packets.fetch_add(1, Ordering::Relaxed);
                false
            }
            Action::Block => {
                self.blocked_packets.fetch_add(1, Ordering::Relaxed);
                true
            }
            Action::Proxy => {
                // Decision guarantees an endpoint for Proxy.
                let socks = decision.socks.expect("proxy decision carries socks");
                let key = flow_key(udp.src, udp.dst);
                let tx = self.flow_tx(key, socks, &name, pid, udp.dst, addr, false);
                self.queue_flow_packet(&key, &tx, udp.dst, udp.payload, &name)
            }
        }
    }

    /// Sender for a UDP flow, creating its task on first use. The task opens
    /// its SOCKS association to `socks` — the endpoint chosen for this
    /// program — and a flow whose desired endpoint moved to another node is
    /// replaced (dropping the old sender ends the old task).
    fn flow_tx(
        &self,
        key: FlowKey,
        socks: SocketAddr,
        exe: &str,
        pid: Option<u32>,
        dst: SocketAddr,
        addr: &Address,
        dns_strip_aaaa: bool,
    ) -> FlowTx {
        let now = Instant::now();
        let mut flows = self.flows.lock();
        if let Some(f) = flows.get_mut(&key) {
            // Same node and same owner: reuse. A different exe on the same
            // local socket means the port was reused; the old association
            // (and its exit port identity) belongs to the previous owner.
            let same_owner = f.exe.is_empty() || exe.is_empty() || f.exe == exe;
            if f.socks == socks && same_owner {
                f.last_active = now;
                f.if_idx = addr.if_idx();
                f.sub_if_idx = addr.sub_if_idx();
                if f.exe.is_empty() {
                    f.exe = exe.to_string();
                }
                if pid.is_some() {
                    f.pid = pid;
                }
                f.dst = dst.ip();
                f.dst_port = dst.port();
                f.dns_strip_aaaa = dns_strip_aaaa;
                return f.tx.clone();
            }
        }
        let (tx, rx) = flow_channel();
        self.rt.spawn(udp_flow_task(
            self.shared_arc(),
            key,
            socks,
            exe.to_string(),
            rx,
        ));
        flows.insert(
            key,
            FlowState {
                if_idx: addr.if_idx(),
                sub_if_idx: addr.sub_if_idx(),
                tx: tx.clone(),
                last_active: now,
                exe: exe.to_string(),
                pid,
                dst: dst.ip(),
                dst_port: dst.port(),
                socks,
                dns_strip_aaaa,
            },
        );
        tx
    }

    /// Queues one packet for a proxied flow. Always returns true (packet
    /// taken): a full/closed queue drops the packet rather than reinjecting
    /// it direct — proxied traffic must not leak, kill switch or not. The
    /// program's own retransmission/timeout handles the loss.
    fn queue_flow_packet(
        &self,
        key: &FlowKey,
        tx: &FlowTx,
        dst: SocketAddr,
        payload: &[u8],
        exe: &str,
    ) -> bool {
        match tx.push((dst, payload.to_vec())) {
            Ok(dropped_oldest) => {
                if dropped_oldest {
                    self.queue_drops.fetch_add(1, Ordering::Relaxed);
                }
                let n = payload.len() as u64;
                self.proxied_up.fetch_add(n, Ordering::Relaxed);
                self.count_traffic(exe, n, 0);
            }
            Err(()) => {
                // The flow task ended; forget it so the next packet retries.
                self.flows.lock().remove(key);
                self.queue_drops.fetch_add(1, Ordering::Relaxed);
                self.blocked_packets.fetch_add(1, Ordering::Relaxed);
            }
        }
        true
    }

    /// DNS hijack (UDP/53, IPv4 and IPv6): the per-program verdict of
    /// [`RuleSet::dns_decision`] decides. Proxy relays the query through
    /// the program's assigned node as DNS-over-TCP to the clean resolver
    /// and injects the answer back as if from the program's own DNS
    /// server (`dst`, either family — the injected packet is built for
    /// the socket's family), so local DNS poisoning (fake private IPs
    /// for blocked domains such as Discord) never reaches the program.
    /// Block drops the query; Direct/excluded reinjects it untouched
    /// (return false). An AAAA query of a program whose TCP is
    /// proxied/blocked is answered empty at once (see
    /// [`DnsVerdict::strip_aaaa`]) instead of spending a tunnel round
    /// trip on an answer that would be stripped anyway.
    fn hijack_dns(&self, src: SocketAddr, dst: SocketAddr, payload: &[u8], addr: &Address) -> bool {
        let question = parse_dns_question(payload);
        let qname = question.as_ref().map(|q| q.qname.as_str());
        let (decision, verdict, name, pid) = match self.owner_of_udp(src, dst, true) {
            Owner::Excluded => return false,
            Owner::Known(pid, name) => {
                let rules = self.rules.read();
                let (d, v) = self.decide_owner_qname(
                    &rules,
                    Some(pid),
                    Some(&name),
                    dst.ip(),
                    dst.port(),
                    true,
                    qname,
                );
                (self.stopping_guard(&rules, d), v, name, Some(pid))
            }
            // Full mode: even unattributed DNS must not reach the local
            // resolver direct; it rides the active node like everything
            // else. Split: unattributed stays direct (documented mode
            // default), unless the name has a domain route.
            Owner::Unknown(pid) => {
                // Pin: this socket already has a live proxied flow, so
                // its DNS relays through that flow's node too.
                if let Some((d, exe, flow_pid)) = self.pinned_udp(src, dst) {
                    let rules = self.rules.read();
                    let record = qname.and_then(|q| {
                        if let Some((key, _)) = rules.domain_route_for(q) {
                            Some(DnsRecord::Domain(key.to_string()))
                        } else if !rules.shunt_domain_names.is_empty()
                            && crate::shunt::domain_matches(q)
                        {
                            Some(DnsRecord::Shunt)
                        } else {
                            None
                        }
                    });
                    let verdict = DnsVerdict {
                        decision: d,
                        strip_aaaa: true,
                        record,
                    };
                    (self.stopping_guard(&rules, d), Some(verdict), exe, flow_pid.or(pid))
                } else {
                    let rules = self.rules.read();
                    let (d, v) = self.decide_owner_qname(
                        &rules,
                        pid,
                        None,
                        dst.ip(),
                        dst.port(),
                        true,
                        qname,
                    );
                    (self.stopping_guard(&rules, d), v, String::new(), pid)
                }
            }
        };
        let verdict = verdict.expect("port 53 yields a DNS verdict");
        self.log_flow(|| {
            format!(
                "dns {} qname={} -> {} verdict={:?} socks={:?}",
                if name.is_empty() { "unknown" } else { &name },
                qname.unwrap_or("?"),
                dst,
                decision.action,
                decision.socks
            )
        });
        self.log_region_first(&name, "dns", dst, decision, qname);
        match decision.action {
            Action::Direct => {
                self.warn_region_direct(&name, "dns", dst);
                self.direct_packets.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            Action::Block => {
                // A blocked program's query must not slip to the local
                // resolver through the local-scope skip in try_udp.
                self.blocked_packets.fetch_add(1, Ordering::Relaxed);
                return true;
            }
            Action::Proxy => {}
        }
        if question.is_none() {
            // Unreadable question (not a plain query): still relayed
            // through the tunnel, never reinjected direct.
            self.log_dns(format!(
                "dns: unparseable UDP/53 payload from {} relayed via tunnel",
                if name.is_empty() {
                    "unknown program"
                } else {
                    &name
                }
            ));
        }
        let socks = decision.socks.expect("proxy decision carries socks");
        let key = FlowKey {
            local: src,
            remote: dst,
        };
        let tx = self.flow_tx(key, socks, &name, pid, dst, addr, verdict.strip_aaaa);
        if verdict.strip_aaaa && question.as_ref().is_some_and(|q| q.qtype == DNS_TYPE_AAAA) {
            if let Some(empty) = empty_dns_response(payload) {
                self.inject_udp(&key, dst, &empty, &name);
                return true;
            }
        }
        // Relay the query to the clean resolver through the program's
        // node, ECS stripped so the answer is geolocated by the tunnel
        // exit, not the real client subnet. A full/closed queue drops
        // the query (queue_flow_packet) instead of leaking it.
        let clean = self.rules.read().remote_dns_resolver();
        let stripped = strip_dns_client_subnet(payload);
        let payload = stripped.as_deref().unwrap_or(payload);
        self.queue_flow_packet(&key, &tx, clean, payload, &name)
    }

    /// Redirects TCP of proxied programs to the local listener, and turns the
    /// listener's answers back into packets from the real server. Returns true if
    /// the packet was rewritten/dropped and the original must not be reinjected.
    ///
    /// Established flows are enforced too, not just SYNs: a direct flow
    /// whose decision became Proxy/Block (rule update, or a connection
    /// that predates the engine) is RST so the program reconnects under
    /// the current rules, instead of leaking direct for its lifetime.
    /// Direct verdicts are cached per flow under the rule generation, so
    /// the common case is one map lookup per packet.
    fn try_tcp(&self, pkt: &mut [u8], addr: &Address) -> bool {
        if !addr.outbound() || addr.loopback() {
            return false;
        }
        let Some(t) = parse_tcp_v4(pkt) else {
            // IPv6 TCP / fragments never reach here: network_loop routes
            // them to the leak guard instead of reinjecting them direct.
            return false;
        };

        // Listener -> app: (client_ip:listen) -> (server_ip:app_port) becomes
        // (server_ip:orig_port) -> (client_ip:app_port).
        if t.src.port() == self.listen_port {
            let Some(orig) = self.table.original(t.dst.port()) else {
                return false;
            };
            if self.stopping.load(Ordering::SeqCst) && self.rules.read().kill_switch {
                // Kill switch: proxied traffic dies with the engine
                // instead of completing direct. The app side gets its
                // RST from the known-flow branch below.
                self.blocked_packets.fetch_add(1, Ordering::Relaxed);
                return true;
            }
            let payload = tcp_payload_len(pkt) as u64;
            if let Some(exe) = self.exe_for_port(IpAddr::V4(*t.dst.ip()), t.dst.port()) {
                self.count_traffic(&exe, 0, payload);
                self.proxied_down.fetch_add(payload, Ordering::Relaxed);
            }
            let from = SocketAddrV4::new(*t.dst.ip(), orig.port());
            let to = SocketAddrV4::new(*t.src.ip(), t.dst.port());
            return self.inject_tcp(pkt, addr, from, to);
        }

        // App -> server: (client_ip:client_port) -> (server_ip:orig_port) becomes
        // (server_ip:client_port) -> (client_ip:listen).
        // A hijacked TCP/53 flow's table entry points at the clean
        // resolver, not the program's resolver, so port 53 matches by
        // port alone.
        let known = match self.table.original(t.src.port()) {
            Some(orig) => {
                orig == SocketAddr::V4(t.dst)
                    || (t.dst.port() == DNS_PORT && orig.port() == DNS_PORT)
            }
            None => false,
        };
        let mut redirect = known;
        let mut exe_name: Option<String> = None;
        let local_dst = is_local_scope(SocketAddr::V4(t.dst).ip());
        if known && self.stopping.load(Ordering::SeqCst) && self.rules.read().kill_switch {
            self.blocked_packets.fetch_add(1, Ordering::Relaxed);
            self.rst_tcp_v4(pkt, addr);
            return true;
        }
        if t.rst {
            // Never answer an RST, and the flow is over either way.
            self.direct_tcp.lock().remove(&(t.src, t.dst));
            self.teardown_tcp.lock().remove(&(t.src, t.dst));
            if !known {
                return false;
            }
        // Local-scope destinations stay direct — except DNS: a proxied
        // program's TCP/53 to the local router resolver is hijacked to
        // the clean resolver through its config, a blocked program's
        // gets RST, a direct program's reinjects untouched.
        } else if !known && (!local_dst || t.dst.port() == DNS_PORT) {
            let is_syn = t.syn && !t.ack;
            if !is_syn && self.teardown_tcp.lock().contains_key(&(t.src, t.dst)) {
                // Marked by update_rules: decision changed under this
                // established direct flow. RST forces a reconnect.
                self.blocked_packets.fetch_add(1, Ordering::Relaxed);
                self.rst_tcp_v4(pkt, addr);
                return true;
            }
            let generation = self.rules_generation.load(Ordering::SeqCst);
            let cached_direct = !is_syn
                && self
                    .direct_tcp
                    .lock()
                    .get(&(t.src, t.dst))
                    .is_some_and(|f| f.generation == generation);
            if !cached_direct {
                // Pin: this local port already carries a live proxied
                // connection (to another destination) and the owner
                // cannot be attributed — never let it go direct in
                // Split mode. RST a SYN so the program retries on a
                // fresh port; drop established packets silently.
                if self.table.original(t.src.port()).is_some()
                    && matches!(
                        self.owner_of(TCP, Some(IpAddr::V4(*t.src.ip())), t.src.port(), is_syn),
                        Owner::Unknown(_)
                    )
                {
                    self.blocked_packets.fetch_add(1, Ordering::Relaxed);
                    if is_syn {
                        self.rst_tcp_v4(pkt, addr);
                    }
                    return true;
                }
                let owner = self.tcp_owner_decision(t.src, t.dst, is_syn);
                if is_syn {
                    self.log_flow(|| {
                        format!(
                            "tcp {} -> {} verdict={:?} socks={:?} pid={:?}",
                            owner.name.as_deref().unwrap_or("unknown"),
                            t.dst,
                            owner.decision.action,
                            owner.decision.socks,
                            owner.pid
                        )
                    });
                    if let Some(name) = &owner.name {
                        self.log_region_first(
                            name,
                            "tcp",
                            SocketAddr::V4(t.dst),
                            owner.decision,
                            None,
                        );
                        if owner.decision.action == Action::Direct {
                            self.warn_region_direct(name, "tcp", SocketAddr::V4(t.dst));
                        }
                    }
                }
                match owner.decision.action {
                    Action::Proxy if is_syn => {
                        // The entry stores this program's node endpoint; the
                        // accept loop opens the connection through exactly that.
                        // Unidentified owners (Full mode) redirect the same way.
                        let socks = owner.decision.socks.expect("proxy decision carries socks");
                        // TCP/53 hijack: the listener opens the clean
                        // resolver through the config instead of the
                        // program's own resolver; answers are rewritten
                        // back as from that resolver (same port).
                        let orig = if t.dst.port() == DNS_PORT {
                            self.rules.read().remote_dns_resolver()
                        } else {
                            if is_doh_endpoint(IpAddr::V4(*t.dst.ip()), t.dst.port()) {
                                self.log_dns(format!(
                                    "dns: hardcoded DoH/DoT endpoint {}:{} from {} routed via config",
                                    t.dst.ip(),
                                    t.dst.port(),
                                    owner.name.as_deref().unwrap_or("unknown program")
                                ));
                            }
                            SocketAddr::V4(t.dst)
                        };
                        self.table.insert(SocketAddr::V4(t.src), orig, socks);
                        self.direct_tcp.lock().remove(&(t.src, t.dst));
                        self.teardown_tcp.lock().remove(&(t.src, t.dst));
                        redirect = true;
                        exe_name = owner.name;
                    }
                    Action::Proxy | Action::Block => {
                        // Blocked SYN, or an established flow that should
                        // not be direct: RST so the program sees it at
                        // once and reconnects under the current rules.
                        self.blocked_packets.fetch_add(1, Ordering::Relaxed);
                        if !is_syn {
                            self.direct_tcp.lock().remove(&(t.src, t.dst));
                            self.teardown_tcp
                                .lock()
                                .insert((t.src, t.dst), Instant::now());
                        }
                        self.rst_tcp_v4(pkt, addr);
                        return true;
                    }
                    Action::Direct => {
                        if owner.name.is_some() {
                            self.direct_packets.fetch_add(1, Ordering::Relaxed);
                        }
                        // Remember the verdict (excluded/core flows too,
                        // so their packets stay one map lookup) until the
                        // rules change.
                        if owner.name.is_none() && !owner.excluded {
                            // Unknown owner: never pin a Direct verdict;
                            // next packet re-attributes (burst sockets).
                            return false;
                        }
                        let mut direct = self.direct_tcp.lock();
                        if direct.len() > 16_384 && !direct.contains_key(&(t.src, t.dst)) {
                            direct.clear();
                        }
                        direct.insert(
                            (t.src, t.dst),
                            DirectTcpFlow {
                                exe: owner.name,
                                pid: owner.pid,
                                excluded: owner.excluded,
                                generation,
                                since: Instant::now(),
                            },
                        );
                        return false;
                    }
                }
            }
        }
        if !redirect {
            return false;
        }
        if !known {
            self.tcp_redirected.fetch_add(1, Ordering::Relaxed);
        }
        let payload = tcp_payload_len(pkt) as u64;
        let exe = exe_name.or_else(|| self.exe_for_port(IpAddr::V4(*t.src.ip()), t.src.port()));
        if let Some(exe) = exe {
            self.count_traffic(&exe, payload, 0);
            self.proxied_up.fetch_add(payload, Ordering::Relaxed);
        }
        let from = SocketAddrV4::new(*t.dst.ip(), t.src.port());
        let to = SocketAddrV4::new(*t.src.ip(), self.listen_port);
        self.inject_tcp(pkt, addr, from, to)
    }

    fn rst_tcp_v4(&self, pkt: &[u8], addr: &Address) {
        if let Some(rst) = build_tcp_rst_v4(pkt) {
            if let Err(e) = self.net.send(&rst, &addr.turned_inbound_tcp()) {
                log::debug!("rst inject failed: {e:#}");
            }
        }
    }

    fn inject_tcp(
        &self,
        pkt: &mut [u8],
        addr: &Address,
        from: SocketAddrV4,
        to: SocketAddrV4,
    ) -> bool {
        if rewrite_tcp_v4(pkt, from, to).is_none() {
            return false;
        }
        match self.net.send(pkt, &addr.turned_inbound_tcp()) {
            Ok(()) => {}
            Err(e) => {
                if self.inject_errors.fetch_add(1, Ordering::Relaxed) == 0 {
                    log::warn!("tcp inject failed: {e:#}");
                }
            }
        }
        true
    }

    /// Injects a UDP answer as if it came from `from` (the real server) to the
    /// game's socket. Called from the flow task on the tokio runtime.
    fn inject_udp(&self, key: &FlowKey, from: SocketAddr, payload: &[u8], exe: &str) {
        let (if_idx, sub_if_idx) = {
            let flows = self.flows.lock();
            match flows.get(key) {
                Some(f) => (f.if_idx, f.sub_if_idx),
                None => return,
            }
        };
        // Inbound activity keeps the flow alive too: a receive-mostly
        // flow (voice, game state) must not be swept as idle while the
        // peer is still sending. Updated once the packet is validated
        // below, just before injection.
        // Answer must come "from" a peer of the same family as the program's socket.
        let family_ok = matches!(
            (from, key.local),
            (SocketAddr::V4(_), SocketAddr::V4(_)) | (SocketAddr::V6(_), SocketAddr::V6(_))
        );
        if !family_ok {
            return;
        }
        let mut buf = Vec::with_capacity(payload.len() + 64);
        if build_udp(from, key.local, payload, &mut buf).is_none() {
            return;
        }
        if let Some(f) = self.flows.lock().get_mut(key) {
            f.last_active = Instant::now();
        }
        let addr = Address::inbound(if_idx, sub_if_idx, from.is_ipv6());
        match self.net.send(&buf, &addr) {
            Ok(()) => {
                self.injected.fetch_add(1, Ordering::Relaxed);
                let n = payload.len() as u64;
                self.proxied_down.fetch_add(n, Ordering::Relaxed);
                self.count_traffic(exe, 0, n);
            }
            Err(e) => {
                if self.inject_errors.fetch_add(1, Ordering::Relaxed) == 0 {
                    log::warn!("udp inject failed: {e:#}");
                }
            }
        }
    }

    fn shared_arc(&self) -> Arc<Shared> {
        self.me
            .get()
            .and_then(|w| w.upgrade())
            .expect("capture thread outlived the engine")
    }
}

/// Source IP of an IPv4/IPv6 packet, for owner attribution.
fn packet_src_ip(pkt: &[u8]) -> Option<IpAddr> {
    match pkt.first()? >> 4 {
        4 if pkt.len() >= 20 => Some(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]).into()),
        6 if pkt.len() >= 40 => {
            Some(Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[8..24]).unwrap()).into())
        }
        _ => None,
    }
}

fn csum_sum(data: &[u8], mut acc: u32) -> u32 {
    let mut chunks = data.chunks_exact(2);
    for pair in chunks.by_ref() {
        acc += u16::from_be_bytes([pair[0], pair[1]]) as u32;
        acc = (acc & 0xffff) + (acc >> 16);
    }
    if let [last] = chunks.remainder() {
        acc += (*last as u32) << 8;
    }
    acc
}

fn csum_fold(mut acc: u32) -> u16 {
    while acc >> 16 != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

/// Builds the RST|ACK a server would send back for this outbound IPv6 TCP
/// packet. packet.rs only builds the IPv4 form and is not ours to extend,
/// so the IPv6 form lives here: extension headers are walked the same way
/// `attribute_l4` walks them, fragments and truncated chains yield None
/// (the caller then falls back to a silent drop).
fn build_tcp_rst_v6(pkt: &[u8]) -> Option<Vec<u8>> {
    if pkt.len() < 40 || pkt[0] >> 4 != 6 {
        return None;
    }
    let plen = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let end = (40 + plen).min(pkt.len());
    let src = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[8..24]).unwrap());
    let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[24..40]).unwrap());
    let mut proto = pkt[6];
    let mut off = 40usize;
    loop {
        let hdr_len = match proto {
            0 | 43 | 60 => {
                if off + 2 > end {
                    return None;
                }
                (pkt[off + 1] as usize + 1) * 8
            }
            44 => {
                // Fragment header: only an unfragmented first fragment
                // (offset 0, M clear) carries a whole TCP header.
                if off + 8 > end {
                    return None;
                }
                let field = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]);
                if field != 0 {
                    return None;
                }
                8
            }
            51 => {
                if off + 2 > end {
                    return None;
                }
                (pkt[off + 1] as usize + 2) * 4
            }
            PROTO_TCP => break,
            _ => return None,
        };
        if off + hdr_len > end {
            return None;
        }
        proto = pkt[off];
        off += hdr_len;
    }
    let t = &pkt[off..end];
    if t.len() < 20 {
        return None;
    }
    let data_off = ((t[12] >> 4) as usize * 4).max(20);
    if data_off > t.len() {
        return None;
    }
    let mut seg_len = (t.len() - data_off) as u32;
    if t[13] & 0x02 != 0 {
        seg_len += 1; // SYN takes a sequence number
    }
    if t[13] & 0x01 != 0 {
        seg_len += 1; // FIN takes a sequence number
    }
    let seq = u32::from_be_bytes([t[4], t[5], t[6], t[7]]);
    let ack = u32::from_be_bytes([t[8], t[9], t[10], t[11]]);
    let mut out = vec![0u8; 60];
    out[0] = 0x60;
    out[4..6].copy_from_slice(&20u16.to_be_bytes());
    out[6] = PROTO_TCP;
    out[7] = 64;
    out[8..24].copy_from_slice(&dst.octets());
    out[24..40].copy_from_slice(&src.octets());
    let tcp = &mut out[40..];
    tcp[0..2].copy_from_slice(&t[2..4]); // sport = original dport
    tcp[2..4].copy_from_slice(&t[0..2]); // dport = original sport
    tcp[4..8].copy_from_slice(&ack.to_be_bytes());
    tcp[8..12].copy_from_slice(&seq.wrapping_add(seg_len).to_be_bytes());
    tcp[12] = 5 << 4;
    tcp[13] = 0x14; // RST | ACK
    let pseudo = csum_sum(&src.octets(), csum_sum(&dst.octets(), 0)) + PROTO_TCP as u32 + 20;
    let csum = csum_fold(csum_sum(&out[40..], pseudo));
    out[40 + 16..40 + 18].copy_from_slice(&csum.to_be_bytes());
    Some(out)
}

/// Learns a hijacked DNS answer into the domain/shunt ipsets with each
/// record's TTL (clamped to 30s..1h: a 0/1s TTL must not expire before
/// the flow it precedes, and a day-long TTL must not pin a stale CDN
/// address). Answers are attributed to the queried name, so CNAME
/// targets' A/AAAA records land under the name the program asked for.
/// Called before AAAA stripping, so learned AAAA addresses still match
/// (and get dropped by) the IPv6 leak guard.
fn record_dns_answer(shared: &Shared, resp: &[u8]) {
    let Some(parsed) = parse_dns_response(resp) else {
        shared.log_dns("dns: unparseable resolver answer dropped from ipset learning".into());
        return;
    };
    if parsed.answers.is_empty() || parsed.qname.is_empty() {
        return;
    }
    let ips: Vec<(IpAddr, Duration)> = parsed
        .answers
        .iter()
        .map(|a| (a.ip, Duration::from_secs(u64::from(a.ttl.clamp(30, 3600)))))
        .collect();
    let mut rules = shared.rules.write();
    rules.insert_domain_ips_ttl(&parsed.qname, ips.iter().copied());
    if !rules.shunt_domain_names.is_empty() && crate::shunt::domain_matches(&parsed.qname) {
        for (ip, ttl) in ips {
            rules.record_shunt_ip(&parsed.qname, ip, ttl);
        }
    }
}

/// Relays one hijacked flow's DNS queries through the tunnel over **TCP**
/// (DNS-over-TCP to the clean resolver). UDP through the node works, but
/// DNS-over-TCP is the more robust path (no datagram fragmentation or UDP
/// timeout), and TCP CONNECT through the mixed proxy is proven good. The
/// resolver's answer is learned into the ipsets, AAAA-stripped when the
/// program's TCP is proxied/blocked, and injected back as if it came
/// from the program's own DNS server, so the program accepts it.
/// Failures drop the query (never reinject it direct) and are logged
/// rate-limited; the program's resolver retries.
async fn dns_tcp_flow(
    shared: Arc<Shared>,
    key: FlowKey,
    socks: SocketAddr,
    exe: String,
    mut rx: FlowRx,
) {
    // Parallel per-query relay: svchost shares one socket for many
    // programs, so a serial relay head-of-line blocks every query
    // behind one slow exchange. Each query gets its own connection
    // through the node SOCKS (retry once on a fresh connection).
    while let Some((_dst, payload)) = rx.recv().await {
        let shared = shared.clone();
        let exe = exe.clone();
        tokio::spawn(async move {
            let clean = shared.rules.read().remote_dns_resolver();
            let mut resp = None;
            for _ in 0..2 {
                let exchange = async {
                    let mut stream = socks::connect(socks, clean).await.ok()?;
                    let mut req = Vec::with_capacity(payload.len() + 2);
                    req.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                    req.extend_from_slice(&payload);
                    stream.write_all(&req).await.ok()?;
                    let mut len_buf = [0u8; 2];
                    stream.read_exact(&mut len_buf).await.ok()?;
                    let len = u16::from_be_bytes(len_buf) as usize;
                    let mut buf = vec![0u8; len];
                    stream.read_exact(&mut buf).await.ok()?;
                    Some(buf)
                };
                if let Ok(Some(r)) = tokio::time::timeout(Duration::from_secs(5), exchange).await {
                    resp = Some(r);
                    break;
                }
            }
            let Some(resp) = resp else {
                shared.log_dns(format!(
                    "dns: clean-resolver exchange via {socks} failed/timed out for {} (query dropped, not leaked direct)",
                    if exe.is_empty() { "unknown program" } else { &exe }
                ));
                return;
            };
            record_dns_answer(&shared, &resp);
            let strip = shared.flows.lock().get(&key).is_some_and(|f| f.dns_strip_aaaa);
            let resp = if strip {
                strip_dns_aaaa(&resp).unwrap_or(resp)
            } else {
                resp
            };
            shared.inject_udp(&key, key.remote, &resp, &exe);
        });
    }
}

/// Sleep `delay` while draining the flow queue (stale game/voice packets
/// are worthless; queueing them only bursts them into the new
/// association). Returns false when the flow was closed meanwhile.
async fn drain_flow_for(rx: &mut FlowRx, delay: Duration) -> bool {
    let retry = tokio::time::sleep(delay);
    tokio::pin!(retry);
    loop {
        tokio::select! {
            _ = &mut retry => return true,
            m = rx.recv() => if m.is_none() { return false },
        }
    }
}

/// Carries one UDP flow through a SOCKS5 UDP association to the mixed proxy,
/// re-opening it if the proxy or the upstream drops it. DNS flows (port 53) are
/// diverted to [`dns_tcp_flow`] because the node drops UDP.
///
/// A reset on this socket is never "ignore and carry on": the socket is
/// connected to the association's relay port only, so an ICMP
/// port-unreachable (Windows surfaces it as ConnectionReset on recv, and
/// often on the next send) means that relay is gone — the core expired
/// or dropped the association while its TCP control connection stayed
/// open. Continuing on the same association black-holes the flow for its
/// whole lifetime; the only recovery is a fresh ASSOCIATE. The same goes
/// for a failed send, which used to be silently swallowed.
/// Silent-death watchdog: the core can lose the far end of a UDP
/// association (`closed pipe` inside Xray) while the local SOCKS
/// control connection and relay stay open, so sends keep succeeding
/// into a black hole and no recv/ctrl error ever fires. An established
/// bidirectional flow that keeps sending but gets no reply for this
/// long is reopened instead of black-holing voice/game traffic.
fn udp_watchdog_expired(
    got_reply: bool,
    association_age: Duration,
    since_reply: Duration,
    sent_since_reply: u32,
) -> bool {
    // Conservative on purpose: reopening changes the exit port and
    // breaks a live voice/game session, so only a long, busy silence
    // counts as silent death. The v0.6.4 thresholds (10s/10s/20)
    // false-fired on menu/idle flows and dropped sessions.
    got_reply
        && association_age >= Duration::from_secs(30)
        && since_reply >= Duration::from_secs(20)
        && sent_since_reply >= 50
}

/// A dead association reopens at once only if it was genuinely
/// healthy: it lived a while, or carried several replies. A single
/// reply then death, repeated, is a reconnect storm and must take
/// the backoff path instead of resetting the failure counter.
fn udp_reopen_immediately(reply_count: u32, association_age: Duration) -> bool {
    association_age >= Duration::from_secs(30) || reply_count >= 5
}

async fn udp_flow_task(
    shared: Arc<Shared>,
    key: FlowKey,
    socks: SocketAddr,
    exe: String,
    mut rx: FlowRx,
) {
    if key.remote.port() == DNS_PORT {
        dns_tcp_flow(shared, key, socks, exe, rx).await;
        return;
    }
    let mut buf = vec![0u8; 65_536];
    let mut out = Vec::with_capacity(2048);
    let mut ctrl_buf = [0u8; 64];
    // Consecutive associations that died without carrying a reply (or
    // failed to open at all); drives the reopen backoff. A reply, or an
    // association that lived a while before dying, resets it.
    let mut failures: u32 = 0;
    loop {
        let assoc = match socks::Association::open(socks).await {
            Ok(a) => a,
            Err(e) => {
                log::warn!(
                    "udp flow {key:?} exe={exe}: SOCKS UDP association via {socks} failed: {e:#}"
                );
                if !drain_flow_for(&mut rx, crate::proxy::socks5::udp_reopen_delay(failures)).await
                {
                    return;
                }
                failures = failures.saturating_add(1);
                continue;
            }
        };
        let Association { mut ctrl, udp } = assoc;
        let opened = Instant::now();
        let mut reply_count: u32 = 0;
        let mut last_reply = Instant::now();
        let mut sent_since_reply: u32 = 0;
        let mut reopen_immediately = false;
        'association: loop {
            tokio::select! {
                biased;
                r = udp.recv(&mut buf) => {
                    let n = match r { Ok(n)=>n, Err(e)=>{ log::debug!("udp flow {key:?}: association recv failed ({e}), reopening"); break 'association; } };
                    let Ok((from,payload)) = socks::decode(&buf[..n]) else { continue 'association };
                    reply_count = reply_count.saturating_add(1);
                    last_reply = Instant::now();
                    sent_since_reply = 0;
                    let from = if key.remote.port()==DNS_PORT { key.remote } else { from };
                    shared.inject_udp(&key, from, payload, &exe);
                }
                m = rx.recv() => {
                    let Some((dst, payload)) = m else { return };
                    sent_since_reply = sent_since_reply.saturating_add(1);
                    socks::encode(dst, &payload, &mut out);
                    if let Err(e) = udp.send(&out).await {
                        // An oversized datagram is this packet's fault,
                        // not the association's: drop it and carry on.
                        if e.kind() == std::io::ErrorKind::InvalidInput {
                            continue 'association;
                        }
                        log::debug!("udp flow {key:?}: association send failed ({e}), reopening");
                        break 'association;
                    }
                }
                r = ctrl.read(&mut ctrl_buf) => {
                    if matches!(r, Ok(0) | Err(_)) {
                        log::debug!("udp flow {key:?}: association closed, reopening");
                        break 'association;
                    }
                }
                _ = tokio::time::sleep(Duration::from_secs(1)) => {
                    if udp_watchdog_expired(reply_count > 0, opened.elapsed(), last_reply.elapsed(), sent_since_reply) {
                        log::debug!("udp flow {key:?}: no reply for {:?} despite {sent_since_reply} sent (silent association death), reopening", last_reply.elapsed());
                        reopen_immediately = true;
                        break 'association;
                    }
                }
            }
        }
        if udp_reopen_immediately(reply_count, opened.elapsed()) {
            failures = 0;
            // A healthy association that died (or silently black-holed)
            // reopens at once and keeps the queued packets: draining
            // them during a backoff sleep is exactly the voice drop
            // the user hears. One-reply-then-death associations take
            // the backoff below instead (reconnect storm).
            reopen_immediately = true;
        }
        if reopen_immediately {
            continue;
        }
        if !drain_flow_for(&mut rx, crate::proxy::socks5::udp_reopen_delay(failures)).await {
            return;
        }
        failures = failures.saturating_add(1);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{AppRuleState, CustomRule, ServiceCategory};

    #[test]
    fn udp_watchdog_only_fires_on_silent_bidirectional_death() {
        let s = Duration::from_secs;
        assert!(udp_watchdog_expired(true, s(45), s(25), 80));
        // Never got a reply: one-way/telemetry flows are left alone.
        assert!(!udp_watchdog_expired(false, s(45), s(45), 80));
        // Replies still arriving / too few sends / young flow: healthy.
        // The old 10s/10s/20 shape must NOT fire (menu/idle false alarm).
        assert!(!udp_watchdog_expired(true, s(45), s(2), 80));
        assert!(!udp_watchdog_expired(true, s(45), s(25), 3));
        assert!(!udp_watchdog_expired(true, s(25), s(11), 40));
        assert!(!udp_watchdog_expired(true, s(5), s(25), 80));
    }

    #[test]
    fn one_reply_association_takes_backoff_not_immediate_reopen() {
        let s = Duration::from_secs;
        assert!(!udp_reopen_immediately(0, s(2)));
        assert!(!udp_reopen_immediately(1, s(2)));
        assert!(!udp_reopen_immediately(4, s(29)));
        assert!(udp_reopen_immediately(5, s(2)));
        assert!(udp_reopen_immediately(1, s(30)));
    }

    #[test]
    fn a_socket_keeps_one_flow_across_servers() {
        let local: SocketAddr = "10.0.0.2:5000".parse().unwrap();
        let key = |dst: &str| flow_key(local, dst.parse().unwrap());
        assert_eq!(key("1.2.3.4:3478"), key("5.6.7.8:27015"));
        assert_ne!(key("1.2.3.4:53"), key("5.6.7.8:53"));
    }

    fn app(id: &str, exe: &str) -> ServiceApp {
        ServiceApp {
            id: id.into(),
            name: id.into(),
            category: ServiceCategory::Games,
            logo_key: String::new(),
            brand_color: String::new(),
            executables: vec![exe.into()],
            domains: Vec::new(),
            steam_app_id: None,
            icon_url: None,
            icon_slug: None,
            udp_recommended: None,
            default_routing_mode: None,
            region_blocked: None,
            is_custom: None,
            website_only: None,
        }
    }

    fn rule(action: RoutingAction, node_id: Option<&str>) -> AppRuleState {
        AppRuleState {
            action,
            udp_boost: false,
            bytes_down: 0,
            bytes_up: 0,
            node_id: node_id.map(str::to_string),
            routing_mode: AppRoutingMode::Full,
            ..Default::default()
        }
    }

    #[test]
    fn a_direct_sibling_does_not_undo_proxy_on_a_shared_exe() {
        let mut store = Store::default();
        let mut catalog = Vec::new();
        for (id, action) in [
            ("discord", RoutingAction::Proxy),
            ("discord-media", RoutingAction::Direct),
        ] {
            store.app_rules.insert(id.into(), rule(action, None));
            catalog.push(app(id, "Discord.exe"));
        }
        let node_socks = HashMap::from([("active".to_string(), 1080u16)]);
        let rules = build_rule_set(&store, &catalog, &node_socks, "active");
        let dst = "8.8.8.8".parse().unwrap();
        let decision = rules.decide(Some("discord.exe"), dst, true);
        assert_eq!(decision.action, Action::Proxy);
        assert_eq!(decision.socks, Some("127.0.0.1:1080".parse().unwrap()));
        assert_eq!(
            rules.exes["discord.exe"].service.as_deref(),
            Some("discord")
        );
    }

    #[test]
    fn missing_catalog_still_enforces_discord_and_overwatch_rules() {
        // Field regression: catalog push failed/raced, rule set had
        // no Discord/Overwatch routes, DNS went Direct and neither
        // app could connect despite proxy rules being stored.
        let mut store = Store::default();
        store.app_rules.insert("discord".into(), rule(RoutingAction::Proxy, None));
        store.app_rules.insert("overwatch2".into(), rule(RoutingAction::Proxy, None));
        let node_socks = HashMap::from([("active".to_string(), 1080u16)]);
        let rules = build_rule_set(&store, &[], &node_socks, "active");
        let dst = "8.8.8.8".parse().unwrap();
        assert_eq!(rules.decide(Some("discord.exe"), dst, true).action, Action::Proxy);
        assert_eq!(rules.decide(Some("overwatch.exe"), dst, true).action, Action::Proxy);
        let v = rules.dns_decision(Some("svchost.exe"), Some("updates.discord.com"), dst, true);
        assert_eq!(v.decision.action, Action::Proxy);
        assert_eq!(v.decision.socks, Some("127.0.0.1:1080".parse().unwrap()));
        // Attachment upload host (signed GCS URL): its DNS must ride the
        // config too, or uploads fail while chat/voice work.
        let v = rules.dns_decision(Some("svchost.exe"), Some("discord-attachments-uploads-prd.storage.googleapis.com"), dst, true);
        assert_eq!(v.decision.action, Action::Proxy);
        assert_eq!(v.decision.socks, Some("127.0.0.1:1080".parse().unwrap()));
    }

    #[test]
    fn seeded_discord_default_proxies_svchost_dns() {
        // Field log 22:07: tunnel healthy, 4 program rules, but
        // updates.discord.com DNS verdict=Direct — no Discord rule was
        // stored. Store migration seeds Proxy/Full; with the catalog
        // present that must yield all Discord exes + a domain route so
        // svchost DNS rides the config instead of the local resolver.
        let mut store = Store::default();
        assert!(store.migrate_legacy_service_ids());
        let mut discord = app("discord", "Discord.exe");
        discord.executables = [
            "Discord.exe",
            "DiscordPTB.exe",
            "DiscordCanary.exe",
            "updater_bootstrap.exe",
            "updater_launcher.exe",
        ]
        .iter()
        .map(|e| e.to_string())
        .collect();
        discord.domains = vec!["discord.com".into(), "updates.discord.com".into()];
        let node_socks = HashMap::from([("active".to_string(), 1080u16)]);
        let rules = build_rule_set(&store, &[discord], &node_socks, "active");
        assert_eq!(rules.exes.len(), 5);
        let dst = "10.1.1.1".parse().unwrap();
        let v = rules.dns_decision(Some("svchost.exe"), Some("updates.discord.com"), dst, true);
        assert_eq!(v.decision.action, Action::Proxy);
        assert_eq!(v.decision.socks, Some("127.0.0.1:1080".parse().unwrap()));
    }

    #[test]
    fn shared_exe_tie_goes_to_first_catalog_service() {
        // cod.exe is listed by four CoD titles: equal rank -> first in
        // catalog order wins, matching sing-box first-match emission.
        let mut store = Store::default();
        let mut catalog = Vec::new();
        for (id, node) in [("cod-warzone", "node-a"), ("cod-bo6", "node-b")] {
            store
                .app_rules
                .insert(id.into(), rule(RoutingAction::Proxy, Some(node)));
            catalog.push(app(id, "cod.exe"));
        }
        let node_socks = HashMap::from([
            ("node-a".to_string(), 1081u16),
            ("node-b".to_string(), 1082u16),
        ]);
        let rules = build_rule_set(&store, &catalog, &node_socks, "node-a");
        assert_eq!(
            rules.exes["cod.exe"].service.as_deref(),
            Some("cod-warzone")
        );
        let dst = "8.8.8.8".parse().unwrap();
        assert_eq!(
            rules.decide(Some("cod.exe"), dst, true).socks,
            Some("127.0.0.1:1081".parse().unwrap())
        );
    }

    #[test]
    fn apps_assigned_to_different_nodes_resolve_to_different_socks() {
        let mut store = Store::default();
        // discord -> node-a, game -> node-b, browser unassigned (active),
        // stale -> node-c, which is not running.
        for (id, node) in [
            ("discord", Some("node-a")),
            ("game", Some("node-b")),
            ("browser", None),
            ("stale", Some("node-c")),
        ] {
            store
                .app_rules
                .insert(id.into(), rule(RoutingAction::Proxy, node));
        }
        let catalog = vec![
            app("discord", "Discord.exe"),
            app("game", "Game.exe"),
            app("browser", "Browser.exe"),
            app("stale", "Stale.exe"),
        ];
        let node_socks = HashMap::from([
            ("node-a".to_string(), 1081u16),
            ("node-b".to_string(), 1082u16),
        ]);
        let rules = build_rule_set(&store, &catalog, &node_socks, "node-a");
        let dst = "8.8.8.8".parse().unwrap();

        let discord = rules.decide(Some("discord.exe"), dst, true);
        let game = rules.decide(Some("game.exe"), dst, true);
        assert_eq!(discord.action, Action::Proxy);
        assert_eq!(discord.socks, Some("127.0.0.1:1081".parse().unwrap()));
        assert_eq!(game.action, Action::Proxy);
        assert_eq!(game.socks, Some("127.0.0.1:1082".parse().unwrap()));
        assert_ne!(discord.socks, game.socks);
        // TCP resolves the same way as UDP for a plain proxy rule.
        assert_eq!(rules.decide(Some("game.exe"), dst, false), game);

        // Unassigned follows the active node.
        let browser = rules.decide(Some("browser.exe"), dst, false);
        assert_eq!(browser.action, Action::Proxy);
        assert_eq!(browser.socks, Some("127.0.0.1:1081".parse().unwrap()));
        assert_eq!(rules.active_socks, browser.socks);
        assert_eq!(rules.active_node_id, "node-a");

        // Assigned to a node that is not running: Block, never a reroute
        // through the active node and never direct.
        let stale = rules.decide(Some("stale.exe"), dst, true);
        assert_eq!(stale.action, Action::Block);
        assert_eq!(stale.socks, None);
        assert_eq!(rules.exes["stale.exe"].node_id.as_deref(), Some("node-c"));
        assert_eq!(rules.exes["stale.exe"].socks, None);
    }

    #[test]
    fn unidentified_and_assignmentless_rules_use_the_active_node() {
        let mut rules = RuleSet {
            mode: Mode::Full,
            active_socks: Some("127.0.0.1:1081".parse().unwrap()),
            active_node_id: "node-a".to_string(),
            ..RuleSet::default()
        };
        let dst = "8.8.8.8".parse().unwrap();
        // Full mode: unattributed traffic proxies via the active node.
        let unknown = rules.decide_unidentified(dst, true);
        assert_eq!(unknown.action, Action::Proxy);
        assert_eq!(unknown.socks, rules.active_socks);
        // Core server IP: always direct, even in Full mode.
        rules.core_server_ips.insert(dst);
        assert_eq!(rules.decide_port(None, dst, 80, false), Decision::direct());
        rules.core_server_ips.clear();
        // Split mode: unattributed traffic stays direct.
        rules.mode = Mode::Split;
        assert_eq!(rules.decide_unidentified(dst, true), Decision::direct());
        // Custom process rule (no assignment) rides the active node.
        rules
            .proc_rules
            .push(("*game*".to_string(), RuleListType::Include));
        let custom = rules.decide(Some("game.exe"), dst, false);
        assert_eq!(custom.action, Action::Proxy);
        assert_eq!(custom.socks, rules.active_socks);
        // Active node down: proxy verdicts block instead of leaking.
        rules.active_socks = None;
        rules.mode = Mode::Full;
        assert_eq!(rules.decide_unidentified(dst, false), Decision::block());
        assert_eq!(
            rules.decide(Some("game.exe"), dst, false),
            Decision::block()
        );
    }
    #[test]
    fn explicit_udp_direct_is_not_shunt_direct() {
        let mut store = Store::default();
        store.app_rules.insert("discord".into(), rule(RoutingAction::Direct, None));
        let mut shunt = rule(RoutingAction::Proxy, Some("node-a"));
        shunt.routing_mode = AppRoutingMode::Shunt;
        store.app_rules.insert("steam".into(), shunt);
        let catalog = vec![app("discord", "Discord.exe"), app("steam", "steam.exe")];
        let node_socks = HashMap::from([("node-a".to_string(), 1081u16)]);
        let rules = build_rule_set(&store, &catalog, &node_socks, "node-a");
        assert!(rules.explicit_udp_direct(Some("discord.exe")));
        assert!(!rules.explicit_udp_direct(Some("steam.exe")));
        assert!(!rules.explicit_udp_direct(Some("unknown.exe")));
        assert!(!rules.explicit_udp_direct(None));
    }

    #[test]
    fn shunt_app_selective_verdicts() {
        let mut store = Store::default();
        let mut r = rule(RoutingAction::Proxy, Some("node-b"));
        r.routing_mode = AppRoutingMode::Shunt;
        store.app_rules.insert("steam".into(), r);
        // Assigned node down variant, same shunt rule.
        let mut r2 = rule(RoutingAction::Proxy, Some("node-down"));
        r2.routing_mode = AppRoutingMode::Shunt;
        store.app_rules.insert("steam2".into(), r2);
        let catalog = vec![app("steam", "steam.exe"), app("steam2", "steam2.exe")];
        let node_socks = HashMap::from([
            ("node-a".to_string(), 1081u16),
            ("node-b".to_string(), 1082u16),
        ]);
        let mut rules = build_rule_set(&store, &catalog, &node_socks, "node-a");
        assert!(!rules.shunt_domain_names.is_empty());
        let dst: IpAddr = "8.8.8.8".parse().unwrap();
        // Gameplay UDP direct, other UDP via assigned node-b.
        assert_eq!(
            rules.decide_port(Some("steam.exe"), dst, 27015, true),
            Decision::direct()
        );
        let d = rules.decide_port(Some("steam.exe"), dst, 3478, true);
        assert_eq!(d.socks, Some("127.0.0.1:1082".parse().unwrap()));
        // Game TCP port via node; plain TCP unknown domain direct.
        assert_eq!(
            rules
                .decide_port(Some("steam.exe"), dst, 6112, false)
                .action,
            Action::Proxy
        );
        assert_eq!(
            rules.decide_port(Some("steam.exe"), dst, 443, false),
            Decision::direct()
        );
        // Known shunt-domain IP: TCP proxies.
        rules.shunt_domain_ips.insert(dst);
        assert_eq!(
            rules.decide_port(Some("steam.exe"), dst, 443, false).action,
            Action::Proxy
        );
        // Down assigned node: proxied categories block, direct stays direct.
        assert_eq!(
            rules.decide_port(Some("steam2.exe"), dst, 3478, true),
            Decision::block()
        );
        assert_eq!(
            rules.decide_port(Some("steam2.exe"), dst, 27015, true),
            Decision::direct()
        );
        assert_eq!(
            rules.decide_port(Some("steam2.exe"), dst, 443, false),
            Decision::block()
        );
    }
    #[test]
    fn per_protocol_routes_gameplay_and_custom() {
        let mut store = Store::default();
        let mut fn_rule = rule(RoutingAction::Proxy, Some("node-b"));
        fn_rule.routing_mode = AppRoutingMode::GameplayDirect;
        store.app_rules.insert("fortnite".into(), fn_rule);
        let mut cu = rule(RoutingAction::Proxy, Some("node-a"));
        cu.routing_mode = AppRoutingMode::Custom;
        cu.tcp_route = ProtocolRoute::Direct;
        cu.udp_route = ProtocolRoute::Config;
        cu.udp_node_id = Some("node-b".into());
        store.app_rules.insert("custom".into(), cu);
        // Custom with down UDP config: UDP blocks, TCP direct stays direct.
        let mut down = rule(RoutingAction::Proxy, Some("node-a"));
        down.routing_mode = AppRoutingMode::Custom;
        down.tcp_route = ProtocolRoute::Direct;
        down.udp_node_id = Some("node-down".into());
        store.app_rules.insert("down".into(), down);
        let catalog = vec![
            app("fortnite", "Fortnite.exe"),
            app("custom", "Custom.exe"),
            app("down", "Down.exe"),
        ];
        let node_socks = HashMap::from([
            ("node-a".to_string(), 1081u16),
            ("node-b".to_string(), 1082u16),
        ]);
        let rules = build_rule_set(&store, &catalog, &node_socks, "node-a");
        let dst: IpAddr = "8.8.8.8".parse().unwrap();
        // Gameplay-direct: TCP via node-b, UDP direct.
        assert_eq!(
            rules
                .decide_port(Some("fortnite.exe"), dst, 443, false)
                .socks,
            Some("127.0.0.1:1082".parse().unwrap())
        );
        assert_eq!(
            rules.decide_port(Some("fortnite.exe"), dst, 27015, true),
            Decision::direct()
        );
        // Custom: TCP direct, UDP via its own config node-b.
        assert_eq!(
            rules.decide_port(Some("custom.exe"), dst, 443, false),
            Decision::direct()
        );
        assert_eq!(
            rules.decide_port(Some("custom.exe"), dst, 3478, true).socks,
            Some("127.0.0.1:1082".parse().unwrap())
        );
        assert_eq!(
            rules.decide_port(Some("down.exe"), dst, 3478, true),
            Decision::block()
        );
        assert_eq!(
            rules.decide_port(Some("down.exe"), dst, 443, false),
            Decision::direct()
        );
    }

    fn domain_app(id: &str, domains: &[&str]) -> ServiceApp {
        let mut svc = app(id, "unused.exe");
        svc.executables = Vec::new();
        svc.domains = domains.iter().map(|d| d.to_string()).collect();
        svc
    }

    fn custom(list_type: RuleListType, rule_type: RuleType, pattern: &str) -> CustomRule {
        CustomRule {
            id: pattern.into(),
            list_type,
            rule_type,
            pattern: pattern.into(),
            note: String::new(),
        }
    }

    #[test]
    fn domain_service_rides_assigned_node_and_blocks_when_down() {
        let mut store = Store::default();
        store
            .app_rules
            .insert("youtube".into(), rule(RoutingAction::Proxy, Some("node-b")));
        store.app_rules.insert(
            "stale".into(),
            rule(RoutingAction::Proxy, Some("node-down")),
        );
        // A browser with its own direct rule: the app verdict wins over
        // the domain route for the same destination.
        store
            .app_rules
            .insert("browser".into(), rule(RoutingAction::Direct, None));
        let catalog = vec![
            domain_app("youtube", &["youtube.com"]),
            domain_app("stale", &["stale.example"]),
            app("browser", "Browser.exe"),
        ];
        let node_socks = HashMap::from([
            ("node-a".to_string(), 1081u16),
            ("node-b".to_string(), 1082u16),
        ]);
        let mut rules = build_rule_set(&store, &catalog, &node_socks, "node-a");
        let yt_ip: IpAddr = "142.250.0.1".parse().unwrap();
        let stale_ip: IpAddr = "142.250.0.2".parse().unwrap();
        assert!(rules.insert_domain_ip("youtube.com", yt_ip));
        assert!(rules.insert_domain_ip("stale.example", stale_ip));
        assert!(!rules.insert_domain_ip("unknown.example", yt_ip));

        // Browser (no rule of its own in this lookup) to YouTube: the
        // service's assigned node-b, not the active node-a.
        let d = rules.decide(Some("other.exe"), yt_ip, false);
        assert_eq!(d.action, Action::Proxy);
        assert_eq!(d.socks, Some("127.0.0.1:1082".parse().unwrap()));
        // Assigned node down: Block, never the active node, never direct.
        assert_eq!(
            rules.decide(Some("other.exe"), stale_ip, false),
            Decision::block()
        );
        assert_eq!(
            rules.decide(Some("other.exe"), stale_ip, true),
            Decision::block()
        );
        // Explicit app rule beats the domain route.
        assert_eq!(
            rules.decide(Some("browser.exe"), yt_ip, false),
            Decision::direct()
        );
    }

    #[test]
    fn legacy_domain_insert_never_guesses_a_node() {
        let mut store = Store::default();
        store
            .app_rules
            .insert("youtube".into(), rule(RoutingAction::Proxy, Some("node-b")));
        store
            .app_rules
            .insert("twitch".into(), rule(RoutingAction::Proxy, Some("node-a")));
        let catalog = vec![
            domain_app("youtube", &["youtube.com"]),
            domain_app("twitch", &["twitch.tv"]),
        ];
        let node_socks = HashMap::from([
            ("node-a".to_string(), 1081u16),
            ("node-b".to_string(), 1082u16),
        ]);
        let mut rules = build_rule_set(&store, &catalog, &node_socks, "node-a");
        let ip: IpAddr = "142.250.0.1".parse().unwrap();
        // Legacy unattributed insert with two routes on different nodes:
        // block rather than exit through a guessed (or the active) node.
        rules.domain_ips.insert(ip, Action::Proxy);
        assert_eq!(
            rules.decide(Some("other.exe"), ip, false),
            Decision::block()
        );
        // Attributed insert resolves it to the service's node.
        assert!(rules.insert_domain_ip("youtube.com", ip));
        assert_eq!(
            rules.decide(Some("other.exe"), ip, false).socks,
            Some("127.0.0.1:1082".parse().unwrap())
        );
    }

    #[test]
    fn custom_rules_cannot_bypass_app_block_or_assignment() {
        let mut store = Store::default();
        store
            .app_rules
            .insert("blocked".into(), rule(RoutingAction::Block, None));
        store.app_rules.insert(
            "assigned".into(),
            rule(RoutingAction::Proxy, Some("node-b")),
        );
        store.custom_rules = vec![
            custom(RuleListType::Include, RuleType::Process, "*blocked*"),
            custom(RuleListType::Exclude, RuleType::Process, "*assigned*"),
            custom(RuleListType::Include, RuleType::Cidr, "8.8.8.0/24"),
            custom(RuleListType::Exclude, RuleType::Cidr, "9.9.9.0/24"),
        ];
        let catalog = vec![
            app("blocked", "Blocked.exe"),
            app("assigned", "Assigned.exe"),
        ];
        let node_socks = HashMap::from([
            ("node-a".to_string(), 1081u16),
            ("node-b".to_string(), 1082u16),
        ]);
        let rules = build_rule_set(&store, &catalog, &node_socks, "node-a");
        let dst: IpAddr = "8.8.8.8".parse().unwrap();
        let dst2: IpAddr = "9.9.9.9".parse().unwrap();
        // App block beats custom process include and CIDR include.
        assert_eq!(
            rules.decide(Some("blocked.exe"), dst, false),
            Decision::block()
        );
        assert_eq!(
            rules.decide(Some("blocked.exe"), dst, true),
            Decision::block()
        );
        // Assigned app beats custom process/CIDR exclude, on its own node.
        let d = rules.decide(Some("assigned.exe"), dst2, false);
        assert_eq!(d.action, Action::Proxy);
        assert_eq!(d.socks, Some("127.0.0.1:1082".parse().unwrap()));
        // Without an app rule, custom rules still apply on the active node.
        let d = rules.decide(Some("other.exe"), dst, false);
        assert_eq!(d.socks, Some("127.0.0.1:1081".parse().unwrap()));
        assert_eq!(
            rules.decide(Some("other.exe"), dst2, false),
            Decision::direct()
        );
    }

    #[test]
    fn custom_domain_and_geosite_use_domain_cache() {
        let mut store = Store::default();
        store.custom_rules = vec![
            custom(
                RuleListType::Include,
                RuleType::Domain,
                "*.steampowered.com",
            ),
            custom(RuleListType::Include, RuleType::Geosite, "geosite:discord"),
            custom(
                RuleListType::Block,
                RuleType::Geosite,
                "geosite:category-ads-all",
            ),
            custom(RuleListType::Exclude, RuleType::Domain, "example.com"),
        ];
        let node_socks = HashMap::from([("node-a".to_string(), 1081u16)]);
        let mut rules = build_rule_set(&store, &[], &node_socks, "node-a");
        assert!(rules.domain_names.contains("steampowered.com"));
        assert!(rules.domain_names.contains("discord.com"));
        assert!(rules.domain_names.contains("example.com"));
        // Unknown geosite category: no route, logged as unsupported.
        assert!(!rules
            .domain_names
            .iter()
            .any(|d| d.contains("category-ads")));
        let steam_ip: IpAddr = "23.0.0.1".parse().unwrap();
        let ads_ip: IpAddr = "23.0.0.2".parse().unwrap();
        assert!(rules.insert_domain_ip("steampowered.com", steam_ip));
        let d = rules.decide(Some("other.exe"), steam_ip, false);
        assert_eq!(d.action, Action::Proxy);
        assert_eq!(d.socks, Some("127.0.0.1:1081".parse().unwrap()));
        // Active node down: custom include blocks instead of leaking.
        rules.active_socks = None;
        rules
            .domain_routes
            .get_mut("steampowered.com")
            .unwrap()
            .socks_tcp = None;
        rules.domain_ips = DomainIpMap::default();
        assert!(rules.insert_domain_ip("steampowered.com", steam_ip));
        assert_eq!(
            rules.decide(Some("other.exe"), steam_ip, false),
            Decision::block()
        );
        // The unsupported geosite produced no IP route at all.
        assert_eq!(rules.domain_decision(ads_ip, false), None);
    }

    #[test]
    fn kill_switch_blocks_proxy_traffic_while_stopping() {
        let mut rules = RuleSet {
            mode: Mode::Split,
            kill_switch: true,
            active_socks: None,
            ..RuleSet::default()
        };
        let proxy = Decision::new(Action::Proxy, Some("127.0.0.1:1081".parse().unwrap()));
        // Running: identity. Stopping + kill switch: proxy/block drop,
        // explicit direct is untouched.
        assert_eq!(rules.stopping_decision(proxy, false), proxy);
        assert_eq!(rules.stopping_decision(proxy, true), Decision::block());
        assert_eq!(
            rules.stopping_decision(Decision::direct(), true),
            Decision::direct()
        );
        // No kill switch: stopping does not change the verdict.
        rules.kill_switch = false;
        assert_eq!(rules.stopping_decision(proxy, true), proxy);
        // Proxy with no running node blocks regardless of the kill switch.
        rules.mode = Mode::Full;
        let dst: IpAddr = "8.8.8.8".parse().unwrap();
        assert_eq!(rules.decide_unidentified(dst, false), Decision::block());
        assert_eq!(
            rules.decide(Some("other.exe"), dst, false),
            Decision::block()
        );
    }

    fn dns_rules() -> RuleSet {
        let mut store = Store::default();
        let mut gameplay = rule(RoutingAction::Proxy, Some("node-b"));
        gameplay.routing_mode = AppRoutingMode::GameplayDirect;
        let mut shunt = rule(RoutingAction::Proxy, Some("node-b"));
        shunt.routing_mode = AppRoutingMode::Shunt;
        let mut custom = rule(RoutingAction::Proxy, Some("node-a"));
        custom.routing_mode = AppRoutingMode::Custom;
        custom.tcp_route = ProtocolRoute::Direct;
        custom.udp_route = ProtocolRoute::Config;
        custom.udp_node_id = Some("node-b".into());
        for (id, r) in [
            ("proxy", rule(RoutingAction::Proxy, Some("node-b"))),
            ("blocked", rule(RoutingAction::Block, None)),
            ("direct", rule(RoutingAction::Direct, None)),
            ("gameplay", gameplay),
            ("shunt", shunt),
            ("custom", custom),
            ("youtube", rule(RoutingAction::Proxy, Some("node-b"))),
        ] {
            store.app_rules.insert(id.into(), r);
        }
        let catalog = vec![
            app("proxy", "Proxy.exe"),
            app("blocked", "Blocked.exe"),
            app("direct", "Direct.exe"),
            app("gameplay", "Gameplay.exe"),
            app("shunt", "Shunt.exe"),
            app("custom", "Custom.exe"),
            domain_app("youtube", &["youtube.com"]),
        ];
        let node_socks = HashMap::from([
            ("node-a".to_string(), 1081u16),
            ("node-b".to_string(), 1082u16),
        ]);
        build_rule_set(&store, &catalog, &node_socks, "node-a")
    }

    #[test]
    fn remote_dns_setting_drives_hijacked_resolver() {
        // Default remote DNS (Google DoH by IP) -> relay to that host,
        // not the old hardcoded 1.1.1.1.
        assert_eq!(
            remote_dns_resolver("https://8.8.8.8/dns-query").to_string(),
            "8.8.8.8:53"
        );
        assert_eq!(
            remote_dns_resolver("https://1.1.1.1/dns-query").to_string(),
            "1.1.1.1:53"
        );
        // Hostname DoH cannot be dialed by IP without resolving it;
        // fall back to the clean resolver instead of the poisoned one.
        assert_eq!(
            remote_dns_resolver("https://dns.google/dns-query").to_string(),
            "8.8.8.8:53"
        );
        // build_rule_set carries the setting into the live rules.
        let mut store = Store::default();
        store.settings.remote_dns = "https://9.9.9.9/dns-query".into();
        let rules = build_rule_set(&store, &[], &HashMap::new(), "node-a");
        assert_eq!(rules.remote_dns_resolver().to_string(), "9.9.9.9:53");
    }

    #[test]
    fn dns_verdicts_per_app() {
        let rules = dns_rules();
        let resolver: IpAddr = "192.168.1.1".parse().unwrap();
        let node_b: SocketAddr = "127.0.0.1:1082".parse().unwrap();
        let dns = |exe: Option<&str>, qname: Option<&str>, udp: bool| {
            rules.dns_decision(exe, qname, resolver, udp)
        };
        // Proxied app: hijack via its assigned node, AAAA stripped.
        let v = dns(Some("proxy.exe"), Some("example.com"), true);
        assert_eq!(v.decision, Decision::new(Action::Proxy, Some(node_b)));
        assert!(v.strip_aaaa);
        // Blocked drops, direct stays direct — even for a domain-service
        // name (explicit app rule wins over the domain route).
        assert_eq!(
            dns(Some("blocked.exe"), Some("example.com"), true).decision,
            Decision::block()
        );
        assert_eq!(
            dns(Some("direct.exe"), Some("www.youtube.com"), true).decision,
            Decision::direct()
        );
        // Gameplay-direct: UDP is direct but DNS still hijacks (poisoned
        // answers would break the proxied TCP), AAAA stripped.
        let v = dns(Some("gameplay.exe"), Some("example.com"), true);
        assert_eq!(v.decision.socks, Some(node_b));
        assert!(v.strip_aaaa);
        // Custom TCP-direct/UDP-config: DNS via the UDP config, AAAA kept
        // (TCP may go direct over IPv6).
        let v = dns(Some("custom.exe"), Some("example.com"), true);
        assert_eq!(v.decision.socks, Some(node_b));
        assert!(!v.strip_aaaa);
        // Shunt: listed name hijacks + learns into the shunt set,
        // unlisted resolves direct, unreadable question fails closed.
        let v = dns(Some("shunt.exe"), Some("gateway.discord.com"), true);
        assert_eq!(v.decision.socks, Some(node_b));
        assert_eq!(v.record, Some(DnsRecord::Shunt));
        assert_eq!(
            dns(Some("shunt.exe"), Some("example.com"), true).decision,
            Decision::direct()
        );
        assert_eq!(
            dns(Some("shunt.exe"), None, false).decision.action,
            Action::Proxy
        );
        // svchost is the shared resolver: even a generic direct rule for
        // it must not make a proxied service domain resolve Direct.
        let mut svc_rules = rules.clone();
        svc_rules.exes.insert("svchost.exe".into(), svc_rules.exes["direct.exe"].clone());
        assert_eq!(
            svc_rules.dns_decision(Some("svchost.exe"), Some("updates.youtube.com"), resolver, true).decision,
            Decision::new(Action::Proxy, Some(node_b))
        );
        // Explicit custom Block/Direct for svchost itself is honoured.
        svc_rules.proc_rules.push(("svchost.exe".into(), RuleListType::Block));
        assert_eq!(svc_rules.dns_decision(Some("svchost.exe"), Some("updates.youtube.com"), resolver, true).decision, Decision::block());
        svc_rules.proc_rules[0].1 = RuleListType::Exclude;
        assert_eq!(svc_rules.dns_decision(Some("svchost.exe"), Some("updates.youtube.com"), resolver, true).decision, Decision::direct());
        // No app rule: a domain-service name hijacks through that
        // service's node and learns under the route key.
        let v = dns(Some("browser.exe"), Some("www.youtube.com"), true);
        assert_eq!(v.decision.socks, Some(node_b));
        assert_eq!(v.record, Some(DnsRecord::Domain("youtube.com".into())));
        // Unattributed: Split direct, Full via the active node.
        assert_eq!(
            dns(None, Some("example.com"), true).decision,
            Decision::direct()
        );
        let mut full = rules.clone();
        full.mode = Mode::Full;
        let v = full.dns_decision(None, Some("example.com"), resolver, true);
        assert_eq!(v.decision.socks, Some("127.0.0.1:1081".parse().unwrap()));
        // Assigned node down: block, never direct.
        let mut down = rules.clone();
        down.exes.get_mut("proxy.exe").unwrap().socks_udp = None;
        down.exes.get_mut("proxy.exe").unwrap().socks_tcp = None;
        assert_eq!(
            down.dns_decision(Some("proxy.exe"), Some("example.com"), resolver, true)
                .decision,
            Decision::block()
        );
    }

    #[test]
    fn doh_endpoints_forced_for_proxied_and_shunt_apps() {
        let rules = dns_rules();
        let node_b: SocketAddr = "127.0.0.1:1082".parse().unwrap();
        let doh = |exe: Option<&str>, dst: &str, port: u16, udp: bool| {
            rules.doh_decision(exe, dst.parse().unwrap(), port, udp)
        };
        // Shunt UDP/443 and TCP/853 would be direct generically: forced.
        assert_eq!(
            doh(Some("shunt.exe"), "1.1.1.1", 443, true),
            Some(Decision::new(Action::Proxy, Some(node_b)))
        );
        assert_eq!(
            doh(Some("shunt.exe"), "8.8.8.8", 853, false).map(|d| d.socks),
            Some(Some(node_b))
        );
        // Gameplay-direct UDP/443 (DoQ) forced via its config too.
        assert_eq!(
            doh(Some("gameplay.exe"), "9.9.9.9", 443, true).map(|d| d.action),
            Some(Action::Proxy)
        );
        // Blocked stays blocked; explicitly direct is untouched.
        assert_eq!(
            doh(Some("blocked.exe"), "8.8.4.4", 443, false),
            Some(Decision::block())
        );
        assert_eq!(doh(Some("direct.exe"), "8.8.8.8", 443, false), None);
        // Unattributed: Split untouched, Full via active node.
        assert_eq!(doh(None, "1.0.0.1", 853, false), None);
        let mut full = rules.clone();
        full.mode = Mode::Full;
        assert_eq!(
            full.doh_decision(None, "149.112.112.112".parse().unwrap(), 443, false)
                .map(|d| d.socks),
            Some(Some("127.0.0.1:1081".parse().unwrap()))
        );
        // Not a hardcoded endpoint: normal path.
        assert_eq!(doh(Some("shunt.exe"), "93.184.216.34", 443, false), None);
        assert_eq!(doh(Some("shunt.exe"), "1.1.1.1", 8443, false), None);
        assert!(is_doh_endpoint("8.8.8.8".parse().unwrap(), 853));
        assert!(!is_doh_endpoint("8.8.8.8".parse().unwrap(), 53));
    }

    #[test]
    fn dns_learned_ips_expire_and_survive_rebuild() {
        let mut rules = dns_rules();
        let ip: IpAddr = "142.250.0.1".parse().unwrap();
        let stale: IpAddr = "142.250.0.2".parse().unwrap();
        // Learned under the queried subdomain, matched by suffix route.
        assert!(rules.insert_domain_ips_ttl(
            "www.youtube.com",
            [(ip, Duration::from_secs(60)), (stale, Duration::ZERO)],
        ));
        assert!(!rules.insert_domain_ips_ttl("unknown.example", [(ip, Duration::from_secs(60))]));
        let d = rules.decide(Some("browser.exe"), ip, false);
        assert_eq!(d.socks, Some("127.0.0.1:1082".parse().unwrap()));
        // Zero-TTL entry is already expired: no match, swept on demand.
        assert_eq!(rules.domain_decision(stale, false), None);
        assert!(rules.sweep_expired() >= 1);
        assert_eq!(
            rules.domain_decision(ip, false).map(|d| d.action),
            Some(Action::Proxy)
        );

        // Rebuild: the ipset is absorbed, re-resolved to the new routes.
        let mut rebuilt = dns_rules();
        rebuilt.absorb_learned(&rules);
        assert_eq!(
            rebuilt.decide(Some("browser.exe"), ip, false).socks,
            Some("127.0.0.1:1082".parse().unwrap())
        );
        // A rebuild without the youtube route drops the learned entry.
        let mut bare = RuleSet::default();
        bare.absorb_learned(&rules);
        assert_eq!(bare.domain_decision(ip, false), None);

        // Shunt-learned IPs: known until TTL, then forgotten.
        let shunt_ip: IpAddr = "162.159.0.1".parse().unwrap();
        rules.record_shunt_ip("gateway.discord.com", shunt_ip, Duration::from_secs(60));
        assert!(rules.shunt_ip_known(shunt_ip));
        assert_eq!(
            rules
                .decide_port(Some("shunt.exe"), shunt_ip, 443, false)
                .action,
            Action::Proxy
        );
        rules.record_shunt_ip("gateway.discord.com", stale, Duration::ZERO);
        assert!(!rules.shunt_ip_known(stale));
        assert!(rules.sweep_expired() >= 1);
    }

    #[test]
    fn shunt_service_dns_only_and_forced_full() {
        let mut store = Store::default();
        let mut shunt = rule(RoutingAction::Proxy, Some("node-b"));
        shunt.routing_mode = AppRoutingMode::Shunt;
        store.app_rules.insert("steam".into(), shunt);
        store
            .app_rules
            .insert("direct".into(), rule(RoutingAction::Direct, None));
        // Stored shunt for Overwatch + gameplay-direct for linked
        // Battle.net: both must enforce Full.
        let mut ow = rule(RoutingAction::Proxy, Some("node-b"));
        ow.routing_mode = AppRoutingMode::Shunt;
        store.app_rules.insert("overwatch2".into(), ow);
        let mut bn = rule(RoutingAction::Proxy, Some("node-b"));
        bn.routing_mode = AppRoutingMode::GameplayDirect;
        store.app_rules.insert("battlenet".into(), bn);
        let mut steam = app("steam", "steam.exe");
        steam.domains = vec!["steampowered.com".into()];
        let mut ow_svc = app("overwatch2", "Overwatch.exe");
        ow_svc.domains = vec!["battle.net".into()];
        let catalog = vec![
            steam,
            app("direct", "Direct.exe"),
            ow_svc,
            app("battlenet", "Battle.net.exe"),
        ];
        let node_socks = HashMap::from([
            ("node-a".to_string(), 1081u16),
            ("node-b".to_string(), 1082u16),
        ]);
        let rules = build_rule_set(&store, &catalog, &node_socks, "node-a");
        let resolver: IpAddr = "192.168.1.1".parse().unwrap();
        let node_b: SocketAddr = "127.0.0.1:1082".parse().unwrap();
        // svchost (no rule) resolving a shunt service domain: via the
        // assigned node, AAAA stripped.
        let v = rules.dns_decision(Some("svchost.exe"), Some("store.steampowered.com"), resolver, true);
        assert_eq!(v.decision, Decision::new(Action::Proxy, Some(node_b)));
        assert!(v.strip_aaaa);
        // DNS-only: no global domain route for the shunt domain.
        assert!(!rules.domain_routes.contains_key("steampowered.com"));
        assert!(rules.shunt_dns_routes.contains_key("steampowered.com"));
        // Explicit direct app still wins over the shunt DNS route.
        assert_eq!(
            rules
                .dns_decision(Some("direct.exe"), Some("steampowered.com"), resolver, true)
                .decision,
            Decision::direct()
        );
        // Forced Full: gameplay UDP (shunt-excluded port) proxies, and
        // Battle.net UDP proxies instead of gameplay-direct.
        let dst: IpAddr = "8.8.8.8".parse().unwrap();
        assert_eq!(
            rules.decide_port(Some("overwatch.exe"), dst, 5795, true),
            Decision::new(Action::Proxy, Some(node_b))
        );
        assert!(!rules.exes["overwatch.exe"].shunt);
        assert_eq!(
            rules.decide(Some("battle.net.exe"), dst, true),
            Decision::new(Action::Proxy, Some(node_b))
        );
        // Overwatch domains claim a global route (Full), not DNS-only.
        assert!(rules.domain_routes.contains_key("battle.net"));
        // geosite:blizzard expansion carries the exact CDN hosts.
        let blizzard = expand_geosite("geosite:blizzard").unwrap();
        for host in [
            "battlenet.com",
            "blzddist1-a.akamaihd.net",
            "bnetshopus.akamaized.net",
            "blizzcon-a.akamaihd.net",
        ] {
            assert!(blizzard.contains(&host), "{host}");
        }
        assert!(!blizzard.contains(&"akamaihd.net"));
    }

    #[test]
    fn flow_queue_drops_oldest_at_cap() {
        let (tx, mut rx) = flow_channel();
        let dst: SocketAddr = "8.8.8.8:3478".parse().unwrap();
        for i in 0..(PROXY_QUEUE + 6) {
            let dropped = tx.push((dst, vec![i as u8])).unwrap();
            assert_eq!(dropped, i >= PROXY_QUEUE, "{i}");
        }
        tx.close();
        assert!(tx.push((dst, vec![0])).is_err());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let got = rt.block_on(async {
            let mut out = Vec::new();
            while let Some((_, payload)) = rx.recv().await {
                out.push(payload[0]);
            }
            out
        });
        // The 6 oldest were dropped; the newest PROXY_QUEUE survive.
        assert_eq!(got.len(), PROXY_QUEUE);
        assert_eq!(got[0], 6);
        assert_eq!(*got.last().unwrap(), (PROXY_QUEUE + 5) as u8);
        assert_eq!(FLOW_IDLE, Duration::from_secs(900));
    }

    #[test]
    fn rst_v6_answers_the_outbound_syn() {
        // IPv6 TCP SYN 2001:db8::1:50000 -> 2001:db8::2:443, seq 1000.
        let mut pkt = vec![0x60, 0, 0, 0, 0, 20, PROTO_TCP, 64];
        pkt.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        pkt.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        pkt.extend_from_slice(&50000u16.to_be_bytes());
        pkt.extend_from_slice(&443u16.to_be_bytes());
        pkt.extend_from_slice(&1000u32.to_be_bytes());
        pkt.extend_from_slice(&0u32.to_be_bytes());
        pkt.extend_from_slice(&[0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0]);
        let rst = build_tcp_rst_v6(&pkt).expect("rst for a plain v6 SYN");
        assert_eq!(rst.len(), 60);
        assert_eq!(&rst[8..24], &pkt[24..40], "src = server");
        assert_eq!(&rst[24..40], &pkt[8..24], "dst = program");
        assert_eq!(u16::from_be_bytes([rst[40], rst[41]]), 443);
        assert_eq!(u16::from_be_bytes([rst[42], rst[43]]), 50000);
        assert_eq!(rst[40 + 13], 0x14, "RST|ACK");
        // ack = seq + 1 for the SYN's sequence number.
        assert_eq!(&rst[40 + 8..40 + 12], &1001u32.to_be_bytes());
        // Checksum verifies the way a receiving stack checks it.
        let pseudo = csum_sum(&rst[8..24], csum_sum(&rst[24..40], 0)) + PROTO_TCP as u32 + 20;
        assert_eq!(csum_fold(csum_sum(&rst[40..], pseudo)), 0);
        // IPv4 packets and garbage yield no v6 RST.
        assert!(build_tcp_rst_v6(&[0x45; 40]).is_none());
        assert!(build_tcp_rst_v6(&[]).is_none());
    }
}
