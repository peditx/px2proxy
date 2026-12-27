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
//! Adapted from pingless (MIT License, (c) 2026 Del-Iternenko),
//! https://github.com/Del-Iternenko/pingless — `openlag-capture/src/capture.rs`.

use crate::models::{
    AppRoutingMode, ProcessTraffic, ProtocolRoute, RoutingAction, RoutingMode, RuleListType,
    RuleType, ServiceApp, Store, WdStats,
};
use crate::windivert::packet::{
    attribute_l4, build_tcp_rst_v4, build_udp, is_local_scope, parse_tcp_v4, parse_udp,
    rewrite_tcp_v4, tcp_payload_len, L4Attribution, PROTO_TCP, PROTO_UDP,
};
use crate::windivert::procmap::{self, ProcessMap, TCP, UDP};
use crate::windivert::pump::{self, Table};
use crate::windivert::socks::{self, Association};
use crate::windivert::wd::{self, Address, Handle};
use anyhow::{Context, Result};
use parking_lot::{Mutex, RwLock};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

/// Packets queued per UDP flow while its SOCKS association is being set up.
const PROXY_QUEUE: usize = 512;
/// A UDP flow that stays quiet this long is torn down.
const FLOW_IDLE: Duration = Duration::from_secs(180);
/// Standard DNS port. UDP/53 queries of proxied programs are hijacked to a clean
/// resolver through the tunnel (see [`WdEngine::hijack_dns`]).
const DNS_PORT: u16 = 53;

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
    /// Custom process patterns, in user order; first match wins.
    pub proc_rules: Vec<(String, RuleListType)>,
    /// Custom CIDR rules, in user order; first match wins.
    pub cidrs: Vec<(CidrPat, RuleListType)>,
    /// Real IPs of the domains of selected (proxy) catalog services. Domain-based
    /// services (YouTube, Instagram, AI sites) have no executable, so their
    /// traffic is matched by destination IP. Filled by the app through DoH
    /// resolution (see `crate::doh`); checked after per-app exe rules, before the
    /// mode default.
    pub domain_ips: HashMap<IpAddr, Action>,
    /// Lower-cased domains of selected proxy services. Source for DoH resolution
    /// and (for the DNS hijack) the set of names that must get a clean answer.
    pub domain_names: HashSet<String>,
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
    pub kill_switch: bool,
    /// SOCKS5 endpoint of the active node, if it is running. Custom
    /// process/CIDR rules, domain-IP rules and the Full-mode default carry no
    /// per-program node assignment, so they ride the active node.
    pub active_socks: Option<SocketAddr>,
    /// Id of the active node (for logging/diagnostics).
    pub active_node_id: String,
}

impl RuleSet {
    /// Evaluates the rules for one packet. The returned [`Decision`] carries
    /// the SOCKS5 endpoint to use: a per-app rule resolves to its assigned
    /// node's endpoint; every other proxy verdict uses the active node's.
    /// A proxy verdict with no running endpoint becomes Block (no leaks).
    pub fn decide(&self, exe: Option<&str>, dst: IpAddr, udp: bool) -> Decision {
        self.decide_port(exe, dst, 0, udp)
    }

    /// Like `decide`, with the destination port — shunt mode needs it
    /// (game TCP ports, excluded UDP ranges).
    pub fn decide_port(
        &self,
        exe: Option<&str>,
        dst: IpAddr,
        dst_port: u16,
        udp: bool,
    ) -> Decision {
        // 1. Custom process rules (ordered).
        if let Some(name) = exe {
            for (pat, lt) in &self.proc_rules {
                if pat_match(pat, name) {
                    return Decision::new(list_action(*lt), self.active_socks);
                }
            }
        }
        // 2. Custom CIDR rules (ordered).
        for (cidr, lt) in &self.cidrs {
            if cidr.matches(dst) {
                return Decision::new(list_action(*lt), self.active_socks);
            }
        }
        // 3. Per-app rule (its own assigned node, udp_boost included).
        if let Some(name) = exe {
            if let Some(r) = self.exes.get(name) {
                if r.shunt {
                    // Selective PC-Shunt verdict for this flow. Proxied
                    // categories block when the assigned node is down
                    // (Decision::new with no endpoint); direct categories
                    // stay direct regardless.
                    let domain_known = self.shunt_domain_ips.contains(&dst);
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
        // 4. Domain-based services (no executable): match the destination IP.
        //    This is what routes a browser visiting a selected site (YouTube,
        //    Instagram, an AI service) through the tunnel while the rest of the
        //    machine stays direct.
        if let Some(a) = self.domain_ips.get(&dst) {
            return Decision::new(*a, self.active_socks);
        }
        // 5. Mode default.
        match self.mode {
            Mode::Full => Decision::new(Action::Proxy, self.active_socks),
            Mode::Split => Decision::direct(),
        }
    }

    /// Verdict for a packet whose owner could not be identified (no pid or no
    /// exe name). Full mode promises everything goes through the tunnel, so
    /// unattributed traffic is proxied via the active node (custom CIDR /
    /// domain-IP rules still apply); Split mode only captures known programs,
    /// so it stays direct. Own/core processes are filtered out by the caller
    /// before this is consulted.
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
    let mut domain_names: HashSet<String> = HashSet::new();
    let mut shunt_domain_names: HashSet<String> = HashSet::new();
    for svc in catalog {
        let Some(rule) = store.app_rules.get(&svc.id) else {
            continue;
        };
        // Per-protocol routes for proxied apps (presets + Custom). Most
        // games are region-blocked both sides -> Full; only a few enter
        // with direct UDP -> GameplayDirect; Custom picks each protocol.
        let (tcp, udp) = match rule.action {
            RoutingAction::Block => (Action::Block, Action::Block),
            RoutingAction::Proxy => match rule.routing_mode {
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
            rule.action == RoutingAction::Proxy && rule.routing_mode == AppRoutingMode::Custom;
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
        let shunt = rule.action == RoutingAction::Proxy
            && rule.routing_mode == AppRoutingMode::Shunt
            && !svc.executables.is_empty();
        if shunt {
            shunt_domain_names.extend(crate::shunt::SHUNT_DOMAINS.iter().map(|d| d.to_string()));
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
        for exe in &svc.executables {
            let exe = exe.to_lowercase();
            if exes
                .get(&exe)
                .is_none_or(|cur| exe_rule.rank() > cur.rank())
            {
                exes.insert(exe, exe_rule.clone());
            }
        }
        // Domain-based services are routed by destination IP, not exe. Collect the
        // domains of proxied services; the app resolves them to real IPs via DoH
        // (the system resolver is filtered) and fills `domain_ips`.
        // Full-proxy services contribute domains for IP matching; shunt
        // services must not (their domains are per-app selective only).
        if tcp == Action::Proxy && !shunt {
            for d in &svc.domains {
                let d = d.trim().to_ascii_lowercase();
                if !d.is_empty() {
                    domain_names.insert(d);
                }
            }
        }
    }
    let proc_rules = store
        .custom_rules
        .iter()
        .filter(|r| r.rule_type == RuleType::Process)
        .map(|r| (r.pattern.clone(), r.list_type))
        .collect();
    let cidrs = store
        .custom_rules
        .iter()
        .filter(|r| r.rule_type == RuleType::Cidr)
        .filter_map(|r| CidrPat::parse(&r.pattern).map(|p| (p, r.list_type)))
        .collect();
    RuleSet {
        mode: match store.settings.routing_mode {
            RoutingMode::Full | RoutingMode::SystemProxy => Mode::Full,
            _ => Mode::Split,
        },
        exes,
        proc_rules,
        cidrs,
        domain_ips: HashMap::new(),
        domain_names,
        shunt_domain_names,
        shunt_domain_ips: HashSet::new(),
        kill_switch: store.settings.kill_switch,
        active_socks,
        active_node_id: active_node_id.to_string(),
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

/// Attribution of a local port, after exclusion rules.
enum Owner {
    Known(u32, String),
    /// Own process or a core child: never captured, always direct.
    Excluded,
    /// No pid, or a pid whose exe name could not be read.
    Unknown,
}

struct FlowState {
    if_idx: u32,
    sub_if_idx: u32,
    tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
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
        me: std::sync::OnceLock::new(),
    });
    let _ = shared.me.set(std::sync::Arc::downgrade(&shared));

    // Seed the process map from the system tables: sockets that were already open
    // must be attributable from the first packet.
    for (port, pid) in procmap::port_table(TCP) {
        shared.procs.on_bind(TCP, port, pid);
    }
    for (port, pid) in procmap::port_table(UDP) {
        shared.procs.on_bind(UDP, port, pid);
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
    /// are cut so they reconnect under the new rules.
    pub fn update_rules(&self, rules: RuleSet) {
        *self.shared.rules.write() = rules.clone();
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
            }
            let mut decision = match &name {
                Some(name) => rules.decide_port(Some(name), dst, dst_port, false),
                // Unidentified owner: Full mode keeps it proxied via active.
                None => rules.decide_unidentified(dst, false),
            };
            if decision.action == Action::Direct
                && !name.as_ref().is_some_and(|n| rules.has_exe_rule(n))
            {
                if let Some(pid) = pid {
                    if let Some(inherited) = self
                        .shared
                        .inherited_decision(&rules, pid, dst, dst_port, false)
                    {
                        decision = inherited;
                    }
                }
            }
            decision.action == Action::Proxy
                && decision.socks.is_some()
                && decision.socks == self.shared.table.socks_of(port)
        };
        let cut = self.shared.table.revoke(|port| !still(port));
        // UDP: drop flows whose program no longer proxies, or moved node.
        let mut flows = self.shared.flows.lock();
        flows.retain(|_key, f| {
            let mut decision = if f.exe.is_empty() {
                rules.decide_unidentified(f.dst, true)
            } else {
                rules.decide_port(Some(&f.exe), f.dst, f.dst_port, true)
            };
            if decision.action == Action::Direct && !rules.has_exe_rule(&f.exe) {
                if let Some(pid) = f.pid {
                    if let Some(inherited) = self
                        .shared
                        .inherited_decision(&rules, pid, f.dst, f.dst_port, true)
                    {
                        decision = inherited;
                    }
                }
            }
            let keep = decision.action == Action::Proxy && decision.socks == Some(f.socks);
            if keep {
                f.last_active = Instant::now();
            }
            keep
        });
        if cut > 0 {
            log::info!("cut {cut} TCP connection(s) no longer proxied via the same node");
        }
    }

    pub fn add_exclude_pid(&self, pid: u32) {
        self.shared.exclude_pids.write().insert(pid);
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
                let now = Instant::now();
                let mut flows = shared.flows.lock();
                flows.retain(|_, f| now - f.last_active < FLOW_IDLE);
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
        let e = t.entry(exe.to_string()).or_default();
        e.0 += up;
        e.1 += down;
    }

    /// Owner (exe name) of a local TCP port, if it is a tracked, non-excluded program.
    fn exe_for_port(&self, port: u16) -> Option<String> {
        let pid = self.procs.pid_for_port(TCP, port)?;
        if self.is_excluded(pid) {
            return None;
        }
        let name = self.procs.name(pid)?;
        if self.excluded_name(&name) {
            return None;
        }
        Some(name)
    }

    /// Process-tree inheritance: the first ancestor with a per-app rule lends
    /// its full decision — action and assigned node's endpoint — so a helper
    /// process (e.g. Discord's Update.exe) follows its parent onto the same
    /// node. Callers only consult this when the program's own verdict is
    /// Direct, matching the historical behaviour.
    fn inherited_decision(
        &self,
        rules: &RuleSet,
        pid: u32,
        dst: IpAddr,
        dst_port: u16,
        udp: bool,
    ) -> Option<Decision> {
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
            if let Some(decision) = rules.exe_decision_port(&parent_name, dst, dst_port, udp) {
                return Some(decision);
            }
            current_pid = parent_pid;
        }
        None
    }

    /// Owner of a local port as (pid, exe name), with the exclusion rules
    /// applied. `Excluded` is own/core traffic that must always go direct;
    /// `Unknown` could not be attributed at all.
    fn owner_of(&self, proto: u8, port: u16) -> Owner {
        let Some(pid) = self
            .procs
            .pid_for_port(proto, port)
            .or_else(|| self.procs.recheck(proto, port))
        else {
            return Owner::Unknown;
        };
        if self.is_excluded(pid) {
            return Owner::Excluded;
        }
        match self.procs.name(pid) {
            Some(name) if self.excluded_name(&name) => Owner::Excluded,
            Some(name) => Owner::Known(pid, name),
            None => Owner::Unknown,
        }
    }

    /// (decision, exe name if identified and not excluded) for an outbound
    /// TCP packet. Unidentified owners proxy via the active node in Full
    /// mode and stay direct in Split; own/core processes always direct.
    fn tcp_owner_decision(
        &self,
        port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
        is_syn: bool,
    ) -> (Decision, Option<String>) {
        let mut pid = self.procs.pid_for_port(TCP, port);
        if is_syn {
            // A reused port can leave a stale owner in the live map; the system
            // table is the tie-breaker for new connections.
            if let Some(fresh) = self.procs.recheck(TCP, port) {
                pid = Some(fresh);
            }
        }
        let Some(pid) = pid else {
            let rules = self.rules.read();
            return (rules.decide_unidentified(dst_ip, false), None);
        };
        if self.is_excluded(pid) {
            return (Decision::direct(), None);
        }
        let Some(name) = self.procs.name(pid) else {
            let rules = self.rules.read();
            return (rules.decide_unidentified(dst_ip, false), None);
        };
        if self.excluded_name(&name) {
            return (Decision::direct(), None);
        }
        let rules = self.rules.read();
        let mut decision = rules.decide_port(Some(&name), dst_ip, dst_port, false);
        if decision.action == Action::Direct && !rules.has_exe_rule(&name) {
            if let Some(inherited) = self.inherited_decision(&rules, pid, dst_ip, dst_port, false) {
                decision = inherited;
            }
        }
        (decision, Some(name))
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
                        self.guard_unredirectable(&attr, &addr)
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
    /// (happy-eyeballs to IPv4, smaller datagrams, ...). Only a Direct
    /// verdict reinjects.
    ///
    /// Attribution needs the source port, which non-first fragments do not
    /// carry. Those are dropped in Full mode and reinjected in Split mode
    /// (unattributable); in Split the first fragment was already dropped for
    /// a proxied/blocked program, so the datagram never reassembles at the
    /// receiver anyway. Note the WinDivert filter only delivers what it
    /// classifies as tcp/udp, which may already exclude some fragments.
    fn guard_unredirectable(&self, attr: &L4Attribution, addr: &Address) -> bool {
        if !addr.outbound() || addr.loopback() {
            return false;
        }
        // Local-scope destinations stay direct — except DNS, mirroring the
        // hijack: a proxied/blocked program's fragmented query to the local
        // resolver must not leak either.
        if is_local_scope(attr.dst) && !(attr.proto == PROTO_UDP && attr.dst_port == Some(DNS_PORT))
        {
            return false;
        }
        // Our own redirect listener's answers are IPv4 and handled in
        // try_tcp; never second-guess that port here.
        if attr.proto == PROTO_TCP && attr.src_port == Some(self.listen_port) {
            return false;
        }
        let udp = attr.proto == PROTO_UDP;
        let decision = match attr.src_port {
            Some(port) => match self.owner_of(attr.proto, port) {
                Owner::Excluded => return false,
                Owner::Known(pid, name) => {
                    let rules = self.rules.read();
                    let mut decision =
                        rules.decide_port(Some(&name), attr.dst, attr.dst_port.unwrap_or(0), udp);
                    if decision.action == Action::Direct && !rules.has_exe_rule(&name) {
                        if let Some(inherited) = self.inherited_decision(
                            &rules,
                            pid,
                            attr.dst,
                            attr.dst_port.unwrap_or(0),
                            udp,
                        ) {
                            decision = inherited;
                        }
                    }
                    decision
                }
                Owner::Unknown => {
                    let rules = self.rules.read();
                    rules.decide_unidentified(attr.dst, udp)
                }
            },
            None => {
                let rules = self.rules.read();
                rules.decide_unidentified(attr.dst, udp)
            }
        };
        match decision.action {
            Action::Direct => false,
            Action::Proxy | Action::Block => {
                self.blocked_packets.fetch_add(1, Ordering::Relaxed);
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
        if udp.dst.port() == DNS_PORT && self.hijack_dns(udp.src, udp.dst, udp.payload, addr) {
            return true;
        }
        if is_local_scope(udp.dst.ip()) {
            return false;
        }
        // A socket's first datagram can beat its bind event, and the cached
        // snapshot may be too fresh to rescan. Unattributed traffic proxies
        // via the active node in Full mode and stays direct in Split;
        // own/core processes always stay direct.
        let (decision, name, pid) = match self.owner_of(UDP, udp.src.port()) {
            Owner::Excluded => return false,
            Owner::Known(pid, name) => {
                let rules = self.rules.read();
                let mut decision =
                    rules.decide_port(Some(&name), udp.dst.ip(), udp.dst.port(), true);
                // Process-tree inheritance (action + node): Update.exe
                // follows Discord onto Discord's assigned node. Never when
                // the program has its own rule — a shunt app's direct
                // verdict (gameplay UDP) is final.
                if decision.action == Action::Direct && !rules.has_exe_rule(&name) {
                    if let Some(inherited) =
                        self.inherited_decision(&rules, pid, udp.dst.ip(), udp.dst.port(), true)
                    {
                        decision = inherited;
                    }
                }
                (decision, name, Some(pid))
            }
            Owner::Unknown => {
                let rules = self.rules.read();
                (
                    rules.decide_unidentified(udp.dst.ip(), true),
                    String::new(),
                    None,
                )
            }
        };
        match decision.action {
            Action::Direct => {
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
                let tx = self.flow_tx(key, socks, &name, pid, udp.dst, addr);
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
    ) -> mpsc::Sender<(SocketAddr, Vec<u8>)> {
        let now = Instant::now();
        let mut flows = self.flows.lock();
        if let Some(f) = flows.get_mut(&key) {
            if f.socks == socks {
                f.last_active = now;
                return f.tx.clone();
            }
        }
        let (tx, rx) = mpsc::channel(PROXY_QUEUE);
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
        tx: &mpsc::Sender<(SocketAddr, Vec<u8>)>,
        dst: SocketAddr,
        payload: &[u8],
        exe: &str,
    ) -> bool {
        match tx.try_send((dst, payload.to_vec())) {
            Ok(()) => {
                let n = payload.len() as u64;
                self.proxied_up.fetch_add(n, Ordering::Relaxed);
                self.count_traffic(exe, n, 0);
            }
            Err(e) => {
                if matches!(e, mpsc::error::TrySendError::Closed(_)) {
                    // The flow task ended; forget it so the next packet retries.
                    self.flows.lock().remove(key);
                }
                self.queue_drops.fetch_add(1, Ordering::Relaxed);
                self.blocked_packets.fetch_add(1, Ordering::Relaxed);
            }
        }
        true
    }

    /// DNS hijack: a proxied program's DNS query is relayed through the tunnel to
    /// a clean resolver, and the answer is injected back as if it came from the
    /// program's own DNS server. Without this, DNS poisoning on the local network
    /// (which returns fake private IPs for blocked domains such as Discord) makes
    /// the program unreachable even while the tunnel itself is up.
    ///
    /// Returns false when the packet must keep its normal path (not a proxied
    /// program, IPv6, or the program is excluded/blocked).
    fn hijack_dns(&self, src: SocketAddr, dst: SocketAddr, payload: &[u8], addr: &Address) -> bool {
        // The clean resolver is IPv4; IPv6 DNS keeps the normal path (the
        // leak guard / try_udp still apply their verdict to it).
        if !dst.ip().is_ipv4() {
            return false;
        }
        let (decision, name, pid) = match self.owner_of(UDP, src.port()) {
            Owner::Excluded => return false,
            Owner::Known(pid, name) => {
                let rules = self.rules.read();
                let mut decision = rules.decide_port(Some(&name), dst.ip(), dst.port(), true);
                if decision.action == Action::Direct && !rules.has_exe_rule(&name) {
                    if let Some(inherited) =
                        self.inherited_decision(&rules, pid, dst.ip(), dst.port(), true)
                    {
                        decision = inherited;
                    }
                }
                (decision, name, Some(pid))
            }
            // Full mode: even unattributed DNS must not reach the local
            // resolver direct; it rides the active node like everything else.
            Owner::Unknown => {
                let rules = self.rules.read();
                (
                    rules.decide_unidentified(dst.ip(), true),
                    String::new(),
                    None,
                )
            }
        };
        match decision.action {
            Action::Direct => return false,
            Action::Block => {
                // A blocked program's query must not slip to the local
                // resolver through the local-scope skip in try_udp.
                self.blocked_packets.fetch_add(1, Ordering::Relaxed);
                return true;
            }
            Action::Proxy => {}
        }
        // Relay the query to a clean resolver through the program's node. The
        // flow task injects the answer back as coming from `dst` (the
        // program's own DNS server), so the program accepts it. A full/closed
        // queue drops the query (queue_flow_packet) instead of leaking it.
        let socks = decision.socks.expect("proxy decision carries socks");
        let clean = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), DNS_PORT);
        let key = FlowKey {
            local: src,
            remote: dst,
        };
        let tx = self.flow_tx(key, socks, &name, pid, dst, addr);
        self.queue_flow_packet(&key, &tx, clean, payload, &name)
    }

    /// Redirects TCP of proxied programs to the local listener, and turns the
    /// listener's answers back into packets from the real server. Returns true if
    /// the packet was rewritten/dropped and the original must not be reinjected.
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
            let payload = tcp_payload_len(pkt) as u64;
            if let Some(exe) = self.exe_for_port(t.dst.port()) {
                self.count_traffic(&exe, 0, payload);
                self.proxied_down.fetch_add(payload, Ordering::Relaxed);
            }
            let from = SocketAddrV4::new(*t.dst.ip(), orig.port());
            let to = SocketAddrV4::new(*t.src.ip(), t.dst.port());
            return self.inject_tcp(pkt, addr, from, to);
        }

        // App -> server: (client_ip:client_port) -> (server_ip:orig_port) becomes
        // (server_ip:client_port) -> (client_ip:listen).
        let known = self.table.original(t.src.port()) == Some(SocketAddr::V4(t.dst));
        let mut redirect = known;
        let mut exe_name: Option<String> = None;
        if !known && t.syn && !t.ack && !is_local_scope(SocketAddr::V4(t.dst).ip()) {
            let (decision, name) = self.tcp_owner_decision(
                t.src.port(),
                SocketAddr::V4(t.dst).ip(),
                t.dst.port(),
                true,
            );
            match decision.action {
                Action::Proxy => {
                    // The entry stores this program's node endpoint; the
                    // accept loop opens the connection through exactly that.
                    // Unidentified owners (Full mode) redirect the same way.
                    let socks = decision.socks.expect("proxy decision carries socks");
                    self.table
                        .insert(SocketAddr::V4(t.src), SocketAddr::V4(t.dst), socks);
                    redirect = true;
                    exe_name = name;
                }
                Action::Block => {
                    self.blocked_packets.fetch_add(1, Ordering::Relaxed);
                    // RST so the program sees the block at once instead of hanging.
                    if let Some(rst) = build_tcp_rst_v4(pkt) {
                        if let Err(e) = self.net.send(&rst, &addr.turned_inbound_tcp()) {
                            log::debug!("rst inject failed: {e:#}");
                        }
                    }
                    return true;
                }
                Action::Direct => {
                    if name.is_some() {
                        self.direct_packets.fetch_add(1, Ordering::Relaxed);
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
        let exe = exe_name.or_else(|| self.exe_for_port(t.src.port()));
        if let Some(exe) = exe {
            self.count_traffic(&exe, payload, 0);
            self.proxied_up.fetch_add(payload, Ordering::Relaxed);
        }
        let from = SocketAddrV4::new(*t.dst.ip(), t.src.port());
        let to = SocketAddrV4::new(*t.src.ip(), self.listen_port);
        self.inject_tcp(pkt, addr, from, to)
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

/// Relays one hijacked flow's DNS queries through the tunnel over **TCP**
/// (DNS-over-TCP to the clean resolver). UDP through the node works, but
/// DNS-over-TCP is the more robust path (no datagram fragmentation or UDP
/// timeout), and TCP CONNECT through the mixed proxy is proven good. The
/// resolver's answer is injected back as if it came from the program's own
/// DNS server, so the program accepts it.
async fn dns_tcp_flow(
    shared: Arc<Shared>,
    key: FlowKey,
    socks: SocketAddr,
    exe: String,
    mut rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
) {
    let clean = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), DNS_PORT);
    loop {
        let mut stream = match socks::connect(socks, clean).await {
            Ok(s) => s,
            Err(e) => {
                log::debug!("dns flow {key:?}: resolver connect failed: {e:#}");
                // Drain for a second so the queue cannot fill with stale queries
                // while the tunnel is down, then retry.
                let retry = tokio::time::sleep(Duration::from_secs(1));
                tokio::pin!(retry);
                loop {
                    tokio::select! {
                        _ = &mut retry => break,
                        m = rx.recv() => if m.is_none() { return },
                    }
                }
                continue;
            }
        };
        // Relay queries one at a time over this reused connection; a broken
        // connection drops the in-flight query and reconnects.
        loop {
            let Some((_dst, payload)) = rx.recv().await else {
                return; // engine gone
            };
            // DNS-over-TCP framing: 2-byte big-endian length prefix.
            let mut req = Vec::with_capacity(payload.len() + 2);
            req.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            req.extend_from_slice(&payload);
            if stream.write_all(&req).await.is_err() {
                break;
            }
            let mut len_buf = [0u8; 2];
            if stream.read_exact(&mut len_buf).await.is_err() {
                break;
            }
            let len = u16::from_be_bytes(len_buf) as usize;
            let mut resp = vec![0u8; len];
            if stream.read_exact(&mut resp).await.is_err() {
                break;
            }
            // The answer must appear to come from the program's own DNS server.
            shared.inject_udp(&key, key.remote, &resp, &exe);
        }
    }
}

/// Carries one UDP flow through a SOCKS5 UDP association to the mixed proxy,
/// re-opening it if the proxy or the upstream drops it. DNS flows (port 53) are
/// diverted to [`dns_tcp_flow`] because the node drops UDP.
async fn udp_flow_task(
    shared: Arc<Shared>,
    key: FlowKey,
    socks: SocketAddr,
    exe: String,
    mut rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
) {
    if key.remote.port() == DNS_PORT {
        dns_tcp_flow(shared, key, socks, exe, rx).await;
        return;
    }
    let mut buf = vec![0u8; 65_536];
    let mut out = Vec::with_capacity(2048);
    let mut ctrl_buf = [0u8; 64];
    loop {
        let assoc = match socks::Association::open(socks).await {
            Ok(a) => a,
            Err(e) => {
                log::debug!("udp flow {key:?}: association open failed: {e:#}");
                // Keep draining so the queue does not fill with stale packets.
                let retry = tokio::time::sleep(Duration::from_secs(1));
                tokio::pin!(retry);
                loop {
                    tokio::select! {
                        _ = &mut retry => break,
                        m = rx.recv() => if m.is_none() { return },
                    }
                }
                continue;
            }
        };
        let Association { mut ctrl, udp } = assoc;
        loop {
            tokio::select! {
                m = rx.recv() => {
                    let Some((dst, payload)) = m else { return };
                    socks::encode(dst, &payload, &mut out);
                    let _ = udp.send(&out).await;
                }
                r = udp.recv(&mut buf) => {
                    let n = match r {
                        Ok(n) => n,
                        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                        Err(_) => break,
                    };
                    let Ok((from, payload)) = socks::decode(&buf[..n]) else { continue };
                    // DNS hijack: the program queried its own DNS server, so the
                    // clean answer must appear to come from that server, not from
                    // the upstream resolver the query was relayed to.
                    let from = if key.remote.port() == DNS_PORT {
                        key.remote
                    } else {
                        from
                    };
                    shared.inject_udp(&key, from, payload, &exe);
                }
                r = ctrl.read(&mut ctrl_buf) => {
                    if matches!(r, Ok(0) | Err(_)) {
                        log::debug!("udp flow {key:?}: association closed, reopening");
                        break;
                    }
                }
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{AppRuleState, ServiceCategory};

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
}
