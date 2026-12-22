//! Per-app packet capture and enforcement via WinDivert.
//!
//! Outbound TCP/UDP datagrams of selected programs are taken off the network layer:
//! - **proxy** — UDP payloads travel through the local mixed proxy over SOCKS5 UDP
//!   ASSOCIATE; answers are injected back as inbound packets that look like they came
//!   from the server itself. TCP connections are redirected to a local listener by
//!   rewriting packets (the WinDivert "streamdump" trick); the listener opens the
//!   real connection through the mixed proxy and copies bytes both ways.
//! - **direct** — the packet is reinjected unchanged.
//! - **block** — the packet is dropped; TCP gets an injected RST so the program sees
//!   the block at once instead of hanging.
//!
//! Adapted from pingless (MIT License, (c) 2026 Del-Iternenko),
//! https://github.com/Del-Iternenko/pingless — `openlag-capture/src/capture.rs`.

use crate::models::{
    ProcessTraffic, RuleListType, RoutingAction, RoutingMode, RuleType, ServiceApp, Store, WdStats,
};
use crate::windivert::packet::{
    build_tcp_rst_v4, build_udp, is_local_scope, parse_tcp_v4, parse_udp, rewrite_tcp_v4,
    tcp_payload_len,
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
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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

/// Per-program rule built from the catalog + app rules. `udp_boost` routes only the
/// program's UDP through the tunnel (games) while its TCP stays direct.
#[derive(Debug, Clone)]
pub struct ExeRule {
    pub tcp: Action,
    pub udp: Action,
    pub service: Option<String>,
}

impl ExeRule {
    /// Which rule wins when several services list the same exe.
    fn rank(&self) -> u8 {
        match (self.tcp, self.udp) {
            (Action::Block, _) => 3,
            (Action::Proxy, _) => 2,
            (_, Action::Proxy) => 1,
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
    pub kill_switch: bool,
}

impl RuleSet {
    pub fn decide(&self, exe: Option<&str>, dst: IpAddr, udp: bool) -> Action {
        // 1. Custom process rules (ordered).
        if let Some(name) = exe {
            for (pat, lt) in &self.proc_rules {
                if pat_match(pat, name) {
                    return list_action(*lt);
                }
            }
        }
        // 2. Custom CIDR rules (ordered).
        for (cidr, lt) in &self.cidrs {
            if cidr.matches(dst) {
                return list_action(*lt);
            }
        }
        // 3. Per-app rule.
        if let Some(name) = exe {
            if let Some(r) = self.exes.get(name) {
                return if udp { r.udp } else { r.tcp };
            }
        }
        // 4. Domain-based services (no executable): match the destination IP.
        //    This is what routes a browser visiting a selected site (YouTube,
        //    Instagram, an AI service) through the tunnel while the rest of the
        //    machine stays direct.
        if let Some(a) = self.domain_ips.get(&dst) {
            return *a;
        }
        // 5. Mode default.
        match self.mode {
            Mode::Full => Action::Proxy,
            Mode::Split => Action::Direct,
        }
    }

    /// Check if a process matches any per-app rule (for process-tree inheritance).
    pub fn matches_exe(&self, name: &str) -> bool {
        self.exes.contains_key(name)
    }

    /// Get the routing action for an exe, if it has a per-app rule.
    pub fn exe_action(&self, name: &str, udp: bool) -> Option<Action> {
        self.exes.get(name).map(|r| if udp { r.udp } else { r.tcp })
    }
}

/// Builds the live rule set from the persisted store + the catalog pushed by
/// the UI.
///
/// Exe names listed by several catalog services share one entry: the engine
/// attributes traffic by exe name, so the highest [`ExeRule::rank`] wins (a
/// Direct entry for "Discord CDN" must not undo Proxy on "Discord").
/// ponytail: per-service disambiguation of a shared exe (e.g. `cod.exe`) is
/// impossible from socket events alone; upgrade path = per-connection
/// attribution if it ever matters.
pub fn build_rule_set(store: &Store, catalog: &[ServiceApp]) -> RuleSet {
    let mut exes: HashMap<String, ExeRule> = HashMap::new();
    let mut domain_names: HashSet<String> = HashSet::new();
    for svc in catalog {
        let Some(rule) = store.app_rules.get(&svc.id) else {
            continue;
        };
        let tcp = match rule.action {
            RoutingAction::Proxy => Action::Proxy,
            RoutingAction::Direct => Action::Direct,
            RoutingAction::Block => Action::Block,
        };
        // udp_boost: the program's UDP goes through the tunnel even when its
        // TCP stays direct (games); an explicit block still wins.
        let udp = match rule.action {
            RoutingAction::Block => Action::Block,
            _ if rule.udp_boost => Action::Proxy,
            _ => tcp,
        };
        let exe_rule = ExeRule {
            tcp,
            udp,
            service: Some(svc.id.clone()),
        };
        for exe in &svc.executables {
            let exe = exe.to_lowercase();
            if exes.get(&exe).is_none_or(|cur| exe_rule.rank() >= cur.rank()) {
                exes.insert(exe, exe_rule.clone());
            }
        }
        // Domain-based services are routed by destination IP, not exe. Collect the
        // domains of proxied services; the app resolves them to real IPs via DoH
        // (the system resolver is filtered) and fills `domain_ips`.
        if tcp == Action::Proxy {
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
        kill_switch: store.settings.kill_switch,
    }
}

// ---------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct StartConfig {
    pub rules: RuleSet,
    /// The local mixed proxy (SOCKS5) that proxied traffic is relayed through.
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

struct FlowState {
    if_idx: u32,
    sub_if_idx: u32,
    tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    last_active: Instant,
    exe: String,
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
    wd::init(&cfg.dll_dirs)
        .context("WinDivert.dll could not be loaded (bundle it with the app or run as Administrator)")?;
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
    for n in ["sing-box-extended.exe", "sing-box.exe", "xray.exe", "aether.exe", "xray-pattn.exe"] {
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
        rt.spawn(pump::accept_loop(
            listener,
            table.clone(),
            cfg.socks_addr,
            shutdown_rx,
        )),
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
        "per-app engine started: mode={}, {} program rule(s), {} custom process rule(s), {} cidr rule(s), kill_switch={}",
        match rules.mode {
            Mode::Split => "split",
            Mode::Full => "full",
        },
        rules.exes.len(),
        rules.proc_rules.len(),
        rules.cidrs.len(),
        rules.kill_switch,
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

    /// Hot-swap the rule set. Connections of programs that are no longer proxied are
    /// cut so they reconnect under the new rules.
    pub fn update_rules(&self, rules: RuleSet) {
        *self.shared.rules.write() = rules.clone();
        // TCP: cut connections whose owner no longer proxies.
        let still = |port: u16| -> bool {
            let Some(pid) = self.shared.procs.pid_for_port(TCP, port) else {
                return false;
            };
            if self.shared.is_excluded(pid) {
                return false;
            }
            let Some(name) = self.shared.procs.name(pid) else {
                return false;
            };
            let dst = self
                .shared
                .table
                .client_of(port)
                .map(|c| c.ip())
                .unwrap_or(IpAddr::from(std::net::Ipv4Addr::UNSPECIFIED));
            rules.decide(Some(&name), dst, false) == Action::Proxy
        };
        let cut = self.shared.table.revoke(|port| !still(port));
        // UDP: drop flows of programs that no longer proxy.
        let mut flows = self.shared.flows.lock();
        flows.retain(|key, f| {
            let keep = rules.decide(Some(&f.exe), key.remote.ip(), true) == Action::Proxy;
            if keep {
                f.last_active = Instant::now();
            }
            keep
        });
        if cut > 0 {
            log::info!("cut {cut} TCP connection(s) of programs no longer proxied");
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
        if up == 0 && down == 0 {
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

    /// (action, exe name if identified and not excluded) for an outbound TCP packet.
    fn tcp_owner_action(&self, port: u16, dst_ip: IpAddr, is_syn: bool) -> (Action, Option<String>) {
        let mut pid = self.procs.pid_for_port(TCP, port);
        if is_syn {
            // A reused port can leave a stale owner in the live map; the system
            // table is the tie-breaker for new connections.
            if let Some(fresh) = self.procs.recheck(TCP, port) {
                pid = Some(fresh);
            }
        }
        let Some(pid) = pid else {
            return (Action::Direct, None);
        };
        if self.is_excluded(pid) {
            return (Action::Direct, None);
        }
        let Some(name) = self.procs.name(pid) else {
            return (Action::Direct, None);
        };
        if self.excluded_name(&name) {
            return (Action::Direct, None);
        }
        let rules = self.rules.read();
        let mut action = rules.decide(Some(&name), dst_ip, false);
        // Process-tree inheritance: if this exe has no rule, check parent processes.
        if action == Action::Direct {
            let mut current_pid = pid;
            for _ in 0..5 {
                // Max 5 levels to avoid infinite loops
                let Some(parent_pid) = self.procs.parent(current_pid) else {
                    break;
                };
                if self.is_excluded(parent_pid) {
                    break;
                }
                let Some(parent_name) = self.procs.name(parent_pid) else {
                    break;
                };
                if self.excluded_name(&parent_name) {
                    break;
                }
                if let Some(parent_action) = rules.exe_action(&parent_name, false) {
                    action = parent_action;
                    break;
                }
                current_pid = parent_pid;
            }
        }
        (action, Some(name))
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
            let proto = match pkt.first().map(|b| b >> 4) {
                Some(4) if pkt.len() >= 20 => pkt[9],
                Some(6) if pkt.len() >= 40 => pkt[6],
                _ => 0,
            };
            let handled = match proto {
                UDP => self.try_udp(pkt, &addr),
                TCP => self.try_tcp(pkt, &addr),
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
        // snapshot may be too fresh to rescan; unattributed means direct.
        let port = udp.src.port();
        let Some(pid) = self
            .procs
            .pid_for_port(UDP, port)
            .or_else(|| self.procs.recheck(UDP, port))
        else {
            return false;
        };
        if self.is_excluded(pid) {
            return false;
        }
        let Some(name) = self.procs.name(pid) else {
            return false;
        };
        if self.excluded_name(&name) {
            return false;
        }
        let (kill_switch, action) = {
            let rules = self.rules.read();
            let mut action = rules.decide(Some(&name), udp.dst.ip(), true);
            // Process-tree inheritance: if this exe has no rule, check parent processes.
            // This allows Update.exe (Discord helper) to inherit Discord's routing.
            if action == Action::Direct {
                let mut current_pid = pid;
                for _ in 0..5 {
                    // Max 5 levels to avoid infinite loops
                    let Some(parent_pid) = self.procs.parent(current_pid) else {
                        break;
                    };
                    if self.is_excluded(parent_pid) {
                        break;
                    }
                    let Some(parent_name) = self.procs.name(parent_pid) else {
                        break;
                    };
                    if self.excluded_name(&parent_name) {
                        break;
                    }
                    if let Some(parent_action) = rules.exe_action(&parent_name, true) {
                        action = parent_action;
                        break;
                    }
                    current_pid = parent_pid;
                }
            }
            (rules.kill_switch, action)
        };
        match action {
            Action::Direct => {
                self.direct_packets.fetch_add(1, Ordering::Relaxed);
                false
            }
            Action::Block => {
                self.blocked_packets.fetch_add(1, Ordering::Relaxed);
                true
            }
            Action::Proxy => {
                let key = flow_key(udp.src, udp.dst);
                let now = Instant::now();
                let tx = {
                    let mut flows = self.flows.lock();
                    match flows.get_mut(&key) {
                        Some(f) => {
                            f.last_active = now;
                            f.tx.clone()
                        }
                        None => {
                            let (tx, rx) = mpsc::channel(PROXY_QUEUE);
                            self.rt.spawn(udp_flow_task(
                                self.shared_arc(),
                                key,
                                self.socks_addr,
                                name.clone(),
                                rx,
                            ));
                            flows.insert(
                                key,
                                FlowState {
                                    if_idx: addr.if_idx(),
                                    sub_if_idx: addr.sub_if_idx(),
                                    tx: tx.clone(),
                                    last_active: now,
                                    exe: name.clone(),
                                },
                            );
                            tx
                        }
                        }
                };
                match tx.try_send((udp.dst, udp.payload.to_vec())) {
                    Ok(()) => {
                        let n = udp.payload.len() as u64;
                        self.proxied_up.fetch_add(n, Ordering::Relaxed);
                        self.count_traffic(&name, n, 0);
                        true
                    }
                    Err(e) => {
                        if matches!(e, mpsc::error::TrySendError::Closed(_)) {
                            // The flow task ended; forget it so the next packet retries.
                            self.flows.lock().remove(&key);
                        }
                        self.queue_drops.fetch_add(1, Ordering::Relaxed);
                        if kill_switch {
                            self.blocked_packets.fetch_add(1, Ordering::Relaxed);
                            true
                        } else {
                            self.direct_packets.fetch_add(1, Ordering::Relaxed);
                            false
                        }
                    }
                }
            }
        }
    }

    /// DNS hijack: a proxied program's DNS query is relayed through the tunnel to
    /// a clean resolver, and the answer is injected back as if it came from the
    /// program's own DNS server. Without this, DNS poisoning on the local network
    /// (which returns fake private IPs for blocked domains such as Discord) makes
    /// the program unreachable even while the tunnel itself is up.
    ///
    /// Returns false when the packet must keep its normal path (not a proxied
    /// program, IPv6, or the program is excluded/blocked).
    fn hijack_dns(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        payload: &[u8],
        addr: &Address,
    ) -> bool {
        // The clean resolver is IPv4; IPv6 DNS keeps the normal path.
        if !dst.ip().is_ipv4() {
            return false;
        }
        let Some(pid) = self.procs.pid_for_port(UDP, src.port()) else {
            return false;
        };
        if self.is_excluded(pid) {
            return false;
        }
        let Some(name) = self.procs.name(pid) else {
            return false;
        };
        if self.excluded_name(&name) {
            return false;
        }
        let (kill_switch, action) = {
            let rules = self.rules.read();
            (rules.kill_switch, rules.decide(Some(&name), dst.ip(), true))
        };
        if action != Action::Proxy {
            return false;
        }
        // Relay the query to a clean resolver through the tunnel. The flow task
        // injects the answer back as coming from `dst` (the program's own DNS
        // server), so the program accepts it.
        let clean = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), DNS_PORT);
        let key = FlowKey { local: src, remote: dst };
        let now = Instant::now();
        let tx = {
            let mut flows = self.flows.lock();
            match flows.get_mut(&key) {
                Some(f) => {
                    f.last_active = now;
                    f.tx.clone()
                }
                None => {
                    let (tx, rx) = mpsc::channel(PROXY_QUEUE);
                    self.rt.spawn(udp_flow_task(
                        self.shared_arc(),
                        key,
                        self.socks_addr,
                        name.clone(),
                        rx,
                    ));
                    flows.insert(
                        key,
                        FlowState {
                            if_idx: addr.if_idx(),
                            sub_if_idx: addr.sub_if_idx(),
                            tx: tx.clone(),
                            last_active: now,
                            exe: name.clone(),
                        },
                    );
                    tx
                }
            }
        };
        match tx.try_send((clean, payload.to_vec())) {
            Ok(()) => {
                let n = payload.len() as u64;
                self.proxied_up.fetch_add(n, Ordering::Relaxed);
                self.count_traffic(&name, n, 0);
                true
            }
            Err(e) => {
                if matches!(e, mpsc::error::TrySendError::Closed(_)) {
                    self.flows.lock().remove(&key);
                }
                self.queue_drops.fetch_add(1, Ordering::Relaxed);
                if kill_switch {
                    self.blocked_packets.fetch_add(1, Ordering::Relaxed);
                    true
                } else {
                    self.direct_packets.fetch_add(1, Ordering::Relaxed);
                    false
                }
            }
        }
    }

    /// Redirects TCP of proxied programs to the local listener, and turns the
    /// listener's answers back into packets from the real server. Returns true if
    /// the packet was rewritten/dropped and the original must not be reinjected.
    fn try_tcp(&self, pkt: &mut [u8], addr: &Address) -> bool {
        if !addr.outbound() || addr.loopback() {
            return false;
        }
        let Some(t) = parse_tcp_v4(pkt) else {
            // IPv6 TCP and anything unparseable passes through untouched.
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
            let (action, name) =
                self.tcp_owner_action(t.src.port(), SocketAddr::V4(t.dst).ip(), true);
            match action {
                Action::Proxy => {
                    if name.is_some() {
                        self.table.insert(
                            SocketAddr::V4(t.src),
                            SocketAddr::V4(t.dst),
                            self.socks_addr,
                        );
                        redirect = true;
                        exe_name = name;
                    }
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
                Action::Direct => {}
            }
        }
        if !redirect {
            if exe_name.is_some() {
                self.direct_packets.fetch_add(1, Ordering::Relaxed);
            }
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

    #[test]
    fn a_direct_sibling_does_not_undo_proxy_on_a_shared_exe() {
        let mut store = Store::default();
        let mut catalog = Vec::new();
        for (id, action) in [("discord", RoutingAction::Proxy), ("discord-media", RoutingAction::Direct)] {
            store.app_rules.insert(
                id.into(),
                AppRuleState { action, udp_boost: false, bytes_down: 0, bytes_up: 0 },
            );
            catalog.push(ServiceApp {
                id: id.into(),
                name: id.into(),
                category: ServiceCategory::Games,
                logo_key: String::new(),
                brand_color: String::new(),
                executables: vec!["Discord.exe".into()],
                domains: Vec::new(),
                steam_app_id: None,
                icon_url: None,
                icon_slug: None,
                udp_recommended: None,
                is_custom: None,
            });
        }
        let rules = build_rule_set(&store, &catalog);
        let dst = "8.8.8.8".parse().unwrap();
        assert_eq!(rules.decide(Some("discord.exe"), dst, true), Action::Proxy);
        assert_eq!(rules.exes["discord.exe"].service.as_deref(), Some("discord"));
    }
}
