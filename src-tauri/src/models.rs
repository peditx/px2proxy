//! Data models — 1:1 with `src/types/proxy.ts` (camelCase over the wire).
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServiceCategory {
    Games,
    Discord,
    Launchers,
    Ai,
    Music,
    Social,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RoutingAction {
    Proxy,
    #[default]
    Direct,
    Block,
}

/// How a proxied app's traffic is split, per protocol. Presets:
/// `Full` = TCP+UDP via the assigned config (required for most games,
/// region-blocked from both sides for Iran/Russia, e.g. Overwatch);
/// `GameplayDirect` = TCP via config, UDP direct (only Fortnite, CS2,
/// Dota 2, GTA V sometimes enter with direct UDP);
/// `Shunt` = selective PC-Shunt rules (see `crate::shunt`);
/// `Custom` = the user picks TCP and UDP routes separately
/// (`tcp_route`/`udp_route`, optionally a specific config per protocol).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum AppRoutingMode {
    #[default]
    Full,
    Shunt,
    GameplayDirect,
    Custom,
}

/// Route of one protocol in Custom mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ProtocolRoute {
    Direct,
    #[default]
    Config,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RoutingMode {
    Split,
    Full,
    SystemProxy,
    Direct,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    En,
    Fa,
    Ru,
    Zh,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CoreEngine {
    SingBox,
    Xray,
    Wireguard,
    Hysteria2,
    /// Aether — userspace Cloudflare WARP client (MASQUE/HTTP3), serves SOCKS5.
    Aether,
    /// PattN — patterniha's patched Xray-core (unencrypted VLESS/Trojan + cipherSuites).
    #[serde(rename = "pattn")]
    PattN,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProtocolType {
    #[serde(rename = "VLESS")]
    Vless,
    #[serde(rename = "VMess")]
    Vmess,
    #[serde(rename = "Hysteria 2")]
    Hysteria2,
    #[serde(rename = "Trojan")]
    Trojan,
    #[serde(rename = "WireGuard")]
    WireGuard,
    #[serde(rename = "SOCKS5")]
    Socks5,
    #[serde(rename = "HTTP")]
    Http,
    #[serde(rename = "Shadowsocks")]
    Shadowsocks,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ImportSource {
    Preset,
    Uri,
    Manual,
    Subscription,
    File,
}

impl std::fmt::Display for ProtocolType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            ProtocolType::Vless => "VLESS",
            ProtocolType::Vmess => "VMess",
            ProtocolType::Hysteria2 => "Hysteria 2",
            ProtocolType::Trojan => "Trojan",
            ProtocolType::WireGuard => "WireGuard",
            ProtocolType::Socks5 => "SOCKS5",
            ProtocolType::Http => "HTTP",
            ProtocolType::Shadowsocks => "Shadowsocks",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum Region {
    Europe,
    #[serde(rename = "Middle East")]
    MiddleEast,
    Asia,
    #[serde(rename = "North America")]
    NorthAmerica,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportKind {
    Tcp,
    Ws,
    Grpc,
    H2,
    Udp,
    Xhttp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TlsKind {
    None,
    Tls,
    Reality,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct ManualProtocolFields {
    pub uuid: Option<String>,
    pub password: Option<String>,
    pub username: Option<String>,
    #[serde(default)]
    pub flow: Option<String>,
    #[serde(default)]
    pub alter_id: Option<u32>,
    pub transport: Option<TransportKind>,
    /// XHTTP mode (auto / packet-up / stream-up / stream-one / stat). None = engine default.
    pub xhttp_mode: Option<String>,
    pub tls: Option<TlsKind>,
    pub sni: Option<String>,
    pub public_key: Option<String>,
    pub short_id: Option<String>,
    pub fingerprint: Option<String>,
    pub obfs: Option<String>,
    pub obfs_password: Option<String>,
    pub up_mbps: Option<f64>,
    pub down_mbps: Option<f64>,
    pub cipher: Option<String>,
    pub private_key: Option<String>,
    pub peer_public_key: Option<String>,
    pub preshared_key: Option<String>,
    pub local_address: Option<String>,
    pub allowed_ips: Option<String>,
    pub mtu: Option<u16>,
    pub ipsec_psk: Option<String>,
    pub allow_insecure: Option<bool>,
    pub udp_associate: Option<bool>,
    /// Raw original link/config for re-import & editing.
    pub raw: Option<String>,
}

/// Aether is a standalone Cloudflare WARP client — it has no server host/port,
/// so its "protocol fields" are the tunnel knobs Aether actually exposes. Every
/// value maps 1:1 to a verified Aether CLI flag (see `engine::start_core`).
/// All optional: `None` means "use Aether's own default for this knob".
/// `extra_args` is the raw escape hatch — anything not covered by a field above
/// can still be passed verbatim, which is what makes this full Aether parity.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AetherOptions {
    /// Transport: masque (default) | wg | gool | mim.
    #[serde(default)]
    pub protocol: Option<String>,
    /// MASQUE transport: h3 (QUIC/UDP, default) | h2 (TCP — when QUIC is cut).
    #[serde(default)]
    pub transport: Option<String>,
    /// Gateway scan depth: turbo | balanced | thorough | verified | ironclad.
    #[serde(default)]
    pub scan: Option<String>,
    /// Force a specific gateway `ip:port` (skips scanning) — manual node pick.
    #[serde(default)]
    pub peer: Option<String>,
    /// Obfuscation profile: off | light | firewall | balanced | gfw | aggressive.
    #[serde(default)]
    pub noize: Option<String>,
    /// Bytes prepended to every HTTP/3 handshake (for networks that cut UDP).
    #[serde(default)]
    pub opener: Option<String>,
    /// IP family: v4 (default) | v6 | both.
    #[serde(default)]
    pub ip: Option<String>,
    /// Exit-country filter, e.g. "DE,SE" (allow only) or "!IR,RU" (block).
    #[serde(default)]
    pub exit_loc: Option<String>,
    /// HTTP/3 handshake via a helper abroad (CC like "DE", or a socks5:// URL).
    #[serde(default)]
    pub handshake_via: Option<String>,
    /// Destinations to bypass the tunnel (comma list).
    #[serde(default)]
    pub route_direct: Option<String>,
    /// Carry Tor inside the tunnel.
    #[serde(default)]
    pub tor: Option<bool>,
    /// Carry Psiphon inside the tunnel.
    #[serde(default)]
    pub psiphon: Option<bool>,
    /// Fragment the TLS ClientHello (helps where the firewall resets
    /// ClientHellos to cloudflareclient.com — e.g. Iran's).
    #[serde(default)]
    pub fragment: Option<bool>,
    /// Dial out through an existing local proxy (socks5://host:port or
    /// http://host:port). For networks where the Cloudflare WARP API itself
    /// is cut — registration and the tunnel then relay through this proxy.
    /// Verified from Iran via a gateway SOCKS5 relay.
    #[serde(default)]
    pub upstream: Option<String>,
    /// Raw extra CLI flags, appended verbatim (whitespace-separated). The
    /// parity escape hatch for knobs without a dedicated field.
    #[serde(default)]
    pub extra_args: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyNode {
    pub id: String,
    pub name: String,
    pub country: String,
    pub city: String,
    pub region: Region,
    pub protocol: ProtocolType,
    pub core: CoreEngine,
    pub host: String,
    pub port: u16,
    pub latency_ms: f64,
    pub loss_percent: f64,
    pub load_percent: f64,
    pub gaming_ready: bool,
    #[serde(default)]
    pub source: Option<ImportSource>,
    #[serde(default)]
    pub subscription_id: Option<String>,
    #[serde(default)]
    pub uri: Option<String>,
    #[serde(default)]
    pub raw_config: Option<String>,
    #[serde(default)]
    pub manual_fields: Option<ManualProtocolFields>,
    #[serde(default)]
    pub is_custom: bool,
    /// Aether tunnel options; only meaningful when `core == Aether`.
    #[serde(default)]
    pub aether: Option<AetherOptions>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UserAgentKind {
    /// The UI sends "sing-box"; old stores persisted "singbox". Accept both.
    #[serde(alias = "sing-box")]
    SingBox,
    Xray,
    Clash,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionSource {
    pub id: String,
    pub name: String,
    pub url: String,
    pub user_agent: UserAgentKind,
    pub update_interval_hours: u32,
    pub last_updated: String,
    pub node_count: u32,
    pub used_gb: f64,
    pub total_gb: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceApp {
    pub id: String,
    pub name: String,
    pub category: ServiceCategory,
    pub logo_key: String,
    pub brand_color: String,
    pub executables: Vec<String>,
    pub domains: Vec<String>,
    #[serde(default)]
    pub steam_app_id: Option<u32>,
    #[serde(default)]
    pub icon_url: Option<String>,
    #[serde(default)]
    pub icon_slug: Option<String>,
    #[serde(default)]
    pub udp_recommended: Option<bool>,
    /// Preset routing mode applied when the user first proxies this service.
    /// Region-blocked games preset `full` (see `region_blocked`).
    #[serde(default)]
    pub default_routing_mode: Option<AppRoutingMode>,
    /// True when the service is blocked for some regions from both sides
    /// (direct AND via nearby exits), so shunt/direct gameplay cannot work.
    #[serde(default)]
    pub region_blocked: Option<bool>,
    #[serde(default)]
    pub is_custom: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AppRuleState {
    pub action: RoutingAction,
    pub udp_boost: bool,
    pub bytes_down: u64,
    pub bytes_up: u64,
    /// Node (config) this app's proxied traffic must exit through.
    /// None = the active/default node. Old store.json has no such field.
    #[serde(default)]
    pub node_id: Option<String>,
    /// Routing preset. Absent in old store.json = Full, so existing apps
    /// keep their exact previous behaviour.
    #[serde(default)]
    pub routing_mode: AppRoutingMode,
    /// Custom mode only: TCP route (Direct vs config).
    #[serde(default)]
    pub tcp_route: ProtocolRoute,
    /// Custom mode only: UDP route (Direct vs config).
    #[serde(default)]
    pub udp_route: ProtocolRoute,
    /// Custom mode only: specific config for TCP; None = assigned node.
    #[serde(default)]
    pub tcp_node_id: Option<String>,
    /// Custom mode only: specific config for UDP; None = assigned node.
    #[serde(default)]
    pub udp_node_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleListType {
    Include,
    Exclude,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleType {
    Domain,
    Geosite,
    Cidr,
    Process,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomRule {
    pub id: String,
    pub list_type: RuleListType,
    pub rule_type: RuleType,
    pub pattern: String,
    pub note: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum LogLevel {
    Info,
    Warn,
    Error,
    Debug,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogEntry {
    pub id: String,
    pub timestamp: String,
    pub level: LogLevel,
    pub module: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TunMode {
    Wintun,
    Windivert,
    SystemProxy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DnsMode {
    SplitDns,
    RemoteDns,
    DirectDns,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxySettings {
    pub local_host: String,
    pub local_port: u16,
    pub core_engine: CoreEngine,
    pub tun_mode: TunMode,
    pub tun_mtu: u16,
    pub tun_address: String,
    pub routing_mode: RoutingMode,
    pub auto_reset_listener: bool,
    pub dns_mode: DnsMode,
    pub remote_dns: String,
    pub udp_quic_forward: bool,
    pub lan_bypass: bool,
    pub ipv6_protection: bool,
    pub kill_switch: bool,
    pub strip_default_route_in_split: bool,
    pub health_check_enabled: bool,
    pub health_check_host: String,
    pub health_check_interval_sec: u32,
    pub auto_reconnect: bool,
    pub language: Language,
    pub start_with_windows: bool,
    pub minimize_to_tray: bool,
    pub tray_notifications: bool,
    pub run_as_admin: bool,
    pub auto_check_updates: bool,
    pub sanitize_logs: bool,
}

impl Default for ProxySettings {
    fn default() -> Self {
        Self {
            local_host: "127.0.0.1".into(),
            local_port: 2080,
            core_engine: CoreEngine::SingBox,
            // WinDivert per-app enforcement is the app's core promise; Wintun is
            // kept available as an alternative for cores that ship their own TUN.
            tun_mode: TunMode::Windivert,
            tun_mtu: 1400,
            tun_address: "172.19.0.1/30".into(),
            routing_mode: RoutingMode::Split,
            auto_reset_listener: true,
            dns_mode: DnsMode::SplitDns,
            remote_dns: "https://1.1.1.1/dns-query".into(),
            udp_quic_forward: true,
            lan_bypass: true,
            ipv6_protection: true,
            kill_switch: false,
            strip_default_route_in_split: true,
            health_check_enabled: true,
            health_check_host: "cloudflare.com:443".into(),
            health_check_interval_sec: 30,
            auto_reconnect: true,
            language: Language::En,
            start_with_windows: false,
            minimize_to_tray: true,
            tray_notifications: true,
            run_as_admin: true,
            auto_check_updates: true,
            sanitize_logs: true,
        }
    }
}

/// Everything persisted to `store.json`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Store {
    pub nodes: Vec<ProxyNode>,
    pub subscriptions: Vec<SubscriptionSource>,
    pub custom_services: Vec<ServiceApp>,
    pub app_rules: HashMap<String, AppRuleState>,
    pub custom_rules: Vec<CustomRule>,
    pub settings: ProxySettings,
    pub active_node_id: String,
    /// Service ids the user starred (Favorites list). `serde(default)` keeps
    /// old store.json files loadable.
    #[serde(default)]
    pub favorites: Vec<String>,
    /// Stable local SOCKS5 port per node id (see `ensure_node_socks_ports`).
    /// Persisted so a node's endpoint survives restarts and subscription
    /// syncs; pruned when its node is deleted.
    #[serde(default)]
    pub node_socks_ports: HashMap<String, u16>,
}

impl Store {
    /// Allocate (or repair) the stable per-node SOCKS port of every node.
    ///
    /// Ports start at `local_port + 200` and step by 2: the odd neighbour is
    /// reserved for cores that also bind an HTTP inbound at socks+1
    /// (Xray/Aether), so two nodes can never collide. Existing assignments
    /// are kept unless they collide with the mixed proxy port, the legacy
    /// core ports (local+100/+101), another node's port, or another node's
    /// reserved neighbour — e.g. after `local_port` changed. Assignments of
    /// deleted nodes are dropped. Returns true when anything changed.
    pub fn ensure_node_socks_ports(&mut self) -> bool {
        let local = self.settings.local_port;
        let reserved_base: Vec<u16> = [local, local.saturating_add(100), local.saturating_add(101)]
            .into_iter()
            .collect();
        let ids: Vec<String> = self.nodes.iter().map(|n| n.id.clone()).collect();
        let before = self.node_socks_ports.clone();
        self.node_socks_ports.retain(|id, _| ids.contains(id));

        // First pass: keep assignments that are still collision-free, in
        // node order so the outcome is deterministic.
        let mut taken: Vec<u16> = reserved_base.clone();
        let mut keep: HashMap<String, u16> = HashMap::new();
        for id in &ids {
            if let Some(&port) = self.node_socks_ports.get(id) {
                if port >= 1024
                    && !taken.contains(&port)
                    && !taken.contains(&port.saturating_add(1))
                {
                    taken.push(port);
                    taken.push(port.saturating_add(1));
                    keep.insert(id.clone(), port);
                }
            }
        }
        // Second pass: allocate the rest from local+200, stepping by 2 and
        // wrapping to a low range if local_port sits near the top.
        let start = local.checked_add(200).unwrap_or(12_200);
        let mut candidate = start;
        for id in &ids {
            if keep.contains_key(id) {
                continue;
            }
            loop {
                if candidate < 1024 {
                    candidate = 12_200;
                }
                let next = candidate.saturating_add(1);
                if !taken.contains(&candidate) && !taken.contains(&next) && next > candidate {
                    break;
                }
                candidate = candidate.checked_add(2).unwrap_or(12_200);
            }
            taken.push(candidate);
            taken.push(candidate.saturating_add(1));
            keep.insert(id.clone(), candidate);
            candidate = candidate.checked_add(2).unwrap_or(12_200);
        }
        self.node_socks_ports = keep;
        self.node_socks_ports != before
    }

    /// Drop per-node ports and app node assignments that point at nodes
    /// which no longer exist. Returns true when anything changed.
    pub fn prune_node_refs(&mut self) -> bool {
        let ids: Vec<String> = self.nodes.iter().map(|n| n.id.clone()).collect();
        let mut changed = false;
        let before = self.node_socks_ports.len();
        self.node_socks_ports.retain(|id, _| ids.contains(id));
        changed |= self.node_socks_ports.len() != before;
        for rule in self.app_rules.values_mut() {
            for slot in [
                &mut rule.node_id,
                &mut rule.tcp_node_id,
                &mut rule.udp_node_id,
            ] {
                if slot.as_ref().is_some_and(|id| !ids.contains(id)) {
                    *slot = None;
                    changed = true;
                }
            }
        }
        changed
    }
}

/// Live connection status pushed to the UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ConnStatus {
    #[default]
    Idle,
    Connecting,
    Connected,
    Error,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ConnStatusPayload {
    pub status: ConnStatus,
    pub node_id: Option<String>,
    pub node_name: Option<String>,
    pub core: Option<String>,
    pub started_at_ms: Option<i64>,
    pub error: Option<String>,
    pub exit_ip: Option<String>,
    pub exit_country: Option<String>,
    pub local_socks: Option<u16>,
    pub local_http: Option<u16>,
    /// SOCKS5 port of every node that is actually running right now
    /// (node id -> 127.0.0.1 port). Empty when disconnected.
    #[serde(default)]
    pub node_socks: HashMap<String, u16>,
}

/// Result of a subscription/URI/file import.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportResult {
    pub nodes: Vec<ProxyNode>,
    pub subscription: Option<SubscriptionSource>,
    pub skipped: u32,
    pub warnings: Vec<String>,
}

/// Latency probe result for one node.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeResult {
    pub node_id: String,
    pub latency_ms: f64,
    pub loss_percent: f64,
    pub ok: bool,
    pub error: Option<String>,
    /// True only when a real UDP datagram round-tripped through the node's
    /// own SOCKS port. This — not TCP reachability — drives gaming_ready.
    pub udp_ok: bool,
}

/// Health-check / exit-IP snapshot.
#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct HealthSnapshot {
    pub google_ms: Option<f64>,
    pub cloudflare_ms: Option<f64>,
    pub custom: Vec<(String, Option<f64>)>,
    pub checking: bool,
    pub exit_ip: Option<String>,
    pub exit_country: Option<String>,
    pub checked_at_ms: Option<i64>,
}

/// A detected/installed Windows application (scanner view).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DetectedApp {
    pub id: String,
    pub name: String,
    pub executable: String,
    pub path: Option<String>,
    /// Free-form category label (matched catalog category or "system"/"other").
    pub category: String,
    pub running: bool,
    pub pid: Option<u32>,
    /// Catalog service id this executable matched, if any.
    pub matched_service_id: Option<String>,
}

/// Per-process tunnel traffic (exe name as the engine sees it).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessTraffic {
    pub exe: String,
    pub bytes_up: u64,
    pub bytes_down: u64,
}

/// Live stats of the WinDivert per-app engine, for the UI.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WdStats {
    pub active: bool,
    pub mode: String,
    pub proxied_up: u64,
    pub proxied_down: u64,
    pub direct_packets: u64,
    pub blocked_packets: u64,
    pub injected_packets: u64,
    pub inject_errors: u64,
    pub queue_drops: u64,
    pub tcp_redirected: u64,
    pub tcp_connections: usize,
    pub udp_flows: usize,
    pub per_process: Vec<ProcessTraffic>,
}

pub fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

pub fn now_time() -> String {
    chrono::Local::now().format("%H:%M:%S").to_string()
}
#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: &str) -> ProxyNode {
        ProxyNode {
            id: id.into(),
            name: id.into(),
            country: String::new(),
            city: String::new(),
            region: Region::Other,
            protocol: ProtocolType::Vless,
            core: CoreEngine::SingBox,
            host: "1.2.3.4".into(),
            port: 443,
            latency_ms: 0.0,
            loss_percent: 0.0,
            load_percent: 0.0,
            gaming_ready: false,
            source: None,
            subscription_id: None,
            uri: None,
            raw_config: None,
            manual_fields: None,
            is_custom: false,
            aether: None,
        }
    }

    #[test]
    fn node_socks_ports_are_stable_and_collision_free() {
        let mut store = Store::default();
        store.nodes = vec![node("a"), node("b"), node("c")];
        assert!(store.ensure_node_socks_ports());
        // local_port 2080 -> start 2280, step 2 (odd neighbour reserved).
        assert_eq!(store.node_socks_ports["a"], 2280);
        assert_eq!(store.node_socks_ports["b"], 2282);
        assert_eq!(store.node_socks_ports["c"], 2284);
        // Stable: a second pass changes nothing, even after reordering.
        assert!(!store.ensure_node_socks_ports());
        store.nodes.reverse();
        assert!(!store.ensure_node_socks_ports());
        assert_eq!(store.node_socks_ports["a"], 2280);
        // Deleted node loses its port; a new node reuses the freed slot.
        store.nodes.retain(|n| n.id != "b");
        store.nodes.push(node("d"));
        assert!(store.ensure_node_socks_ports());
        assert!(!store.node_socks_ports.contains_key("b"));
        assert_eq!(store.node_socks_ports["d"], 2282);
    }

    #[test]
    fn node_socks_ports_repair_collisions_after_local_port_change() {
        let mut store = Store::default();
        store.nodes = vec![node("a"), node("b")];
        store.ensure_node_socks_ports();
        // Move the mixed proxy onto node a's port: a must move, b stays.
        store.settings.local_port = 2280;
        assert!(store.ensure_node_socks_ports());
        assert_ne!(store.node_socks_ports["a"], 2280);
        assert_ne!(store.node_socks_ports["a"], store.node_socks_ports["b"]);
        assert_eq!(store.node_socks_ports["b"], 2282);
    }

    #[test]
    fn old_store_json_still_loads() {
        // Pre-per-node store.json: no nodeSocksPorts, app rules without nodeId.
        let old = r#"{"nodes":[],"subscriptions":[],"customServices":[],
            "appRules":{"overwatch2":{"action":"proxy","udpBoost":true,"bytesDown":1,"bytesUp":2}},
            "customRules":[],"settings":null,"activeNodeId":""}"#;
        // settings:null is not valid; build from a real default instead.
        let mut v: serde_json::Value = serde_json::from_str(old).unwrap();
        v["settings"] = serde_json::to_value(ProxySettings::default()).unwrap();
        let store: Store = serde_json::from_value(v).unwrap();
        assert!(store.node_socks_ports.is_empty());
        assert_eq!(store.app_rules["overwatch2"].node_id, None);
        assert_eq!(
            store.app_rules["overwatch2"].routing_mode,
            AppRoutingMode::Full
        );
    }
}
