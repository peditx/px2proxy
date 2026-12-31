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
    Consoles,
    Nvidia,
    Daw,
    Video,
    Financial,
    Cs2markets,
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

impl Region {
    /// Grouping region for a country name or ISO code (as returned by
    /// ip-api, e.g. "Germany", or typed by the user, e.g. "DE").
    pub fn from_country(country: &str) -> Region {
        let c = country.trim().to_lowercase();
        let c = c.as_str();
        if matches!(c,
            "de"|"germany"|"fr"|"france"|"gb"|"uk"|"united kingdom"|"nl"|"netherlands"|"pl"|"poland"|"se"|"sweden"|"it"|"italy"|"es"|"spain"|"tr"|"turkey"|"türkiye"|"ru"|"russia"|"ua"|"ukraine"|"cz"|"czechia"|"czech republic"|"fi"|"finland"|"no"|"norway"|"dk"|"denmark"|"at"|"austria"|"ch"|"switzerland"|"be"|"belgium"|"ie"|"ireland"|"pt"|"portugal"|"gr"|"greece"|"ro"|"romania"|"hu"|"hungary"|"bg"|"bulgaria"|"hr"|"croatia"|"sk"|"slovakia"|"si"|"slovenia"|"lt"|"lithuania"|"lv"|"latvia"|"ee"|"estonia"|"is"|"iceland"|"lu"|"luxembourg"|"mt"|"malta"|"cy"|"cyprus"|"al"|"albania"|"rs"|"serbia"|"ba"|"bosnia and herzegovina"|"me"|"montenegro"|"mk"|"north macedonia"|"md"|"moldova"|"by"|"belarus") {
            Region::Europe
        } else if matches!(c,
            "ae"|"united arab emirates"|"ir"|"iran"|"iran (islamic republic of)"|"qa"|"qatar"|"om"|"oman"|"kw"|"kuwait"|"bh"|"bahrain"|"jo"|"jordan"|"iq"|"iraq"|"il"|"israel"|"sa"|"saudi arabia"|"eg"|"egypt"|"lb"|"lebanon"|"ps"|"palestine"|"sy"|"syria"|"ye"|"yemen") {
            Region::MiddleEast
        } else if matches!(c,
            "cn"|"china"|"jp"|"japan"|"kr"|"south korea"|"korea"|"sg"|"singapore"|"in"|"india"|"hk"|"hong kong"|"tw"|"taiwan"|"th"|"thailand"|"my"|"malaysia"|"id"|"indonesia"|"vn"|"vietnam"|"ph"|"philippines"|"pk"|"pakistan"|"bd"|"bangladesh"|"lk"|"sri lanka"|"np"|"nepal"|"kz"|"kazakhstan"|"uz"|"uzbekistan"|"ge"|"georgia"|"am"|"armenia"|"az"|"azerbaijan"|"mn"|"mongolia"|"kh"|"cambodia"|"mm"|"myanmar"|"la"|"laos"|"bn"|"brunei"|"au"|"australia"|"nz"|"new zealand"|"za"|"south africa") {
            Region::Asia
        } else if matches!(c,
            "us"|"usa"|"united states"|"ca"|"canada"|"br"|"brazil"|"mx"|"mexico"|"ar"|"argentina"|"cl"|"chile"|"co"|"colombia"|"pe"|"peru") {
            Region::NorthAmerica
        } else {
            Region::Other
        }
    }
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
    /// TLS ALPN list from the share link (comma-separated, e.g. "h2,http/1.1").
    #[serde(default)]
    pub alpn: Option<String>,
    /// Reality spiderX path (spx= in share links).
    #[serde(default)]
    pub spider_x: Option<String>,
    /// TLS certificate pin (pinSHA256= in hysteria2 links, pcs= in vless).
    #[serde(default)]
    pub pin_sha256: Option<String>,
    /// Shadowsocks SIP003 plugin (obfs-local / v2ray-plugin).
    #[serde(default)]
    pub plugin: Option<String>,
    /// Shadowsocks SIP003 plugin options (raw `k=v;k=v` string).
    #[serde(default)]
    pub plugin_opts: Option<String>,
    /// Hysteria2 port-hopping ranges, comma-separated as in share links
    /// (`mport=443,5000-6000`); emitted as sing-box `server_ports`.
    #[serde(default)]
    pub server_ports: Option<String>,
    /// Hysteria2 hop interval (e.g. "30s"); sing-box `hop_interval`.
    #[serde(default)]
    pub hop_interval: Option<String>,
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
    /// Psiphon exit country (ISO code, e.g. "DE") — `--psiphon-region`.
    #[serde(default)]
    pub psiphon_region: Option<String>,
    /// Psiphon mode: auto | cdn | direct — `--psiphon-mode`.
    #[serde(default)]
    pub psiphon_mode: Option<String>,
    /// Tor: go straight to bridges (`--tor-bridges`) for networks that
    /// block plain Tor relays.
    #[serde(default)]
    pub tor_bridges: Option<bool>,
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
    /// Effective display/grouping country: manual override, else the
    /// subscription override, else auto-detected from the exit IP.
    pub country: String,
    pub city: String,
    pub region: Region,
    /// Last exit IP observed through this config's own SOCKS port.
    #[serde(default)]
    pub exit_ip: Option<String>,
    /// Country auto-detected from `exit_ip` (never user-entered).
    #[serde(default)]
    pub detected_country: Option<String>,
    /// User-chosen country for this profile; wins over auto-detection
    /// and over the subscription's country. None = automatic.
    #[serde(default)]
    pub manual_country: Option<String>,
    /// User-chosen region grouping; wins over the country-derived one.
    #[serde(default)]
    pub manual_region: Option<Region>,
    pub protocol: ProtocolType,
    pub core: CoreEngine,
    pub host: String,
    pub port: u16,
    pub latency_ms: f64,
    pub loss_percent: f64,
    pub load_percent: f64,
    pub gaming_ready: bool,
    /// True only when latency/loss came from a real end-to-end SOCKS
    /// probe. Legacy direct-TCPing values deserialize as false and are
    /// cleared by store migration instead of showing fake green.
    #[serde(default)]
    pub latency_e2e: bool,
    /// Direct TCP connect RTT to the server only. Displayed neutrally;
    /// never drives colour, grouping or gaming readiness.
    #[serde(default)]
    pub tcping_ms: f64,
    /// True only after the repeated SOCKS + sustained-UDP stability probe
    /// passes. A fast one-shot result is never enough for green/gaming.
    #[serde(default)]
    pub ping_stable: bool,
    #[serde(default)]
    pub jitter_ms: f64,
    #[serde(default)]
    pub udp_loss_percent: f64,
    /// Number of stability rounds behind the stored verdict (0 = legacy /
    /// one-shot value that must not be trusted).
    #[serde(default)]
    pub stability_rounds: u32,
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

impl ProxyNode {
    /// Recompute effective country/region. Precedence: profile manual
    /// country > subscription manual country > auto-detected exit
    /// country. Manual region wins over the country-derived region.
    pub fn refresh_country_grouping(&mut self, subscription_country: Option<&str>) {
        fn clean<'a>(v: Option<&'a str>) -> Option<&'a str> {
            v.map(str::trim).filter(|s| !s.is_empty())
        }
        self.manual_country = clean(self.manual_country.as_deref()).map(String::from);
        self.detected_country = clean(self.detected_country.as_deref()).map(String::from);
        let effective = clean(self.manual_country.as_deref())
            .or_else(|| clean(subscription_country))
            .or_else(|| clean(self.detected_country.as_deref()))
            .or_else(|| (self.core == CoreEngine::Aether).then_some("Cloudflare"));
        self.country = effective.unwrap_or_default().to_string();
        self.region = self
            .manual_region
            .unwrap_or_else(|| Region::from_country(&self.country));
    }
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
    /// 0 = Manual (never auto-update); >0 = auto-update period.
    pub update_interval_hours: u32,
    pub last_updated: String,
    /// Epoch ms of last successful sync (scheduler due-check;
    /// `last_updated` is display-only HH:MM:SS). 0 = legacy/unknown.
    #[serde(default)]
    pub last_updated_ms: i64,
    pub node_count: u32,
    pub used_gb: f64,
    pub total_gb: f64,
    /// User-chosen country for the whole subscription. Applies to its
    /// profiles unless a profile has its own manual country. None =
    /// each profile is grouped by its auto-detected exit country.
    #[serde(default)]
    pub manual_country: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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
    /// Website-only service (no Windows app): domain routing only,
    /// executables are ignored even if a stale catalog sends some.
    #[serde(default)]
    pub website_only: Option<bool>,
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

/// True when a proxied service must run Full (TCP+UDP via its config):
/// catalog `region_blocked` services, Overwatch 2 unconditionally (the
/// hardcoded fallback for when the catalog has not been pushed yet), and
/// Battle.net while Overwatch is proxied (linked: login/voice must exit
/// through the same node as gameplay, or the game region-splits — e.g.
/// Sydney servers with very high ping and dead in-game voice). Shunt /
/// gameplay-direct / custom-UDP-direct would leak gameplay or voice
/// direct, so every layer (UI, command persistence, both engines)
/// coerces these to Full instead of honouring a stored selective mode.
pub fn forced_full(svc_id: &str, region_blocked: Option<bool>, overwatch_proxied: bool) -> bool {
    region_blocked == Some(true)
        || svc_id == "overwatch2"
        || (svc_id == "battlenet" && overwatch_proxied)
}

impl AppRuleState {
    /// The routing mode the engines must actually enforce for `svc`:
    /// Full for [`forced_full`] services, the stored mode otherwise.
    pub fn effective_routing_mode(
        &self,
        svc: &ServiceApp,
        overwatch_proxied: bool,
    ) -> AppRoutingMode {
        if forced_full(&svc.id, svc.region_blocked, overwatch_proxied) {
            AppRoutingMode::Full
        } else {
            self.routing_mode
        }
    }

    /// Precedence when several catalog services list the same exe (e.g.
    /// `cod.exe` for four Call of Duty titles; generic names like
    /// `Agent.exe`/`javaw.exe`/`Launcher.exe` are unique in the catalog but
    /// a custom service can collide). Both engines MUST use this ranking,
    /// and ties go to the FIRST service in catalog order in both engines
    /// (WinDivert keeps the first entry, sing-box emits in this order and
    /// first match wins). Strongest wins: block > TCP-via-config proxy >
    /// shunt (selective) > UDP-only proxy > direct.
    pub fn shared_exe_rank(&self) -> u8 {
        match self.action {
            RoutingAction::Block => 4,
            RoutingAction::Proxy => match self.routing_mode {
                AppRoutingMode::Shunt => 2,
                AppRoutingMode::Custom => match (self.tcp_route, self.udp_route) {
                    (ProtocolRoute::Config, _) => 3,
                    (_, ProtocolRoute::Config) => 1,
                    _ => 0,
                },
                AppRoutingMode::Full | AppRoutingMode::GameplayDirect => 3,
            },
            RoutingAction::Direct if self.udp_boost => 1,
            RoutingAction::Direct => 0,
        }
    }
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

impl DnsMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            DnsMode::SplitDns => "split-dns",
            DnsMode::RemoteDns => "remote-dns",
            DnsMode::DirectDns => "direct-dns",
        }
    }
}

/// How the direct (non-tunnel) resolver is queried, PassWall2-style:
/// plain UDP, plain TCP, or UDP with TCP fallback (default — survives
/// networks that drop/truncate UDP DNS).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum DirectDnsStrategy {
    Udp,
    Tcp,
    #[default]
    TcpUdp,
}

impl DirectDnsStrategy {
    pub fn as_str(&self) -> &'static str {
        match self {
            DirectDnsStrategy::Udp => "udp",
            DirectDnsStrategy::Tcp => "tcp",
            DirectDnsStrategy::TcpUdp => "tcp-udp",
        }
    }
}

fn default_remote_dns() -> String {
    "https://8.8.8.8/dns-query".into()
}

fn default_direct_dns() -> String {
    "1.1.1.1".into()
}

fn default_remote_enabled() -> bool {
    true
}

fn default_remote_port() -> u16 {
    9191
}

fn default_remote_https() -> bool {
    false
}

fn default_console_enabled() -> bool {
    false
}

fn default_console_port() -> u16 {
    9292
}

fn default_console_dns_port() -> u16 {
    53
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
    /// Remote resolver (DoH URL) queried THROUGH the tunnel for proxied
    /// names. Default Google DoH by bare IP, so no bootstrap lookup of
    /// the resolver's own hostname is needed.
    #[serde(default = "default_remote_dns")]
    pub remote_dns: String,
    /// Direct resolver (IP or host, optional :port) for names that must
    /// NOT go through the tunnel. Absent in old store.json = 1.1.1.1.
    #[serde(default = "default_direct_dns")]
    pub direct_dns: String,
    /// Transport for `direct_dns`. Absent in old store.json = tcp-udp.
    #[serde(default)]
    pub direct_dns_strategy: DirectDnsStrategy,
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
    /// LAN Remote web UI. On by default; token is optional because the
    /// router/LAN boundary is the user's chosen trust boundary.
    #[serde(default = "default_remote_enabled")]
    pub remote_enabled: bool,
    #[serde(default = "default_remote_port")]
    pub remote_port: u16,
    /// Serve LAN Remote over HTTPS with a locally generated CA (the
    /// phone installs the CA once, then the UI is a secure context and
    /// installable as a PWA). Plain HTTP stays on the same port as the
    /// CA-download bootstrap / fallback. Absent in old store.json = off (optional, user enables it).
    #[serde(default = "default_remote_https")]
    pub remote_https: bool,
    /// User-chosen fixed Remote address (LAN IP or hostname, e.g.
    /// "192.168.1.50" or "mypc.local"). Empty = not chosen yet; once
    /// chosen it NEVER changes automatically, even if the detected
    /// address list changes — the UI warns instead of switching.
    #[serde(default)]
    pub remote_host: String,
    #[serde(default)]
    pub remote_token: String,
    /// Isolated console core (separate child process). Off by default;
    /// enabling it never changes the main engine or routes.
    #[serde(default = "default_console_enabled")]
    pub console_enabled: bool,
    #[serde(default = "default_console_port")]
    pub console_port: u16,
    /// DNS listener port. Consoles cannot enter a DNS port, so 53 is the
    /// useful default; it may require admin rights / a free port 53.
    #[serde(default = "default_console_dns_port")]
    pub console_dns_port: u16,
    /// Selected config whose local SOCKS the console core dials.
    /// Empty = follow the active config.
    #[serde(default)]
    pub console_node_id: String,
}

impl ProxySettings {
    /// Reject settings that cannot work, with a message naming the field.
    /// Called by `update_settings` BEFORE anything is persisted, so an
    /// invalid patch never reaches the store (or a reconnect).
    pub fn validate(&self) -> Result<(), String> {
        if self.local_port < 1024 {
            return Err(format!(
                "localPort must be between 1024 and 65535 (got {})",
                self.local_port
            ));
        }
        if self.local_host.trim().parse::<std::net::IpAddr>().is_err() {
            return Err(format!(
                "localHost must be an IP address (got {:?})",
                self.local_host
            ));
        }
        if !(576..=9000).contains(&self.tun_mtu) {
            return Err(format!(
                "tunMtu must be between 576 and 9000 (got {})",
                self.tun_mtu
            ));
        }
        // tun_address is a comma list of CIDRs (sing-box TUN `address`);
        // every entry must be a real addr/prefix, v4 or v6.
        let addrs: Vec<&str> = self
            .tun_address
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        if addrs.is_empty() {
            return Err("tunAddress must not be empty (e.g. 172.19.0.1/30)".into());
        }
        for a in addrs {
            let Some((ip, prefix)) = a.rsplit_once('/') else {
                return Err(format!("tunAddress entry {a:?} is not CIDR (addr/prefix)"));
            };
            let Ok(ip) = ip.trim().parse::<std::net::IpAddr>() else {
                return Err(format!("tunAddress entry {a:?} has an invalid IP address"));
            };
            let max_prefix = if ip.is_ipv4() { 32 } else { 128 };
            match prefix.trim().parse::<u32>() {
                Ok(p) if p <= max_prefix => {}
                _ => {
                    return Err(format!(
                        "tunAddress entry {a:?} has an invalid prefix (0..={max_prefix})"
                    ))
                }
            }
        }
        // Remote DNS: a DoH URL with a real host (bare IP preferred — a
        // hostname needs a bootstrap resolver before the tunnel exists).
        let remote = self.remote_dns.trim();
        let remote_host = remote
            .strip_prefix("https://")
            .or_else(|| remote.strip_prefix("http://"))
            .map(|rest| rest.split(['/', '?', '#']).next().unwrap_or(""))
            .unwrap_or("");
        if remote_host.is_empty() || remote.chars().any(|c| c.is_whitespace()) {
            return Err(format!(
                "remoteDns must be a DoH URL like https://8.8.8.8/dns-query (got {:?})",
                self.remote_dns
            ));
        }
        // Direct DNS: IP or hostname, optional :port, no URL scheme/path.
        let direct = self.direct_dns.trim();
        let direct_host = direct
            .strip_prefix('[')
            .and_then(|d| d.split(']').next())
            .unwrap_or_else(|| direct.rsplit_once(':').map(|(h, _)| h).unwrap_or(direct));
        let direct_port_ok = match direct.rsplit_once(':') {
            Some((_, port)) if !direct.starts_with('[') || direct.contains("]:") => {
                port.parse::<u16>().is_ok_and(|p| p > 0)
            }
            _ => true,
        };
        if direct.is_empty()
            || direct.contains("://")
            || direct.contains(['/', '?', '#'])
            || direct.chars().any(|c| c.is_whitespace())
            || direct_host.is_empty()
            || !direct_port_ok
        {
            return Err(format!(
                "directDns must be an IP or host with optional :port (got {:?})",
                self.direct_dns
            ));
        }
        if self.remote_port < 1024 {
            return Err(format!(
                "remotePort must be between 1024 and 65535 (got {})",
                self.remote_port
            ));
        }
        if self.remote_enabled && self.remote_port == self.local_port {
            return Err("remotePort must differ from localPort".into());
        }
        let rh = self.remote_host.trim();
        let rh_ok = rh.is_empty()
            || (rh.len() <= 253
                && !rh.starts_with(['.', '-'])
                && !rh.ends_with(['.', '-'])
                && !rh.contains("..")
                && rh.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
                && rh.split('.').all(|l| !l.is_empty() && !l.starts_with('-') && !l.ends_with('-')));
        if !rh_ok {
            return Err(format!(
                "remoteHost must be a LAN IP or hostname without scheme/port (got {:?})",
                self.remote_host
            ));
        }
        if self.remote_token.len() > 256 || self.remote_token.chars().any(|c| c.is_control()) {
            return Err(
                "remoteToken must be at most 256 characters without control characters".into(),
            );
        }
        if self.console_port < 1024 {
            return Err(format!(
                "consolePort must be between 1024 and 65535 (got {})",
                self.console_port
            ));
        }
        if self.console_dns_port != 53 && self.console_dns_port < 1024 {
            return Err(format!(
                "consoleDnsPort must be 53 or between 1024 and 65535 (got {})",
                self.console_dns_port
            ));
        }
        if self.console_enabled
            && (self.console_port == self.local_port
                || (self.remote_enabled && self.console_port == self.remote_port)
                || self.console_dns_port == self.console_port)
        {
            return Err(
                "consolePort/consoleDnsPort must differ from localPort, remotePort and each other"
                    .into(),
            );
        }
        if self.console_node_id.len() > 256
            || self.console_node_id.chars().any(|c| c.is_control())
        {
            return Err("consoleNodeId is invalid".into());
        }
        if self.health_check_interval_sec == 0 || self.health_check_interval_sec > 3600 {
            return Err(format!(
                "healthCheckIntervalSec must be between 1 and 3600 (got {})",
                self.health_check_interval_sec
            ));
        }
        Ok(())
    }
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
            remote_dns: default_remote_dns(),
            direct_dns: default_direct_dns(),
            direct_dns_strategy: DirectDnsStrategy::TcpUdp,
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
            remote_enabled: default_remote_enabled(),
            remote_port: default_remote_port(),
            remote_https: default_remote_https(),
            remote_host: String::new(),
            remote_token: String::new(),
            console_enabled: default_console_enabled(),
            console_port: default_console_port(),
            console_dns_port: default_console_dns_port(),
            console_node_id: String::new(),
        }
    }
}

/// Everything persisted to `store.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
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
    #[serde(default)]
    pub node_favorites: Vec<String>,
    /// Stable local SOCKS5 port per node id (see `ensure_node_socks_ports`).
    /// Persisted so a node's endpoint survives restarts and subscription
    /// syncs; pruned when its node is deleted.
    #[serde(default)]
    pub node_socks_ports: HashMap<String, u16>,
    /// One-time Remote defaults repair (v0.4.3): earlier builds persisted
    /// remoteEnabled=false + remoteHttps=true as *defaults*, so changing
    /// the code defaults alone never reached existing users — Remote
    /// stayed off and its QR pointed at an untrusted HTTPS address.
    /// Once true, the user's own toggles are never touched again.
    #[serde(default)]
    pub remote_defaults_v2_applied: bool,
    /// One-time adoption of a meaningful legacy `country` as the
    /// auto-detected country; afterwards clearing a manual country
    /// really clears it instead of resurrecting the old value.
    #[serde(default)]
    pub country_grouping_v1_applied: bool,
}

impl Default for Store {
    fn default() -> Self {
        Self {
            nodes: Vec::new(),
            subscriptions: Vec::new(),
            custom_services: Vec::new(),
            app_rules: HashMap::new(),
            custom_rules: Vec::new(),
            settings: ProxySettings::default(),
            active_node_id: String::new(),
            favorites: Vec::new(),
            node_favorites: Vec::new(),
            node_socks_ports: HashMap::new(),
            // A fresh/reset store already has the new Remote defaults;
            // only a persisted old store.json (field absent) migrates.
            remote_defaults_v2_applied: true,
            country_grouping_v1_applied: true,
        }
    }
}

impl Store {
    /// Recompute every node's effective country/region from manual
    /// profile > manual subscription > auto-detected exit country.
    pub fn refresh_country_grouping(&mut self) {
        if !self.country_grouping_v1_applied {
            for n in &mut self.nodes {
                let legacy = n.country.trim();
                if n.manual_country.is_none()
                    && n.detected_country.is_none()
                    && !legacy.is_empty()
                    && !matches!(
                        legacy.to_ascii_lowercase().as_str(),
                        "imported" | "json" | "wireguard" | "cloudflare" | "europe"
                            | "middle east" | "asia" | "north america" | "other"
                    )
                {
                    n.detected_country = Some(legacy.to_string());
                }
            }
            self.country_grouping_v1_applied = true;
        }
        let sub_countries: HashMap<String, Option<String>> = self
            .subscriptions
            .iter()
            .map(|s| (s.id.clone(), s.manual_country.clone()))
            .collect();
        for n in &mut self.nodes {
            let sub = n
                .subscription_id
                .as_ref()
                .and_then(|id| sub_countries.get(id))
                .and_then(|c| c.as_deref());
            n.refresh_country_grouping(sub);
        }
    }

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
        self.refresh_country_grouping();
        let local = self.settings.local_port;
        let reserved_base: Vec<u16> = [local, local.saturating_add(100), local.saturating_add(101)]
            .into_iter()
            .collect();
        let ids: Vec<String> = self.nodes.iter().map(|n| n.id.clone()).collect();
        let before = self.node_socks_ports.clone();
        self.node_socks_ports.retain(|id, _| ids.contains(id));
        let fav_before = self.node_favorites.len();
        self.node_favorites.retain(|id| ids.contains(id));
        let mut changed = self.node_favorites.len() != fav_before;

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
        changed |= self.node_socks_ports != before;
        changed
    }

    /// Stable-unique the favorites list (first occurrence wins, order
    /// kept). Duplicates came from bulk organize racing optimistic
    /// toggles; they rendered twice on the dashboard and broke its grid.
    /// Returns true when anything changed.
    pub fn dedupe_favorites(&mut self) -> bool {
        let before = self.favorites.clone();
        let mut seen = std::collections::HashSet::new();
        self.favorites
            .retain(|f| !f.trim().is_empty() && seen.insert(f.clone()));
        self.favorites != before
    }

    /// Idempotent add-only favorites (bulk organize): already-starred
    /// and repeated ids are no-ops, never a toggle-off.
    pub fn add_favorites(&mut self, ids: &[String]) -> bool {
        let mut changed = self.dedupe_favorites();
        for id in ids {
            if !id.trim().is_empty() && !self.favorites.contains(id) {
                self.favorites.push(id.clone());
                changed = true;
            }
        }
        changed
    }

    /// Toggle one favorite, cleaning duplicates first; removing drops
    /// every copy, adding never duplicates.
    pub fn toggle_favorite(&mut self, id: &str) {
        self.dedupe_favorites();
        if self.favorites.iter().any(|f| f == id) {
            self.favorites.retain(|f| f != id);
        } else if !id.trim().is_empty() {
            self.favorites.push(id.to_string());
        }
    }

    pub fn toggle_node_favorite(&mut self,id:&str){
        let mut seen=std::collections::HashSet::new();
        self.node_favorites.retain(|f|!f.trim().is_empty()&&seen.insert(f.clone()));
        if self.node_favorites.iter().any(|f|f==id){self.node_favorites.retain(|f|f!=id);}
        else if !id.trim().is_empty(){self.node_favorites.push(id.to_string());}
    }
    fn service_identity(s:&ServiceApp)->String{
        if let Some(id)=s.steam_app_id{return format!("steam:{id}");}
        let norm=|v:&str|v.to_lowercase().trim_end_matches(".exe").chars().filter(|c|c.is_ascii_alphanumeric()).collect::<String>();
        let mut exes:Vec<String>=s.executables.iter().map(|e|norm(e)).filter(|e|!e.is_empty()).collect();exes.sort();
        if let Some(e)=exes.first(){format!("exe:{e}")}else{format!("name:{}",norm(&s.name))}
    }
    /// Collapse duplicate custom services (repeated PC scans created
    /// random ids for same exe/Steam app), remapping favorites/rules.
    pub fn dedupe_custom_services(&mut self)->bool{
        let mut canonical:std::collections::HashMap<String,String>=std::collections::HashMap::new();
        let mut remap:std::collections::HashMap<String,String>=std::collections::HashMap::new();
        let before=self.custom_services.len();
        self.custom_services.retain(|s|{
            let key=Self::service_identity(s);
            if let Some(id)=canonical.get(&key){remap.insert(s.id.clone(),id.clone());false}
            else{canonical.insert(key,s.id.clone());true}
        });
        if remap.is_empty(){return false;}
        for f in self.favorites.iter_mut(){if let Some(id)=remap.get(f){*f=id.clone();}}
        self.dedupe_favorites();
        for (old,new) in remap{if let Some(rule)=self.app_rules.remove(&old){let rank=|r:&AppRuleState|match r.action{RoutingAction::Block=>2,RoutingAction::Proxy=>1,RoutingAction::Direct=>0};match self.app_rules.get(&new){Some(cur) if rank(cur)>=rank(&rule)=>{},_=>{self.app_rules.insert(new,rule);}}}}
        self.custom_services.len()!=before
    }
    pub fn add_custom_service(&mut self,app:ServiceApp)->String{
        self.add_custom_service_with_catalog(app,&[])
    }
    pub fn add_custom_service_with_catalog(&mut self,app:ServiceApp,catalog:&[ServiceApp])->String{
        // A scanned/manual duplicate of ANY built-in (same exe or Steam
        // id) must never create a second, UI-hidden identity whose rule
        // shadows the built-in rule. Discord keeps its legacy migration.
        if app.executables.iter().any(|e|e.eq_ignore_ascii_case("Discord.exe")){
            self.migrate_legacy_service_ids();
            return "discord".to_string();
        }
        if let Some(builtin)=catalog.iter().find(|b|b.id!=app.id&&b.is_custom!=Some(true)&&((app.steam_app_id.is_some()&&b.steam_app_id==app.steam_app_id)||b.executables.iter().any(|e|app.executables.iter().any(|a|a.eq_ignore_ascii_case(e))))){
            return builtin.id.clone();
        }
        self.dedupe_custom_services();
        let key=Self::service_identity(&app);
        if let Some(existing)=self.custom_services.iter().find(|s|Self::service_identity(s)==key){return existing.id.clone();}
        self.custom_services.retain(|a|a.id!=app.id);
        let id=app.id.clone();self.custom_services.push(app);id
    }
    /// Merge retired catalog ids into their replacement. Discord used to be
    /// three services (discord / discord-voice / discord-media) sharing
    /// Discord.exe, so their rules fought: update/check TCP and voice UDP
    /// could follow different assignments per engine. It is one service
    /// now; fold any stored voice/media rule into `discord`, keeping the
    /// strongest action (block > proxy > direct; ties prefer `discord`,
    /// then voice, then media) with that rule's mode/node choices,
    /// OR-ing udp_boost and summing byte counters. Favorites and custom
    /// services referencing the retired ids are folded/dropped the same
    /// way. Idempotent; returns true when anything changed.
    pub fn migrate_legacy_service_ids(&mut self) -> bool {
        const RETIRED: [&str; 2] = ["discord-voice", "discord-media"];
        let mut changed = false;
        let mut candidates: Vec<AppRuleState> = Vec::new();
        if let Some(r) = self.app_rules.remove("discord") {
            candidates.push(r);
        }
        for id in RETIRED {
            if let Some(r) = self.app_rules.remove(id) {
                candidates.push(r);
                changed = true;
            }
        }
        if !candidates.is_empty() {
            let rank = |r: &AppRuleState| match r.action {
                RoutingAction::Block => 2,
                RoutingAction::Proxy => 1,
                RoutingAction::Direct => 0,
            };
            // max_by_key returns the LAST maximum; iterate reversed so the
            // earliest candidate (discord > voice > media) wins ties.
            let mut merged = candidates
                .iter()
                .rev()
                .max_by_key(|r| rank(r))
                .unwrap()
                .clone();
            merged.udp_boost = candidates.iter().any(|r| r.udp_boost);
            merged.bytes_down = candidates.iter().map(|r| r.bytes_down).sum();
            merged.bytes_up = candidates.iter().map(|r| r.bytes_up).sum();
            if self.app_rules.insert("discord".into(), merged).is_none() && candidates.len() > 1 {
                changed = true;
            }
        }
        let fav_before = self.favorites.clone();
        for f in self.favorites.iter_mut() {
            if RETIRED.contains(&f.as_str()) {
                *f = "discord".into();
            }
        }
        self.favorites.dedup();
        // dedup only removes consecutive dupes; do a stable unique pass.
        let mut seen = std::collections::HashSet::new();
        self.favorites.retain(|f| seen.insert(f.clone()));
        changed |= self.favorites != fav_before;
        let cs_before = self.custom_services.len();
        self.custom_services
            .retain(|svc| !RETIRED.contains(&svc.id.as_str()));
        changed |= self.custom_services.len() != cs_before;
        // A PC scan could add a custom duplicate of Discord (same exe,
        // random id) whose rule shadowed the built-in `discord` rule, so
        // Discord silently went direct. Fold it into `discord`, keeping
        // the strongest action.
        let dup_ids: Vec<String> = self.custom_services.iter()
            .filter(|svc| svc.id != "discord" && svc.executables.iter()
                .any(|e| e.eq_ignore_ascii_case("Discord.exe")))
            .map(|svc| svc.id.clone()).collect();
        for dup in dup_ids {
            self.custom_services.retain(|svc| svc.id != dup);
            for f in self.favorites.iter_mut() { if *f == dup { *f = "discord".into(); } }
            if let Some(rule) = self.app_rules.remove(&dup) {
                let rank = |r: &AppRuleState| match r.action {
                    RoutingAction::Block => 2, RoutingAction::Proxy => 1, RoutingAction::Direct => 0 };
                match self.app_rules.get("discord") {
                    Some(cur) if rank(cur) >= rank(&rule) => {}
                    _ => { self.app_rules.insert("discord".into(), rule); }
                }
            }
            changed = true;
        }
        let mut seen = std::collections::HashSet::new();
        self.favorites.retain(|f| seen.insert(f.clone()));
        // Discord's product default is Proxy/Full (update TCP + voice
        // UDP both need the config). An absent rule is not an explicit
        // Direct choice — toggling Discord off stores a Direct rule —
        // so absence means never configured or a rule lost through a
        // duplicate identity. Seed the default instead of silently
        // leaving Discord (and its svchost DNS) Direct in Split mode.
        // An explicit stored Direct/Block/custom rule is preserved.
        if !self.app_rules.contains_key("discord") {
            self.app_rules.insert(
                "discord".into(),
                AppRuleState {
                    action: RoutingAction::Proxy,
                    udp_boost: true,
                    routing_mode: AppRoutingMode::Full,
                    tcp_route: ProtocolRoute::Config,
                    udp_route: ProtocolRoute::Config,
                    ..Default::default()
                },
            );
            changed = true;
        }
        changed
    }

    /// Nodes that must actually run for a connection: the active node plus
    /// every node an app rule routes through (assigned node, and in Custom
    /// mode the per-protocol overrides for protocols routed via config;
    /// `udp_boost` counts its assigned node). Everything else stays off —
    /// starting every imported config (dozens of Xray/Aether processes from
    /// a big subscription) is wasteful and makes connect slow/fragile.
    /// Favorites are service ids, not nodes, so they add nothing here.
    /// Order: active first, then assigned ids in sorted service order, so
    /// the result is deterministic. Ids not present in `nodes` are dropped.
    pub fn needed_node_ids(&self, active_id: &str) -> Vec<String> {
        let exists = |id: &str| self.nodes.iter().any(|n| n.id == id);
        let mut out: Vec<String> = Vec::new();
        let push = |id: Option<&str>, out: &mut Vec<String>| {
            if let Some(id) = id {
                if exists(id) && !out.iter().any(|x| x == id) {
                    out.push(id.to_string());
                }
            }
        };
        push(Some(active_id), &mut out);
        let mut service_ids: Vec<&String> = self.app_rules.keys().collect();
        service_ids.sort();
        let overwatch_proxied = self
            .app_rules
            .get("overwatch2")
            .is_some_and(|r| r.action == RoutingAction::Proxy);
        for sid in service_ids {
            let rule = &self.app_rules[sid];
            // Forced-Full services (see `forced_full`; no catalog here, so
            // the hardcoded ids) ride their assigned node even when a
            // stored Custom mode says both protocols direct.
            if rule.action == RoutingAction::Proxy && forced_full(sid, None, overwatch_proxied) {
                push(rule.node_id.as_deref(), &mut out);
                continue;
            }
            match rule.action {
                RoutingAction::Block => {}
                RoutingAction::Direct => {
                    if rule.udp_boost {
                        push(rule.node_id.as_deref(), &mut out);
                    }
                }
                RoutingAction::Proxy => match rule.routing_mode {
                    // TCP goes via config in all presets, so the assigned
                    // node is needed even when UDP is direct (GameplayDirect).
                    AppRoutingMode::Full
                    | AppRoutingMode::Shunt
                    | AppRoutingMode::GameplayDirect => {
                        push(rule.node_id.as_deref(), &mut out);
                    }
                    AppRoutingMode::Custom => {
                        if rule.tcp_route == ProtocolRoute::Config {
                            push(
                                rule.tcp_node_id.as_deref().or(rule.node_id.as_deref()),
                                &mut out,
                            );
                        }
                        if rule.udp_route == ProtocolRoute::Config {
                            push(
                                rule.udp_node_id.as_deref().or(rule.node_id.as_deref()),
                                &mut out,
                            );
                        }
                    }
                },
            }
        }
        out
    }

    /// Guarantee no two nodes share an id. The first node with an id keeps
    /// it (active/app assignments already point at it); later duplicates
    /// are renamed `id-2`, `id-3`, … skipping ids already taken. Empty ids
    /// get a generated one. Returns true when anything changed.
    pub fn ensure_unique_node_ids(&mut self) -> bool {
        // Reserve every id already present so a rename never steals the
        // id of a later node (x, x, x-2 -> x, x-3, x-2, not x-2-2).
        let mut reserved: std::collections::HashSet<String> =
            self.nodes.iter().map(|n| n.id.clone()).collect();
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut changed = false;
        for node in self.nodes.iter_mut() {
            if node.id.trim().is_empty() {
                node.id = format!("n-{}", uuid::Uuid::new_v4());
                reserved.insert(node.id.clone());
                changed = true;
            }
            if seen.insert(node.id.clone()) {
                continue;
            }
            let base = node.id.clone();
            let mut n = 2u32;
            loop {
                let candidate = format!("{base}-{n}");
                if reserved.insert(candidate.clone()) {
                    seen.insert(candidate.clone());
                    node.id = candidate;
                    break;
                }
                n += 1;
            }
            changed = true;
        }
        changed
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
    /// A verified connection dropped and auto-reconnect is retrying the
    /// same node (see `reconnect_attempt` / `reconnect_reason`).
    Reconnecting,
    Error,
}

/// Session-only traffic of one catalog service (reset on every connect).
/// Measured by the WinDivert per-app engine; empty in modes that cannot
/// attribute traffic per app (see `ConnStatusPayload::app_traffic_note`).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AppTraffic {
    pub service_id: String,
    pub bytes_up: u64,
    pub bytes_down: u64,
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
    /// Real end-to-end latency (ms) measured by the post-connect gate probe
    /// through the active node's SOCKS. None until the probe passes — the
    /// UI must not show a ping before then.
    #[serde(default)]
    pub latency_ms: Option<f64>,
    /// Why a needed node is NOT running (node id -> reason): its core
    /// failed to start, it was skipped while generating the sing-box
    /// config, the external-core cap was hit, or its core died later.
    /// Nodes absent from both `node_socks` and `node_errors` while
    /// connected simply were not needed (not active, not assigned) and
    /// were never started. Additive field: old frontends ignore it.
    #[serde(default)]
    pub node_errors: HashMap<String, String>,
    /// DNS mode in effect for this session ("split-dns" | "remote-dns" |
    /// "direct-dns"). Additive; None when disconnected/old backend.
    #[serde(default)]
    pub dns_mode: Option<String>,
    /// Remote (through-tunnel) resolver, e.g. the DoH URL.
    #[serde(default)]
    pub dns_remote: Option<String>,
    /// Direct resolver + strategy, e.g. "1.1.1.1 (tcp-udp)".
    #[serde(default)]
    pub dns_direct: Option<String>,
    /// Human-readable resolver path for this engine/mode, so the UI can
    /// show exactly where names are resolved (never a fake claim).
    #[serde(default)]
    pub dns_path: Option<String>,
    /// Auto-reconnect attempt in progress (1-based), only while
    /// `status == Reconnecting`. Additive; None otherwise.
    #[serde(default)]
    pub reconnect_attempt: Option<u32>,
    /// Why the connection dropped / the last reconnect attempt failed.
    /// Set while Reconnecting, and kept on the final Error payload.
    #[serde(default)]
    pub reconnect_reason: Option<String>,
    /// True when kill-switch firewall rules are actually created (armed)
    /// for this session. Armed rules block proxied-app traffic whenever
    /// the tunnel is not verified-connected (Connecting / Reconnecting /
    /// dropped) and are disabled while Connected so proxied traffic can
    /// flow; they are deleted on disconnect / final failure. False when
    /// the setting is off, unsupported, or rule creation failed.
    #[serde(default)]
    pub kill_switch_active: bool,
    /// Why the kill switch could not arm (setting on but not protected),
    /// surfaced in the UI instead of only the log. None when armed/off.
    #[serde(default)]
    pub kill_switch_error: Option<String>,
    /// Per-service session traffic (WinDivert mode only; reset each
    /// connect, sorted by total bytes descending).
    #[serde(default)]
    pub app_traffic: Vec<AppTraffic>,
    /// Honest limitation note when `app_traffic` cannot be measured in
    /// the current mode (Wintun / SystemProxy / non-Windows).
    #[serde(default)]
    pub app_traffic_note: Option<String>,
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
    /// Repeated SOCKS rounds and sustained UDP all stayed healthy.
    pub stable: bool,
    pub jitter_ms: f64,
    pub udp_loss_percent: f64,
    pub stability_rounds: u32,
    /// Direct server TCPing, informational only (never green by itself).
    pub tcping_ms: Option<f64>,
    /// Exit IP/country observed through this config during the probe.
    pub exit_ip: Option<String>,
    pub detected_country: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ProbeProgress { pub running: bool, pub done: usize, pub total: usize, pub cancelled: bool }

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
            exit_ip: None,
            detected_country: None,
            manual_country: None,
            manual_region: None,
            protocol: ProtocolType::Vless,
            core: CoreEngine::SingBox,
            host: "1.2.3.4".into(),
            port: 443,
            latency_ms: 0.0,
            loss_percent: 0.0,
            load_percent: 0.0,
            gaming_ready: false,
            latency_e2e: false,
            tcping_ms: 0.0,
        ping_stable: false,
        jitter_ms: 0.0,
        udp_loss_percent: 0.0,
        stability_rounds: 0,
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
    fn country_grouping_precedence_manual_sub_auto() {
        let mut n = node("a");
        n.detected_country = Some("Singapore".into());
        n.refresh_country_grouping(Some("Germany"));
        assert_eq!(n.country, "Germany");
        assert_eq!(n.region, Region::Europe);
        n.manual_country = Some("Finland".into());
        n.refresh_country_grouping(Some("Germany"));
        assert_eq!(n.country, "Finland");
        n.manual_country = None;
        n.refresh_country_grouping(None);
        assert_eq!(n.country, "Singapore");
        assert_eq!(n.region, Region::Asia);
        assert_eq!(Region::from_country("DE"), Region::Europe);
        assert_eq!(Region::from_country("United Arab Emirates"), Region::MiddleEast);
        assert_eq!(Region::from_country("Iran (Islamic Republic of)"), Region::MiddleEast);
        assert_eq!(Region::from_country("TÜRKIYE"), Region::Europe);
        assert_eq!(Region::from_country("Australia"), Region::Asia);
        assert_eq!(Region::from_country("NZ"), Region::Asia);
        assert_eq!(Region::from_country("South Africa"), Region::Asia);
        let mut warp = node("w"); warp.core = CoreEngine::Aether; warp.country = "Cloudflare".into();
        warp.refresh_country_grouping(None);
        assert_eq!(warp.country, "Cloudflare");
    }

    #[test]
    fn dedupe_keeps_strongest_duplicate_rule() {
        let mut store = Store::default();
        let svc = |id: &str| serde_json::from_value::<ServiceApp>(serde_json::json!({"id":id,"name":id,"category":"games","logoKey":"","brandColor":"","executables":["Same.exe"],"domains":[]})).unwrap();
        store.custom_services = vec![svc("a"), svc("b")];
        store.app_rules.insert("a".into(), AppRuleState { action: RoutingAction::Direct, ..Default::default() });
        store.app_rules.insert("b".into(), AppRuleState { action: RoutingAction::Block, ..Default::default() });
        assert!(store.dedupe_custom_services());
        assert_eq!(store.app_rules["a"].action, RoutingAction::Block);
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

    fn app_rule(action: RoutingAction, node: Option<&str>, mode: AppRoutingMode) -> AppRuleState {
        AppRuleState {
            action,
            node_id: node.map(str::to_string),
            routing_mode: mode,
            ..Default::default()
        }
    }

    #[test]
    fn discord_voice_media_rules_merge_into_discord() {
        let mut store = Store::default();
        // User had app=direct, voice=proxy on node-b (custom), media=proxy.
        // Strongest action wins; voice beats media on tie, keeping its
        // mode/node; counters sum; favorites fold and dedupe.
        let mut voice = app_rule(RoutingAction::Proxy, Some("node-b"), AppRoutingMode::Custom);
        voice.udp_boost = true;
        voice.bytes_down = 10;
        let mut media = app_rule(RoutingAction::Proxy, Some("node-c"), AppRoutingMode::Full);
        media.bytes_down = 5;
        store.app_rules.insert(
            "discord".into(),
            app_rule(RoutingAction::Direct, None, AppRoutingMode::Full),
        );
        store.app_rules.insert("discord-voice".into(), voice);
        store.app_rules.insert("discord-media".into(), media);
        store.favorites = vec!["discord-voice".into(), "steam".into(), "discord".into()];
        assert!(store.migrate_legacy_service_ids());
        assert!(!store.app_rules.contains_key("discord-voice"));
        assert!(!store.app_rules.contains_key("discord-media"));
        let d = &store.app_rules["discord"];
        assert_eq!(d.action, RoutingAction::Proxy);
        assert_eq!(d.node_id.as_deref(), Some("node-b"));
        assert_eq!(d.routing_mode, AppRoutingMode::Custom);
        assert!(d.udp_boost);
        assert_eq!(d.bytes_down, 15);
        assert_eq!(store.favorites, vec!["discord".to_string(), "steam".into()]);
        // Idempotent.
        assert!(!store.migrate_legacy_service_ids());
    }

    #[test]
    fn discord_rule_alone_is_untouched_by_migration() {
        let mut store = Store::default();
        store.app_rules.insert(
            "discord".into(),
            app_rule(RoutingAction::Proxy, Some("n1"), AppRoutingMode::Full),
        );
        assert!(!store.migrate_legacy_service_ids());
        assert_eq!(store.app_rules["discord"].node_id.as_deref(), Some("n1"));
    }

    #[test]
    fn missing_discord_rule_seeds_proxy_full_but_explicit_direct_stands() {
        // Field log: only 4 program rules and updates.discord.com DNS
        // verdict=Direct — Discord had no stored rule at all, so Split
        // mode left it direct. Absence seeds the Proxy/Full default.
        let mut store = Store::default();
        assert!(store.migrate_legacy_service_ids());
        let d = &store.app_rules["discord"];
        assert_eq!(d.action, RoutingAction::Proxy);
        assert_eq!(d.routing_mode, AppRoutingMode::Full);
        assert!(d.udp_boost);
        assert!(!store.migrate_legacy_service_ids());

        // Toggling Discord off stores Direct; migration must keep it.
        let mut direct = Store::default();
        direct.app_rules.insert(
            "discord".into(),
            app_rule(RoutingAction::Direct, None, AppRoutingMode::Full),
        );
        assert!(!direct.migrate_legacy_service_ids());
        assert_eq!(direct.app_rules["discord"].action, RoutingAction::Direct);
    }

    #[test]
    fn shared_exe_rank_orders_block_full_shunt_udp_direct() {
        let r = |a, m| app_rule(a, None, m);
        assert_eq!(
            r(RoutingAction::Block, AppRoutingMode::Full).shared_exe_rank(),
            4
        );
        assert_eq!(
            r(RoutingAction::Proxy, AppRoutingMode::Full).shared_exe_rank(),
            3
        );
        assert_eq!(
            r(RoutingAction::Proxy, AppRoutingMode::GameplayDirect).shared_exe_rank(),
            3
        );
        assert_eq!(
            r(RoutingAction::Proxy, AppRoutingMode::Shunt).shared_exe_rank(),
            2
        );
        let mut boost = r(RoutingAction::Direct, AppRoutingMode::Full);
        boost.udp_boost = true;
        assert_eq!(boost.shared_exe_rank(), 1);
        assert_eq!(
            r(RoutingAction::Direct, AppRoutingMode::Full).shared_exe_rank(),
            0
        );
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

    #[test]
    fn needed_nodes_are_active_plus_assigned_only() {
        let mut store = Store::default();
        store.nodes = vec![node("a"), node("b"), node("c"), node("d"), node("e")];
        // Full proxy on b, custom TCP-direct/UDP-via-e, direct+boost on c,
        // block on d (not needed), unassigned proxy (follows active a).
        store.app_rules.insert(
            "g1".into(),
            app_rule(RoutingAction::Proxy, Some("b"), AppRoutingMode::Full),
        );
        let mut custom = app_rule(RoutingAction::Proxy, Some("d"), AppRoutingMode::Custom);
        custom.tcp_route = ProtocolRoute::Direct;
        custom.udp_route = ProtocolRoute::Config;
        custom.udp_node_id = Some("e".into());
        store.app_rules.insert("g2".into(), custom);
        let mut boost = app_rule(RoutingAction::Direct, Some("c"), AppRoutingMode::Full);
        boost.udp_boost = true;
        store.app_rules.insert("g3".into(), boost);
        store.app_rules.insert(
            "g4".into(),
            app_rule(RoutingAction::Block, Some("d"), AppRoutingMode::Full),
        );
        store.app_rules.insert(
            "g5".into(),
            app_rule(RoutingAction::Proxy, None, AppRoutingMode::Full),
        );
        assert_eq!(store.needed_node_ids("a"), vec!["a", "b", "e", "c"]);
    }

    #[test]
    fn duplicate_node_ids_are_renamed_not_dropped() {
        let mut store = Store::default();
        store.nodes = vec![node("x"), node("x"), node("x-2"), node("x"), node("")];
        assert!(store.ensure_unique_node_ids());
        let ids: Vec<&str> = store.nodes.iter().map(|n| n.id.as_str()).collect();
        let unique: std::collections::HashSet<&&str> = ids.iter().collect();
        assert_eq!(ids.len(), unique.len());
        assert_eq!(ids[0], "x");
        assert_eq!(ids[2], "x-2");
        assert!(!store.ensure_unique_node_ids());
    }

    #[test]
    fn settings_validation_rejects_bad_port_mtu_and_tun_address() {
        assert!(ProxySettings::default().validate().is_ok());
        let bad = |f: &dyn Fn(&mut ProxySettings)| {
            let mut s = ProxySettings::default();
            f(&mut s);
            assert!(s.validate().is_err(), "expected rejection");
        };
        bad(&|s| s.local_port = 0);
        bad(&|s| s.local_port = 80);
        bad(&|s| s.local_host = "not-an-ip".into());
        bad(&|s| s.tun_mtu = 100);
        bad(&|s| s.tun_mtu = 20000);
        bad(&|s| s.tun_address = "".into());
        bad(&|s| s.tun_address = "172.19.0.1".into());
        bad(&|s| s.tun_address = "999.1.1.1/30".into());
        bad(&|s| s.tun_address = "172.19.0.1/33".into());
        bad(&|s| s.tun_address = "fd00::1/129".into());
        let mut s = ProxySettings::default();
        s.tun_address = "172.19.0.1/30, fdfe:dcba:9876::1/126".into();
        assert!(s.validate().is_ok());
    }

    #[test]
    fn dns_defaults_and_old_settings_json() {
        let d = ProxySettings::default();
        assert_eq!(d.remote_dns, "https://8.8.8.8/dns-query");
        assert_eq!(d.direct_dns, "1.1.1.1");
        assert_eq!(d.direct_dns_strategy, DirectDnsStrategy::TcpUdp);
        // Old store.json has no directDns/directDnsStrategy fields.
        let mut v = serde_json::to_value(&d).unwrap();
        let obj = v.as_object_mut().unwrap();
        obj.remove("directDns");
        obj.remove("directDnsStrategy");
        obj.remove("remoteHttps");
        obj.remove("remoteEnabled");
        let back: ProxySettings = serde_json::from_value(v).unwrap();
        assert_eq!(back.direct_dns, "1.1.1.1");
        assert_eq!(back.direct_dns_strategy, DirectDnsStrategy::TcpUdp);
        assert!(d.remote_enabled);
        assert!(!d.remote_https);
        assert!(!d.console_enabled);
        assert_eq!(d.console_port, 9292);
        assert_eq!(d.console_dns_port, 53);
        assert!(!back.remote_https);
        assert!(back.remote_enabled);
        // Validation rejects nonsense resolvers.
        let mut bad = ProxySettings::default();
        bad.remote_dns = "8.8.8.8".into();
        assert!(bad.validate().is_err());
        let mut bad = ProxySettings::default();
        bad.direct_dns = "https://1.1.1.1/dns-query".into();
        assert!(bad.validate().is_err());
        let mut ok = ProxySettings::default();
        ok.direct_dns = "1.1.1.1:5353".into();
        assert!(ok.validate().is_ok());
    }

    #[test]
    fn service_categories_match_frontend_wire_names() {
        let expected = [
            (ServiceCategory::Games, "games"),
            (ServiceCategory::Discord, "discord"),
            (ServiceCategory::Launchers, "launchers"),
            (ServiceCategory::Ai, "ai"),
            (ServiceCategory::Music, "music"),
            (ServiceCategory::Social, "social"),
            (ServiceCategory::Consoles, "consoles"),
            (ServiceCategory::Nvidia, "nvidia"),
            (ServiceCategory::Daw, "daw"),
            (ServiceCategory::Video, "video"),
            (ServiceCategory::Financial, "financial"),
            (ServiceCategory::Cs2markets, "cs2markets"),
        ];
        for (category, wire) in expected {
            assert_eq!(serde_json::to_value(category).unwrap(), wire);
            assert_eq!(serde_json::from_value::<ServiceCategory>(wire.into()).unwrap(), category);
        }
    }

    #[test]
    fn duplicate_exe_canonicalizes_to_any_builtin(){
        let mut store=Store::default();
        let builtin=ServiceApp{id:"steam".into(),name:"Steam".into(),category:ServiceCategory::Launchers,logo_key:String::new(),brand_color:String::new(),executables:vec!["steam.exe".into()],domains:vec![],steam_app_id:None,icon_url:None,icon_slug:None,udp_recommended:None,default_routing_mode:None,region_blocked:None,is_custom:None,website_only:None};
        let dup=ServiceApp{id:"scan-1".into(),executables:vec!["STEAM.EXE".into()],is_custom:Some(true),..builtin.clone()};
        assert_eq!(store.add_custom_service_with_catalog(dup,&[builtin]),"steam");
        assert!(store.custom_services.is_empty());
    }
    #[test]
    fn favorites_dedupe_toggle_and_bulk_add() {
        let mut store = Store::default();
        store.favorites = vec![
            "steam".into(),
            "discord".into(),
            "steam".into(),
            "".into(),
            "discord".into(),
        ];
        assert!(store.dedupe_favorites());
        assert_eq!(store.favorites, vec!["steam".to_string(), "discord".into()]);
        assert!(!store.dedupe_favorites());
        store.favorites.push("steam".into());
        store.toggle_favorite("steam");
        assert_eq!(store.favorites, vec!["discord".to_string()]);
        store.toggle_favorite("steam");
        store.toggle_favorite("steam");
        assert_eq!(store.favorites, vec!["discord".to_string()]);
        assert!(store.add_favorites(&["steam".into(), "steam".into(), "discord".into()]));
        assert_eq!(store.favorites, vec!["discord".to_string(), "steam".into()]);
        assert!(!store.add_favorites(&["steam".into()]));
        store.toggle_node_favorite("n1");store.toggle_node_favorite("n1");assert!(store.node_favorites.is_empty());
        let mk=|id:&str|ServiceApp{id:id.into(),name:"Game".into(),category:ServiceCategory::Games,logo_key:"game".into(),brand_color:"#fff".into(),executables:vec!["Game.exe".into()],domains:vec![],steam_app_id:None,icon_url:None,icon_slug:None,udp_recommended:None,default_routing_mode:None,region_blocked:None,is_custom:Some(true),website_only:None};
        assert_eq!(store.add_custom_service(mk("scan-1")),"scan-1");
        assert_eq!(store.add_custom_service(mk("scan-2")),"scan-1");
        assert_eq!(store.custom_services.len(),1);
        // A runtime Discord duplicate canonicalizes to the built-in id
        // and is not stored as a second identity.
        let mut dup=mk("scan-discord");dup.executables=vec!["Discord.exe".into()];
        assert_eq!(store.add_custom_service(dup),"discord");
        assert_eq!(store.custom_services.len(),1);
        assert_eq!(store.app_rules["discord"].action,RoutingAction::Proxy);
    }
}
