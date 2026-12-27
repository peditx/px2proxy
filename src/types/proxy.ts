export type ServiceCategory =
  | 'games'
  | 'discord'
  | 'launchers'
  | 'ai'
  | 'music'
  | 'social';

export type RoutingAction = 'proxy' | 'direct' | 'block';

export type RoutingMode = 'split' | 'full' | 'system-proxy' | 'direct';

export type Language = 'en' | 'fa' | 'ru' | 'zh';

export type ViewTab =
  | 'home'
  | 'apps'
  | 'scanner'
  | 'profiles'
  | 'routes'
  | 'logs'
  | 'diagnostics'
  | 'settings'
  | 'help';

export type CoreEngine = 'sing-box' | 'xray' | 'wireguard' | 'hysteria2' | 'aether' | 'pattn';

export type ProtocolType =
  | 'VLESS'
  | 'VMess'
  | 'Hysteria 2'
  | 'Trojan'
  | 'WireGuard'
  | 'SOCKS5'
  | 'HTTP'
  | 'Shadowsocks';

export type ImportSource = 'preset' | 'uri' | 'manual' | 'subscription' | 'file';

export interface ServiceApp {
  id: string;
  name: string;
  category: ServiceCategory;
  logoKey: string;
  brandColor: string;
  executables: string[];
  domains: string[];
  steamAppId?: number;
  iconUrl?: string;
  iconSlug?: string;
  udpRecommended?: boolean;
  defaultRoutingMode?: AppRoutingMode;
  regionBlocked?: boolean;
  isCustom?: boolean;
}

/** Per-app routing preset. full = TCP+UDP via config (region-blocked
 *  games like Overwatch); gameplay-direct = TCP via config, UDP direct
 *  (Fortnite/CS2/Dota 2/GTA V); shunt = selective PC-Shunt rules;
 *  custom = TCP/UDP routes picked separately. */
export type AppRoutingMode = 'full' | 'shunt' | 'gameplay-direct' | 'custom';
export type ProtocolRoute = 'direct' | 'config';

export interface AppRuleState {
  action: RoutingAction;
  udpBoost: boolean;
  bytesDown: number;
  bytesUp: number;
  /** Per-app config assignment; null/absent = follow the active/default node. */
  nodeId?: string | null;
  routingMode?: AppRoutingMode;
  tcpRoute?: ProtocolRoute;
  udpRoute?: ProtocolRoute;
  tcpNodeId?: string | null;
  udpNodeId?: string | null;
}

export interface ManualProtocolFields {
  uuid?: string;
  password?: string;
  username?: string;
  flow?: string;
  alterId?: number;
  transport?: 'tcp' | 'ws' | 'grpc' | 'h2' | 'udp' | 'xhttp';
  xhttpMode?: string;
  tls?: 'none' | 'tls' | 'reality';
  sni?: string;
  publicKey?: string;
  shortId?: string;
  fingerprint?: string;
  obfs?: string;
  obfsPassword?: string;
  upMbps?: number;
  downMbps?: number;
  cipher?: string;
  privateKey?: string;
  peerPublicKey?: string;
  presharedKey?: string;
  localAddress?: string;
  allowedIps?: string;
  mtu?: number;
  allowInsecure?: boolean;
  udpAssociate?: boolean;
}

/** Aether tunnel knobs — each maps 1:1 to a verified Aether CLI flag.
 *  Only meaningful when a node's `core` is `aether`. Undefined/empty = use
 *  Aether's own default for that knob. `extraArgs` is the raw escape hatch
 *  for anything without a dedicated field (full parity). */
export interface AetherOptions {
  /** masque (default) | wg | gool | mim */
  protocol?: 'masque' | 'wg' | 'gool' | 'mim';
  /** MASQUE transport: h3 (QUIC/UDP, default) | h2 (TCP — when QUIC is cut) */
  transport?: 'h3' | 'h2';
  /** turbo | balanced | thorough | verified | ironclad */
  scan?: 'turbo' | 'balanced' | 'thorough' | 'verified' | 'ironclad';
  /** Force a specific gateway ip:port (skips scanning) */
  peer?: string;
  /** off | light | firewall | balanced | gfw | aggressive — 'auto' = Aether default */
  noize?: 'auto' | 'off' | 'light' | 'firewall' | 'balanced' | 'gfw' | 'aggressive';
  /** HTTP/3 handshake prefix: auto (default) | stun | quic-v2 | off */
  opener?: 'auto' | 'stun' | 'quic-v2' | 'off';
  /** v4 (default) | v6 | both — ignored when handshakeVia is set */
  ip?: 'v4' | 'v6' | 'both';
  /** Exit-country filter, e.g. "DE,SE" (allow only) or "!IR,RU" (block). Empty = off. */
  exitLoc?: string;
  /** HTTP/3 handshake via helper abroad: CC like "DE", or socks5:// URL */
  handshakeVia?: string;
  /** Destinations bypassing the tunnel (comma list) */
  routeDirect?: string;
  /** Carry Tor inside the tunnel */
  tor?: boolean;
  /** Carry Psiphon inside the tunnel */
  psiphon?: boolean;
  /** Fragment the TLS ClientHello (helps against SNI-based resets) */
  fragment?: boolean;
  /** Dial via an existing local proxy (socks5://host:port) — for networks
   *  where the Cloudflare WARP API itself is blocked (Iran) */
  upstream?: string;
  /** Raw extra CLI flags, whitespace-separated, appended verbatim */
  extraArgs?: string;
}

export interface ProxyNode {
  id: string;
  name: string;
  country: string;
  city: string;
  region: 'Europe' | 'Middle East' | 'Asia' | 'North America' | 'Other';
  protocol: ProtocolType;
  core: CoreEngine;
  host: string;
  port: number;
  latencyMs: number;
  lossPercent: number;
  loadPercent: number;
  gamingReady: boolean;
  source?: ImportSource;
  subscriptionId?: string;
  uri?: string;
  rawConfig?: string;
  manualFields?: ManualProtocolFields;
  isCustom?: boolean;
  aether?: AetherOptions;
}

export interface SubscriptionSource {
  id: string;
  name: string;
  url: string;
  userAgent: 'sing-box' | 'xray' | 'clash';
  updateIntervalHours: number;
  lastUpdated: string;
  nodeCount: number;
  usedGb: number;
  totalGb: number;
}

export interface CustomRule {
  id: string;
  listType: 'include' | 'exclude' | 'block';
  type: 'domain' | 'geosite' | 'cidr' | 'process';
  pattern: string;
  note: string;
}

export interface LogEntry {
  id: string;
  timestamp: string;
  level: 'INFO' | 'WARN' | 'ERROR' | 'DEBUG';
  module: string;
  message: string;
}

export interface ProxySettings {
  localHost: string;
  localPort: number;
  coreEngine: CoreEngine;
  tunMode: 'wintun' | 'windivert' | 'system-proxy';
  tunMtu: number;
  tunAddress: string;
  routingMode: RoutingMode;
  autoResetListener: boolean;

  dnsMode: 'split-dns' | 'remote-dns' | 'direct-dns';
  /** Remote DoH resolver queried through the tunnel. */
  remoteDns: string;
  /** Direct resolver (IP/host) for non-tunnel names. */
  directDns: string;
  /** Transport for the direct resolver. */
  directDnsStrategy: 'udp' | 'tcp' | 'tcp-udp';
  udpQuicForward: boolean;
  lanBypass: boolean;
  ipv6Protection: boolean;
  killSwitch: boolean;
  stripDefaultRouteInSplit: boolean;

  healthCheckEnabled: boolean;
  healthCheckHost: string;
  healthCheckIntervalSec: number;
  autoReconnect: boolean;

  language: Language;
  startWithWindows: boolean;
  minimizeToTray: boolean;
  trayNotifications: boolean;
  runAsAdmin: boolean;
  autoCheckUpdates: boolean;
  sanitizeLogs: boolean;
}
