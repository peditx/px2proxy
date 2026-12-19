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
  | 'settings'
  | 'help';

export type CoreEngine = 'sing-box' | 'xray' | 'openvpn' | 'wireguard' | 'hysteria2';

export type ProtocolType =
  | 'VLESS'
  | 'VMess'
  | 'Hysteria 2'
  | 'Trojan'
  | 'WireGuard'
  | 'OpenVPN'
  | 'L2TP/IPsec'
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
  isCustom?: boolean;
}

export interface AppRuleState {
  action: RoutingAction;
  udpBoost: boolean;
  bytesDown: number;
  bytesUp: number;
}

export interface ManualProtocolFields {
  uuid?: string;
  password?: string;
  username?: string;
  flow?: string;
  alterId?: number;
  transport?: 'tcp' | 'ws' | 'grpc' | 'h2' | 'udp';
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
  ipsecPsk?: string;
  allowInsecure?: boolean;
  udpAssociate?: boolean;
}

export interface ProxyNode {
  id: string;
  name: string;
  country: string;
  city: string;
  region: 'Europe' | 'Middle East' | 'Asia' | 'North America';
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
  remoteDns: string;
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
