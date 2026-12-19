// Typed wrappers around the Tauri backend commands.
import { invoke as tauriInvoke } from '@tauri-apps/api/core';

// ⚠ TEMP-DEMO — README screenshots only. Remove this whole block before commit.
const inBrowser = !('__TAURI_INTERNALS__' in window);
const _now = Date.now();
const DEMO_NODES: ProxyNode[] = [
  { id: 'n1', name: 'Frankfurt DE-01', country: 'DE', city: 'Frankfurt', region: 'Europe', protocol: 'VLESS', core: 'xray', host: 'de-fra-01.example.net', port: 443, latencyMs: 38, lossPercent: 0, loadPercent: 22, gamingReady: true, source: 'subscription', subscriptionId: 's1' },
  { id: 'n2', name: 'Amsterdam NL-02', country: 'NL', city: 'Amsterdam', region: 'Europe', protocol: 'Hysteria 2', core: 'sing-box', host: 'nl-ams-02.example.net', port: 8443, latencyMs: 45, lossPercent: 0, loadPercent: 31, gamingReady: true, source: 'subscription', subscriptionId: 's1' },
  { id: 'n3', name: 'Helsinki FI-03', country: 'FI', city: 'Helsinki', region: 'Europe', protocol: 'WireGuard', core: 'sing-box', host: 'fi-hel-03.example.net', port: 51820, latencyMs: 52, lossPercent: 0, loadPercent: 12, gamingReady: true, source: 'subscription', subscriptionId: 's1' },
  { id: 'n4', name: 'Istanbul TR-04', country: 'TR', city: 'Istanbul', region: 'Middle East', protocol: 'VMess', core: 'xray', host: 'tr-ist-04.example.net', port: 443, latencyMs: 87, lossPercent: 1, loadPercent: 44, gamingReady: false, source: 'subscription', subscriptionId: 's1' },
  { id: 'n5', name: 'Paris FR-05', country: 'FR', city: 'Paris', region: 'Europe', protocol: 'Shadowsocks', core: 'sing-box', host: 'fr-par-05.example.net', port: 8388, latencyMs: 121, lossPercent: 0, loadPercent: 58, gamingReady: false, source: 'subscription', subscriptionId: 's1' },
  { id: 'n6', name: 'Dubai AE-06', country: 'AE', city: 'Dubai', region: 'Middle East', protocol: 'Trojan', core: 'xray', host: 'ae-dxb-06.example.net', port: 443, latencyMs: 165, lossPercent: 2, loadPercent: 37, gamingReady: false, source: 'subscription', subscriptionId: 's1' },
];
const DEMO_FULL: FullState = {
  store: {
    nodes: DEMO_NODES,
    subscriptions: [
      { id: 's1', name: 'PeditX Sub', url: 'https://sub.example.vip/sub?token=abc123', userAgent: 'sing-box', updateIntervalHours: 12, lastUpdated: '2026-12-19 09:12', nodeCount: 6, usedGb: 18.4, totalGb: 60 },
    ],
    customServices: [],
    appRules: {
      cs2: { action: 'proxy', udpBoost: true, bytesDown: 1240000000, bytesUp: 86000000 },
      discord: { action: 'proxy', udpBoost: true, bytesDown: 310000000, bytesUp: 95000000 },
      telegram: { action: 'direct', udpBoost: false, bytesDown: 54000000, bytesUp: 12000000 },
    },
    customRules: [
      { id: 'r1', listType: 'block', type: 'domain', pattern: 'doubleclick.net', note: 'Ad domains' },
      { id: 'r2', listType: 'include', type: 'geosite', pattern: 'ir', note: 'Iranian sites' },
    ],
    settings: {
      localHost: '127.0.0.1', localPort: 2080, coreEngine: 'sing-box', tunMode: 'wintun',
      tunMtu: 1400, tunAddress: '172.19.0.1/30', routingMode: 'split', autoResetListener: true,
      dnsMode: 'split-dns', remoteDns: 'https://1.1.1.1/dns-query', udpQuicForward: true,
      lanBypass: true, ipv6Protection: true, killSwitch: false, stripDefaultRouteInSplit: true,
      healthCheckEnabled: true, healthCheckHost: 'cloudflare.com:443', healthCheckIntervalSec: 30,
      autoReconnect: true, language: 'en', startWithWindows: false, minimizeToTray: true,
      trayNotifications: true, runAsAdmin: true, autoCheckUpdates: true, sanitizeLogs: true,
    },
    activeNodeId: 'n1',
  },
  status: { status: 'connected', nodeId: 'n1', nodeName: 'Frankfurt DE-01', core: 'xray', startedAtMs: _now - 62 * 60 * 1000, error: null, exitIp: '185.3.94.102', exitCountry: 'Germany', localSocks: 2080, localHttp: 2081 },
  health: { googleMs: 42, cloudflareMs: 18, custom: [], checking: false, exitIp: '185.3.94.102', exitCountry: 'Germany', checkedAtMs: _now - 30000 },
  proxyAddr: '127.0.0.1:2080',
  logs: [
    { id: 'l6', timestamp: '09:41:02', level: 'INFO', module: 'proxy', message: 'SOCKS5 client connected from 127.0.0.1:54312' },
    { id: 'l5', timestamp: '09:40:58', level: 'INFO', module: 'engine', message: 'xray-core started (config generated from node n1)' },
    { id: 'l4', timestamp: '09:40:57', level: 'INFO', module: 'connect', message: 'Tunnel up via Frankfurt DE-01 (VLESS / Reality)' },
    { id: 'l3', timestamp: '09:40:56', level: 'INFO', module: 'connect', message: 'Mixed proxy listening on 127.0.0.1:2080 (SOCKS5+HTTP, UDP associate enabled)' },
    { id: 'l2', timestamp: '09:12:33', level: 'INFO', module: 'subscription', message: 'Synced "PeditX Sub": 6 nodes, +2 new, -0 removed' },
    { id: 'l1', timestamp: '09:12:30', level: 'WARN', module: 'subscription', message: '2 nodes skipped (unsupported protocol: openvpn)' },
  ],
  dataDir: 'C:/Users/peditx/AppData/Roaming/ir.peditx.px2proxy',
};
function demoValue(cmd: string): unknown {
  switch (cmd) {
    case 'get_logs': return DEMO_FULL.logs;
    case 'connect': return DEMO_FULL.status;
    case 'health_check': return DEMO_FULL.health;
    case 'probe_all': return DEMO_NODES.map((n) => ({ nodeId: n.id, latencyMs: n.latencyMs, lossPercent: n.lossPercent, ok: true, error: null }));
    case 'core_status': return [
      { engine: 'sing-box', bin: 'sing-box.exe', installed: true, path: 'C:/Users/peditx/AppData/Roaming/ir.peditx.px2proxy/cores/sing-box.exe' },
      { engine: 'xray', bin: 'xray.exe', installed: true, path: 'C:/Users/peditx/AppData/Roaming/ir.peditx.px2proxy/cores/xray.exe' },
    ];
    case 'install_core_cmd': return 'C:/Users/peditx/AppData/Roaming/ir.peditx.px2proxy/cores/xray.exe';
    default: return DEMO_FULL;
  }
}
const invoke = ((cmd: string, args?: Record<string, unknown>) =>
  inBrowser ? Promise.resolve(demoValue(cmd)) : tauriInvoke(cmd, args)) as typeof tauriInvoke;
// ⚠ END TEMP-DEMO
import type {
  AppRuleState,
  CustomRule,
  LogEntry,
  ProxyNode,
  ProxySettings,
  RoutingAction,
  ServiceApp,
  SubscriptionSource,
} from './types/proxy';

export type ConnStatus = 'idle' | 'connecting' | 'connected' | 'error';

export interface ConnStatusPayload {
  status: ConnStatus;
  nodeId: string | null;
  nodeName: string | null;
  core: string | null;
  startedAtMs: number | null;
  error: string | null;
  exitIp: string | null;
  exitCountry: string | null;
  localSocks: number | null;
  localHttp: number | null;
}

export interface HealthSnapshot {
  googleMs: number | null;
  cloudflareMs: number | null;
  custom: Array<[string, number | null]>;
  checking: boolean;
  exitIp: string | null;
  exitCountry: string | null;
  checkedAtMs: number | null;
}

export interface ProbeResult {
  nodeId: string;
  latencyMs: number;
  lossPercent: number;
  ok: boolean;
  error: string | null;
}

export interface DetectedApp {
  id: string;
  name: string;
  executable: string;
  path: string | null;
  category: string;
  running: boolean;
  pid: number | null;
  matchedServiceId: string | null;
}

export interface ImportResult {
  nodes: ProxyNode[];
  subscription: SubscriptionSource | null;
  skipped: number;
  warnings: string[];
}

export interface StoreShape {
  nodes: ProxyNode[];
  subscriptions: SubscriptionSource[];
  customServices: ServiceApp[];
  appRules: Record<string, AppRuleState>;
  customRules: CustomRule[];
  settings: ProxySettings;
  activeNodeId: string;
}

export interface FullState {
  store: StoreShape;
  status: ConnStatusPayload;
  health: HealthSnapshot;
  proxyAddr: string | null;
  logs: LogEntry[];
  dataDir: string;
}

export const api = {
  getState: () => invoke<FullState>('get_state'),
  getLogs: () => invoke<LogEntry[]>('get_logs'),
  clearLogs: () => invoke<void>('clear_logs'),

  saveNode: (node: ProxyNode) => invoke<FullState>('save_node', { node }),
  deleteNode: (id: string) => invoke<FullState>('delete_node', { id }),
  setActiveNode: (id: string) => invoke<FullState>('set_active_node', { id }),

  importText: (text: string) => invoke<ImportResult>('import_text', { text }),
  importFile: (path: string) => invoke<ImportResult>('import_file', { path }),
  addSubscription: (url: string, name: string | null, userAgent: string, intervalHours: number | null) =>
    invoke<ImportResult>('add_subscription', { url, name, userAgent, intervalHours }),
  syncSubscription: (subId: string) => invoke<ImportResult>('sync_subscription', { subId }),
  deleteSubscription: (subId: string) => invoke<FullState>('delete_subscription', { subId }),

  connect: (nodeId: string | null) => invoke<ConnStatusPayload>('connect', { nodeId }),
  disconnect: () => invoke<ConnStatusPayload>('disconnect'),
  healthCheck: () => invoke<HealthSnapshot>('health_check'),
  probeAll: () => invoke<ProbeResult[]>('probe_all'),

  setAppRule: (id: string, action: RoutingAction, udpBoost: boolean | null) =>
    invoke<FullState>('set_app_rule', { id, action, udpBoost }),
  bulkAppRule: (ids: string[], action: RoutingAction) =>
    invoke<FullState>('bulk_app_rule', { ids, action }),
  addCustomApp: (app: ServiceApp) => invoke<FullState>('add_custom_app', { app }),
  deleteCustomApp: (id: string) => invoke<FullState>('delete_custom_app', { id }),
  detectApps: (catalog: ServiceApp[]) => invoke<DetectedApp[]>('detect_apps', { catalog }),

  addRule: (rule: CustomRule) => invoke<FullState>('add_rule', { rule }),
  deleteRule: (id: string) => invoke<FullState>('delete_rule', { id }),

  updateSettings: (patch: Record<string, unknown>) =>
    invoke<FullState>('update_settings', { patch }),
  exportBackup: (path: string) => invoke<void>('export_backup', { path }),
  importBackup: (path: string) => invoke<FullState>('import_backup', { path }),
  resetDefaults: () => invoke<FullState>('reset_defaults'),

  installCore: (engine: string) => invoke<string>('install_core_cmd', { engine }),
  coreStatus: () =>
    invoke<Array<{ engine: string; bin: string; installed: boolean; path: string | null }>>(
      'core_status',
    ),
};