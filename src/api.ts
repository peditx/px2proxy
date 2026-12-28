// Typed wrappers around the Tauri backend commands.
import { invoke } from '@tauri-apps/api/core';
import type {
  AppRoutingMode,
  AppRuleState,
  ProtocolRoute,
  CustomRule,
  LogEntry,
  ProxyNode,
  ProxySettings,
  RoutingAction,
  ServiceApp,
  SubscriptionSource,
} from './types/proxy';

export type ConnStatus = 'idle' | 'connecting' | 'connected' | 'reconnecting' | 'error';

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
  /** SOCKS5 port per running node id (only nodes currently up are present). */
  nodeSocks: Record<string, number>;
  /** Real gate-probe latency; null until verified end-to-end. */
  latencyMs: number | null;
  /** Why a needed node is not running (node id -> reason). Nodes absent
   *  from both nodeSocks and nodeErrors while connected were not needed
   *  (not active/assigned) and were never started. */
  nodeErrors?: Record<string, string>;
  /** DNS mode/resolvers/path in effect for this session. */
  dnsMode?: string | null;
  dnsRemote?: string | null;
  dnsDirect?: string | null;
  dnsPath?: string | null;
  /** Auto-reconnect progress while status is 'reconnecting'. */
  reconnectAttempt?: number;
  reconnectReason?: string | null;
  /** True while the kill switch is actively dropping routed traffic. */
  killSwitchActive?: boolean;
  /** Per-app bytes for the current session only (absent on older payloads). */
  appTraffic?: AppTrafficStat[];
  /** Why session traffic is unavailable in this engine/mode, if so. */
  appTrafficNote?: string | null;
}

export interface AppTrafficStat {
  serviceId: string;
  bytesUp: number;
  bytesDown: number;
}

export interface DiagnosticsDns {
  mode: string | null;
  remote: string | null;
  direct: string | null;
  path: string | null;
  remoteAnswers: string[];
  directAnswers: string[];
  remoteOk: boolean;
  directOk: boolean;
  leakSuspected: boolean;
  detail: string | null;
}

export interface DiagnosticsNode {
  nodeId: string;
  name: string;
  running: boolean;
  socksPort: number | null;
  exitIp: string | null;
  country: string | null;
  latencyMs: number | null;
  udpOk: boolean | null;
  udpMs: number | null;
  error: string | null;
}

export interface DiagnosticsReport {
  checkedAtMs: number;
  connected: boolean;
  directExitIp: string | null;
  directCountry: string | null;
  dns: DiagnosticsDns;
  nodes: DiagnosticsNode[];
  notes: string[];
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
  udpOk: boolean;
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
  favorites: string[];
  /** Persisted SOCKS5 port assignment per node id. */
  nodeSocksPorts: Record<string, number>;
}

export interface FullState {
  store: StoreShape;
  status: ConnStatusPayload;
  health: HealthSnapshot;
  proxyAddr: string | null;
  logs: LogEntry[];
  dataDir: string;
}

export interface IconCacheEntry {
  id: string;
  urls: string[];
}

// Live stats of the WinDivert per-app engine (backend `get_engine_stats`).
export interface WdStats {
  active: boolean;
  mode: string;
  proxiedUp: number;
  proxiedDown: number;
  directPackets: number;
  blockedPackets: number;
  injectedPackets: number;
  injectErrors: number;
  queueDrops: number;
  tcpRedirected: number;
  tcpConnections: number;
  udpFlows: number;
  perProcess: Array<{ exe: string; bytesUp: number; bytesDown: number }>;
}

// Result of a GitHub releases check (backend `check_updates`).
export interface UpdateInfo {
  current: string;
  latest: string | null;
  available: boolean;
  downloadUrl: string | null;
}

export const api = {
  getState: () => invoke<FullState>('get_state'),
  getLogs: () => invoke<LogEntry[]>('get_logs'),
  getStatus: () => invoke<ConnStatusPayload>('get_status'),
  clearLogs: () => invoke<void>('clear_logs'),
  openExternal: (url: string) => invoke<void>('open_external_url', { url }),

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
  pingReference: () => invoke<number | null>('ping_reference'),
  probeAll: () => invoke<ProbeResult[]>('probe_all'),

  // nodeId null/omitted clears the per-app config assignment (default/active
  // node); callers that only change action/udpBoost must pass the app's
  // current nodeId through so the assignment is preserved.
  setAppRule: (
    id: string,
    action: RoutingAction,
    udpBoost: boolean | null,
    nodeId?: string | null,
    routingMode?: AppRoutingMode | null,
    tcpRoute?: ProtocolRoute | null,
    udpRoute?: ProtocolRoute | null,
    tcpNodeId?: string | null,
    udpNodeId?: string | null,
  ) =>
    invoke<FullState>('set_app_rule', {
      id,
      action,
      udpBoost,
      nodeId: nodeId ?? null,
      routingMode: routingMode ?? null,
      tcpRoute: tcpRoute ?? null,
      udpRoute: udpRoute ?? null,
      tcpNodeId: tcpNodeId ?? null,
      udpNodeId: udpNodeId ?? null,
    }),
  bulkAppRule: (ids: string[], action: RoutingAction) =>
    invoke<FullState>('bulk_app_rule', { ids, action }),
  addCustomApp: (app: ServiceApp) => invoke<FullState>('add_custom_app', { app }),
  deleteCustomApp: (id: string) => invoke<FullState>('delete_custom_app', { id }),
  detectApps: (catalog: ServiceApp[]) => invoke<DetectedApp[]>('detect_apps', { catalog }),
  scanFolder: (path: string, catalog: ServiceApp[]) =>
    invoke<DetectedApp[]>('scan_folder', { path, catalog }),

  toggleFavorite: (id: string) => invoke<FullState>('toggle_favorite', { id }),
  addFavorites: (ids: string[]) => invoke<FullState>('add_favorites', { ids }),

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

  loadIconCache: () => invoke<Record<string, string>>('load_icon_cache'),
  cacheIcons: (entries: IconCacheEntry[], force: boolean) =>
    invoke<Record<string, string>>('cache_icons', { entries, force }),

  setCatalog: (services: ServiceApp[]) => invoke<void>('set_catalog', { services }),
  getEngineStats: () => invoke<WdStats | null>('get_engine_stats'),
  isAdmin: () => invoke<boolean>('is_admin'),
  restartAsAdmin: () => invoke<void>('restart_as_admin'),
  checkUpdates: () => invoke<UpdateInfo>('check_updates'),

  runDiagnostics: () => invoke<DiagnosticsReport>('run_diagnostics'),
  exportDiagnostics: (path: string) => invoke<void>('export_diagnostics', { path }),
  getDiagnosticsBundle: () => invoke<string>('get_diagnostics_bundle'),
};