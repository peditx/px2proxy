// Typed wrappers around the Tauri backend commands.
import { invoke as tauriInvoke } from '@tauri-apps/api/core';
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


// ---------------------------------------------------------------------------
// Transport: desktop webview -> Tauri invoke; LAN Remote browser -> HTTP
// POST /api/<command> on the same origin that served this UI. Every api.*
// wrapper below is unchanged; only this shim switches.
// ---------------------------------------------------------------------------
export const isRemote =
  typeof window !== 'undefined' && !('__TAURI_INTERNALS__' in window);

const TOKEN_KEY = 'px2proxy-remote-token';
function remoteToken(): string {
  try {
    const fromUrl = new URLSearchParams(window.location.search).get('token');
    if (fromUrl) {
      sessionStorage.setItem(TOKEN_KEY, fromUrl);
      // Keep the token out of the visible URL/history after bootstrap.
      const url = new URL(window.location.href);
      url.searchParams.delete('token');
      window.history.replaceState(null, '', url.toString());
      return fromUrl;
    }
    return sessionStorage.getItem(TOKEN_KEY) ?? '';
  } catch {
    return '';
  }
}

async function invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (!isRemote) return tauriInvoke<T>(cmd, args);
  const token = remoteToken();
  const res = await fetch(`/api/${cmd}`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { 'X-Px2-Token': token } : {}),
    },
    body: JSON.stringify(args ?? {}),
  });
  if (res.status === 401) {
    // Typed the address by hand instead of scanning the QR (which
    // carries the token): ask once, remember, retry — instead of a
    // silently broken UI.
    const entered = window.prompt('Remote token required / توکن ریموت را وارد کن:');
    if (entered) {
      try { sessionStorage.setItem(TOKEN_KEY, entered.trim()); } catch { /* ignore */ }
      return invoke<T>(cmd, args);
    }
  }
  const data = (await res.json().catch(() => ({}))) as {
    result?: T;
    error?: string;
  };
  if (!res.ok || data.error) {
    throw new Error(data.error ?? `remote request failed (${res.status})`);
  }
  return data.result as T;
}

export interface RemoteStatus {
  enabled: boolean;
  running: boolean;
  port: number;
  urls: string[];
  /** Detected candidate hosts: LAN IPs + hostname.local + hostname. */
  hosts: string[];
  /** Persisted user choice ('' = not chosen yet). Never auto-changed. */
  chosenHost: string;
  /** Stable URL built from the chosen host (or first detected host). */
  chosenUrl: string;
  /** False when the chosen host is no longer detected (warn, don't switch). */
  chosenAvailable: boolean;
  /** HTTPS (local CA) enabled; urls/chosenUrl follow this scheme. */
  https: boolean;
  /** Plain-HTTP CA download URL for phone bootstrap ('' when https off). */
  caUrl: string;
  tokenRequired: boolean;
  error: string | null;
  firewall: string | null;
  diagnostics: string[];
  lastClient: string;
}

/** Browser download helper for remote exports (no native save dialog). */
export function downloadText(filename: string, text: string): void {
  const url = URL.createObjectURL(new Blob([text], { type: 'text/plain;charset=utf-8' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export interface ConsoleStatus {
  enabled: boolean;
  running: boolean;
  pid: number | null;
  httpPort: number;
  dnsPort: number;
  dnsRunning: boolean;
  hosts: string[];
  selectedNodeId: string;
  selectedNodeName: string;
  socksPort: number | null;
  upstreamReady: boolean;
  error: string | null;
  firewall: string | null;
}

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
  killSwitchError?: string | null;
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
  stable: boolean;
  jitterMs: number;
  udpLossPercent: number;
  stabilityRounds: number;
  error: string | null;
  tcpingMs: number | null;
  exitIp: string | null;
  detectedCountry: string | null;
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
  nodeFavorites?: string[];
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

// One tunnel core's state (backend `core_status`). `version` is the
// installed binary's self-reported version (null when not installed or
// unreadable); `pinnedTag` is the release px2proxy pins/downloads;
// `versionOk` is true when the installed binary matches the pin.
export interface CoreStatusEntry {
  engine: string;
  bin: string;
  installed: boolean;
  path: string | null;
  pinnedTag?: string | null;
  version?: string | null;
  versionOk?: boolean;
}

// Result of a per-core update check (backend `check_core_update`).
// `latestTag` is the newest upstream release tag; `updateAvailable` is
// true when it differs from the installed version. Fields are optional
// so an older backend payload still renders.
export interface CoreUpdateInfo {
  engine: string;
  installedVersion?: string | null;
  pinnedTag?: string | null;
  latestTag?: string | null;
  updateAvailable: boolean;
}

/** Chunked File -> base64 (no data: prefix), safe for multi-MB cores. */
export async function fileToBase64(file: File): Promise<string> {
  const buf = new Uint8Array(await file.arrayBuffer());
  let binary = '';
  const CHUNK = 0x8000;
  for (let i = 0; i < buf.length; i += CHUNK) {
    binary += String.fromCharCode(...buf.subarray(i, i + CHUNK));
  }
  return btoa(binary);
}

export const api = {
  getState: () => invoke<FullState>('get_state'),
  getLogs: () => invoke<LogEntry[]>('get_logs'),
  getStatus: () => invoke<ConnStatusPayload>('get_status'),
  clearLogs: () => invoke<void>('clear_logs'),
  openExternal: (url: string) =>
    isRemote
      ? Promise.resolve(window.open(url, '_blank', 'noreferrer')).then(() => undefined)
      : invoke<void>('open_external_url', { url }),
  getRemoteStatus: () => invoke<RemoteStatus>('get_remote_status'),
  getConsoleStatus: () => invoke<ConsoleStatus>('get_console_status'),

  saveNode: (node: ProxyNode) => invoke<FullState>('save_node', { node }),
  deleteNode: (id: string) => invoke<FullState>('delete_node', { id }),
  setActiveNode: (id: string) => invoke<FullState>('set_active_node', { id }),

  importText: (text: string) => invoke<ImportResult>('import_text', { text }),
  importFile: (path: string) => invoke<ImportResult>('import_file', { path }),
  addSubscription: (url: string, name: string | null, userAgent: string, intervalHours: number | null) =>
    invoke<ImportResult>('add_subscription', { url, name, userAgent, intervalHours }),
  syncSubscription: (subId: string) => invoke<ImportResult>('sync_subscription', { subId }),
  deleteSubscription: (subId: string) => invoke<FullState>('delete_subscription', { subId }),
  setSubscriptionCountry: (subId: string, country: string | null) =>
    invoke<FullState>('set_subscription_country', { subId, country }),

  connect: (nodeId: string | null) => invoke<ConnStatusPayload>('connect', { nodeId }),
  disconnect: () => invoke<ConnStatusPayload>('disconnect'),
  forceDisconnect: () => invoke<ConnStatusPayload>('force_disconnect'),
  healthCheck: () => invoke<HealthSnapshot>('health_check'),
  pingReference: () => invoke<number | null>('ping_reference'),
  probeNode: (nodeId: string) => invoke<ProbeResult>('probe_node_cmd', { nodeId }),
  probeAll: () => invoke<ProbeResult[]>('probe_all'),
  probeProgress: () => invoke<{running:boolean;done:number;total:number;cancelled:boolean}>('probe_progress'),
  cancelProbe: () => invoke<void>('cancel_probe'),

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
  toggleNodeFavorite: (id: string) => invoke<FullState>('toggle_node_favorite', { id }),

  addRule: (rule: CustomRule) => invoke<FullState>('add_rule', { rule }),
  deleteRule: (id: string) => invoke<FullState>('delete_rule', { id }),

  updateSettings: (patch: Record<string, unknown>) =>
    invoke<FullState>('update_settings', { patch }),
  exportBackup: (path: string) => invoke<void>('export_backup', { path }),
  importBackup: (path: string) => invoke<FullState>('import_backup', { path }),
  resetDefaults: () => invoke<FullState>('reset_defaults'),

  installCore: (engine: string) => invoke<string>('install_core_cmd', { engine }),
  coreStatus: () => invoke<CoreStatusEntry[]>('core_status'),
  // Import a core the user already has (release .zip or bare .exe),
  // e.g. downloaded elsewhere when GitHub is unreachable. Desktop
  // passes the picked file's path; Remote (browser, no local path)
  // uploads the bytes base64-encoded. Both resolve to the installed
  // binary path, like installCore.
  importCoreFromFile: (engine: string, path: string) =>
    invoke<string>('import_core_from_file', { engine, path }),
  importCoreBytes: (engine: string, fileName: string, dataBase64: string) =>
    invoke<string>('import_core_bytes', { engine, fileName, dataBase64 }),
  // Check upstream for a newer core release, then download/install it.
  // updateCore resolves to the installed binary path.
  checkCoreUpdate: (engine: string) =>
    invoke<CoreUpdateInfo>('check_core_update', { engine }),
  updateCore: (engine: string) => invoke<string>('update_core', { engine }),

  loadIconCache: () => invoke<Record<string, string>>('load_icon_cache'),
  cacheIcons: (entries: IconCacheEntry[], force: boolean) =>
    invoke<Record<string, string>>('cache_icons', { entries, force }),

  fetchArtwork: (id: string, urls: string[], wikiTitle?: string, name?: string, domain?: string, steamAppId?: number) =>
    invoke<string | null>('fetch_artwork', { id, urls, wikiTitle: wikiTitle ?? null, name: name ?? null, domain: domain ?? null, steamAppId: steamAppId ?? null }),
  getCustomArtwork: () => invoke<Record<string,{icon?:string;poster?:string}>>('get_custom_artwork'),
  setCustomArtwork: (id:string,kind:'icon'|'poster',dataBase64:string|null,url:string|null) =>
    invoke<string>('set_custom_artwork',{id,kind,dataBase64,url}),
  resetCustomArtwork: (id:string,kind:'icon'|'poster'|null) =>
    invoke<void>('reset_custom_artwork',{id,kind}),
  setCatalog: (services: ServiceApp[]) => invoke<void>('set_catalog', { services }),
  getEngineStats: () => invoke<WdStats | null>('get_engine_stats'),
  isAdmin: () => invoke<boolean>('is_admin'),
  restartAsAdmin: () => invoke<void>('restart_as_admin'),
  checkUpdates: () => invoke<UpdateInfo>('check_updates'),

  runDiagnostics: () => invoke<DiagnosticsReport>('run_diagnostics'),
  exportDiagnostics: (path: string) => invoke<void>('export_diagnostics', { path }),
  getDiagnosticsBundle: () => invoke<string>('get_diagnostics_bundle'),
};