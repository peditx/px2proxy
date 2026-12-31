import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  Gamepad2,
  HelpCircle,
  LayoutDashboard,
  Minus,
  Power,
  RefreshCw,
  Route,
  ScanSearch,
  ScrollText,
  Server,
  Settings,
  Shield,
  Square,
  Wifi,
  X,
} from 'lucide-react';
import { getCurrentWindow } from '@tauri-apps/api/window';
import { save } from '@tauri-apps/plugin-dialog';
import type {
  AppRoutingMode,
  AppRuleState,
  ProtocolRoute,
  CustomRule,
  LogEntry,
  ProxyNode,
  ProxySettings,
  RoutingAction,
  RoutingMode,
  ServiceApp,
  ServiceCategory,
  SubscriptionSource,
  ViewTab,
} from './types/proxy';
import { DEFAULT_SERVICES } from './data/services';
import { canonicalBuiltinId, dedupeServices, serviceIdentity } from './data/favorites';
import { pushCatalogWithRetry } from './data/catalog-push';
import { TRANSLATIONS } from './data/i18n';
import { applyProbeResult, formatPing, normalizePing } from './data/ping';
import { api, downloadText, isRemote, type ConnStatusPayload, type FullState, type WdStats } from './api';
import { OverviewView } from './components/OverviewView';
import { AppsCatalogView } from './components/AppsCatalogView';
import { NodesView } from './components/NodesView';
import { RoutingView } from './components/RoutingView';
import { LogsView } from './components/LogsView';
import { DiagnosticsView } from './components/DiagnosticsView';
import { SettingsView } from './components/SettingsView';
import { RemoteView } from './components/RemoteView';
import { ConsoleView } from './components/ConsoleView';
import { HelpView } from './components/HelpView';
import { ImportProfileModal } from './components/ImportProfileModal';
import { ScannerView } from './components/ScannerView';
import { resolveAutoIconCandidates } from './components/ServiceLogo';
import { IconCacheContext } from './iconCache';

// Mirrors the backend defaults so the UI renders sanely before get_state() resolves.
const DEFAULT_SETTINGS: ProxySettings = {
  localHost: '127.0.0.1',
  localPort: 2080,
  coreEngine: 'sing-box',
  tunMode: 'windivert',
  tunMtu: 1400,
  tunAddress: '172.19.0.1/30',
  routingMode: 'split',
  autoResetListener: true,
  dnsMode: 'split-dns',
  remoteDns: 'https://8.8.8.8/dns-query',
  directDns: '1.1.1.1',
  directDnsStrategy: 'tcp-udp',
  udpQuicForward: true,
  lanBypass: true,
  ipv6Protection: true,
  killSwitch: false,
  stripDefaultRouteInSplit: true,
  healthCheckEnabled: true,
  healthCheckHost: 'cloudflare.com:443',
  healthCheckIntervalSec: 30,
  autoReconnect: true,
  language: 'en',
  startWithWindows: false,
  minimizeToTray: true,
  trayNotifications: true,
  runAsAdmin: true,
  autoCheckUpdates: true,
  sanitizeLogs: true,
  remoteEnabled: true,
  remotePort: 9191,
  remoteHttps: false,
  remoteHost: '',
  remoteToken: '',
  consoleEnabled: false,
  consolePort: 9292,
  consoleDnsPort: 53,
  consoleNodeId: '',
};

const IDLE_STATUS: ConnStatusPayload = {
  status: 'idle',
  nodeId: null,
  nodeName: null,
  core: null,
  startedAtMs: null,
  error: null,
  exitIp: null,
  exitCountry: null,
  localSocks: null,
  localHttp: null,
  nodeSocks: {},
  latencyMs: null,
  nodeErrors: {},
};

// Display-only node shown until the user imports their first profile.
const PLACEHOLDER_NODE: ProxyNode = {
  id: '',
  name: 'No profile yet',
  country: '—',
  city: '—',
  region: 'Other',
  protocol: 'VLESS',
  core: 'sing-box',
  host: '',
  port: 0,
  latencyMs: 0,
  lossPercent: 0,
  loadPercent: 0,
  gamingReady: false,
};

export default function App() {
  const [activeTab, setActiveTab] = useState<ViewTab>('home');
  const [customServices, setCustomServices] = useState<ServiceApp[]>([]);
  const [appRules, setAppRules] = useState<Record<string, AppRuleState>>({});
  const [nodes, setNodes] = useState<ProxyNode[]>([]);
  const [subscriptions, setSubscriptions] = useState<SubscriptionSource[]>([]);
  const [activeNodeId, setActiveNodeId] = useState<string>('');
  const [customRules, setCustomRules] = useState<CustomRule[]>([]);
  const [settings, setSettings] = useState<ProxySettings>(DEFAULT_SETTINGS);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [globalImportOpen, setGlobalImportOpen] = useState(false);
  const [favorites, setFavorites] = useState<string[]>([]);
  const [nodeFavorites, setNodeFavorites] = useState<string[]>([]);
  const [iconCache, setIconCache] = useState<Record<string, string>>({});
  const [iconLoading, setIconLoading] = useState(false);
  const iconsInitialized = useRef(false);

  const [status, setStatus] = useState<ConnStatusPayload>(IDLE_STATUS);
  const [busy, setBusy] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [sessionSeconds, setSessionSeconds] = useState(0);
  // Real throughput: engine stats polled twice a second while connected,
  // stored as bytes/second deltas; the UI auto-scales B/KB/MB per second
  // so even small game traffic is visible (Mbps hid it as 0.0).
  const [throughputHistory, setThroughputHistory] = useState<Array<{ down: number; up: number }>>(
    Array.from({ length: 28 }, () => ({ down: 0, up: 0 })),
  );
  const [engineStats, setEngineStats] = useState<WdStats | null>(null);
  const [admin, setAdmin] = useState(false);
  const prevStats = useRef<{ up: number; down: number; at: number } | null>(null);
  const [healthStatus, setHealthStatus] = useState<{
    googleMs: number | null;
    cloudflareMs: number | null;
    checking: boolean;
    error: string | null;
  }>({ googleMs: null, cloudflareMs: null, checking: false, error: null });
  // Live reference ping for the Overview readout (real probe, every 5s).
  const [pingMs, setPingMs] = useState<number | null>(null);
  const [isProbing, setIsProbing] = useState(false);
  const [probingNodeId, setProbingNodeId] = useState<string | null>(null);
  const [probeProgress, setProbeProgress] = useState({done:0,total:0});
  const probingRef = useRef(false);
  const [windowNotice, setWindowNotice] = useState<string | null>(null);
  // Persistent connection error (never a silent failure / tiny toast).
  const [connectError, setConnectError] = useState<string | null>(null);
  const [pendingMutations, setPendingMutations] = useState(0);
  const pendingRef = useRef(0);
  const activeNodeIdRef = useRef('');
  const favoritesRef = useRef<string[]>([]);
  const connectTokenRef = useRef(0);
  const statusRef = useRef<ConnStatusPayload>(IDLE_STATUS);
  const mobileNavRef = useRef<HTMLElement | null>(null);
  // Persistent, dismissible action error: dashboard failures must never
  // be a 2.6s header hint the user can miss (or a silent no-op).
  const [actionError, setActionError] = useState<string | null>(null);
  const appRulesRef = useRef(appRules);
  appRulesRef.current = appRules;
  const settingsRef = useRef(settings);
  settingsRef.current = settings;
  const mutationQueue = useRef<Promise<unknown>>(Promise.resolve());
  // Serialize backend mutations: rapid dashboard clicks must not queue
  // N full tunnel restarts or revert each other via stale closures.
  const enqueueMutation = useCallback(<T,>(fn: () => Promise<T>): Promise<T> => {
    pendingRef.current += 1;
    setPendingMutations(pendingRef.current);
    const run = mutationQueue.current.then(fn, fn);
    mutationQueue.current = run.catch(() => undefined);
    return run.finally(() => {
      pendingRef.current = Math.max(0, pendingRef.current - 1);
      setPendingMutations(pendingRef.current);
    });
  }, []);

  const showWindowHint = useCallback((msg: string) => {
    setWindowNotice(msg);
    window.setTimeout(() => setWindowNotice(null), 2600);
  }, []);

  const showActionError = useCallback((e: unknown) => {
    setActionError(String(e));
  }, []);

  const applyFull = useCallback((fs: FullState) => {
    if (fs.status.status === 'error' && fs.status.error) setConnectError(fs.status.error);
    // While later optimistic clicks are still queued, an earlier
    // mutation's FullState must not revert them on screen (the exact
    // "selections are dead" symptom): keep the optimistic app rules /
    // settings / active node / favorites until the queue drains; the
    // final mutation's FullState is authoritative.
    const preserveOptimistic = pendingRef.current > 1;
    setCustomServices(fs.store.customServices);
    if (!preserveOptimistic) {
      appRulesRef.current = fs.store.appRules;
      setAppRules(fs.store.appRules);
      settingsRef.current = fs.store.settings;
      setSettings(fs.store.settings);
      activeNodeIdRef.current = fs.store.activeNodeId;
      setActiveNodeId(fs.store.activeNodeId);
      const dedupedFavorites = [...new Set((fs.store.favorites ?? []).filter(Boolean))];
      favoritesRef.current = dedupedFavorites;
      setFavorites(dedupedFavorites);
      setNodeFavorites([...new Set((fs.store.nodeFavorites ?? []).filter(Boolean))]);
    }
    setNodes(fs.store.nodes);
    setSubscriptions(fs.store.subscriptions);
    setCustomRules(fs.store.customRules);
    // A mutation's FullState can carry a status older than the 1s poll
    // (e.g. still Connecting after the gate already flipped Connected);
    // never let it resurrect the SYNC spinner.
    if (
      !(
        fs.status.status === 'connecting' &&
        (statusRef.current.status === 'connected' || statusRef.current.status === 'error')
      )
    ) {
      statusRef.current = fs.status;
      setStatus(fs.status);
    }
    setLogs(fs.logs);
    setLoaded(true);
  }, []);

  const reload = useCallback(async () => {
    try {
      applyFull(await api.getState());
    } catch (e) {
      showWindowHint(String(e));
    }
  }, [applyFull, showWindowHint]);

  // Initial load + log polling (backend is the single source of truth).
  useEffect(() => {
    void reload();
    const t = window.setInterval(() => {
      void api.getLogs().then(setLogs).catch(() => undefined);
    }, 2500);
    // Live connection status: the backend gate flips Connecting ->
    // Connected/Error asynchronously and a core can die later; without
    // polling the UI would keep showing a stale Connected forever.
    const st = window.setInterval(() => {
      void api
        .getStatus()
        .then((s) => {
          statusRef.current = s;
          setStatus(s);
          if (s.status === 'error' && s.error) setConnectError(s.error);
          if (s.status === 'connected' || s.status === 'reconnecting') setConnectError(null);
        })
        .catch((e) => setConnectError(`status unavailable: ${String(e)}`));
    }, 1000);
    return () => {
      window.clearInterval(t);
      window.clearInterval(st);
    };
  }, [reload]);

  const allServices = useMemo(() => {
    // Built-ins first; a scanned custom duplicate (e.g. Discord.exe from a
    // PC scan) must never shadow the built-in service/rule for that exe.
    const builtinIds = new Set(DEFAULT_SERVICES.map((s) => s.id));
    const builtinExe = new Set(DEFAULT_SERVICES.flatMap((s) => s.executables.map((e) => e.toLowerCase())));
    const custom = customServices.filter((s) => !builtinIds.has(s.id)
      && !s.executables.some((e) => builtinExe.has(e.toLowerCase())));
    return [...DEFAULT_SERVICES, ...custom];
  }, [customServices]);

  const activeNode = useMemo(
    () => nodes.find((n) => n.id === activeNodeId) ?? nodes[0] ?? PLACEHOLDER_NODE,
    [nodes, activeNodeId],
  );

  const routedCount = useMemo(
    () => allServices.filter((s) => appRules[s.id]?.action === 'proxy').length,
    [allServices, appRules],
  );

  const t = TRANSLATIONS[settings.language];
  const isConnected = status.status === 'connected';
  const isReconnecting = status.status === 'reconnecting';
  const isConnecting = status.status === 'connecting' || isReconnecting || busy;

  useEffect(() => {
    document.documentElement.dir = settings.language === 'fa' ? 'rtl' : 'ltr';
    document.documentElement.lang = settings.language;
  }, [settings.language]);

  // Installed-PWA (standalone) sizing: index.css pins the shell to the
  // screen edges (fixed inset:0) under @media (display-mode:
  // standalone), but older iOS home-screen apps don't match that query
  // — they only expose the non-standard navigator.standalone. The
  // inline script in index.html mirrors both onto <html> before first
  // paint; keep it current here if the display mode changes while the
  // app is open (installed mid-session, foldable posture change).
  useEffect(() => {
    const query = window.matchMedia('(display-mode: standalone)');
    const apply = () => {
      const standalone =
        query.matches ||
        (window.navigator as Navigator & { standalone?: boolean }).standalone === true;
      document.documentElement.classList.toggle('standalone', standalone);
    };
    apply();
    query.addEventListener('change', apply);
    return () => query.removeEventListener('change', apply);
  }, []);

  // Session timer counts from the backend-provided start time.
  useEffect(() => {
    if (!isConnected || !status.startedAtMs) {
      setSessionSeconds(0);
      return;
    }
    const start = status.startedAtMs;
    const tick = () =>
      setSessionSeconds(Math.max(0, Math.floor((Date.now() - start) / 1000)));
    tick();
    const timer = window.setInterval(tick, 1000);
    return () => window.clearInterval(timer);
  }, [isConnected, status.startedAtMs]);

  // Real elevation state (the WinDivert driver needs Administrator).
  useEffect(() => {
    void api.isAdmin().then(setAdmin).catch(() => undefined);
  }, []);

  // Live throughput from the per-app engine (real bytes, not a fake chart).
  useEffect(() => {
    if (!isConnected) {
      prevStats.current = null;
      setThroughputHistory(Array.from({ length: 28 }, () => ({ down: 0, up: 0 })));
      return;
    }
    const t = window.setInterval(() => {
      void api
        .getEngineStats()
        .then((s) => {
          setEngineStats(s ?? null);
          if (!s) return;
          const now = Date.now();
          const prev = prevStats.current;
          if (prev) {
            const dt = Math.max(0.25, (now - prev.at) / 1000);
            const down = Math.max(0, (s.proxiedDown - prev.down) / dt);
            const up = Math.max(0, (s.proxiedUp - prev.up) / dt);
            setThroughputHistory((h) => [...h.slice(1), { down, up }]);
          }
          prevStats.current = { up: s.proxiedUp, down: s.proxiedDown, at: now };
        })
        .catch(() => undefined);
    }, 500);
    return () => window.clearInterval(t);
  }, [isConnected]);

  // Live reference ping — direct when disconnected, through the tunnel when
  // connected. This is what the Overview "Ping" readout shows.
  useEffect(() => {
    let alive = true;
    let inFlight = false;
    const tick = async () => {
      // Never overlap probes: a slow probe must not queue up behind
      // itself and land as a stale, inflated number.
      if (inFlight || probingRef.current) return; // bulk test owns the uplink
      inFlight = true;
      try {
        const ms = await api.pingReference();
        if (alive) setPingMs(normalizePing(ms).ms);
      } catch {
        if (alive) setPingMs(null);
      } finally {
        inFlight = false;
      }
    };
    void tick();
    const t = window.setInterval(() => void tick(), 5000);
    return () => {
      alive = false;
      window.clearInterval(t);
    };
  }, []);

  const handleRunHealthCheck = useCallback(async () => {
    setHealthStatus((s) => ({ ...s, checking: true, error: null }));
    try {
      const h = await api.healthCheck();
      const googleMs = h.googleMs !== null ? Math.round(h.googleMs) : null;
      const cloudflareMs = h.cloudflareMs !== null ? Math.round(h.cloudflareMs) : null;
      setHealthStatus({
        googleMs,
        cloudflareMs,
        checking: false,
        // Both probes failing is a visible failure, not a silent no-op.
        error:
          googleMs === null && cloudflareMs === null
            ? 'google.com:443 and cloudflare.com:443 unreachable'
            : null,
      });
    } catch (e) {
      setHealthStatus((s) => ({ ...s, checking: false, error: String(e) }));
    }
  }, []);

  const handleToggleConnection = useCallback(async () => {
    const disconnecting =
      status.status === 'connected' ||
      status.status === 'reconnecting' ||
      status.status === 'connecting';
    if (busy && !disconnecting) return;
    // Token guards the connect/disconnect race: clicking power while
    // SYNC cancels, and the still-running connect promise must not
    // resurrect Connected afterwards.
    const token = ++connectTokenRef.current;
    setBusy(true);
    setConnectError(null);
    setActionError(null);
    try {
      if (disconnecting) {
        const st = await api.disconnect();
        if (connectTokenRef.current !== token) return;
        statusRef.current = st;
        setStatus(st);
        setHealthStatus({ googleMs: null, cloudflareMs: null, checking: false, error: null });
      } else {
        // Immediate visible reaction, before the backend even answers.
        setStatus((prev) => ({
          ...prev,
          status: 'connecting',
          nodeId: activeNode.id || null,
          nodeName: activeNode.name || null,
          error: null,
          latencyMs: null,
        }));
        const st = await api.connect(activeNode.id || null);
        if (connectTokenRef.current !== token) return;
        statusRef.current = st;
        setStatus(st);
        if (st.status === 'error') {
          setConnectError(st.error ?? t.connectFailed);
        } else if (settings.healthCheckEnabled) {
          void handleRunHealthCheck();
        }
      }
    } catch (e) {
      if (connectTokenRef.current !== token) return;
      // Clear, persistent error with the backend's reason — never silent.
      setConnectError(String(e));
      setStatus((prev) => ({ ...prev, status: 'error', error: String(e) }));
      void reload();
    } finally {
      if (connectTokenRef.current === token) setBusy(false);
    }
  }, [
    activeNode.id,
    activeNode.name,
    busy,
    handleRunHealthCheck,
    reload,
    settings.healthCheckEnabled,
    status.status,
    t.connectFailed,
  ]);

  const handleForceDisconnect = useCallback(async () => {
    // Always available, even while busy/connecting/reconnecting or when
    // graceful disconnect hangs: invalidate any in-flight connect
    // promise, show disconnected immediately, then force it backend-side.
    const token = ++connectTokenRef.current;
    setBusy(false);
    setConnectError(null);
    setActionError(null);
    setStatus((prev) => ({ ...prev, status: 'idle', error: null, reconnectAttempt: undefined, reconnectReason: null }));
    try {
      const st = await api.forceDisconnect();
      if (connectTokenRef.current !== token) return;
      statusRef.current = st;
      setStatus(st);
      setHealthStatus({ googleMs: null, cloudflareMs: null, checking: false, error: null });
    } catch (e) {
      if (connectTokenRef.current !== token) return;
      setConnectError(String(e));
      void reload();
    }
  }, [reload]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.altKey && e.key.toLowerCase() === 'c') {
        e.preventDefault();
        void handleToggleConnection();
      } else if (e.ctrlKey) {
        if (e.key === '1') setActiveTab('home');
        if (e.key === '2') setActiveTab('apps');
        if (e.key === '3') setActiveTab('scanner');
        if (e.key === '4') setActiveTab('profiles');
        if (e.key === '5') setActiveTab('routes');
        if (e.key === '6') setActiveTab('logs');
        if (e.key === '7') setActiveTab('diagnostics');
        if (e.key === ',') {
          e.preventDefault();
          setActiveTab('settings');
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [handleToggleConnection]);

  // Import modal signals "done"; the backend already persisted everything.
  const handleImported = useCallback(() => {
    void reload();
  }, [reload]);

  const handleSyncSubscription = useCallback(
    async (subId: string) => {
      try {
        const res = await api.syncSubscription(subId);
        if (res.warnings.length > 0) showWindowHint(res.warnings.join(' · '));
        await reload();
      } catch (e) {
        showWindowHint(String(e));
        await reload();
      }
    },
    [reload, showWindowHint],
  );

  const handleDeleteSubscription = useCallback(
    async (subId: string) => {
      try {
        applyFull(await api.deleteSubscription(subId));
      } catch (e) {
        showWindowHint(String(e));
        void reload();
      }
    },
    [applyFull, reload, showWindowHint],
  );

  // Persist an app rule, preserving every field the caller did not change
  // (assigned config, routing preset, per-protocol routes/configs).
  const saveAppRule = useCallback(
    async (id: string, patch: Partial<AppRuleState>) => {
      // Optimistic: reflect the click instantly (dashboard selections
      // must never look dead while a reconnect runs), then serialize
      // the backend write through the mutation queue. The tuple sent
      // is read from the latest ref at execution time, so rapid
      // clicks merge instead of reverting each other.
      const svc = allServices.find((x) => x.id === id);
      const prev = appRulesRef.current[id];
      const merged: AppRuleState = Object.assign(
        {
          action: 'direct' as const,
          udpBoost: false,
          bytesDown: 0,
          bytesUp: 0,
          routingMode: svc?.defaultRoutingMode ?? ('full' as const),
          tcpRoute: 'config' as const,
          udpRoute: 'config' as const,
        },
        prev,
        patch,
      );
      if (merged.action !== 'proxy' && patch.udpBoost === undefined) merged.udpBoost = false;
      // Region-blocked/linked services are Full-only: shunt,
      // gameplay-direct and custom-UDP-direct leak gameplay/voice
      // direct (Overwatch region-splits to far servers, voice dead).
      // Battle.net is forced only while Overwatch is proxied and
      // Battle.net itself is proxied — an explicit Battle.net direct
      // is the user's choice and stands. Backend coerces the same way.
      const overwatchProxied =
        id === 'overwatch2'
          ? merged.action === 'proxy'
          : appRulesRef.current['overwatch2']?.action === 'proxy';
      const forceFull =
        svc?.regionBlocked ||
        id === 'overwatch2' ||
        (id === 'battlenet' && overwatchProxied && merged.action === 'proxy');
      if (forceFull) {
        merged.routingMode = 'full';
        merged.tcpRoute = 'config';
        merged.udpRoute = 'config';
      }
      // Linked enable only: turning Overwatch on (or moving it to
      // another node while proxied) pulls Battle.net onto the same
      // node Full, so login/voice exit where gameplay does. Turning
      // Overwatch off never touches Battle.net, and a Battle.net
      // direct set afterwards stands until the next Overwatch
      // enable/node change.
      const linkBattleNet =
        id === 'overwatch2' &&
        merged.action === 'proxy' &&
        (prev?.action !== 'proxy' ||
          (patch.nodeId !== undefined && (patch.nodeId ?? null) !== (prev?.nodeId ?? null)));
      appRulesRef.current = { ...appRulesRef.current, [id]: merged };
      setAppRules(appRulesRef.current);
      await enqueueMutation(async () => {
        const cur = appRulesRef.current[id] ?? merged;
        applyFull(
          await api.setAppRule(
            id,
            cur.action,
            cur.udpBoost ?? null,
            cur.nodeId ?? null,
            cur.routingMode ?? svc?.defaultRoutingMode ?? 'full',
            cur.tcpRoute ?? 'config',
            cur.udpRoute ?? 'config',
            cur.tcpNodeId ?? null,
            cur.udpNodeId ?? null,
          ),
        );
      });
      if (linkBattleNet) {
        await saveAppRule('battlenet', {
          action: 'proxy',
          udpBoost: true,
          nodeId: merged.nodeId ?? null,
          routingMode: 'full',
          tcpRoute: 'config',
          udpRoute: 'config',
          tcpNodeId: null,
          udpNodeId: null,
        });
      }
    },
    [applyFull, allServices, enqueueMutation],
  );

  const handleSetAppAction = useCallback(
    async (id: string, action: RoutingAction) => {
      try {
        const svc = allServices.find((s) => s.id === id);
        const udpBoost = action === 'proxy' && svc?.udpRecommended ? true : undefined;
        await saveAppRule(id, { action, udpBoost });
      } catch (e) {
        showActionError(e);
        void reload();
      }
    },
    [saveAppRule, showActionError, reload, allServices],
  );

  const handleSetAppRule = useCallback(
    async (id: string, patch: Partial<AppRuleState>) => {
      try {
        await saveAppRule(id, patch);
      } catch (e) {
        showActionError(e);
        void reload();
      }
    },
    [saveAppRule, showActionError, reload],
  );

  const handleToggleAppQuick = useCallback(
    async (id: string) => {
      const current = appRulesRef.current[id]?.action ?? 'direct';
      void handleSetAppAction(id, current === 'proxy' ? 'direct' : 'proxy');
    },
    [appRules, handleSetAppAction],
  );

  const handleToggleFavorite = useCallback(
    async (id: string) => {
      const current = [...new Set(favoritesRef.current.filter(Boolean))];
      const next = current.includes(id)
        ? current.filter((f) => f !== id)
        : [...current, id];
      favoritesRef.current = next;
      setFavorites(next);
      try {
        await enqueueMutation(async () => applyFull(await api.toggleFavorite(id)));
      } catch (e) {
        showActionError(e);
        void reload();
      }
    },
    [applyFull, enqueueMutation, reload, showActionError],
  );

  const handleToggleNodeFavorite = useCallback(async (id:string)=>{
    setNodeFavorites(prev=>prev.includes(id)?prev.filter(x=>x!==id):[...prev,id]);
    try{await enqueueMutation(async()=>applyFull(await api.toggleNodeFavorite(id)));}catch(e){showActionError(e);void reload();}
  },[applyFull,enqueueMutation,reload,showActionError]);

  // Download/refresh app+game logos into the on-disk cache. `force` re-pulls
  // from the reference sources; otherwise cached copies are reused.
  const refreshIcons = useCallback(
    async (force: boolean) => {
      if (allServices.length === 0) return;
      setIconLoading(true);
      try {
        const entries = allServices.map((app) => ({
          id: app.id,
          urls: resolveAutoIconCandidates({
            name: app.name,
            domain: app.domains[0],
            iconUrl: app.iconUrl,
            iconSlug: app.iconSlug,
            steamAppId: app.steamAppId,
          }),
        }));
        const map = await api.cacheIcons(entries, force);
        setIconCache((prev) => ({ ...prev, ...map }));
      } catch {
        // Logos simply fall back to live <img> sources; not fatal.
      } finally {
        setIconLoading(false);
      }
    },
    [allServices],
  );

  // First run: populate the disk cache in the background (cached hits are
  // instant, missing ones download once and persist).
  useEffect(() => {
    if (iconsInitialized.current || allServices.length === 0) return;
    iconsInitialized.current = true;
    void refreshIcons(false);
  }, [allServices, refreshIcons]);

  // Push the full catalog (built-in + custom services) to the per-app engine.
  // The engine builds its exe→service rule set by walking THIS catalog; with an
  // empty catalog `build_rule_set` matches nothing and every app falls through
  // to the Split-mode default (Direct) — so the routed apps in `app_rules`
  // would silently never tunnel. Re-pushes whenever the catalog changes (e.g.
  // after a scan adds custom services); `set_catalog` also refreshes the live
  // engine rules, so this is safe before and after Connect.
  useEffect(() => {
    if (allServices.length === 0) return;
    // Never silent: a failed catalog push leaves the engine with no
    // per-app rules (every app Direct). Retry a few times.
    let current = true;
    void pushCatalogWithRetry(allServices, (services) => api.setCatalog(services), () => current);
    return () => { current = false; };
  }, [allServices]);

  const handleToggleUdp = useCallback(
    async (id: string) => {
      const cur = appRulesRef.current[id];
      try {
        await saveAppRule(id, { udpBoost: !(cur?.udpBoost ?? false) });
      } catch (e) {
        showWindowHint(String(e));
      }
    },
    [appRules, saveAppRule, showWindowHint],
  );

  const handleBulkAction = useCallback(
    async (ids: string[], action: RoutingAction) => {
      // Linked enable in bulk too (proxy only; bulk direct never
      // touches Battle.net): Overwatch on => Battle.net on, same
      // node, Full. Backend expands/coerces identically.
      const linkBattleNet = action === 'proxy' && ids.includes('overwatch2');
      const bulkIds =
        linkBattleNet && !ids.includes('battlenet') ? [...ids, 'battlenet'] : ids;
      const next = { ...appRulesRef.current };
      for (const id of bulkIds) {
        const svc = allServices.find((x) => x.id === id);
        next[id] = {
          action,
          udpBoost: action === 'proxy' ? Boolean(svc?.udpRecommended) : false,
          bytesDown: next[id]?.bytesDown ?? 0,
          bytesUp: next[id]?.bytesUp ?? 0,
          routingMode: next[id]?.routingMode ?? svc?.defaultRoutingMode ?? 'full',
          tcpRoute: next[id]?.tcpRoute ?? 'config',
          udpRoute: next[id]?.udpRoute ?? 'config',
          nodeId: next[id]?.nodeId ?? null,
          tcpNodeId: next[id]?.tcpNodeId ?? null,
          udpNodeId: next[id]?.udpNodeId ?? null,
        };
        // Forced-Full coercion, optimistic mirror of the backend.
        if (
          action === 'proxy' &&
          (svc?.regionBlocked || id === 'overwatch2' || (linkBattleNet && id === 'battlenet'))
        ) {
          next[id].routingMode = 'full';
          next[id].tcpRoute = 'config';
          next[id].udpRoute = 'config';
        }
      }
      if (linkBattleNet) {
        next['battlenet'] = {
          ...next['battlenet'],
          action: 'proxy',
          udpBoost: true,
          nodeId: next['overwatch2']?.nodeId ?? null,
          routingMode: 'full',
          tcpRoute: 'config',
          udpRoute: 'config',
          tcpNodeId: null,
          udpNodeId: null,
        };
      }
      appRulesRef.current = next;
      setAppRules(next);
      try {
        await enqueueMutation(async () => applyFull(await api.bulkAppRule(bulkIds, action)));
      } catch (e) {
        showActionError(e);
        void reload();
      }
    },
    [applyFull, showActionError, reload, allServices, enqueueMutation],
  );

  const handleToggleCategoryPreset = useCallback(
    (category: ServiceCategory, enable: boolean) => {
      const ids = allServices.filter((s) => s.category === category).map((s) => s.id);
      void handleBulkAction(ids, enable ? 'proxy' : 'direct');
    },
    [allServices, handleBulkAction],
  );

  const handleAddCustomApp = useCallback(
    async (app: ServiceApp) => {
      try {
        applyFull(await api.addCustomApp(app));
        // A duplicate of ANY built-in (same exe/Steam id) canonicalizes
        // to that built-in; write the rule there, not under the scan's
        // random id (a dead rule the engine never sees).
        const targetId = canonicalBuiltinId(app, DEFAULT_SERVICES) ?? app.id;
        // Brand-new app: no config assignment yet, so default/active (null).
        applyFull(await api.setAppRule(targetId, 'proxy', Boolean(app.udpRecommended), null));
      } catch (e) {
        showWindowHint(String(e));
      }
    },
    [applyFull, showWindowHint],
  );

  const handleDeleteCustomApp = useCallback(
    async (id: string) => {
      try {
        applyFull(await api.deleteCustomApp(id));
      } catch (e) {
        showWindowHint(String(e));
      }
    },
    [applyFull, showWindowHint],
  );

  const handleOrganizeDetected = useCallback(
    async (existingIds: string[], newApps: ServiceApp[]) => {
      try {
        await enqueueMutation(async () => {
          const known = new Map(allServices.map(s=>[serviceIdentity(s),s.id]));
          const resolvedIds=[...existingIds];
          for (const app of dedupeServices(newApps)) {
            const existing=canonicalBuiltinId(app, DEFAULT_SERVICES) ?? known.get(serviceIdentity(app));
            if(existing){resolvedIds.push(existing);continue;}
            applyFull(await api.addCustomApp(app)); resolvedIds.push(app.id); known.set(serviceIdentity(app),app.id);
          }
          const ids = [...new Set(resolvedIds.filter(Boolean))];
          // Scan only ORGANIZES: detected apps are added to the catalog and
          // starred into Favorites for categorization. Routing is
          // deliberately NOT applied here. Add-only + idempotent on the
          // backend, so repeated/already-starred ids never toggle off or
          // duplicate (the old per-id toggle loop did both).
          const next = [...new Set([...favoritesRef.current, ...ids])];
          favoritesRef.current = next;
          setFavorites(next);
          applyFull(await api.addFavorites(ids));
        });
      } catch (e) {
        showWindowHint(String(e));
        void reload();
      }
    },
    [allServices, applyFull, enqueueMutation, reload, showWindowHint],
  );

  const applyProbeResults = useCallback((results: Awaited<ReturnType<typeof api.probeAll>>) => {
    setNodes((prev) =>
      prev.map((node) => {
        const result = results.find((x) => x.nodeId === node.id);
        const applied = applyProbeResult(result);
        return applied ? { ...node, ...applied, latencyE2e: true, tcpingMs: result?.tcpingMs ?? 0, pingStable: result?.stable ?? false, jitterMs: result?.jitterMs ?? 0, udpLossPercent: result?.udpLossPercent ?? 100, stabilityRounds: result?.stabilityRounds ?? 0, exitIp: result?.exitIp ?? node.exitIp ?? null, detectedCountry: result?.detectedCountry ?? node.detectedCountry ?? null, country: node.manualCountry ?? result?.detectedCountry ?? node.country, gamingReady: Boolean(result?.stable && result?.udpOk && !(node.aether?.tor || node.aether?.psiphon)) } : node;
      }),
    );
  }, []);

  const handleProbeNodes = useCallback(async () => {
    if (probingRef.current) { await api.cancelProbe().catch(()=>undefined); return; }
    probingRef.current = true;
    setIsProbing(true);
    setProbingNodeId(null);
    setProbeProgress({done:0,total:0});
    const poll = window.setInterval(()=>{ void api.probeProgress().then(p=>setProbeProgress({done:p.done,total:p.total})).catch(()=>undefined); }, 500);
    try {
      applyProbeResults(await api.probeAll());
    } catch (e) {
      showWindowHint(String(e));
    } finally {
      window.clearInterval(poll);
      probingRef.current = false;
      setIsProbing(false);
      setProbingNodeId(null);
    }
  }, [applyProbeResults, showWindowHint]);

  const handleProbeNode = useCallback(async (nodeId: string) => {
    if (probingRef.current) { await api.cancelProbe().catch(()=>undefined); return; }
    probingRef.current = true;
    setIsProbing(true);
    setProbingNodeId(nodeId);
    setProbeProgress({done:0,total:1});
    const poll = window.setInterval(()=>{ void api.probeProgress().then(p=>setProbeProgress({done:p.done,total:p.total})).catch(()=>undefined); }, 500);
    try {
      applyProbeResults([await api.probeNode(nodeId)]);
    } catch (e) {
      // A user-cancelled single probe persists nothing on the backend and
      // rejects; that is not an error worth a banner.
      if (!String(e).includes('cancelled')) showWindowHint(String(e));
    } finally {
      window.clearInterval(poll);
      probingRef.current = false;
      setIsProbing(false);
      setProbingNodeId(null);
    }
  }, [applyProbeResults, showWindowHint]);

  const handleUpdateSettings = useCallback(
    async (patch: Partial<ProxySettings>) => {
      settingsRef.current = { ...settingsRef.current, ...patch };
      setSettings(settingsRef.current);
      try {
        await enqueueMutation(async () =>
          applyFull(await api.updateSettings(patch as Record<string, unknown>)),
        );
      } catch (e) {
        showActionError(e);
        void reload();
      }
    },
    [applyFull, reload, showActionError, enqueueMutation],
  );

  // Rule/settings changes while connected are applied by the backend
  // itself (safe reconnect when a needed node is not running or Wintun
  // baked the rules into its config; hot-refresh otherwise) — the
  // returned FullState/status already reflects the outcome.

  const handleRestartAdmin = useCallback(() => {
    void api.restartAsAdmin().catch((e) => showWindowHint(String(e)));
  }, [showWindowHint]);

  const handleExportBackup = useCallback(async () => {
    try {
      if (isRemote) {
        const fs = await api.getState();
        downloadText('px2proxy-backup.json', JSON.stringify(fs.store, null, 2));
        showWindowHint('Backup downloaded');
        return;
      }
      const path = await save({
        defaultPath: 'px2proxy-backup.json',
        filters: [{ name: 'JSON', extensions: ['json'] }],
      });
      if (!path) return;
      await api.exportBackup(path);
      showWindowHint('Backup exported');
    } catch (e) {
      showWindowHint(String(e));
    }
  }, [showWindowHint]);

  const handleResetDefaults = useCallback(async () => {
    try {
      applyFull(await api.resetDefaults());
      showWindowHint('Reset to defaults');
    } catch (e) {
      showWindowHint(String(e));
    }
  }, [applyFull, showWindowHint]);

  const handleSelectNode = useCallback(
    async (id: string) => {
      activeNodeIdRef.current = id;
      setActiveNodeId(id);
      try {
        await enqueueMutation(async () => applyFull(await api.setActiveNode(id)));
        if (settingsRef.current.healthCheckEnabled) void handleRunHealthCheck();
      } catch (e) {
        showActionError(e);
        void reload();
      }
    },
    [
      showActionError,
      applyFull,
      busy,
      handleRunHealthCheck,
      reload,
      settings.healthCheckEnabled,
      showWindowHint,
      status.status,
    ],
  );

  const handleDeleteNode = useCallback(
    async (id: string) => {
      try {
        applyFull(await api.deleteNode(id));
      } catch (e) {
        showWindowHint(String(e));
        void reload();
      }
    },
    [applyFull, reload, showWindowHint],
  );

  const handleAddRule = useCallback(
    async (rule: CustomRule) => {
      try {
        applyFull(await api.addRule(rule));
      } catch (e) {
        showWindowHint(String(e));
      }
    },
    [applyFull, showWindowHint],
  );

  const handleDeleteRule = useCallback(
    async (id: string) => {
      try {
        applyFull(await api.deleteRule(id));
      } catch (e) {
        showWindowHint(String(e));
      }
    },
    [applyFull, showWindowHint],
  );

  const handleClearLogs = useCallback(() => {
    void api.clearLogs().then(() => setLogs([])).catch(() => undefined);
  }, []);

  // Window controls need the Tauri runtime; stay renderable in a plain browser (dev preview).
  const win = '__TAURI_INTERNALS__' in window ? getCurrentWindow() : null;
  const handleMinimize = () => void win?.minimize();
  const handleMaximize = () => void win?.toggleMaximize();
  const handleClose = () => void (settings.minimizeToTray ? win?.hide() : win?.close());

  const navItems: Array<{ id: ViewTab; icon: React.FC<{ className?: string }> }> = [
    { id: 'home', icon: LayoutDashboard },
    { id: 'apps', icon: Gamepad2 },
    { id: 'scanner', icon: ScanSearch },
    { id: 'profiles', icon: Server },
    { id: 'routes', icon: Route },
    { id: 'logs', icon: ScrollText },
    { id: 'diagnostics', icon: Activity },
    { id: 'settings', icon: Settings },
    { id: 'remote', icon: Wifi },
    { id: 'consoles', icon: Gamepad2 },
    { id: 'help', icon: HelpCircle },
  ];

  useEffect(() => {
    mobileNavRef.current
      ?.querySelector<HTMLElement>(`[data-nav-id="${activeTab}"]`)
      ?.scrollIntoView({ block: 'nearest', inline: 'center', behavior: 'smooth' });
  }, [activeTab]);

  const iconCacheValue = useMemo(
    () => ({ cache: iconCache, loading: iconLoading, refresh: () => refreshIcons(true) }),
    [iconCache, iconLoading, refreshIcons],
  );

  return (
    <IconCacheContext.Provider value={iconCacheValue}>
    <div className="app-shell flex w-full max-w-full flex-col overflow-hidden bg-[#07090D] text-[#F1F5F9]">
      {/* Windows 11 Gaming Title Bar — kept LTR so the logo and the window
          controls never mirror when the app switches to Persian/RTL. */}
      <header
        dir="ltr"
        className="app-header flex shrink-0 select-none items-center justify-between border-b border-[#1C2432] bg-[#0B0E14]"
        data-tauri-drag-region
      >
        <div className="flex items-center gap-2.5 min-w-0">
          <svg
            viewBox="0 0 24 24"
            className="h-4 w-4 shrink-0 text-[#A3E635]"
            fill="none"
            stroke="currentColor"
            strokeWidth="2.8"
            strokeLinecap="round"
            strokeLinejoin="round"
            aria-hidden="true"
        >
            <path d="M5 6l6 6-6 6" />
            <path d="M13 6l6 6-6 6" />
          </svg>
          <span className="font-display text-sm font-bold tracking-wider uppercase text-[#F1F5F9]">
            px2<span className="text-[#A3E635]">proxy</span>
          </span>
          <span className="hidden sm:inline font-mono text-[10px] text-[#6C7787]">
            {status.core ?? settings.coreEngine} · {settings.tunMode}{pendingMutations > 0 ? ` · applying ${pendingMutations}…` : ''}
          </span>
          {admin ? (
            <span className="hidden md:inline-flex items-center gap-1 font-mono text-[10px] text-[#A3E635]/90">
              <Shield className="h-3 w-3" />
              ADMIN
            </span>
          ) : (
            <span className="hidden md:inline-flex items-center gap-1 font-mono text-[10px] text-[#6C7787]">
              <Shield className="h-3 w-3" />
              USER
            </span>
          )}
        </div>

        <div className="flex h-full items-center">
          {isRemote && (
            <span className="me-3 font-mono text-[10px] font-bold uppercase text-[#A3E635]">Remote</span>
          )}
          {windowNotice && (
            <span className="me-3 font-mono text-[10px] text-[#A3E635]">{windowNotice}</span>
          )}
          {!isRemote && (<>
          <button
            onClick={handleMinimize}
            aria-label="Minimize window"
            className="flex h-full w-11 items-center justify-center text-[#8B97AA] hover:bg-[#18202D] hover:text-[#F1F5F9]"
          >
            <Minus className="h-3.5 w-3.5" />
          </button>
          <button
            onClick={handleMaximize}
            aria-label="Maximize window"
            className="flex h-full w-11 items-center justify-center text-[#8B97AA] hover:bg-[#18202D] hover:text-[#F1F5F9]"
          >
            <Square className="h-3 w-3" />
          </button>
          <button
            onClick={handleClose}
            aria-label="Close window"
            className="flex h-full w-11 items-center justify-center text-[#8B97AA] hover:bg-[#E81123] hover:text-white"
          >
            <X className="h-3.5 w-3.5" />
          </button>
          </>)}
        </div>
      </header>

      {/* Main Window Body */}
      <div className="flex min-h-0 min-w-0 flex-1 overflow-hidden">
        {/* Left Navigation Rail */}
        <aside className="hidden md:flex w-52 shrink-0 flex-col justify-between border-e border-[#1C2432] bg-[#0B0E14] p-2.5">
          <nav className="space-y-1">
            {navItems.map(({ id, icon: Icon }) => {
              const active = activeTab === id;
              return (
                <button
                  key={id}
                  onClick={() => setActiveTab(id)}
                  className={`flex w-full items-center gap-2.5 px-3 py-2.5 text-start font-display text-xs font-semibold uppercase tracking-wide transition-colors ${
                    active
                      ? 'chamfer-sm bg-[#A3E635] text-[#07090D]'
                      : 'rounded-md text-[#8B97AA] hover:bg-[#141B26] hover:text-[#F1F5F9]'
                  }`}
                >
                  <Icon className="h-4 w-4 shrink-0" />
                  <span className="truncate">{t.nav[id]}</span>
                </button>
              );
            })}
          </nav>

          <div className="space-y-2">
            {/* Compact Tray Status Card */}
            <div className="chamfer-sm border border-[#1E2736] bg-[#07090D] p-3 space-y-1.5">
              <div className="flex items-center justify-between text-[10px] font-mono uppercase">
                <span className="text-[#6C7787]">State</span>
                <span
                  className={
                    isConnected
                      ? 'font-bold text-[#A3E635]'
                      : isReconnecting
                        ? 'font-bold text-[#F59E0B]'
                        : 'text-[#8B97AA]'
                  }
                >
                  {isReconnecting
                    ? `RETRY${status.reconnectAttempt ? ` ${status.reconnectAttempt}` : ''}`
                    : isConnecting
                      ? 'SYNC'
                      : isConnected
                        ? 'ACTIVE'
                        : 'IDLE'}
                </span>
              </div>
              <div className="truncate font-display text-xs font-semibold text-[#F1F5F9]">
                {activeNode.name}
              </div>
              <div className="flex items-center justify-between font-mono text-[10px] tnum text-[#6C7787]">
                <span>{activeNode.core === 'aether' ? 'WARP' : activeNode.protocol}</span>
                <span className="text-[#A3E635]">
                  {formatPing(pingMs ?? status.latencyMs)}
                </span>
              </div>
              {status.killSwitchError && (
                <div className="flex items-center gap-1 text-[10px] font-semibold text-[#F87171]" title={status.killSwitchError}>
                  <Shield className="h-3 w-3 shrink-0" />
                  <span className="truncate">Kill switch NOT armed: {status.killSwitchError}</span>
                </div>
              )}
              {status.killSwitchActive && (
                <div className="flex items-center gap-1 text-[10px] font-semibold text-[#F59E0B]">
                  <Shield className="h-3 w-3 shrink-0" />
                  <span className="truncate">{t.killSwitchActive}</span>
                </div>
              )}
              {status.dnsPath && (
                <div
                  className="truncate font-mono text-[10px] text-[#6C7787]"
                  title={status.dnsPath}
                >
                  DNS {status.dnsMode} · {status.dnsRemote} / {status.dnsDirect}
                </div>
              )}
            </div>
            {/* Made by PeDitX */}
            <div className="rounded-md px-3 py-2 text-center font-display text-[10px] font-semibold uppercase tracking-wide text-[#6C7787]">
              {t.help.madeBy}{' '}
              <a
                href="https://peditx.ir"
                target="_blank"
                rel="noreferrer"
                className="transition-colors hover:text-[#A3E635]"
              >
                PeDitX
              </a>
            </div>
          </div>
        </aside>

        {/* Scrollable Content Viewport */}
        <main className="gaming-grid-bg min-w-0 flex-1 overflow-y-auto overflow-x-hidden bg-[#07090D] p-4 pb-28 sm:p-5 sm:pb-28">
          <div className="mx-auto max-w-6xl">
            {actionError && (
              <div role="alert" className="mb-4 flex items-start gap-2 rounded-xl border border-[#7F1D1D] bg-[#2A0E0E] px-3 py-2.5 text-xs text-[#FCA5A5]">
                <span className="min-w-0 flex-1 break-words">{actionError}</span>
                <button
                  onClick={() => setActionError(null)}
                  aria-label="Dismiss error"
                  className="shrink-0 rounded border border-[#7F1D1D] px-2 py-0.5 font-semibold hover:bg-[#3A1212]"
                >
                  ×
                </button>
              </div>
            )}
            {(connectError || status.error) && status.status !== 'connected' && (
              <div role="alert" className="mb-4 rounded-xl border border-[#7F1D1D] bg-[#2A0E0E] px-3 py-2.5 text-xs text-[#FCA5A5]">
                <span className="font-semibold">{t.connectFailed}: </span>
                <span className="break-words">{connectError ?? status.error}</span>
              </div>
            )}
            {Object.entries(status.nodeErrors ?? ({} as Record<string, string>)).length > 0 && (
              <div role="alert" className="mb-4 rounded-xl border border-[#7F1D1D] bg-[#2A0E0E] px-3 py-2.5 text-xs text-[#FCA5A5]">
                {Object.entries(status.nodeErrors ?? {}).map(([id, err]) => (
                  <div key={id} className="break-words">
                    {nodes.find((n) => n.id === id)?.name ?? id}: {err}
                  </div>
                ))}
              </div>
            )}
            {pendingMutations > 0 && (
              <div className="mb-4 rounded-xl border border-[#334155] bg-[#0D1219] px-3 py-2 text-xs text-[#CBD5E1]">
                Applying {pendingMutations} change{pendingMutations === 1 ? '' : 's'}…
              </div>
            )}
            {isReconnecting && (
              <div className="mb-4 flex flex-wrap items-center gap-2.5 rounded-xl border border-[#F59E0B]/40 bg-[#1C1608] px-3 py-2.5 text-xs text-[#FCD34D]">
                <RefreshCw className="h-4 w-4 shrink-0 animate-spin" />
                <span className="min-w-0 flex-1 break-words">
                  <span className="font-semibold">{t.reconnecting}</span>
                  {status.reconnectAttempt !== undefined && status.reconnectAttempt > 0 && (
                    <span className="ms-1.5 font-mono tnum">
                      {t.reconnectAttempt.replace('{attempt}', String(status.reconnectAttempt))}
                    </span>
                  )}
                  {status.reconnectReason && (
                    <span dir="ltr" className="ms-1.5 break-words font-mono text-[11px]">
                      {status.reconnectReason}
                    </span>
                  )}
                </span>
                <button
                  onClick={() => void handleToggleConnection()}
                  className="shrink-0 rounded-lg border border-[#F59E0B]/50 px-2.5 py-1 font-display text-[10px] font-bold uppercase tracking-wide text-[#FCD34D] hover:bg-[#2A2008]"
                >
                  {t.disconnect}
                </button>
                <button
                  onClick={() => void handleForceDisconnect()}
                  className="shrink-0 rounded-lg border border-[#E11D48]/60 px-2.5 py-1 font-display text-[10px] font-bold uppercase tracking-wide text-[#FDA4AF] hover:bg-[#2A0E14]"
                >
                  {t.forceDisconnect}
                </button>
              </div>
            )}
            {activeTab === 'home' && (
              <OverviewView
                t={t}
                isConnected={isConnected}
                isConnecting={isConnecting}
                sessionSeconds={sessionSeconds}
                throughputHistory={throughputHistory}
                activeNode={activeNode}
                settings={settings}
                services={allServices}
                appRules={appRules}
                favorites={favorites}
                healthStatus={healthStatus}
                pingMs={normalizePing(pingMs ?? status.latencyMs).ms}
                connectError={connectError ?? (status.status === 'error' ? status.error : null)}
                onToggleConnection={handleToggleConnection}
                onChangeMode={(mode: RoutingMode) => void handleUpdateSettings({ routingMode: mode })}
                onRunHealthCheck={handleRunHealthCheck}
                onToggleCategoryPreset={handleToggleCategoryPreset}
                onToggleAppQuick={handleToggleAppQuick}
                onNavigate={setActiveTab}
                onOpenImport={() => setGlobalImportOpen(true)}
                nodes={nodes}
                onSelectNode={(id: string) => void handleSelectNode(id)}
                pendingMutations={pendingMutations}
                onError={showActionError}
              />
            )}

            {activeTab === 'apps' && (
              <AppsCatalogView
                t={t}
                services={allServices}
                appRules={appRules}
                favorites={favorites}
                nodes={nodes}
                activeNodeId={activeNode.id}
                udpCapable={activeNode.protocol !== 'HTTP'}
                onSetAction={handleSetAppAction}
                onSetAppRule={handleSetAppRule}
                onToggleUdp={handleToggleUdp}
                onBulkAction={handleBulkAction}
                onAddCustomApp={handleAddCustomApp}
                onDeleteCustomApp={handleDeleteCustomApp}
                onToggleFavorite={handleToggleFavorite}
              />
            )}

            {activeTab === 'scanner' && (
              <ScannerView
                services={allServices}
                appRules={appRules}
                onOrganizeDetected={handleOrganizeDetected}
              />
            )}

            {activeTab === 'profiles' && (
              <NodesView
                t={t}
                nodes={nodes}
                subscriptions={subscriptions}
                activeNodeId={activeNode.id}
                status={status}
                onSelectNode={handleSelectNode}
                onImportNodes={handleImported}
                onDeleteNode={handleDeleteNode}
                onSyncSubscription={handleSyncSubscription}
                onDeleteSubscription={handleDeleteSubscription}
                nodeFavorites={nodeFavorites}
                onToggleNodeFavorite={handleToggleNodeFavorite}
                onProbeAll={handleProbeNodes}
                onProbeNode={handleProbeNode}
                probingNodeId={probingNodeId}
                isProbing={isProbing} probeProgress={probeProgress}
              />
            )}

            {activeTab === 'routes' && (
              <RoutingView
                t={t}
                settings={settings}
                activeNode={activeNode}
                services={allServices}
                appRules={appRules}
                customRules={customRules}
                onAddRule={handleAddRule}
                onDeleteRule={handleDeleteRule}
              />
            )}

            {activeTab === 'logs' && (
              <LogsView
                t={t}
                logs={logs}
                sanitizeEnabled={settings.sanitizeLogs}
                services={allServices}
                appRules={appRules}
                appTraffic={status.appTraffic}
                appTrafficNote={status.appTrafficNote}
                onClearLogs={handleClearLogs}
              />
            )}

            {activeTab === 'diagnostics' && <DiagnosticsView t={t} />}

            {activeTab === 'settings' && (
              <SettingsView
                t={t}
                settings={settings}
                admin={admin}
                onRestartAdmin={handleRestartAdmin}
                onUpdateSettings={handleUpdateSettings}
                onExportBackup={handleExportBackup}
                onResetDefaults={handleResetDefaults}
              />
            )}

            {activeTab === 'remote' && (
              <RemoteView settings={settings} onUpdateSettings={handleUpdateSettings} />
            )}

            {activeTab === 'consoles' && (
              <ConsoleView
                settings={settings}
                nodes={nodes}
                activeNodeId={activeNode.id}
                onUpdateSettings={handleUpdateSettings}
              />
            )}

            {activeTab === 'help' && (
              <HelpView
                t={t}
                settings={settings}
                activeNode={activeNode}
                routedCount={routedCount}
              />
            )}
          </div>
        </main>
      </div>

      {/* Floating connect bar over the bottom menu */}
      <div className="floating-connect-bar pointer-events-none fixed inset-x-0 z-40 flex justify-center md:ps-52">
        <div className="pointer-events-auto flex items-center gap-3 rounded-2xl border border-[#313C4B] bg-[#11151B]/95 py-2 pe-3 ps-2 shadow-2xl backdrop-blur">
          {isConnected || isConnecting ? (
            <button onClick={() => void handleToggleConnection()}
              className="inline-flex items-center gap-1.5 rounded-xl bg-[#E11D48] px-3.5 py-2 text-xs font-bold text-white hover:bg-[#F43F5E]">
              <Power className="h-3.5 w-3.5" />
              <span>{t.apps.stopAll} ({t.disconnect})</span>
            </button>
          ) : (
            <button onClick={() => void handleToggleConnection()}
              className="inline-flex items-center gap-1.5 rounded-xl bg-[#A3E635] px-3.5 py-2 text-xs font-bold text-[#0B0D10] hover:bg-[#BEF264]">
              <Power className="h-3.5 w-3.5" />
              <span>{t.connect}</span>
            </button>
          )}
          <button onClick={() => void handleForceDisconnect()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-[#E11D48]/60 px-3 py-2 text-xs font-bold text-[#FDA4AF] hover:bg-[#2A0E14]">
            <Power className="h-3.5 w-3.5" />
            <span>{t.forceDisconnect}</span>
          </button>
          <span className="hidden items-center gap-1.5 text-xs font-medium text-[#F1F5F9] sm:flex">
            <span className={`h-2 w-2 rounded-full ${isConnected ? 'bg-[#A3E635]' : 'bg-[#6C7787]'}`} />
            {t.apps.activeRoutes.replace('{count}', String(routedCount))}
          </span>
        </div>
      </div>

      {/* Mobile Bottom Nav */}
      <nav ref={mobileNavRef} dir="ltr" aria-label="Primary" className="mobile-bottom-nav flex md:hidden shrink-0 items-stretch gap-1 overflow-x-auto overflow-y-hidden border-t border-[#1C2432] bg-[#0B0E14]">
        {navItems.map(({ id, icon: Icon }) => {
          const active = activeTab === id;
          return (
            <button
              key={id}
              data-nav-id={id}
              aria-current={active ? 'page' : undefined}
              onClick={() => setActiveTab(id)}
              className={`flex w-auto min-w-[56px] max-w-[76px] shrink-0 snap-center flex-col items-center justify-center gap-0.5 px-1 py-1 ${
                active ? 'text-[#A3E635]' : 'text-[#6C7787]'
              }`}
            >
              <Icon className="h-4 w-4 shrink-0" />
              <span dir="auto" className="mobile-nav-label">{t.nav[id]}</span>
            </button>
          );
        })}
      </nav>

      {globalImportOpen && (
        <ImportProfileModal onClose={() => setGlobalImportOpen(false)} onImportNodes={handleImported} />
      )}
    </div>
    </IconCacheContext.Provider>
  );
}