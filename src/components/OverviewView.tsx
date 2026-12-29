import React, { useMemo, useState } from 'react';
import {
  Activity,
  ArrowDown,
  ArrowRight,
  ArrowUp,
  Check,
  Copy,
  Plus,
  Power,
  ShieldCheck,
  ShieldOff,
  Star,
  Zap,
} from 'lucide-react';
import {
  effectiveCore,
  type AppRuleState,
  ProxyNode,
  ProxySettings,
  RoutingMode,
  ServiceApp,
  ServiceCategory,
  ViewTab,
} from '../types/proxy';
import type { TranslationDict } from '../data/i18n';
import { ServiceLogo } from './ServiceLogo';

const HERO_TEXTURE = '/src/assets/images/px2proxy_hero_banner_1797655409781.jpg';

interface OverviewViewProps {
  t: TranslationDict;
  isConnected: boolean;
  isConnecting: boolean;
  sessionSeconds: number;
  throughputHistory: Array<{ down: number; up: number }>;
  activeNode: ProxyNode;
  settings: ProxySettings;
  services: ServiceApp[];
  appRules: Record<string, AppRuleState>;
  favorites: string[];
  healthStatus: {
    googleMs: number | null;
    cloudflareMs: number | null;
    checking: boolean;
    error: string | null;
  };
  /** Live reference ping (ms), polled by App — never a stored value. */
  pingMs: number | null;
  /** Persistent connection error with reason; null when fine. */
  connectError: string | null;
  onToggleConnection: () => void;
  onChangeMode: (mode: RoutingMode) => void;
  onRunHealthCheck: () => void;
  onToggleCategoryPreset: (category: ServiceCategory, enable: boolean) => void;
  onToggleAppQuick: (id: string) => void;
  onNavigate: (tab: ViewTab) => void;
  onOpenImport: () => void;
  nodes: ProxyNode[];
  onSelectNode: (id: string) => void;
  pendingMutations: number;
  onError: (e: unknown) => void;
}

function formatDuration(totalSeconds: number): string {
  const hrs = Math.floor(totalSeconds / 3600);
  const mins = Math.floor((totalSeconds % 3600) / 60);
  const secs = totalSeconds % 60;
  return [hrs, mins, secs].map((n) => String(n).padStart(2, '0')).join(':');
}

/** Auto-scaled live rate: small traffic must be visible, not 0.0 Mbps. */
export function formatRate(bytesPerSec: number): { value: string; unit: string } {
  const v = Math.max(0, bytesPerSec);
  if (v < 1024) return { value: String(Math.round(v)), unit: 'B/s' };
  if (v < 1024 * 1024) return { value: (v / 1024).toFixed(v < 10 * 1024 ? 1 : 0), unit: 'KB/s' };
  if (v < 1024 * 1024 * 1024)
    return { value: (v / (1024 * 1024)).toFixed(v < 10 * 1024 * 1024 ? 2 : 1), unit: 'MB/s' };
  return { value: (v / (1024 * 1024 * 1024)).toFixed(2), unit: 'GB/s' };
}

function DualTelemetryChart({
  history,
}: {
  history: Array<{ down: number; up: number }>;
}) {
  const width = 320;
  const height = 84;
  // Dynamic scale (bytes/s) with a small floor so idle noise does not
  // fill the chart and real bursts are not clipped flat.
  const peak = Math.max(...history.map((h) => Math.max(h.down, h.up)), 0);
  const maxVal = Math.max(peak * 1.15, 8 * 1024);
  const step = history.length > 1 ? width / (history.length - 1) : width;

  const buildPath = (vals: number[]) => {
    const pts = vals.map((v, i) => {
      const x = i * step;
      const y = height - Math.min(1, v / maxVal) * (height - 10) - 5;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    });
    return `M ${pts.join(' L ')}`;
  };

  const downPath = buildPath(history.map((h) => h.down));
  const upPath = buildPath(history.map((h) => h.up));
  const downArea = `${downPath} L ${width},${height} L 0,${height} Z`;

  return (
    <svg viewBox={`0 0 ${width} ${height}`} className="h-[88px] w-full" preserveAspectRatio="none">
      <defs>
        <linearGradient id="px2DownGrad" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="#A3E635" stopOpacity="0.32" />
          <stop offset="100%" stopColor="#A3E635" stopOpacity="0.01" />
        </linearGradient>
      </defs>
      {/* Subtle oscilloscope grid lines */}
      {[20, 42, 64].map((y) => (
        <line
          key={y}
          x1="0"
          y1={y}
          x2={width}
          y2={y}
          stroke="rgba(255,255,255,0.05)"
          strokeDasharray="3 4"
        />
      ))}
      <path d={downArea} fill="url(#px2DownGrad)" />
      <path d={downPath} fill="none" stroke="#A3E635" strokeWidth="2" strokeLinejoin="round" />
      <path d={upPath} fill="none" stroke="#38BDF8" strokeWidth="1.6" strokeLinejoin="round" />
    </svg>
  );
}

const STREAM_DECK_IDS = [
  'deadlock',
  'cod-warzone',
  'nfs-unbound',
  'valorant',
  'cs2',
  'dota2',
  'fortnite',
  'minecraft',
  'discord',
  'overwatch2',
  'battlenet',
  'steam',
  'epic',
  'chatgpt',
  'claude',
  'spotify',
  'youtube',
];

export const OverviewView: React.FC<OverviewViewProps> = ({
  t,
  isConnected,
  isConnecting,
  sessionSeconds,
  throughputHistory,
  activeNode,
  settings,
  services,
  appRules,
  favorites,
  healthStatus,
  pingMs,
  connectError,
  onToggleConnection,
  onChangeMode,
  onRunHealthCheck,
  onToggleCategoryPreset,
  onToggleAppQuick,
  onNavigate,
  onOpenImport,
  nodes,
  onSelectNode,
  pendingMutations,
  onError,
}) => {
  const [copiedEndpoint, setCopiedEndpoint] = useState(false);

  const routedApps = useMemo(
    () => services.filter((s) => appRules[s.id]?.action === 'proxy'),
    [services, appRules],
  );

  const streamDeckApps = useMemo(() => {
    const favoriteIds = new Set(favorites);
    return STREAM_DECK_IDS.filter((id) => !favoriteIds.has(id))
      .map((id) => services.find((s) => s.id === id))
      .filter((s): s is ServiceApp => Boolean(s));
  }, [services, favorites]);

  const favoriteApps = useMemo(() => {
    const seen = new Set<string>();
    return favorites
      .filter((id) => id && !seen.has(id) && seen.add(id))
      .map((id) => services.find((s) => s.id === id))
      .filter((s): s is ServiceApp => Boolean(s));
  }, [favorites, services]);

  const latest = throughputHistory[throughputHistory.length - 1] ?? { down: 0, up: 0 };

  const handleCopyEndpoint = async () => {
    try {
      await navigator.clipboard.writeText(`${settings.localHost}:${settings.localPort}`);
      setCopiedEndpoint(true);
      window.setTimeout(() => setCopiedEndpoint(false), 1500);
    } catch (e) {
      // Never show the copied check when the copy actually failed.
      setCopiedEndpoint(false);
      onError(e);
    }
  };

  const modeList: Array<{ id: RoutingMode; label: string }> = [
    { id: 'split', label: t.home.modeSplit },
    { id: 'full', label: t.home.modeFull },
    { id: 'system-proxy', label: t.home.modeSystemProxy },
    { id: 'direct', label: t.home.modeDirect },
  ];

  const categories: ServiceCategory[] = ['games', 'discord', 'launchers', 'consoles', 'nvidia', 'ai', 'music', 'daw', 'video', 'financial', 'cs2markets', 'social'];

  return (
    <div className="space-y-4">
      {/* PRIMARY GAMING COCKPIT */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* LEFT: TACTICAL REACTOR CONNECT STAGE */}
        <section className="chamfer-card panel-ridge relative flex flex-col justify-between overflow-hidden border border-[#283347] bg-[#0D1118] p-5 lg:col-span-6">
          {/* Atmospheric carbon fiber artwork */}
          <img
            src={HERO_TEXTURE}
            alt=""
            aria-hidden="true"
            referrerPolicy="no-referrer"
            className="pointer-events-none absolute inset-0 h-full w-full object-cover opacity-35"
          />
          <div
            className={`pointer-events-none absolute inset-0 transition-opacity duration-500 ${
              isConnected ? 'opacity-100' : 'opacity-45'
            }`}
            style={{
              background: isConnected
                ? 'radial-gradient(circle at 50% 45%, rgba(163,230,53,0.16) 0%, rgba(11,14,20,0.86) 58%, rgba(7,9,13,0.96) 100%)'
                : 'radial-gradient(circle at 50% 45%, rgba(56,189,248,0.06) 0%, rgba(11,14,20,0.88) 60%, rgba(7,9,13,0.97) 100%)',
            }}
          />

          {/* Top Bar inside Reactor */}
          <div className="relative z-10 flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-display text-xs font-semibold uppercase tracking-wider">
              {isConnected ? (
                <ShieldCheck className="h-4 w-4 text-[#A3E635]" />
              ) : (
                <ShieldOff className="h-4 w-4 text-[#6C7787]" />
              )}
              <span
                className={
                  connectError && !isConnecting && !isConnected
                    ? 'text-[#F87171]'
                    : isConnected
                      ? 'text-[#A3E635]'
                      : 'text-[#9BA6B6]'
                }
              >
                {isConnecting
                  ? t.connecting
                  : isConnected
                    ? t.protected
                    : connectError
                      ? t.connectFailed
                      : t.unprotected}
              </span>
            </div>

            <button
              onClick={handleCopyEndpoint}
              className="inline-flex items-center gap-1.5 rounded border border-[#2A3648] bg-[#07090D]/90 px-2.5 py-1 font-mono text-[11px] tnum text-[#CBD5E1] hover:border-[#A3E635]/60"
            >
              <span>
                {settings.localHost}:{settings.localPort}
              </span>
              {copiedEndpoint ? (
                <Check className="h-3 w-3 text-[#A3E635]" />
              ) : (
                <Copy className="h-3 w-3 text-[#6C7787]" />
              )}
            </button>
          </div>

          {/* CENTER: MULTI-RING ESPORTS POWER REACTOR */}
          <div className="relative z-10 my-3 flex flex-col items-center justify-center">
            <div className="relative flex h-52 w-52 items-center justify-center">
              {/* Outer rotating calibration SVG ring */}
              <svg
                viewBox="0 0 220 220"
                className={`pointer-events-none absolute inset-0 h-full w-full ${
                  isConnecting ? 'animate-reactor-fast' : 'animate-reactor-slow'
                }`}
                aria-hidden="true"
              >
                <circle
                  cx="110"
                  cy="110"
                  r="102"
                  fill="none"
                  stroke={isConnected ? 'rgba(163,230,53,0.45)' : 'rgba(148,163,184,0.18)'}
                  strokeWidth="1.5"
                  strokeDasharray="10 8"
                />
                <circle
                  cx="110"
                  cy="110"
                  r="90"
                  fill="none"
                  stroke={isConnected ? 'rgba(163,230,53,0.22)' : 'rgba(148,163,184,0.1)'}
                  strokeWidth="1"
                  strokeDasharray="3 6"
                />
              </svg>

              {/* Corner reticle ticks */}
              <svg
                viewBox="0 0 220 220"
                className="pointer-events-none absolute inset-0 h-full w-full"
                aria-hidden="true"
              >
                <path
                  d="M110 4v12M110 204v12M4 110h12M204 110h12"
                  stroke={isConnected ? '#A3E635' : '#3B485E'}
                  strokeWidth="2.5"
                />
              </svg>

              {/* Main physical tactile Connect button */}
              <button
                onClick={onToggleConnection}
                disabled={false}
                aria-label={isConnected || isConnecting ? t.disconnect : t.connect}
                className={`group relative flex h-36 w-36 flex-col items-center justify-center gap-1.5 rounded-full border-2 transition-all duration-200 focus-visible:outline-none focus-visible:ring-4 focus-visible:ring-[#A3E635]/40 ${
                  isConnected
                    ? 'border-[#BEF264] bg-[#A3E635] text-[#07090D] shadow-[0_0_55px_rgba(163,230,53,0.38)] hover:scale-[1.03]'
                    : isConnecting
                      ? 'border-[#F59E0B] bg-[#1E1A11] text-[#F59E0B]'
                      : 'border-[#334155] bg-gradient-to-b from-[#1A2230] to-[#0D1219] text-[#F1F5F9] shadow-[inset_0_2px_0_rgba(255,255,255,0.08),0_12px_32px_rgba(0,0,0,0.65)] hover:border-[#A3E635] hover:text-[#A3E635] hover:scale-[1.03]'
                }`}
              >
                {/* The power logo itself never rotates (explicit user
                    request): progress is a separate ring around the
                    button plus a subtle pulse on the static icon. */}
                {isConnecting && (
                  <span
                    aria-hidden="true"
                    className="pointer-events-none absolute -inset-2 animate-spin rounded-full border-2 border-transparent border-t-[#F59E0B]"
                  />
                )}
                <Power className={`h-10 w-10 transition-transform duration-150 group-active:scale-95 ${isConnecting ? 'animate-pulse' : ''}`} strokeWidth={2.4} />
                <span className="font-display text-sm font-bold uppercase tracking-widest">
                  {isConnecting ? t.disconnect : isConnected ? t.disconnect : t.connect}
                </span>
              </button>
            </div>

            {connectError && (
              <div
                role="alert"
                className="relative z-10 mx-auto mt-1 max-w-md rounded-lg border border-[#7F1D1D] bg-[#2A0E0E]/90 px-3 py-2 text-center text-xs leading-snug text-[#FCA5A5]"
              >
                <span className="font-semibold">{t.connectFailed}: </span>
                <span className="break-words">{connectError}</span>
              </div>
            )}

            {/* Esports Readout Bar */}
            <div className="mt-1 flex items-center gap-6">
              <div className="text-center">
                <div className="text-[10px] font-medium uppercase tracking-wider text-[#6C7787]">
                  Ping
                </div>
                <div className="font-display text-2xl font-bold tnum leading-tight text-[#A3E635]">
                  {pingMs !== null ? pingMs : '—'}
                  <span className="ms-0.5 text-xs font-medium text-[#8B97AA]">ms</span>
                </div>
              </div>
              <div className="h-7 w-px bg-[#242E3F]" />
              <div className="text-center">
                <div className="text-[10px] font-medium uppercase tracking-wider text-[#6C7787]">
                  {t.home.session}
                </div>
                <div className="font-mono text-xl font-semibold tnum leading-tight text-[#F1F5F9]">
                  {isConnected ? formatDuration(sessionSeconds) : '00:00:00'}
                </div>
              </div>
              <div className="h-7 w-px bg-[#242E3F]" />
              <div className="text-center">
                <div className="text-[10px] font-medium uppercase tracking-wider text-[#6C7787]">
                  Apps
                </div>
                <div className="font-display text-2xl font-bold tnum leading-tight text-[#F1F5F9]">
                  {routedApps.length}
                </div>
              </div>
            </div>
          </div>

          {pendingMutations > 0 && (
            <div className="relative z-10 mb-1 text-center font-mono text-[10px] text-[#F59E0B]" role="status">
              Applying {pendingMutations} change{pendingMutations === 1 ? '' : 's'}…
            </div>
          )}
          {/* Routing Mode Selector */}
          <div className="relative z-10 grid grid-cols-2 gap-1 rounded-md border border-[#242E3F] bg-[#07090D]/90 p-1 sm:grid-cols-4">
            {modeList.map((mode) => {
              const active = settings.routingMode === mode.id;
              return (
                <button
                  key={mode.id}
                  onClick={() => onChangeMode(mode.id)}
                  className={`whitespace-nowrap shrink-0 rounded px-2 py-1.5 font-display text-[11px] font-semibold uppercase tracking-wide transition-colors ${
                    active
                      ? 'bg-[#A3E635] text-[#07090D]'
                      : 'text-[#8B97AA] hover:text-[#F1F5F9]'
                  }`}
                >
                  {mode.label}
                </button>
              );
            })}
          </div>
        </section>

        {/* RIGHT: LIVE TELEMETRY & ROUTE HOP CARD */}
        <div className="flex flex-col gap-4 lg:col-span-6">
          {/* Active Server Hop Display */}
          <section className="chamfer-card panel-ridge border border-[#242E3F] bg-[#0E131B] p-4">
            <div className="flex flex-col gap-3">
              <div className="min-w-0 w-full">
                <div className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#A3E635]">
                  <Zap className="h-3.5 w-3.5" />
                  <span>{t.home.activeProfile}</span>
                </div>
                <div className="mt-1 break-words font-display text-xl font-bold leading-snug tracking-wide text-[#F1F5F9]" title={activeNode.name}>
                  {activeNode.name}
                </div>
                <div className="mt-0.5 flex flex-wrap items-center gap-2 font-mono text-[11px] text-[#8B97AA]">
                  <span className="whitespace-nowrap text-[#CBD5E1]">
                    {effectiveCore(activeNode) === 'aether' ? 'WARP' : activeNode.protocol}
                  </span>
                  <span aria-hidden="true">/</span>
                  <span className="whitespace-nowrap">{effectiveCore(activeNode)}</span>
                  <span aria-hidden="true">/</span>
                  <span className="whitespace-nowrap">{settings.tunMode}</span>
                  <span aria-hidden="true">/</span>
                  <span className="whitespace-nowrap tnum">MTU {settings.tunMtu}</span>
                </div>
              </div>
              <div className="flex w-full flex-wrap items-center gap-1.5">
                <select
                  aria-label={t.home.activeProfile}
                  value={activeNode.id}
                  disabled={nodes.length === 0}
                  onChange={(e) => onSelectNode(e.target.value)}
                  className="h-8 min-w-0 flex-1 basis-44 rounded border border-[#2F3C50] bg-[#141B26] px-2 text-[11px] font-semibold text-[#F1F5F9] disabled:opacity-50"
                >
                  {nodes.length === 0 && <option value="">{activeNode.name}</option>}
                  {nodes.map((n) => (
                    <option key={n.id} value={n.id}>
                      {n.name}
                    </option>
                  ))}
                </select>
                <button
                  onClick={() => onNavigate('diagnostics')}
                  className="h-8 shrink-0 whitespace-nowrap rounded border border-[#2F3C50] bg-[#141B26] px-3 text-[11px] font-semibold text-[#F1F5F9] hover:border-[#A3E635] hover:text-[#A3E635]"
                >
                  {t.nav.diagnostics}
                </button>
                <button
                  onClick={onOpenImport}
                  className="chamfer-sm inline-flex h-8 shrink-0 items-center gap-1 whitespace-nowrap bg-[#A3E635] px-3 font-display text-[11px] font-bold uppercase tracking-wide text-[#07090D] hover:bg-[#BEF264]"
                >
                  <Plus className="h-3.5 w-3.5" />
                  <span>Import</span>
                </button>
                <button
                  onClick={() => onNavigate('profiles')}
                  className="h-8 shrink-0 whitespace-nowrap rounded border border-[#2F3C50] bg-[#141B26] px-3 text-[11px] font-semibold text-[#F1F5F9] hover:border-[#A3E635] hover:text-[#A3E635]"
                >
                  {t.home.change}
                </button>
              </div>
            </div>

            {/* Visual Route Hop Strip */}
            <div className="mt-3.5 flex items-center justify-between gap-2 rounded-md border border-[#1E2736] bg-[#07090D] px-3 py-2 font-mono text-[10px]">
              <span className="shrink-0 whitespace-nowrap text-[#9BA6B6]">LOCAL PC</span>
              <span className="h-px min-w-3 flex-1 bg-gradient-to-r from-[#2F3C50] via-[#A3E635]/60 to-[#2F3C50]" />
              <span className="shrink-0 whitespace-nowrap text-[#A3E635] tnum">{settings.localHost}:{settings.localPort}</span>
              <span className="h-px min-w-3 flex-1 bg-gradient-to-r from-[#2F3C50] via-[#38BDF8]/60 to-[#2F3C50]" />
              <span className="min-w-0 truncate text-[#F1F5F9]" title={activeNode.city}>{activeNode.city}</span>
            </div>
          </section>

          {/* Dual Telemetry Oscilloscope */}
          <section className="chamfer-card panel-ridge border border-[#242E3F] bg-[#0E131B] p-4">
            <div className="mb-2 flex items-center justify-between gap-4">
              <div className="flex items-center gap-5">
                <div className="flex items-center gap-1.5">
                  <ArrowDown className="h-3.5 w-3.5 text-[#A3E635]" />
                  <span className="font-mono text-sm font-bold tnum text-[#F1F5F9]">
                    {formatRate(latest.down).value}
                  </span>
                  <span className="text-[10px] text-[#6C7787]">{formatRate(latest.down).unit} DL</span>
                </div>
                <div className="flex items-center gap-1.5">
                  <ArrowUp className="h-3.5 w-3.5 text-[#38BDF8]" />
                  <span className="font-mono text-sm font-bold tnum text-[#F1F5F9]">
                    {formatRate(latest.up).value}
                  </span>
                  <span className="text-[10px] text-[#6C7787]">{formatRate(latest.up).unit} UL</span>
                </div>
              </div>
              <span className="font-mono text-[10px] uppercase tracking-wider text-[#6C7787]">
                Live Stream
              </span>
            </div>
            <div className="overflow-hidden rounded-md border border-[#1E2736] bg-[#07090D] p-1.5">
              <DualTelemetryChart history={throughputHistory} />
            </div>
          </section>

          {/* TCP Health Check */}
          <section className="panel-ridge rounded-lg border border-[#242E3F] bg-[#0E131B] p-3.5">
            <div className="mb-2.5 flex items-center justify-between">
              <div className="flex items-center gap-1.5 font-display text-xs font-semibold uppercase tracking-wide text-[#F1F5F9]">
                <Activity className="h-3.5 w-3.5 text-[#A3E635]" />
                <span>{t.home.healthCheck}</span>
              </div>
              <button
                onClick={onRunHealthCheck}
                disabled={healthStatus.checking}
                className="rounded border border-[#2F3C50] bg-[#141B26] px-2.5 py-0.5 font-display text-[11px] font-semibold uppercase text-[#F1F5F9] hover:border-[#A3E635] hover:text-[#A3E635] disabled:opacity-50"
              >
                {healthStatus.checking ? '...' : t.home.checkNow}
              </button>
            </div>
            {healthStatus.error && (
              <div role="alert" className="mb-2.5 break-words rounded border border-[#7F1D1D] bg-[#2A0E0E] px-3 py-1.5 text-[11px] text-[#FCA5A5]">
                {healthStatus.error}
              </div>
            )}
            <div className="grid grid-cols-2 gap-2.5 font-mono text-[11px]">
              <div className="flex items-center justify-between rounded border border-[#1E2736] bg-[#07090D] px-3 py-1.5">
                <span className="text-[#8B97AA]">google.com:443</span>
                <span className="tnum font-semibold text-[#A3E635]">
                  {healthStatus.googleMs !== null ? `${healthStatus.googleMs} ms` : '—'}
                </span>
              </div>
              <div className="flex items-center justify-between rounded border border-[#1E2736] bg-[#07090D] px-3 py-1.5">
                <span className="text-[#8B97AA]">cloudflare.com:443</span>
                <span className="tnum font-semibold text-[#A3E635]">
                  {healthStatus.cloudflareMs !== null ? `${healthStatus.cloudflareMs} ms` : '—'}
                </span>
              </div>
            </div>
          </section>
        </div>
      </div>

        {favoriteApps.length > 0 && (
          <section className="chamfer-card panel-ridge min-w-0 overflow-hidden border border-[#242E3F] bg-[#0E131B] p-4">
            <div className="mb-1.5 flex items-center gap-1.5 font-display text-[10px] font-semibold uppercase tracking-wider text-[#FACC15]">
              <Star className="h-3 w-3 fill-[#FACC15] text-[#FACC15]" />
              <span>{t.home.favorites}</span>
            </div>
            <div className="grid max-h-56 min-w-0 grid-cols-4 gap-2 overflow-y-auto overscroll-contain pe-1 pb-1 min-[480px]:grid-cols-6 lg:grid-cols-8">
              {favoriteApps.map((app) => {
                const active = appRules[app.id]?.action === 'proxy';
                return (
                  <button
                    key={`fav-${app.id}`}
                    onClick={() => onToggleAppQuick(app.id)}
                    className={`group relative flex min-w-0 w-full flex-col items-center gap-1.5 rounded-lg border p-2.5 transition-all duration-150 ${
                      active
                        ? 'border-[#A3E635]/65 bg-[#131C14] shadow-[inset_0_1px_0_rgba(163,230,53,0.25)]'
                        : 'border-[#1E2736] bg-[#07090D] opacity-60 hover:opacity-100 hover:border-[#334155]'
                    }`}
                    title={`${app.name} — ${active ? 'Routed via proxy' : 'Direct'}`}
                  >
                    <Star className="absolute right-1 top-1 h-3 w-3 fill-[#FACC15] text-[#FACC15]" />
                    <ServiceLogo
                      logoKey={app.logoKey}
                      brandColor={app.brandColor}
                      name={app.name}
                      domain={app.domains[0]}
                      iconUrl={app.iconUrl}
                      iconSlug={app.iconSlug}
                      steamAppId={app.steamAppId}
                      cacheKey={app.id}
                      size="lg"
                    />
                    <span className="w-full truncate text-center text-[10px] font-medium text-[#E2E8F0]">
                      {app.name.split(' ')[0]}
                    </span>
                  </button>
                );
              })}
            </div>
          </section>
        )}

      {/* STREAM-DECK STYLE QUICK GAME & SERVICE LOGO DOCK */}
      <section className="chamfer-card panel-ridge min-w-0 overflow-hidden border border-[#242E3F] bg-[#0E131B] p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="font-display text-sm font-bold uppercase tracking-wider text-[#F1F5F9]">
              Quick Boost Dock
            </h2>
            <div className="flex flex-wrap items-center gap-1">
              {categories.map((cat) => {
                const catApps = services.filter((s) => s.category === cat);
                const onCount = catApps.filter((s) => appRules[s.id]?.action === 'proxy').length;
                const allOn = onCount === catApps.length;
                return (
                  <button
                    key={cat}
                    onClick={() => onToggleCategoryPreset(cat, !allOn)}
                    className={`rounded border px-2 py-0.5 font-mono text-[10px] transition-colors ${
                      allOn
                        ? 'border-[#A3E635] bg-[#A3E635] font-semibold text-[#07090D]'
                        : 'border-[#242E3F] bg-[#07090D] text-[#8B97AA] hover:text-[#F1F5F9]'
                    }`}
                  >
                    {t.categories[cat]} {onCount}/{catApps.length}
                  </button>
                );
              })}
            </div>
          </div>

          <button
            onClick={() => onNavigate('apps')}
            className="inline-flex items-center gap-1 font-display text-xs font-semibold uppercase tracking-wide text-[#A3E635] hover:underline"
          >
            <span>{t.home.manageAll} ({services.length})</span>
            <ArrowRight className="h-3.5 w-3.5 rtl:rotate-180" />
          </button>
        </div>

        <div className="grid min-w-0 grid-cols-4 gap-2 min-[480px]:grid-cols-6 lg:grid-cols-8">
          {streamDeckApps.map((app) => {
            const active = appRules[app.id]?.action === 'proxy';
            return (
              <button
                key={app.id}
                onClick={() => onToggleAppQuick(app.id)}
                className={`group flex min-w-0 w-full flex-col items-center gap-1.5 rounded-lg border p-2.5 transition-all duration-150 ${
                  active
                    ? 'border-[#A3E635]/65 bg-[#131C14] shadow-[inset_0_1px_0_rgba(163,230,53,0.25)]'
                    : 'border-[#1E2736] bg-[#07090D] opacity-60 hover:opacity-100 hover:border-[#334155]'
                }`}
                title={`${app.name} — ${active ? 'Routed via proxy' : 'Direct'}`}
              >
                <ServiceLogo
                  logoKey={app.logoKey}
                  brandColor={app.brandColor}
                  name={app.name}
                  domain={app.domains[0]}
                  iconUrl={app.iconUrl}
                  iconSlug={app.iconSlug}
                  steamAppId={app.steamAppId}
                  cacheKey={app.id}
                  size="lg"
                />
                <span className="w-full truncate text-center text-[10px] font-medium text-[#E2E8F0]">
                  {app.name.split(' ')[0]}
                </span>
              </button>
            );
          })}
        </div>
      </section>
    </div>
  );
};
