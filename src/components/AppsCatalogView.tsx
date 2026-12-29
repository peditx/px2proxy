import React, { useEffect, useMemo, useState } from 'react';
import { LayoutGrid, List, Plus, RectangleHorizontal, RefreshCw, Search, Star, Trash2, X, ImagePlus } from 'lucide-react';
import type {
  AppRoutingMode,
  AppRuleState,
  ProtocolRoute,
  ProxyNode,
  RoutingAction,
  ServiceApp,
  ServiceCategory,
  GameGenre,
} from '../types/proxy';
import { GAME_GENRES } from '../data/services';
import { wikiArtwork } from '../data/wikiArt';
import type { TranslationDict } from '../data/i18n';
import { ServiceLogo, guessDomainFromName, resolveAutoIconCandidates } from './ServiceLogo';
import { useIconCache } from '../iconCache';
import { api, fileToBase64 } from '../api';


// Artwork throttle: at most 4 backend/wiki fetches in flight, and a 24h
// negative cache so missing posters are not refetched every startup
// (that was hundreds of connections + log spam on launch).
let artInFlight = 0;
const artWaiters: Array<() => void> = [];
export function throttledArtwork<T>(fn: () => Promise<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    const run = () => {
      artInFlight += 1;
      fn().then(resolve, reject).finally(() => {
        artInFlight -= 1;
        artWaiters.shift()?.();
      });
    };
    if (artInFlight < 4) run(); else artWaiters.push(run);
  });
}
const ART_MISS_KEY = 'px2-art-miss';
export function artworkMissed(id: string): boolean {
  try {
    const m = JSON.parse(localStorage.getItem(ART_MISS_KEY) ?? '{}') as Record<string, number>;
    return Date.now() - (m[id] ?? 0) < 24 * 3600 * 1000;
  } catch { return false; }
}
export function markArtworkMiss(id: string): void {
  try {
    const m = JSON.parse(localStorage.getItem(ART_MISS_KEY) ?? '{}') as Record<string, number>;
    m[id] = Date.now();
    localStorage.setItem(ART_MISS_KEY, JSON.stringify(m));
  } catch { /* best-effort */ }
}

const QUICK_CUSTOM_PRESETS: Array<{
  name: string;
  exe: string;
  domain: string;
  iconSlug?: string;
  steamAppId?: number;
  category: ServiceCategory;
}> = [
  { name: 'OBS Studio', exe: 'obs64.exe', domain: 'obsproject.com', iconSlug: 'obsstudio', category: 'social' },
  { name: 'Streamlabs', exe: 'Streamlabs Desktop.exe', domain: 'streamlabs.com', category: 'social' },
  { name: 'Google Chrome', exe: 'chrome.exe', domain: 'google.com', iconSlug: 'googlechrome', category: 'social' },
  { name: 'Brave Browser', exe: 'brave.exe', domain: 'brave.com', iconSlug: 'brave', category: 'social' },
  { name: 'Firefox', exe: 'firefox.exe', domain: 'mozilla.org', iconSlug: 'firefoxbrowser', category: 'social' },
  { name: 'VS Code', exe: 'Code.exe', domain: 'code.visualstudio.com', category: 'ai' },
  { name: 'Notion', exe: 'Notion.exe', domain: 'notion.so', iconSlug: 'notion', category: 'ai' },
  { name: 'Slack', exe: 'slack.exe', domain: 'slack.com', iconSlug: 'slack', category: 'social' },
  { name: 'Zoom', exe: 'Zoom.exe', domain: 'zoom.us', iconSlug: 'zoom', category: 'social' },
  { name: 'qBittorrent', exe: 'qbittorrent.exe', domain: 'qbittorrent.org', iconSlug: 'qbittorrent', category: 'launchers' },
  { name: 'NVIDIA App', exe: 'NVIDIA App.exe', domain: 'nvidia.com', iconSlug: 'nvidia', category: 'nvidia' },
  { name: 'GeForce NOW', exe: 'GeForceNOW.exe', domain: 'nvidia.com', iconSlug: 'nvidia', category: 'nvidia' },
  { name: 'ExitLag', exe: 'ExitLag.exe', domain: 'exitlag.com', category: 'launchers' },
  { name: 'Medal.tv', exe: 'Medal.exe', domain: 'medal.tv', category: 'social' },
];

interface AppsCatalogViewProps {
  t: TranslationDict;
  services: ServiceApp[];
  appRules: Record<string, AppRuleState>;
  favorites: string[];
  nodes: ProxyNode[];
  activeNodeId: string;
  udpCapable: boolean;
  onSetAction: (id: string, action: RoutingAction) => void;
  onSetAppRule: (id: string, patch: Partial<AppRuleState>) => void;
  onToggleUdp: (id: string) => void;
  onBulkAction: (ids: string[], action: RoutingAction) => void;
  onAddCustomApp: (app: ServiceApp) => void;
  onDeleteCustomApp: (id: string) => void;
  onToggleFavorite: (id: string) => void;
}

const CATEGORY_ORDER: Array<'all' | 'favorites' | ServiceCategory> = [
  'all',
  'favorites',
  'games',
  'ai',
  'launchers',
  'consoles',
  'nvidia',
  'music',
  'daw',
  'video',
  'financial',
  'cs2markets',
  'discord',
  'social',
];

const GENRE_ORDER: Array<'all' | GameGenre> = [
  'all', 'fps', 'battle-royale', 'moba', 'rpg', 'racing', 'sports', 'survival', 'other',
];

/** Big-card artwork candidates, best first: catalog banner, then Steam
 *  header on both CDNs, capsule and library hero. Exported for tests. */
export function bannerCandidates(app: ServiceApp): string[] {
  const steam = app.steamAppId
    ? [
        // SteamDB artwork is served from these same Steam CDNs; try every
        // CDN host + asset variant so one blocked host never empties a card.
        `https://cdn.cloudflare.steamstatic.com/steam/apps/${app.steamAppId}/header.jpg`,
        `https://shared.akamai.steamstatic.com/store_item_assets/steam/apps/${app.steamAppId}/header.jpg`,
        `https://shared.fastly.steamstatic.com/store_item_assets/steam/apps/${app.steamAppId}/header.jpg`,
        `https://cdn.akamai.steamstatic.com/steam/apps/${app.steamAppId}/header.jpg`,
        `https://shared.akamai.steamstatic.com/store_item_assets/steam/apps/${app.steamAppId}/capsule_616x353.jpg`,
        `https://shared.fastly.steamstatic.com/store_item_assets/steam/apps/${app.steamAppId}/capsule_616x353.jpg`,
        `https://shared.akamai.steamstatic.com/store_item_assets/steam/apps/${app.steamAppId}/library_hero.jpg`,
        `https://cdn.cloudflare.steamstatic.com/steam/apps/${app.steamAppId}/library_hero.jpg`,
        `https://shared.akamai.steamstatic.com/store_item_assets/steam/apps/${app.steamAppId}/library_600x900.jpg`,
        `https://shared.akamai.steamstatic.com/store_item_assets/steam/apps/${app.steamAppId}/capsule_231x87.jpg`,
      ]
    : [];
  return [...new Set([app.bannerUrl, ...steam].filter((u): u is string => Boolean(u)))];
}

/** Designed fixed poster: brand gradient + pattern + logo + name. Used when
 *  no artwork URL exists or every candidate failed (offline / CDN blocked),
 *  so a card never looks broken or empty. */
const PosterFallback: React.FC<{ app: ServiceApp; customIcon?: string }> = ({ app, customIcon }) => (
  <div
    className="relative flex h-32 w-full flex-col items-center justify-center gap-2 overflow-hidden sm:h-36"
    style={{
      background: `radial-gradient(circle at 85% -20%, ${app.brandColor}66, transparent 55%), linear-gradient(135deg, ${app.brandColor}40, #0B0D10 78%)`,
    }}
  >
    <div aria-hidden className="pointer-events-none absolute inset-0 opacity-[0.13]"
      style={{ backgroundImage: `repeating-linear-gradient(115deg, ${app.brandColor} 0 1px, transparent 1px 14px)` }} />
    <ServiceLogo logoKey={app.logoKey} brandColor={app.brandColor} name={app.name}
      domain={app.domains[0]} iconUrl={app.iconUrl} iconSlug={app.iconSlug}
      steamAppId={app.steamAppId} cacheKey={app.id} customIcon={customIcon} size="lg" />
    <span className="relative max-w-[90%] truncate text-sm font-bold tracking-wide text-white/90">
      {app.name}
    </span>
  </div>
);

const AppBanner: React.FC<{ app: ServiceApp; customIcon?: string; customPoster?: string }> = ({ app, customIcon, customPoster }) => {
  const candidates = bannerCandidates(app);
  const [idx, setIdx] = useState(0);
  const [wikiUrl, setWikiUrl] = useState<string | null>(null);
  const [wikiTried, setWikiTried] = useState(false);
  const [backendUrl, setBackendUrl] = useState<string | null>(null);
  const [backendTried, setBackendTried] = useState(false);
  const [forId, setForId] = useState(app.id);
  if (forId !== app.id) {
    setForId(app.id); setIdx(0); setWikiUrl(null); setWikiTried(false);
    setBackendUrl(null); setBackendTried(false);
  }
  const exhausted = idx >= candidates.length;
  useEffect(() => {
    if (!exhausted || wikiTried) return;
    let live = true;
    throttledArtwork(() => wikiArtwork(app.wikiTitle ?? app.name)).then((u) => { if (live) { setWikiUrl(u); setWikiTried(true); } });
    return () => { live = false; };
  }, [exhausted, wikiTried, app.wikiTitle, app.name]);
  const directUrl = candidates[idx] ?? (wikiTried ? wikiUrl ?? undefined : undefined);
  const allDirectFailed = exhausted && wikiTried && !wikiUrl;
  // One backend retry on the other path(s): direct <-> via active proxy.
  // Guarded by backendTried so it never loops; success is disk-cached.
  useEffect(() => {
    if (!allDirectFailed || backendTried) return;
    setBackendTried(true);
    if (artworkMissed(app.id)) return;
    let live = true;
    throttledArtwork(() => api.fetchArtwork(app.id, candidates, app.wikiTitle ?? app.name, app.name, app.domains[0], app.steamAppId))
      .then((u) => { if (!u) markArtworkMiss(app.id); if (live && u) setBackendUrl(u); })
      .catch(() => { /* designed poster stays */ });
    return () => { live = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [allDirectFailed, backendTried, app.id]);
  const url = customPoster ?? directUrl ?? backendUrl ?? undefined;
  if (!url) return <PosterFallback app={app} customIcon={customIcon} />;
  return (
    <div className="relative">
      <img src={url} alt="" loading="lazy" referrerPolicy="no-referrer"
        onError={() => {
          if (idx < candidates.length) setIdx((i) => i + 1);
          else if (wikiUrl && url === wikiUrl) setWikiUrl(null);
          else setBackendUrl(null);
        }}
        onLoad={() => { try { localStorage.setItem(`px2-banner:${app.id}`, url.startsWith('data:') ? 'cached' : url); } catch { /* best-effort */ } }}
        className="h-32 w-full object-cover sm:h-36" />
      {/* Service icon overlaid on the poster */}
      <div className="absolute start-2 top-2 rounded-xl bg-black/45 p-1 shadow-lg ring-1 ring-white/25 backdrop-blur-sm">
        <ServiceLogo logoKey={app.logoKey} brandColor={app.brandColor} name={app.name}
          domain={app.domains[0]} iconUrl={app.iconUrl} iconSlug={app.iconSlug}
          steamAppId={app.steamAppId} cacheKey={app.id} customIcon={customIcon} size="md" />
      </div>
    </div>
  );
};

function formatBytes(bytes: number): string {
  if (bytes <= 0) return '0 MB';
  const mb = bytes / (1024 * 1024);
  if (mb >= 1024) return `${(mb / 1024).toFixed(2)} GB`;
  return `${mb.toFixed(0)} MB`;
}

/** Per-app config picker: "" = default/active config, otherwise a node id.
 *  Only rendered for apps that actually send traffic through a config
 *  (action is proxy, or UDP boost is on). */
const AppNodeConfigSelect: React.FC<{
  t: TranslationDict;
  appName: string;
  value?: string | null;
  nodes: ProxyNode[];
  activeNodeId: string;
  onSelect: (nodeId: string | null) => void;
}> = ({ t, appName, value, nodes, activeNodeId, onSelect }) => {
  const activeNode = nodes.find((n) => n.id === activeNodeId);
  const assignedId = value ?? '';
  // An assignment to a since-deleted node would otherwise silently display as
  // "default" while still being stored — surface it as its own option.
  const orphanId =
    assignedId && !nodes.some((n) => n.id === assignedId) ? assignedId : null;
  return (
    <select
      value={assignedId}
      onChange={(e) => onSelect(e.target.value || null)}
      aria-label={`${t.apps.configLabel}: ${appName}`}
      title={t.apps.configLabel}
      className="h-7 min-w-0 flex-1 truncate rounded border border-[#232B36] bg-[#0B0D10] px-1.5 text-[11px] text-[#F1F5F9] focus:border-[#A3E635] focus:outline-none"
    >
      <option value="">
        {t.apps.defaultConfig}
        {activeNode ? `: ${activeNode.name}` : ''}
      </option>
      {nodes.map((node) => (
        <option key={node.id} value={node.id}>
          {node.name}
        </option>
      ))}
      {orphanId && <option value={orphanId}>{orphanId}</option>}
    </select>
  );
};


const selectCls =
  'h-7 min-w-0 flex-1 truncate rounded border border-[#232B36] bg-[#0B0D10] px-1.5 text-[11px] text-[#F1F5F9] focus:border-[#A3E635] focus:outline-none';

/** Routing preset + (in Custom) separate TCP/UDP route & config pickers. */
const AppRoutingControls: React.FC<{
  t: TranslationDict;
  app: ServiceApp;
  rule: AppRuleState;
  nodes: ProxyNode[];
  activeNodeId: string;
  /** Region-blocked/linked: Full is the only selectable mode. */
  forceFull?: boolean;
  onPatch: (patch: Partial<AppRuleState>) => void;
}> = ({ t, app, rule, nodes, activeNodeId, forceFull, onPatch }) => {
  const mode: AppRoutingMode = forceFull
    ? 'full'
    : (rule.routingMode ?? app.defaultRoutingMode ?? 'full');
  const protoRow = (
    label: string,
    route: ProtocolRoute,
    nodeId: string | null | undefined,
    patchRoute: (r: ProtocolRoute) => void,
    patchNode: (n: string | null) => void,
  ) => (
    <div className="flex items-center gap-1.5">
      <span className="w-8 shrink-0 text-[10px] font-medium uppercase tracking-wide text-[#6C7787]">
        {label}
      </span>
      <select
        value={route}
        onChange={(e) => patchRoute(e.target.value as ProtocolRoute)}
        aria-label={`${label}: ${app.name}`}
        className={selectCls}
      >
        <option value="config">{t.apps.routeConfig}</option>
        <option value="direct">{t.apps.routeDirect}</option>
      </select>
      {route === 'config' && (
        <AppNodeConfigSelect
          t={t}
          appName={app.name}
          value={nodeId}
          nodes={nodes}
          activeNodeId={activeNodeId}
          onSelect={patchNode}
        />
      )}
    </div>
  );
  return (
    <div className="flex flex-col gap-1.5">
      <div className="flex items-center gap-1.5">
        <span className="shrink-0 text-[10px] font-medium uppercase tracking-wide text-[#6C7787]">
          {t.apps.configLabel}
        </span>
        <AppNodeConfigSelect
          t={t}
          appName={app.name}
          value={rule.nodeId}
          nodes={nodes}
          activeNodeId={activeNodeId}
          onSelect={(nodeId) => onPatch({ nodeId })}
        />
      </div>
      {app.executables.length > 0 && (
        <div className="flex items-center gap-1.5">
          <span className="shrink-0 text-[10px] font-medium uppercase tracking-wide text-[#6C7787]">
            {t.apps.routingMode}
          </span>
          <select
            value={mode}
            onChange={(e) => onPatch({ routingMode: e.target.value as AppRoutingMode })}
            aria-label={`${t.apps.routingMode}: ${app.name}`}
            className={selectCls}
          >
            <option value="full">{t.apps.modeFull}</option>
            <option value="gameplay-direct" disabled={forceFull}>
              {t.apps.modeGameplayDirect}
            </option>
            <option value="shunt" disabled={forceFull}>
              {t.apps.modeShunt}
            </option>
            <option value="custom" disabled={forceFull}>
              {t.apps.modeCustom}
            </option>
          </select>
        </div>
      )}
      {mode === 'custom' && app.executables.length > 0 && (
        <>
          {protoRow(t.apps.tcpRoute, rule.tcpRoute ?? 'config', rule.tcpNodeId,
            (tcpRoute) => onPatch({ tcpRoute }),
            (tcpNodeId) => onPatch({ tcpNodeId }))}
          {protoRow(t.apps.udpRoute, rule.udpRoute ?? 'config', rule.udpNodeId,
            (udpRoute) => onPatch({ udpRoute }),
            (udpNodeId) => onPatch({ udpNodeId }))}
        </>
      )}
      {(app.regionBlocked || forceFull) && (
        <p className="text-[10px] leading-snug text-[#F59E0B]">{t.apps.regionBlockedHint}</p>
      )}
    </div>
  );
};

export const AppsCatalogView: React.FC<AppsCatalogViewProps> = ({
  t,
  services,
  appRules,
  favorites,
  nodes,
  activeNodeId,
  udpCapable,
  onSetAction,
  onSetAppRule,
  onToggleUdp,
  onBulkAction,
  onAddCustomApp,
  onDeleteCustomApp,
  onToggleFavorite,
}) => {
  const { loading: iconsLoading, refresh: refreshLogos } = useIconCache();
  const [selectedCategory, setSelectedCategory] = useState<'all' | 'favorites' | ServiceCategory>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [onlyRouted, setOnlyRouted] = useState(false);
  const [viewMode, setViewMode] = useState<'cards' | 'grid' | 'table'>(() => (localStorage.getItem('px2-apps-view') as 'cards' | 'grid' | 'table') || 'cards');
  const [selectedGenre, setSelectedGenre] = useState<'all' | GameGenre>('all');
  const changeView = (v: 'cards' | 'grid' | 'table') => { setViewMode(v); try { localStorage.setItem('px2-apps-view', v); } catch { /* ignore */ } };
  const [isModalOpen, setIsModalOpen] = useState(false);
  const [customArt, setCustomArt] = useState<Record<string,{icon?:string;poster?:string}>>({});
  const [artApp, setArtApp] = useState<ServiceApp|null>(null);
  const [artUrl, setArtUrl] = useState<Record<string,string>>({});
  const [artError, setArtError] = useState('');
  useEffect(()=>{api.getCustomArtwork().then(setCustomArt).catch(()=>{});},[]);
  const applyArt=async(kind:'icon'|'poster',file?:File)=>{
    if(!artApp)return; setArtError('');
    try{const dataUrl=await api.setCustomArtwork(artApp.id,kind,file?await fileToBase64(file):null,file?null:(artUrl[kind]||null));
      setCustomArt(prev=>({...prev,[artApp.id]:{...prev[artApp.id],[kind]:dataUrl}}));
    }catch(e){setArtError(String(e));}};
  const resetArt=async(kind:'icon'|'poster')=>{if(!artApp)return;
    await api.resetCustomArtwork(artApp.id,kind).catch(()=>{});
    setCustomArt(prev=>{const n={...prev[artApp.id]};delete n[kind];return{...prev,[artApp.id]:n};});};

  const [newName, setNewName] = useState('');
  const [newExe, setNewExe] = useState('');
  const [newDomain, setNewDomain] = useState('');
  const [newSteamAppId, setNewSteamAppId] = useState('');
  const [newIconUrl, setNewIconUrl] = useState('');
  const [newIconSlug, setNewIconSlug] = useState('');
  const [newCategory, setNewCategory] = useState<ServiceCategory>('games');

  const inferredDomain = useMemo(
    () => newDomain.trim() || guessDomainFromName(newName),
    [newDomain, newName],
  );

  const parsedSteamId = useMemo(() => {
    const n = Number(newSteamAppId.trim());
    return Number.isFinite(n) && n > 0 ? Math.floor(n) : undefined;
  }, [newSteamAppId]);

  const iconCandidates = useMemo(
    () =>
      resolveAutoIconCandidates({
        name: newName,
        domain: inferredDomain,
        iconUrl: newIconUrl,
        iconSlug: newIconSlug,
        steamAppId: parsedSteamId,
      }),
    [newName, inferredDomain, newIconUrl, newIconSlug, parsedSteamId],
  );

  const categoryCounts = useMemo(() => {
    const counts: Record<'all' | 'favorites' | ServiceCategory, number> = {
      all: services.length,
      favorites: new Set(favorites.filter((id) => services.some((s) => s.id === id))).size,
      games: 0,
      discord: 0,
      launchers: 0,
      ai: 0,
      music: 0,
      social: 0,
      consoles: 0,
      nvidia: 0,
      daw: 0,
      video: 0,
      financial: 0,
      cs2markets: 0,
    };
    for (const s of services) counts[s.category] += 1;
    return counts;
  }, [services, favorites]);

  const filteredServices = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return services.filter((app) => {
      if (selectedCategory === 'favorites') {
        if (!favorites.includes(app.id)) return false;
      } else if (selectedCategory !== 'all' && app.category !== selectedCategory) {
        return false;
      }
      if (selectedGenre !== 'all' && (app.genre ?? GAME_GENRES[app.id]) !== selectedGenre) return false;
      if (onlyRouted && appRules[app.id]?.action !== 'proxy') return false;
      if (!q) return true;
      return (
        app.name.toLowerCase().includes(q) ||
        app.executables.some((exe) => exe.toLowerCase().includes(q)) ||
        app.domains.some((d) => d.toLowerCase().includes(q))
      );
    });
  }, [services, appRules, favorites, selectedCategory, selectedGenre, searchQuery, onlyRouted]);

  const handleSubmitCustom = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newName.trim()) return;
    const exeList = newExe
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const domainList = newDomain
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const finalDomains =
      domainList.length > 0 ? domainList : inferredDomain ? [inferredDomain] : [];

    onAddCustomApp({
      id: `custom-${Date.now()}`,
      name: newName.trim(),
      category: newCategory,
      logoKey: newIconSlug.trim() || newName.trim().toLowerCase().replace(/[^a-z0-9]/g, ''),
      brandColor: '#A3E635',
      executables: exeList.length ? exeList : [`${newName.trim().replace(/\s+/g, '')}.exe`],
      domains: finalDomains,
      steamAppId: parsedSteamId,
      iconUrl: newIconUrl.trim() || undefined,
      iconSlug: newIconSlug.trim() || undefined,
      udpRecommended: newCategory === 'games' || newCategory === 'discord',
      isCustom: true,
    });
    setNewName('');
    setNewExe('');
    setNewDomain('');
    setNewSteamAppId('');
    setNewIconUrl('');
    setNewIconSlug('');
    setIsModalOpen(false);
  };

  const applyPreset = (preset: (typeof QUICK_CUSTOM_PRESETS)[number]) => {
    setNewName(preset.name);
    setNewExe(preset.exe);
    setNewDomain(preset.domain);
    setNewIconSlug(preset.iconSlug || '');
    setNewSteamAppId(preset.steamAppId ? String(preset.steamAppId) : '');
    setNewIconUrl('');
    setNewCategory(preset.category);
  };

  return (
    <div className="space-y-4">
      {/* Compact Desktop Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="font-display text-xl font-bold text-[#F1F5F9]">{t.apps.title}</h1>
          <p className="text-xs text-[#9BA6B6]">{t.apps.subtitle}</p>
        </div>
        <button
          onClick={() => setIsModalOpen(true)}
          className="inline-flex h-8.5 items-center gap-1.5 whitespace-nowrap shrink-0 rounded-lg bg-[#A3E635] px-3.5 text-xs font-semibold text-[#0B0D10] hover:bg-[#BEF264]"
        >
          <Plus className="h-3.5 w-3.5" />
          <span>{t.apps.addCustom}</span>
        </button>
      </div>

      {!udpCapable && (
        <div className="rounded-lg border border-[#FACC15]/40 bg-[#FACC15]/10 px-3 py-2 text-[11px] leading-relaxed text-[#FACC15]">
          {t.apps.udpNodeWarning}
        </div>
      )}

      {/* Category chips (PulsePing-style) */}
      <div className="flex flex-wrap items-center gap-1.5 rounded-2xl border border-[#232B36] bg-[#11151B] p-2">
        {CATEGORY_ORDER.map((cat) => {
          const active = selectedCategory === cat;
          return (
            <button key={cat} onClick={() => { setSelectedCategory(cat); if (cat !== 'games' && cat !== 'all') setSelectedGenre('all'); }}
              className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-full px-3 py-1.5 text-xs font-medium transition-colors ${active ? 'bg-[#1F2732] text-[#F1F5F9] ring-1 ring-[#313C4B]' : 'text-[#9BA6B6] hover:text-[#F1F5F9]'}`}>
              <span>{t.categories[cat]}</span>
              <span className="font-mono text-[10px] tnum text-[#6C7787]">{categoryCounts[cat]}</span>
            </button>
          );
        })}
        {(selectedCategory === 'games' || selectedCategory === 'all') && (
          <div className="flex w-full flex-wrap items-center gap-1.5 border-t border-[#232B36]/70 pt-2">
            {GENRE_ORDER.map((g) => (
              <button key={g} onClick={() => setSelectedGenre(g)}
                className={`whitespace-nowrap rounded-full px-2.5 py-1 text-[11px] font-medium transition-colors ${selectedGenre === g ? 'bg-[#A3E635] text-[#0B0D10]' : 'text-[#9BA6B6] hover:text-[#F1F5F9]'}`}>
                {t.apps.genres[g]}
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Search & Bulk Actions */}
      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <div className="relative flex-1 min-w-[220px] max-w-sm">
          <Search className="pointer-events-none absolute start-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#6C7787]" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder={t.apps.searchPlaceholder}
            className="h-8.5 w-full rounded-lg border border-[#232B36] bg-[#11151B] ps-8 pe-8 text-xs text-[#F1F5F9] placeholder-[#6C7787] focus:border-[#A3E635] focus:outline-none"
          />
          {searchQuery && (
            <button
              onClick={() => setSearchQuery('')}
              aria-label="Clear search"
              className="absolute end-2 top-1/2 -translate-y-1/2 text-[#6C7787] hover:text-[#F1F5F9]"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <button
            onClick={() => setOnlyRouted((v) => !v)}
            className={`h-8 rounded-md border px-2.5 text-[11px] font-medium transition-colors ${
              onlyRouted
                ? 'border-[#A3E635] bg-[#A3E635]/10 text-[#A3E635]'
                : 'border-[#232B36] bg-[#11151B] text-[#9BA6B6] hover:text-[#F1F5F9]'
            }`}
          >
            {t.apps.selectedOnly}
          </button>
          <button
            onClick={() =>
              onBulkAction(
                filteredServices.map((s) => s.id),
                'proxy',
              )
            }
            className="h-8 rounded-md border border-[#232B36] bg-[#11151B] px-2.5 text-[11px] font-medium text-[#9BA6B6] hover:text-[#F1F5F9]"
          >
            {t.apps.routeAll}
          </button>
          <button
            onClick={() =>
              onBulkAction(
                filteredServices.map((s) => s.id),
                'direct',
              )
            }
            className="h-8 rounded-md border border-[#232B36] bg-[#11151B] px-2.5 text-[11px] font-medium text-[#9BA6B6] hover:text-[#F1F5F9]"
          >
            {t.apps.bypassAll}
          </button>
          <button
            onClick={() => void refreshLogos()}
            disabled={iconsLoading}
            title={t.apps.refreshLogos}
            className="inline-flex h-8 items-center gap-1.5 rounded-md border border-[#232B36] bg-[#11151B] px-2.5 text-[11px] font-medium text-[#9BA6B6] hover:border-[#A3E635]/60 hover:text-[#A3E635] disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${iconsLoading ? 'animate-spin' : ''}`} />
            <span className="hidden sm:inline">{iconsLoading ? t.apps.refreshing : t.apps.refreshLogos}</span>
          </button>
          <div className="inline-flex h-8 items-center rounded-md border border-[#232B36] bg-[#11151B] p-0.5">
            <button
              onClick={() => changeView('cards')}
              title={t.apps.cardView}
              className={`inline-flex h-6.5 w-7 items-center justify-center rounded ${viewMode === 'cards' ? 'bg-[#1F2732] text-[#F1F5F9]' : 'text-[#6C7787]'}`}
            >
              <RectangleHorizontal className="h-3.5 w-3.5" />
            </button>
            <button
              onClick={() => changeView('grid')}
              title={t.apps.gridView}
              className={`inline-flex h-6.5 w-7 items-center justify-center rounded ${
                viewMode === 'grid' ? 'bg-[#1F2732] text-[#F1F5F9]' : 'text-[#6C7787]'
              }`}
            >
              <LayoutGrid className="h-3.5 w-3.5" />
            </button>
            <button
              onClick={() => changeView('table')}
              title={t.apps.tableView}
              className={`inline-flex h-6.5 w-7 items-center justify-center rounded ${
                viewMode === 'table' ? 'bg-[#1F2732] text-[#F1F5F9]' : 'text-[#6C7787]'
              }`}
            >
              <List className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </div>

      {/* Empty State */}
      {filteredServices.length === 0 ? (
        <div className="flex flex-col items-center justify-center rounded-xl border border-[#232B36] bg-[#11151B] px-6 py-12 text-center">
          <p className="font-display text-sm font-semibold text-[#F1F5F9]">
            {selectedCategory === 'favorites' ? t.categories.favorites : t.apps.emptyTitle}
          </p>
          <p className="mt-1 text-xs text-[#9BA6B6]">
            {selectedCategory === 'favorites' ? t.apps.favoritesEmpty : t.apps.emptyDesc}
          </p>
          <button
            onClick={() => {
              setSelectedCategory('all');
              setSearchQuery('');
              setOnlyRouted(false);
            }}
            className="mt-4 rounded-md border border-[#313C4B] px-3 py-1.5 text-xs font-medium text-[#F1F5F9] hover:border-[#A3E635] hover:text-[#A3E635]"
          >
            {t.apps.resetFilter}
          </button>
        </div>
      ) : viewMode === 'cards' ? (
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-3">
          {filteredServices.map((app) => {
            const rule = appRules[app.id] ?? { action: 'direct' as RoutingAction, udpBoost: false, bytesDown: 0, bytesUp: 0 };
            const isProxied = rule.action === 'proxy';
            return (
              <div key={app.id} className={`overflow-hidden rounded-2xl border transition-colors ${isProxied ? 'border-[#A3E635]/45 bg-[#141A15]' : 'border-[#232B36] bg-[#11151B] hover:border-[#313C4B]'}`}>
                <div className="relative">
                  <AppBanner app={app} customIcon={customArt[app.id]?.icon} customPoster={customArt[app.id]?.poster} />
                  <div className="absolute inset-x-0 bottom-0 bg-gradient-to-t from-black/85 to-transparent px-3 pb-2 pt-8">
                    <div className="flex items-end justify-between gap-2">
                      <div className="min-w-0">
                        <div className="truncate text-sm font-bold text-white">{app.name}</div>
                        <div className="truncate font-mono text-[10px] text-white/70">{app.executables[0] || app.domains[0] || '—'}</div>
                      </div>
                      <button onClick={() => {setArtApp(app);setArtError('');}} aria-label={t.apps.customArt} title={t.apps.customArt} className="shrink-0 text-white/70 hover:text-[#A3E635]"><ImagePlus className="h-4 w-4" /></button>
                      <button onClick={() => onToggleFavorite(app.id)} aria-label="Toggle favorite" className="shrink-0 text-white/70 hover:text-[#FACC15]">
                        <Star className={`h-4 w-4 ${favorites.includes(app.id) ? 'fill-[#FACC15] text-[#FACC15]' : ''}`} />
                      </button>
                    </div>
                  </div>
                </div>
                <div className="space-y-2.5 p-3">
                  <div className="flex items-center justify-between font-mono text-[10px] tnum text-[#9BA6B6]">
                    <span className="flex items-center gap-1.5">{t.categories[app.category]}{app.websiteOnly && <span className="shrink-0 rounded border border-[#38BDF8]/40 bg-[#38BDF8]/10 px-1.5 py-0.5 text-[9px] font-medium text-[#38BDF8]">{t.apps.websiteOnly}</span>}</span>
                    <span>↓ {formatBytes(rule.bytesDown)} · ↑ {formatBytes(rule.bytesUp)}</span>
                  </div>
                  <div className="flex items-center justify-between gap-1.5">
                    <div className="inline-flex rounded border border-[#232B36] bg-[#0B0D10] p-0.5">
                      {(['proxy', 'direct', 'block'] as RoutingAction[]).map((action) => (
                        <button key={action} onClick={() => onSetAction(app.id, action)}
                          className={`rounded px-2.5 py-1 text-[11px] font-medium ${rule.action === action ? (action === 'proxy' ? 'bg-[#A3E635] text-[#0B0D10]' : action === 'block' ? 'bg-[#EF4444] text-white' : 'bg-[#1F2732] text-[#F1F5F9]') : 'text-[#6C7787] hover:text-[#F1F5F9]'}`}>
                          {t.apps[action]}
                        </button>
                      ))}
                    </div>
                    <span className="flex items-center gap-1.5">
                      {app.isCustom && (
                        <button onClick={() => onDeleteCustomApp(app.id)} aria-label="Remove custom app" className="text-[#6C7787] hover:text-[#EF4444]"><Trash2 className="h-3.5 w-3.5" /></button>
                      )}
                      <button onClick={() => onToggleUdp(app.id)} className={`rounded border px-2 py-1 font-mono text-[10px] font-medium ${rule.udpBoost ? 'border-[#A3E635]/50 bg-[#A3E635]/10 text-[#A3E635]' : 'border-[#232B36] text-[#6C7787] hover:text-[#F1F5F9]'}`}>{t.apps.udp}</button>
                    </span>
                  </div>
                  {(isProxied || rule.udpBoost) && (
                    <AppRoutingControls t={t} app={app} rule={rule} nodes={nodes} activeNodeId={activeNodeId}
                      forceFull={app.regionBlocked || app.id === 'overwatch2' || (app.id === 'battlenet' && appRules['overwatch2']?.action === 'proxy' && rule.action === 'proxy')}
                      onPatch={(patch) => onSetAppRule(app.id, patch)} />
                  )}
                </div>
              </div>
            );
          })}
        </div>
      ) : viewMode === 'grid' ? (
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
          {filteredServices.map((app) => {
            const rule = appRules[app.id] ?? {
              action: 'direct',
              udpBoost: false,
              bytesDown: 0,
              bytesUp: 0,
            };
            const isProxied = rule.action === 'proxy';
            const isBlocked = rule.action === 'block';
            return (
              <div
                key={app.id}
                className={`flex flex-col justify-between gap-3 rounded-xl border p-3 transition-colors ${
                  isProxied
                    ? 'border-[#A3E635]/45 bg-[#141A15]'
                    : isBlocked
                      ? 'border-[#EF4444]/40 bg-[#1A1315]'
                      : 'border-[#232B36] bg-[#11151B] hover:border-[#313C4B]'
                }`}
              >
                <div className="flex items-start gap-2.5">
                  <ServiceLogo
                    logoKey={app.logoKey}
                    brandColor={app.brandColor}
                    name={app.name}
                    domain={app.domains[0]}
                    iconUrl={app.iconUrl}
                    iconSlug={app.iconSlug}
                    steamAppId={app.steamAppId}
                    cacheKey={app.id} customIcon={customArt[app.id]?.icon}
                    size="lg"
                  />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center justify-between gap-1">
                      <span className="truncate text-xs font-semibold text-[#F1F5F9]">
                        {app.name}
                      </span>
                      {app.websiteOnly && <span className="shrink-0 rounded border border-[#38BDF8]/40 bg-[#38BDF8]/10 px-1.5 py-0.5 text-[9px] font-medium text-[#38BDF8]">{t.apps.websiteOnly}</span>}
                      <span className="flex shrink-0 items-center gap-0.5">
                        <button onClick={() => {setArtApp(app);setArtError('');}} aria-label={t.apps.customArt} title={t.apps.customArt} className="text-[#6C7787] hover:text-[#A3E635]"><ImagePlus className="h-3.5 w-3.5" /></button>
                        <button
                          onClick={() => onToggleFavorite(app.id)}
                          className="text-[#6C7787] hover:text-[#FACC15]"
                          aria-label="Toggle favorite"
                        >
                          <Star
                            className={`h-3.5 w-3.5 ${
                              favorites.includes(app.id) ? 'fill-[#FACC15] text-[#FACC15]' : ''
                            }`}
                          />
                        </button>
                        {app.isCustom && (
                          <button
                            onClick={() => onDeleteCustomApp(app.id)}
                            className="text-[#6C7787] hover:text-[#EF4444]"
                            aria-label="Remove custom app"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        )}
                      </span>
                    </div>
                    <div className="mt-0.5 truncate font-mono text-[10px] text-[#6C7787]">
                      {app.executables[0] || app.domains[0] || '—'}
                    </div>
                    <div className="mt-1 font-mono text-[10px] tnum text-[#9BA6B6]">
                      ↓ {formatBytes(rule.bytesDown)} · ↑ {formatBytes(rule.bytesUp)}
                    </div>
                  </div>
                </div>

                <div className="flex items-center justify-between gap-1.5 border-t border-[#232B36]/80 pt-2">
                  <div className="inline-flex rounded border border-[#232B36] bg-[#0B0D10] p-0.5">
                    {(['proxy', 'direct', 'block'] as RoutingAction[]).map((action) => {
                      const active = rule.action === action;
                      return (
                        <button
                          key={action}
                          onClick={() => onSetAction(app.id, action)}
                          className={`rounded px-2 py-0.5 text-[10px] font-medium transition-colors ${
                            active
                              ? action === 'proxy'
                                ? 'bg-[#A3E635] text-[#0B0D10]'
                                : action === 'block'
                                  ? 'bg-[#EF4444] text-white'
                                  : 'bg-[#1F2732] text-[#F1F5F9]'
                              : 'text-[#6C7787] hover:text-[#F1F5F9]'
                          }`}
                        >
                          {t.apps[action]}
                        </button>
                      );
                    })}
                  </div>
                  <button
                    onClick={() => onToggleUdp(app.id)}
                    className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium transition-colors ${
                      rule.udpBoost
                        ? 'border-[#A3E635]/50 bg-[#A3E635]/10 text-[#A3E635]'
                        : 'border-[#232B36] text-[#6C7787] hover:text-[#F1F5F9]'
                    }`}
                  >
                    {t.apps.udp}
                  </button>
                </div>

                {(isProxied || rule.udpBoost) && (
                  <AppRoutingControls
                    t={t}
                    app={app}
                    rule={rule}
                    nodes={nodes}
                    activeNodeId={activeNodeId}
                    forceFull={
                      app.regionBlocked ||
                      app.id === 'overwatch2' ||
                      (app.id === 'battlenet' &&
                        appRules['overwatch2']?.action === 'proxy' &&
                        rule.action === 'proxy')
                    }
                    onPatch={(patch) => onSetAppRule(app.id, patch)}
                  />
                )}
              </div>
            );
          })}
        </div>
      ) : (
        <div className="overflow-x-auto rounded-xl border border-[#232B36] bg-[#11151B]">
          <table className="w-full min-w-[860px] border-collapse text-xs">
            <thead>
              <tr className="border-b border-[#232B36] text-[11px] font-medium text-[#9BA6B6]">
                <th className="px-3.5 py-2.5 text-start">{t.apps.colApp}</th>
                <th className="px-3.5 py-2.5 text-start">{t.apps.colCategory}</th>
                <th className="px-3.5 py-2.5 text-start">{t.apps.colProcess}</th>
                <th className="px-3.5 py-2.5 text-end">{t.apps.colTraffic}</th>
                <th className="px-3.5 py-2.5 text-start">{t.apps.colAction}</th>
                <th className="px-3.5 py-2.5 text-start">{t.apps.configLabel}</th>
                <th className="px-3.5 py-2.5 text-end">{t.apps.colUdp}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#232B36]">
              {filteredServices.map((app) => {
                const rule = appRules[app.id] ?? {
                  action: 'direct',
                  udpBoost: false,
                  bytesDown: 0,
                  bytesUp: 0,
                };
                return (
                  <tr key={app.id} className="hover:bg-[#161B22]">
                    <td className="px-3.5 py-2">
                      <div className="flex items-center gap-2.5">
                        <ServiceLogo
                          logoKey={app.logoKey}
                          brandColor={app.brandColor}
                          name={app.name}
                          domain={app.domains[0]}
                          iconUrl={app.iconUrl}
                          iconSlug={app.iconSlug}
                          steamAppId={app.steamAppId}
                          cacheKey={app.id} customIcon={customArt[app.id]?.icon}
                          size="sm"
                        />
                        <span className="font-medium text-[#F1F5F9] whitespace-nowrap">
                          {app.name}
                        </span>
                        {app.websiteOnly && <span className="shrink-0 rounded border border-[#38BDF8]/40 bg-[#38BDF8]/10 px-1.5 py-0.5 text-[9px] font-medium text-[#38BDF8]">{t.apps.websiteOnly}</span>}
                        <button
                          onClick={() => onToggleFavorite(app.id)}
                          className="shrink-0 text-[#6C7787] hover:text-[#FACC15]"
                          aria-label="Toggle favorite"
                        >
                          <Star
                            className={`h-3.5 w-3.5 ${
                              favorites.includes(app.id) ? 'fill-[#FACC15] text-[#FACC15]' : ''
                            }`}
                          />
                        </button>
                      </div>
                    </td>
                    <td className="px-3.5 py-2 text-[#9BA6B6]">{t.categories[app.category]}</td>
                    <td className="px-3.5 py-2 font-mono text-[11px] text-[#6C7787] max-w-[220px] truncate">
                      {app.executables[0] || app.domains[0] || '—'}
                    </td>
                    <td className="px-3.5 py-2 text-end font-mono text-[11px] tnum text-[#9BA6B6]">
                      {formatBytes(rule.bytesDown + rule.bytesUp)}
                    </td>
                    <td className="px-3.5 py-2">
                      <div className="inline-flex rounded border border-[#232B36] bg-[#0B0D10] p-0.5">
                        {(['proxy', 'direct', 'block'] as RoutingAction[]).map((action) => {
                          const active = rule.action === action;
                          return (
                            <button
                              key={action}
                              onClick={() => onSetAction(app.id, action)}
                              className={`rounded px-2 py-0.5 text-[10px] font-medium ${
                                active
                                  ? action === 'proxy'
                                    ? 'bg-[#A3E635] text-[#0B0D10]'
                                    : action === 'block'
                                      ? 'bg-[#EF4444] text-white'
                                      : 'bg-[#1F2732] text-[#F1F5F9]'
                                  : 'text-[#6C7787] hover:text-[#F1F5F9]'
                              }`}
                            >
                              {t.apps[action]}
                            </button>
                          );
                        })}
                      </div>
                    </td>
                    <td className="px-3.5 py-2">
                      {rule.action === 'proxy' || rule.udpBoost ? (
                        <div className="w-56 max-w-full">
                          <AppRoutingControls
                            t={t}
                            app={app}
                            rule={rule}
                            nodes={nodes}
                            activeNodeId={activeNodeId}
                            forceFull={
                              app.regionBlocked ||
                              app.id === 'overwatch2' ||
                              (app.id === 'battlenet' &&
                                appRules['overwatch2']?.action === 'proxy' &&
                                rule.action === 'proxy')
                            }
                            onPatch={(patch) => onSetAppRule(app.id, patch)}
                          />
                        </div>
                      ) : (
                        <span className="text-[#6C7787]">—</span>
                      )}
                    </td>
                    <td className="px-3.5 py-2 text-end">
                      <button
                        onClick={() => onToggleUdp(app.id)}
                        className={`rounded border px-2 py-0.5 font-mono text-[10px] font-medium ${
                          rule.udpBoost
                            ? 'border-[#A3E635]/50 bg-[#A3E635]/10 text-[#A3E635]'
                            : 'border-[#232B36] text-[#6C7787]'
                        }`}
                      >
                        {rule.udpBoost ? 'ON' : 'OFF'}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {/* Add Custom App Modal with Live Trusted Icon Bank Lookup */}
      {isModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-xs">
          <div className="max-h-[92dvh] w-full max-w-lg overflow-y-auto rounded-xl border border-[#283347] bg-[#0F141C] p-5 shadow-2xl">
            <div className="flex items-center justify-between border-b border-[#232B36] pb-3">
              <div>
                <h3 className="font-display text-base font-bold uppercase tracking-wide text-[#F1F5F9]">
                  {t.apps.customModalTitle}
                </h3>
                <p className="text-[11px] text-[#8B97AA]">
                  Icons load automatically from Steam CDN, SimpleIcons & Google Favicon bank.
                </p>
              </div>
              <button
                onClick={() => setIsModalOpen(false)}
                className="text-[#6C7787] hover:text-[#F1F5F9]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {/* Live Auto-Icon Preview Header */}
            <div className="mt-4 flex items-center gap-3 rounded-lg border border-[#242E3F] bg-[#07090D] p-3">
              <ServiceLogo
                logoKey={newIconSlug.trim() || newName.trim().toLowerCase().replace(/[^a-z0-9]/g, '')}
                brandColor="#A3E635"
                name={newName || 'App'}
                domain={inferredDomain}
                iconUrl={newIconUrl || undefined}
                iconSlug={newIconSlug || undefined}
                steamAppId={parsedSteamId}
                size="lg"
              />
              <div className="min-w-0 flex-1">
                <div className="truncate font-display text-sm font-bold text-[#F1F5F9]">
                  {newName.trim() || 'Live Icon Preview'}
                </div>
                <div className="truncate font-mono text-[10px] text-[#A3E635]">
                  {parsedSteamId
                    ? `Steam CDN #${parsedSteamId}`
                    : newIconUrl.trim()
                      ? 'Custom Direct URL'
                      : newIconSlug.trim()
                        ? `cdn.simpleicons.org/${newIconSlug.trim()}`
                        : inferredDomain
                          ? `Auto domain: ${inferredDomain}`
                          : 'Type a name, domain, or Steam App ID'}
                </div>
              </div>
            </div>

            {/* Selectable Icon Bank Candidates */}
            {iconCandidates.length > 1 && (
              <div className="mt-3">
                <div className="mb-1.5 text-[10px] font-medium uppercase tracking-wider text-[#6C7787]">
                  Detected Icon Sources (click to lock)
                </div>
                <div className="flex flex-wrap gap-2">
                  {iconCandidates.slice(0, 5).map((url) => {
                    const selected = newIconUrl === url;
                    const label = url.includes('steamstatic')
                      ? 'Steam'
                      : url.includes('simpleicons')
                        ? 'SimpleIcons'
                        : url.includes('google.com')
                          ? 'Google'
                          : url.includes('icon.horse')
                            ? 'IconHorse'
                            : 'Direct';
                    return (
                      <button
                        key={url}
                        type="button"
                        onClick={() => setNewIconUrl(selected ? '' : url)}
                        className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-1 text-[10px] transition-colors ${
                          selected
                            ? 'border-[#A3E635] bg-[#A3E635]/15 text-[#A3E635]'
                            : 'border-[#242E3F] bg-[#0B0D10] text-[#9BA6B6] hover:border-[#3B485E]'
                        }`}
                      >
                        <img
                          src={url}
                          alt=""
                          referrerPolicy="no-referrer"
                          className="h-4 w-4 rounded-xs object-contain"
                        />
                        <span>{label}</span>
                      </button>
                    );
                  })}
                </div>
              </div>
            )}

            {/* One-Click Popular App Suggestions */}
            <div className="mt-3">
              <div className="mb-1.5 text-[10px] font-medium uppercase tracking-wider text-[#6C7787]">
                Quick Add Popular Apps
              </div>
              <div className="flex flex-wrap gap-1.5">
                {QUICK_CUSTOM_PRESETS.map((preset) => (
                  <button
                    key={preset.name}
                    type="button"
                    onClick={() => applyPreset(preset)}
                    className="rounded border border-[#242E3F] bg-[#141B26] px-2 py-0.5 text-[10px] font-medium text-[#CBD5E1] hover:border-[#A3E635]/60 hover:text-[#A3E635]"
                  >
                    {preset.name}
                  </button>
                ))}
              </div>
            </div>

            <form onSubmit={handleSubmitCustom} className="mt-4 space-y-3">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="block text-xs text-[#9BA6B6]">{t.apps.appNameLabel}</label>
                  <input
                    type="text"
                    required
                    value={newName}
                    onChange={(e) => setNewName(e.target.value)}
                    placeholder="Deadlock / OBS Studio"
                    className="mt-1 h-9 w-full rounded-lg border border-[#232B36] bg-[#0B0D10] px-3 text-xs text-[#F1F5F9] focus:border-[#A3E635] focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block text-xs text-[#9BA6B6]">{t.apps.categoryLabel}</label>
                  <select
                    value={newCategory}
                    onChange={(e) => setNewCategory(e.target.value as ServiceCategory)}
                    className="mt-1 h-9 w-full rounded-lg border border-[#232B36] bg-[#0B0D10] px-3 text-xs text-[#F1F5F9] focus:border-[#A3E635] focus:outline-none"
                  >
                    {(['games', 'discord', 'launchers', 'consoles', 'nvidia', 'ai', 'music', 'daw', 'video', 'financial', 'cs2markets', 'social'] as ServiceCategory[]).map(
                      (cat) => (
                        <option key={cat} value={cat}>
                          {t.categories[cat]}
                        </option>
                      ),
                    )}
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="block text-xs text-[#9BA6B6]">{t.apps.exeLabel}</label>
                  <input
                    type="text"
                    value={newExe}
                    onChange={(e) => setNewExe(e.target.value)}
                    placeholder="game.exe, launcher.exe"
                    className="mt-1 h-9 w-full rounded-lg border border-[#232B36] bg-[#0B0D10] px-3 font-mono text-xs text-[#F1F5F9] focus:border-[#A3E635] focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block text-xs text-[#9BA6B6]">{t.apps.domainLabel}</label>
                  <input
                    type="text"
                    value={newDomain}
                    onChange={(e) => setNewDomain(e.target.value)}
                    placeholder={inferredDomain || 'ea.com'}
                    className="mt-1 h-9 w-full rounded-lg border border-[#232B36] bg-[#0B0D10] px-3 font-mono text-xs text-[#F1F5F9] focus:border-[#A3E635] focus:outline-none"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="block text-xs text-[#9BA6B6]">Steam App ID (optional)</label>
                  <input
                    type="number"
                    min="1"
                    value={newSteamAppId}
                    onChange={(e) => setNewSteamAppId(e.target.value)}
                    placeholder="e.g. 1422450"
                    className="mt-1 h-9 w-full rounded-lg border border-[#232B36] bg-[#0B0D10] px-3 font-mono text-xs text-[#F1F5F9] focus:border-[#A3E635] focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block text-xs text-[#9BA6B6]">Direct Icon URL (optional)</label>
                  <input
                    type="url"
                    value={newIconUrl}
                    onChange={(e) => setNewIconUrl(e.target.value)}
                    placeholder="https://..."
                    className="mt-1 h-9 w-full rounded-lg border border-[#232B36] bg-[#0B0D10] px-3 font-mono text-xs text-[#F1F5F9] focus:border-[#A3E635] focus:outline-none"
                  />
                </div>
              </div>

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setIsModalOpen(false)}
                  className="h-8.5 rounded-lg border border-[#232B36] px-3.5 text-xs text-[#9BA6B6] hover:text-[#F1F5F9]"
                >
                  {t.apps.cancel}
                </button>
                <button
                  type="submit"
                  className="chamfer-sm h-8.5 bg-[#A3E635] px-4 font-display text-xs font-bold uppercase tracking-wide text-[#0B0D10] hover:bg-[#BEF264]"
                >
                  {t.apps.saveApp}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
      {artApp && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4" onClick={()=>setArtApp(null)}>
          <div className="w-full max-w-md rounded-2xl border border-[#232B36] bg-[#11151B] p-4" onClick={e=>e.stopPropagation()}>
            <div className="mb-3 flex items-center justify-between">
              <h3 className="text-sm font-bold text-[#F1F5F9]">{t.apps.customArt}: {artApp.name}</h3>
              <button onClick={()=>setArtApp(null)} aria-label={t.apps.close} className="text-[#6C7787] hover:text-white"><X className="h-4 w-4"/></button>
            </div>
            {(['icon','poster'] as const).map(kind=>(
              <div key={kind} className="mb-4 rounded-xl border border-[#232B36] p-3">
                <div className="mb-2 text-xs font-semibold text-[#F1F5F9]">{kind==='icon'?t.apps.customIcon:t.apps.customPoster}</div>
                {customArt[artApp.id]?.[kind]
                  ? <img src={customArt[artApp.id]?.[kind]} alt="" className={kind==='icon'?'mb-2 h-16 w-16 rounded-lg object-cover':'mb-2 h-28 w-full rounded-lg object-cover'} />
                  : <div className="mb-2 flex h-16 items-center justify-center rounded-lg bg-[#0B0D10] text-[11px] text-[#6C7787]">{artApp.name}</div>}
                <label className="mb-2 block cursor-pointer rounded-lg border border-[#232B36] px-3 py-2 text-center text-xs text-[#9BA6B6] hover:text-white">
                  {t.apps.uploadImage}
                  <input type="file" accept="image/*,.ico,.svg" className="hidden" onChange={e=>{const f=e.target.files?.[0];if(f)void applyArt(kind,f);e.target.value='';}} />
                </label>
                <div className="flex gap-2">
                  <input value={artUrl[kind]||''} onChange={e=>setArtUrl(prev=>({...prev,[kind]:e.target.value}))} placeholder={t.apps.imageUrl} className="h-8 min-w-0 flex-1 rounded-lg border border-[#232B36] bg-[#0B0D10] px-2 font-mono text-[11px] text-[#F1F5F9]" />
                  <button onClick={()=>void applyArt(kind)} className="h-8 shrink-0 rounded-lg bg-[#A3E635] px-3 text-[11px] font-bold text-[#0B0D10]">{t.apps.applyUrl}</button>
                </div>
                {customArt[artApp.id]?.[kind] && <button onClick={()=>void resetArt(kind)} className="mt-2 text-[11px] text-[#EF4444]">{t.apps.resetDefault}</button>}
              </div>))}
            {artError && <p className="text-xs text-[#EF4444]">{artError}</p>}
          </div>
        </div>
      )}
    </div>
  );
};
