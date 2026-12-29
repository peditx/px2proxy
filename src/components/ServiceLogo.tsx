import React, { useEffect, useMemo, useState } from 'react';
import { useIconCache } from '../iconCache';
import {
  siAnthropic,
  siAudacity,
  siApplemusic,
  siAudiomack,
  siBandcamp,
  siBandlab,
  siBitwig,
  siBattledotnet,
  siBinance,
  siCoinbase,
  siKucoin,
  siOkx,
  siTradingview,
  siBetterdiscord,
  siBluesky,
  siBungie,
  siClaude,
  siCounterstrike,
  siDavinciresolve,
  siCurseforge,
  siCursor,
  siDeepseek,
  siDeezer,
  siDiscord,
  siDota2,
  siEa,
  siElevenlabs,
  siEpicgames,
  siFacebook,
  siFaceit,
  siFifa,
  siFivem,
  siFortnite,
  siGithub,
  siGithubcopilot,
  siGogdotcom,
  siGooglegemini,
  siHuggingface,
  siInstagram,
  siItchdotio,
  siKick,
  siLastdotfm,
  siLeagueoflegends,
  siLmstudio,
  siMastodon,
  siMihoyo,
  siMistralai,
  siModrinth,
  siObsstudio,
  siOllama,
  siOpencode,
  siPandora,
  siPatreon,
  siPerplexity,
  siPinterest,
  siPlaystation,
  siProtools,
  siPubg,
  siReasonstudios,
  siReddit,
  siRiotgames,
  siRoblox,
  siRockstargames,
  siRust,
  siShazam,
  siSignal,
  siSnapchat,
  siSony,
  siSoundcloud,
  siSpotify,
  siSteinberg,
  siSteam,
  siSuno,
  siTeamspeak,
  siTelegram,
  siThreads,
  siTidal,
  siTiktok,
  siTwitch,
  siUbisoft,
  siValorant,
  siVegas,
  siWhatsapp,
  siWondersharefilmora,
  siWindsurf,
  siX,
  siYoutube,
  siYoutubegaming,
  siYoutubemusic,
} from 'simple-icons';

interface SimpleIconDef {
  path: string;
  hex: string;
}

const SIMPLE_ICON_MAP: Record<string, SimpleIconDef> = {
  anthropic: siAnthropic,
  audacity: siAudacity,
  applemusic: siApplemusic,
  audiomack: siAudiomack,
  bandcamp: siBandcamp,
  cakewalk: siBandlab,
  bitwig: siBitwig,
  battlenet: siBattledotnet,
  binance: siBinance,
  coinbase: siCoinbase,
  kucoin: siKucoin,
  okx: siOkx,
  tradingview: siTradingview,
  betterdiscord: siBetterdiscord,
  bluesky: siBluesky,
  bungie: siBungie,
  claude: siClaude,
  counterstrike: siCounterstrike,
  davinciresolve: siDavinciresolve,
  curseforge: siCurseforge,
  cursor: siCursor,
  deepseek: siDeepseek,
  deezer: siDeezer,
  discord: siDiscord,
  dota2: siDota2,
  ea: siEa,
  elevenlabs: siElevenlabs,
  epicgames: siEpicgames,
  facebook: siFacebook,
  faceit: siFaceit,
  fifa: siFifa,
  fivem: siFivem,
  fortnite: siFortnite,
  github: siGithub,
  githubcopilot: siGithubcopilot,
  gog: siGogdotcom,
  gemini: siGooglegemini,
  huggingface: siHuggingface,
  instagram: siInstagram,
  itchio: siItchdotio,
  kick: siKick,
  lastfm: siLastdotfm,
  leagueoflegends: siLeagueoflegends,
  lmstudio: siLmstudio,
  mastodon: siMastodon,
  mihoyo: siMihoyo,
  mistral: siMistralai,
  modrinth: siModrinth,
  obsstudio: siObsstudio,
  ollama: siOllama,
  opencode: siOpencode,
  pandora: siPandora,
  patreon: siPatreon,
  perplexity: siPerplexity,
  pinterest: siPinterest,
  playstation: siPlaystation,
  protools: siProtools,
  pubg: siPubg,
  reason: siReasonstudios,
  reddit: siReddit,
  riotgames: siRiotgames,
  roblox: siRoblox,
  rockstar: siRockstargames,
  rust: siRust,
  shazam: siShazam,
  signal: siSignal,
  snapchat: siSnapchat,
  sonycatalyst: siSony,
  soundcloud: siSoundcloud,
  spotify: siSpotify,
  cubase: siSteinberg,
  steam: siSteam,
  suno: siSuno,
  teamspeak: siTeamspeak,
  telegram: siTelegram,
  threads: siThreads,
  tidal: siTidal,
  tiktok: siTiktok,
  twitch: siTwitch,
  ubisoft: siUbisoft,
  valorant: siValorant,
  vegaspro: siVegas,
  whatsapp: siWhatsapp,
  filmora: siWondersharefilmora,
  windsurf: siWindsurf,
  x: siX,
  youtube: siYoutube,
  youtubegaming: siYoutubegaming,
  youtubemusic: siYoutubemusic,
};

/**
 * Fixed bundled icons for catalog entries whose favicon lookup is unreliable
 * (muse.ai / antigravity.google). Inline SVG only — no binary assets in
 * git and no network fetch, so these always render, even offline.
 */
export const FIXED_ICON_KEYS = new Set([
  'muse', 'antigravity', 'suno', 'googleflowmusic',
  // DAW / music-production: favicons are unreliable, always render offline
  'flstudio', 'ableton', 'cubase', 'studioone', 'protools', 'reaper', 'bitwig', 'reason', 'cakewalk', 'audacity', 'ilok', 'wavescentral', 'nativeaccess', 'uaconnect', 'arturia', 'splice',
  // Video editing: Adobe/CapCut marks are not in simple-icons, render offline
  'capcut', 'premierepro', 'aftereffects', 'photoshop', 'illustrator', 'creativecloud', 'davinciresolve', 'vegaspro', 'sonycatalyst', 'filmora', 'camtasia', 'obsstudio',
  'binance','okx','bybit','kucoin','coinbase','kraken','tradingview','bitget','mexc','gateio','metatrader','ctrader',
  'tradeit','skinsmonkey','csfloat','skinport','dmarket','skinbaron','waxpeer','bitskins','csmoney','skinswap','gamerpay','marketcsgo','shadowpay','lisskins','buff163',
]);

const VIDEO_ICON_KEYS = new Set([
  'capcut', 'premierepro', 'aftereffects', 'photoshop', 'illustrator', 'creativecloud', 'davinciresolve', 'vegaspro', 'sonycatalyst', 'filmora', 'camtasia', 'obsstudio',
  'binance','okx','bybit','kucoin','coinbase','kraken','tradingview','bitget','mexc','gateio',
]);

export function hasFixedIcon(logoKey: string): boolean {
  return FIXED_ICON_KEYS.has(logoKey);
}


/** Proper per-product brand badges (Adobe removed from simple-icons):
 *  official two-letter marks on brand colors, FL Studio / CapCut /
 *  exchanges without a simple-icons mark. Never a generic glyph. */
const MONOGRAM_ICONS: Record<string, { text: string; bg: string; fg: string }> = {
  premierepro: { text: 'Pr', bg: '#00005B', fg: '#EA77FF' },
  aftereffects: { text: 'Ae', bg: '#00005B', fg: '#9999FF' },
  photoshop: { text: 'Ps', bg: '#001E36', fg: '#31A8FF' },
  illustrator: { text: 'Ai', bg: '#330000', fg: '#FF9A00' },
  creativecloud: { text: 'Cc', bg: '#1B1B1B', fg: '#FA0F00' },
  flstudio: { text: 'FL', bg: '#1E2A24', fg: '#F57C00' },
  capcut: { text: 'Cc', bg: '#111111', fg: '#00C2CB' },
  camtasia: { text: 'Ca', bg: '#0A3D2E', fg: '#3DDC84' },
  ableton: { text: 'Ab', bg: '#1A1A1A', fg: '#FFFFFF' },
  studioone: { text: 'S1', bg: '#10243E', fg: '#4DA3FF' },
  reaper: { text: 'Re', bg: '#1F2A1F', fg: '#7AC74F' },
  ilok: { text: 'iL', bg: '#222222', fg: '#FFFFFF' },
  wavescentral: { text: 'W', bg: '#0B1E3A', fg: '#4DA3FF' },
  nativeaccess: { text: 'NI', bg: '#111111', fg: '#FFFFFF' },
  uaconnect: { text: 'UA', bg: '#1A1A1A', fg: '#E8B34B' },
  arturia: { text: 'Ar', bg: '#1A1A1A', fg: '#FFFFFF' },
  splice: { text: 'Sp', bg: '#101820', fg: '#6C5CE7' },
  bybit: { text: 'By', bg: '#17181E', fg: '#F7A600' },
  kraken: { text: 'Kr', bg: '#1B1035', fg: '#9D8CFF' },
  bitget: { text: 'Bg', bg: '#0B1220', fg: '#00F0FF' },
  mexc: { text: 'MX', bg: '#0A1F1A', fg: '#00B897' },
  gateio: { text: 'Gt', bg: '#0A1633', fg: '#6E9BFF' },
  metatrader: { text: 'MT', bg: '#0E2A12', fg: '#4CAF50' },
  ctrader: { text: 'cT', bg: '#0A2018', fg: '#00C853' },
  tradeit: { text: 'Ti', bg: '#06281A', fg: '#00E676' },
  skinsmonkey: { text: 'SM', bg: '#2A2100', fg: '#FFC107' },
  csfloat: { text: 'CF', bg: '#082A3A', fg: '#4FC3F7' },
  skinport: { text: 'Sp', bg: '#062A25', fg: '#00BFA5' },
  dmarket: { text: 'DM', bg: '#1D1040', fg: '#B39DDB' },
  skinbaron: { text: 'SB', bg: '#33150C', fg: '#FFAB91' },
  waxpeer: { text: 'Wx', bg: '#2A2100', fg: '#FFCA28' },
  bitskins: { text: 'BS', bg: '#082A3A', fg: '#29B6F6' },
  csmoney: { text: 'CM', bg: '#0D2A12', fg: '#66BB6A' },
  skinswap: { text: 'Sw', bg: '#2A0D30', fg: '#CE93D8' },
  gamerpay: { text: 'GP', bg: '#062A25', fg: '#4DB6AC' },
  marketcsgo: { text: 'MC', bg: '#330D0D', fg: '#EF9A9A' },
  shadowpay: { text: 'Sh', bg: '#111A3A', fg: '#9FA8DA' },
  lisskins: { text: 'LS', bg: '#2A1A00', fg: '#FFA726' },
  buff163: { text: 'Bf', bg: '#33150C', fg: '#FFAB91' },
};

const FixedIcon: React.FC<{ logoKey: string; className: string }> = ({ logoKey, className }) => {
  if (logoKey === 'muse') {
    // Spark / muse glyph
    return (
      <svg viewBox="0 0 24 24" fill="currentColor" className={className} aria-hidden="true">
        <path d="M12 2l1.9 6.1L20 10l-6.1 1.9L12 18l-1.9-6.1L4 10l6.1-1.9L12 2z" />
        <circle cx="19" cy="17.5" r="1.8" />
        <circle cx="5" cy="18.5" r="1.3" />
      </svg>
    );
  }
  if (logoKey === 'suno') {
    // Bundled Suno mark (simple-icons path) — always renders offline;
    // the official banner/logo URLs are used for the big-card artwork.
    return (
      <svg viewBox="0 0 24 24" fill="currentColor" className={className} aria-hidden="true">
        <path d={siSuno.path} />
      </svg>
    );
  }
  const mono = MONOGRAM_ICONS[logoKey];
  if (mono) {
    return (
      <svg viewBox="0 0 24 24" className={className} aria-hidden="true">
        <rect x="1" y="1" width="22" height="22" rx="5" fill={mono.bg} />
        <text x="12" y="16.5" textAnchor="middle" fontSize={mono.text.length > 1 ? 10.5 : 13} fontWeight="700" fontFamily="system-ui, sans-serif" fill={mono.fg}>{mono.text}</text>
      </svg>
    );
  }
  const dawIcon = SIMPLE_ICON_MAP[logoKey];
  if (dawIcon) {
    return (
      <svg viewBox="0 0 24 24" fill="currentColor" className={className} aria-hidden="true">
        <path d={dawIcon.path} />
      </svg>
    );
  }
  if (VIDEO_ICON_KEYS.has(logoKey)) {
    // Video editor without a bundled brand mark: fixed clapper/play glyph
    return (
      <svg viewBox="0 0 24 24" fill="currentColor" className={className} aria-hidden="true">
        <path d="M3 5.5A1.5 1.5 0 0 1 4.5 4h15A1.5 1.5 0 0 1 21 5.5V7H3V5.5z" opacity="0.55" />
        <rect x="3" y="8.5" width="18" height="11" rx="1.5" />
        <path d="M10.2 11.2v5.6c0 .6.7 1 1.2.7l4.4-2.8c.5-.3.5-1 0-1.3l-4.4-2.8c-.5-.4-1.2 0-1.2.6z" fill="#0B0D10" />
      </svg>
    );
  }
  if (FIXED_ICON_KEYS.has(logoKey)) {
    // DAW without a bundled brand mark: fixed equalizer/waveform glyph
    return (
      <svg viewBox="0 0 24 24" fill="currentColor" className={className} aria-hidden="true">
        <rect x="3" y="9" width="2.6" height="6" rx="1.3" />
        <rect x="7.2" y="5" width="2.6" height="14" rx="1.3" />
        <rect x="11.4" y="8" width="2.6" height="8" rx="1.3" />
        <rect x="15.6" y="3.5" width="2.6" height="17" rx="1.3" />
        <rect x="19.8" y="10" width="2.6" height="4" rx="1.3" transform="translate(-1.4 0)" />
      </svg>
    );
  }
  // Antigravity: rising orbit glyph
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className={className} aria-hidden="true">
      <path d="M12 20V7" />
      <path d="M6.5 12.5L12 7l5.5 5.5" />
      <path d="M4 20.5h16" />
      <circle cx="12" cy="3.8" r="1.4" fill="currentColor" stroke="none" />
    </svg>
  );
};

/** Helper to guess a real domain & SimpleIcons slug from any user-typed app/game name */
export function guessDomainFromName(name: string): string {
  const clean = name.trim().toLowerCase();
  const known: Record<string, string> = {
    'need for speed': 'ea.com',
    nfs: 'ea.com',
    deadlock: 'playdeadlock.com',
    'call of duty': 'callofduty.com',
    warzone: 'callofduty.com',
    battlefield: 'ea.com',
    notion: 'notion.so',
    slack: 'slack.com',
    zoom: 'zoom.us',
    obs: 'obsproject.com',
    'obs studio': 'obsproject.com',
    streamlabs: 'streamlabs.com',
    blender: 'blender.org',
    figma: 'figma.com',
    netflix: 'netflix.com',
    chrome: 'google.com',
    firefox: 'mozilla.org',
    brave: 'brave.com',
    edge: 'microsoft.com',
    vscode: 'code.visualstudio.com',
    'vs code': 'code.visualstudio.com',
    qbittorrent: 'qbittorrent.org',
    medal: 'medal.tv',
    exitlag: 'exitlag.com',
    'geforce now': 'nvidia.com',
    nvidia: 'nvidia.com',
    overwolf: 'overwolf.com',
    steelseries: 'steelseries.com',
    razer: 'razer.com',
    discord: 'discord.com',
    spotify: 'spotify.com',
    chatgpt: 'chatgpt.com',
    openai: 'openai.com',
    claude: 'claude.ai',
    opencode: 'opencode.ai',
    muse: 'muse.ai',
    antigravity: 'antigravity.google',
    'fl studio': 'image-line.com',
    ableton: 'ableton.com',
    cubase: 'steinberg.net',
    'studio one': 'presonus.com',
    'pro tools': 'avid.com',
    reaper: 'reaper.fm',
    bitwig: 'bitwig.com',
    reason: 'reasonstudios.com',
    cakewalk: 'bandlab.com',
    audacity: 'audacityteam.org',
    ilok: 'ilok.com',
    waves: 'waves.com',
    'native access': 'native-instruments.com',
    'ua connect': 'uaudio.com',
    arturia: 'arturia.com',
    splice: 'splice.com',
    capcut: 'capcut.com',
    premiere: 'adobe.com',
    'after effects': 'adobe.com',
    photoshop: 'adobe.com',
    illustrator: 'adobe.com',
    'creative cloud': 'adobe.com',
    davinci: 'blackmagicdesign.com',
    vegas: 'magix.com',
    catalyst: 'sony.com',
    filmora: 'wondershare.com',
    camtasia: 'techsmith.com',
    suno: 'suno.com',
    'flow music': 'flowmusic.app',
    'google flow music': 'flowmusic.app',
  };
  for (const [k, v] of Object.entries(known)) {
    if (clean.includes(k)) return v;
  }
  const slug = clean.replace(/[^a-z0-9]/g, '');
  return slug ? `${slug}.com` : '';
}

export function resolveAutoIconCandidates(options: {
  name?: string;
  domain?: string;
  iconUrl?: string;
  iconSlug?: string;
  steamAppId?: number;
}): string[] {
  const urls: string[] = [];
  if (options.iconUrl?.trim()) {
    urls.push(options.iconUrl.trim());
  }
  if (options.steamAppId) {
    // Official Steam CDN crisp store capsule/library art for exact games
    urls.push(
      `https://shared.akamai.steamstatic.com/store_item_assets/steam/apps/${options.steamAppId}/capsule_231x87.jpg`,
    );
    urls.push(
      `https://cdn.cloudflare.steamstatic.com/steam/apps/${options.steamAppId}/capsule_184x69.jpg`,
      `https://shared.fastly.steamstatic.com/store_item_assets/steam/apps/${options.steamAppId}/capsule_231x87.jpg`,
      `https://shared.akamai.steamstatic.com/store_item_assets/steam/apps/${options.steamAppId}/logo.png`,
    );
  }
  if (options.iconSlug?.trim()) {
    urls.push(`https://cdn.simpleicons.org/${options.iconSlug.trim()}`);
  }
  const domain = options.domain?.trim() || (options.name ? guessDomainFromName(options.name) : '');
  if (domain && domain.includes('.')) {
    const cleanHost = domain.replace(/^https?:\/\//i, '').split('/')[0];
    urls.push(`https://www.google.com/s2/favicons?domain=${encodeURIComponent(cleanHost)}&sz=128`);
    urls.push(`https://logo.clearbit.com/${encodeURIComponent(cleanHost)}?size=256`);
    urls.push(`https://icons.duckduckgo.com/ip3/${encodeURIComponent(cleanHost)}.ico`);
    urls.push(`https://icon.horse/icon/${encodeURIComponent(cleanHost)}`);
    urls.push(`https://${cleanHost}/favicon.ico`);
  }
  return Array.from(new Set(urls));
}

function getInitials(label?: string): string {
  if (!label) return 'APP';
  const words = label
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  if (words.length >= 2) {
    return `${words[0][0]}${words[1][0]}`.toUpperCase();
  }
  return label.slice(0, 3).toUpperCase();
}

interface ServiceLogoProps {
  logoKey: string;
  brandColor: string;
  name?: string;
  domain?: string;
  iconUrl?: string;
  iconSlug?: string;
  steamAppId?: number;
  /** Stable service id used to look up the persisted logo cache. */
  cacheKey?: string;
  customIcon?: string;
  size?: 'xs' | 'sm' | 'md' | 'lg';
}

export const ServiceLogo: React.FC<ServiceLogoProps> = ({
  logoKey,
  brandColor,
  name,
  domain,
  iconUrl,
  iconSlug,
  steamAppId,
  cacheKey,
  customIcon,
  size = 'md',
}) => {
  const { cache } = useIconCache();
  const cachedUrl = cacheKey ? cache[cacheKey] : undefined;

  const fixed = hasFixedIcon(logoKey);
  const candidates = useMemo(() => {
    if (fixed) return [];
    const list = resolveAutoIconCandidates({
      name,
      domain,
      iconUrl,
      iconSlug,
      steamAppId,
    });
    // A persisted (already-downloaded) logo wins; fall back to live sources.
    return cachedUrl ? [cachedUrl, ...list] : list;
  }, [fixed, cachedUrl, name, domain, iconUrl, iconSlug, steamAppId]);

  const candidatesKey = candidates.join('|');
  const [sourceIndex, setSourceIndex] = useState(0);

  useEffect(() => {
    setSourceIndex(0);
  }, [candidatesKey]);

  const currentUrl = candidates[sourceIndex];
  const fallbackIcon = SIMPLE_ICON_MAP[logoKey];
  const isSteamCapsule = Boolean(currentUrl && currentUrl.includes('steamstatic.com'));

  const containerClass =
    size === 'xs'
      ? 'h-6 w-6 rounded-md'
      : size === 'sm'
        ? 'h-7 w-7 rounded-md'
        : size === 'lg'
          ? 'h-11 w-11 rounded-lg'
          : 'h-9 w-9 rounded-lg';

  const svgClass =
    size === 'xs'
      ? 'h-3.5 w-3.5'
      : size === 'sm'
        ? 'h-4 w-4'
        : size === 'lg'
          ? 'h-5.5 w-5.5'
          : 'h-4.5 w-4.5';

  // Use vibrant white-on-brand or clean dark icon tile background
  const bgStyle =
    brandColor && brandColor.startsWith('#') ? brandColor : '#1E2736';

  return (
    <span
      className={`relative inline-flex items-center justify-center shrink-0 overflow-hidden border border-white/10 shadow-sm ${containerClass}`}
      style={{
        backgroundColor: currentUrl ? '#0D1118' : bgStyle,
        color: '#FFFFFF',
      }}
      aria-hidden="true"
    >
      {customIcon ? (
        <img src={customIcon} alt="" className="h-full w-full object-cover" />
      ) : fixed ? (
        <FixedIcon logoKey={logoKey} className={svgClass} />
      ) : currentUrl ? (
        <img
          src={currentUrl}
          alt=""
          loading="lazy"
          referrerPolicy="no-referrer"
          onError={() => setSourceIndex((i) => i + 1)}
          className={
            isSteamCapsule
              ? 'h-full w-full object-cover'
              : 'h-[72%] w-[72%] object-contain'
          }
        />
      ) : fallbackIcon ? (
        <svg viewBox="0 0 24 24" fill="currentColor" className={svgClass} aria-hidden="true">
          <path d={fallbackIcon.path} />
        </svg>
      ) : (
        <span className="font-display text-[10px] font-bold tracking-tight select-none">
          {getInitials(name || logoKey)}
        </span>
      )}
    </span>
  );
};
