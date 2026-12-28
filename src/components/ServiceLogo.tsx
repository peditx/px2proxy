import React, { useEffect, useMemo, useState } from 'react';
import { useIconCache } from '../iconCache';
import {
  siAnthropic,
  siApplemusic,
  siAudiomack,
  siBandcamp,
  siBattledotnet,
  siBetterdiscord,
  siBluesky,
  siBungie,
  siClaude,
  siCounterstrike,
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
  siOllama,
  siPandora,
  siPatreon,
  siPerplexity,
  siPinterest,
  siPlaystation,
  siPubg,
  siReddit,
  siRiotgames,
  siRoblox,
  siRockstargames,
  siRust,
  siShazam,
  siSignal,
  siSnapchat,
  siSoundcloud,
  siSpotify,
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
  siWhatsapp,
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
  applemusic: siApplemusic,
  audiomack: siAudiomack,
  bandcamp: siBandcamp,
  battlenet: siBattledotnet,
  betterdiscord: siBetterdiscord,
  bluesky: siBluesky,
  bungie: siBungie,
  claude: siClaude,
  counterstrike: siCounterstrike,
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
  ollama: siOllama,
  pandora: siPandora,
  patreon: siPatreon,
  perplexity: siPerplexity,
  pinterest: siPinterest,
  playstation: siPlaystation,
  pubg: siPubg,
  reddit: siReddit,
  riotgames: siRiotgames,
  roblox: siRoblox,
  rockstar: siRockstargames,
  rust: siRust,
  shazam: siShazam,
  signal: siSignal,
  snapchat: siSnapchat,
  soundcloud: siSoundcloud,
  spotify: siSpotify,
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
  whatsapp: siWhatsapp,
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
export const FIXED_ICON_KEYS = new Set(['muse', 'antigravity']);

export function hasFixedIcon(logoKey: string): boolean {
  return FIXED_ICON_KEYS.has(logoKey);
}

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
    muse: 'muse.ai',
    antigravity: 'antigravity.google',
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
    );
  }
  if (options.iconSlug?.trim()) {
    urls.push(`https://cdn.simpleicons.org/${options.iconSlug.trim()}`);
  }
  const domain = options.domain?.trim() || (options.name ? guessDomainFromName(options.name) : '');
  if (domain && domain.includes('.')) {
    const cleanHost = domain.replace(/^https?:\/\//i, '').split('/')[0];
    urls.push(`https://www.google.com/s2/favicons?domain=${encodeURIComponent(cleanHost)}&sz=128`);
    urls.push(`https://icon.horse/icon/${encodeURIComponent(cleanHost)}`);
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
      {fixed ? (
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
