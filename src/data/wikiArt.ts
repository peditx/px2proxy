/** Alternate artwork database for non-Steam games: Wikipedia/Wikimedia.
 *  SteamGridDB and IGDB both require API keys, so the keyless Wikipedia
 *  REST summary (lead image = cover/logo) is the fallback DB, cached in
 *  localStorage so it is fetched at most once per game. */
const cache = new Map<string, Promise<string | null>>();

export function wikiArtwork(title: string): Promise<string | null> {
  const hit = cache.get(title);
  if (hit) return hit;
  const stored = (() => {
    try { return localStorage.getItem(`px2-wiki-art:${title}`); } catch { return null; }
  })();
  if (stored) {
    const p = Promise.resolve(stored);
    cache.set(title, p);
    return p;
  }
  const p = fetch(
    `https://en.wikipedia.org/api/rest_v1/page/summary/${encodeURIComponent(title)}`,
    { headers: { accept: 'application/json' } },
  )
    .then((r) => (r.ok ? r.json() : null))
    .then((j: { originalimage?: { source?: string }; thumbnail?: { source?: string } } | null) => {
      const url = j?.originalimage?.source ?? j?.thumbnail?.source ?? null;
      if (url) {
        try { localStorage.setItem(`px2-wiki-art:${title}`, url); } catch { /* best-effort */ }
      }
      return url;
    })
    .catch(() => null);
  cache.set(title, p);
  return p;
}
