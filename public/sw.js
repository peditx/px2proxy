/* px2proxy Remote service worker.
 *
 * NOTE: service workers only register in secure contexts (HTTPS or
 * localhost). On plain-HTTP LAN addresses registration is skipped by
 * the page and the app still works as a normal web page / home-screen
 * shortcut via the manifest + apple-touch-icon; this worker only
 * takes over when the Remote UI is reached over HTTPS/localhost.
 *
 * Strategy: never cache /api/* (live control surface), network-first
 * for navigations so a new app version is picked up immediately, and
 * cache-first for static assets (hashed by Vite, immutable).
 */
// v3: purge the previous shell/manifest from installed PWAs (the
// manifest is served cache-first below, so without a version bump an
// installed app keeps the old theme/background and viewport behaviour).
const CACHE = 'px2proxy-remote-v5';
const SHELL = ['/', '/index.html', '/manifest.webmanifest', '/icons/icon-192.png', '/icons/icon-512.png'];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE).then((cache) => cache.addAll(SHELL)).then(() => self.skipWaiting()),
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (event.request.method !== 'GET' || url.origin !== self.location.origin) return;
  if (url.pathname.startsWith('/api/')) return; // live data, never cached

  if (event.request.mode === 'navigate') {
    event.respondWith(
      fetch(event.request).catch(() => caches.match('/index.html')),
    );
    return;
  }

  event.respondWith(
    caches.match(event.request).then(
      (cached) =>
        cached ||
        fetch(event.request).then((response) => {
          const ct = response.headers.get('content-type') || '';
          if (response.ok && !ct.includes('text/html')) {
            const copy = response.clone();
            caches.open(CACHE).then((cache) => cache.put(event.request, copy));
          }
          return response;
        }),
    ),
  );
});
