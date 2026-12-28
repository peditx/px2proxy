import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DEFAULT_SERVICES } from './services';
import { bannerCandidates } from '../components/AppsCatalogView';

test('every game has banner candidates or a designed poster fallback path', () => {
  for (const app of DEFAULT_SERVICES.filter((a) => a.category === 'games')) {
    // Steam games get the full CDN chain; non-Steam games get a verified
    // official banner or fall through to PosterFallback (logo+name).
    if (app.steamAppId) assert.ok(bannerCandidates(app).length >= 5, app.id);
    assert.ok(app.logoKey && app.brandColor, app.id);
  }
});

test('financial entries have fixed icons and poster or fallback', () => {
  const fin = DEFAULT_SERVICES.filter((a) => a.category === 'financial');
  assert.equal(fin.length, 10);
  for (const app of fin) assert.ok(app.logoKey, app.id);
  assert.ok(fin.filter((a) => a.bannerUrl).length >= 5);
});

test('banner candidates are unique and https', () => {
  for (const app of DEFAULT_SERVICES) {
    const c = bannerCandidates(app);
    assert.equal(new Set(c).size, c.length, app.id);
    for (const u of c) assert.ok(u.startsWith('https://'), u);
  }
});
