import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DEFAULT_SERVICES } from './services';
import { bannerCandidates } from '../components/AppsCatalogView';

test('every game has banner candidates or a designed poster fallback path', () => {
  for (const app of DEFAULT_SERVICES.filter((a) => a.category === 'games')) {
    // Steam games get the full CDN chain; non-Steam games get a verified
    // official banner or fall through to PosterFallback (logo+name).
    if (app.steamAppId) assert.ok(bannerCandidates(app).length >= 10, app.id);
    // Non-Steam games must have the alternate artwork DB (Wikipedia) so
    // poster/icon never depend on a single official CDN.
    else assert.ok(app.wikiTitle, app.id);
    assert.ok(app.logoKey && app.brandColor, app.id);
  }
});

test('financial entries have fixed icons and poster or fallback', () => {
  const fin = DEFAULT_SERVICES.filter((a) => a.category === 'financial');
  assert.equal(fin.length, 13);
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

test('financial: exchanges website-only, trading apps have executables', () => {
  const fin = DEFAULT_SERVICES.filter((a) => a.category === 'financial');
  const apps = ['tradingview', 'metatrader4', 'metatrader5', 'ctrader'];
  for (const app of fin) {
    if (apps.includes(app.id)) {
      assert.ok(app.executables.length > 0, app.id);
      assert.ok(!app.websiteOnly, app.id);
    } else {
      assert.equal(app.websiteOnly, true, app.id);
      assert.deepEqual(app.executables, [], app.id);
      assert.ok(app.domains.length > 0, app.id);
    }
  }
});

test('website-only entries never carry executables; empty-exe entries are marked', () => {
  for (const app of DEFAULT_SERVICES) {
    if (app.websiteOnly) {
      assert.deepEqual(app.executables, [], app.id);
      assert.ok(app.domains.length > 0, app.id);
    }
    if (app.executables.length === 0) assert.equal(app.websiteOnly, true, app.id);
  }
});

test('every catalog entry has an icon source chain', async () => {
  const { resolveAutoIconCandidates } = await import('../components/ServiceLogo');
  for (const app of DEFAULT_SERVICES) {
    const c = resolveAutoIconCandidates({ name: app.name, domain: app.domains[0], iconUrl: app.iconUrl, iconSlug: app.iconSlug, steamAppId: app.steamAppId });
    assert.ok(c.length >= 3, app.id);
  }
});
