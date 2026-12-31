import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { DEFAULT_SERVICES } from './services';

test('Claude Windows app processes and domains are routed', () => {
  const claude = DEFAULT_SERVICES.find((s) => s.id === 'claude');
  assert.ok(claude);
  assert.ok(claude.executables.includes('claude.exe'));
  assert.ok(claude.executables.includes('cowork-svc.exe'));
  for (const d of ['claude.ai','anthropic.com','claude.com','claude.app','claudeusercontent.com','claudemcpcontent.com']) assert.ok(claude.domains.includes(d), d);
});

test('OpenCode Windows processes, domains and artwork are routed', () => {
  const opencode = DEFAULT_SERVICES.find((s) => s.id === 'opencode');
  assert.ok(opencode);
  assert.equal(opencode.category, 'ai');
  for (const exe of ['opencode.exe','OpenCode.exe','opencode-desktop.exe']) assert.ok(opencode.executables.includes(exe), exe);
  assert.ok(opencode.domains.includes('opencode.ai'));
  assert.equal(opencode.iconSlug, 'opencode');
  assert.ok(opencode.iconUrl?.startsWith('https://opencode.ai/'));
  assert.ok(opencode.bannerUrl?.startsWith('https://opencode.ai/'));
});

test('CS2 skin markets are website-only with domains and artwork sources', () => {
  const markets = DEFAULT_SERVICES.filter((s) => s.category === 'cs2markets');
  assert.ok(markets.length >= 15);
  for (const id of ['tradeit','skinsmonkey','csfloat','skinport','dmarket','skinbaron','waxpeer','bitskins','csmoney','skinswap','gamerpay','marketcsgo','shadowpay','lisskins','buff163']) assert.ok(markets.some((s) => s.id === id), id);
  for (const app of markets) {
    assert.equal(app.websiteOnly, true, app.id);
    assert.deepEqual(app.executables, [], app.id);
    assert.ok(app.domains.length > 0, app.id);
    assert.ok(app.iconUrl?.startsWith('https://'), app.id);
  }
  assert.ok(markets.filter((s) => s.bannerUrl?.startsWith('https://')).length >= 8);
});

test('Discord update/gateway domains route with the app', () => {
  const discord = DEFAULT_SERVICES.find((s) => s.id === 'discord');
  assert.ok(discord);
  for (const d of ['discord.com','updates.discord.com','gateway.discord.gg','discordapp.com','discord-attachments-uploads-prd.storage.googleapis.com']) assert.ok(discord.domains.includes(d), d);
  assert.ok(discord.executables.includes('Discord.exe'));
  assert.equal(discord.defaultRoutingMode, 'full');
});

test('frontend and backend service categories stay in sync', () => {
  const frontend = readFileSync(new URL('../types/proxy.ts', import.meta.url), 'utf8');
  const union = frontend.match(/export type ServiceCategory =([\s\S]*?);/)?.[1] ?? '';
  const frontendCategories = [...union.matchAll(/'([a-z0-9]+)'/g)].map((m) => m[1]).sort();
  const backend = readFileSync(new URL('../../src-tauri/src/models.rs', import.meta.url), 'utf8');
  const enumBody = backend.match(/pub enum ServiceCategory \{([\s\S]*?)\n\}/)?.[1] ?? '';
  const backendCategories = [...enumBody.matchAll(/^\s+([A-Z][A-Za-z0-9]*),/gm)]
    .map((m) => m[1].toLowerCase())
    .sort();
  assert.deepEqual(backendCategories, frontendCategories);
  assert.ok(frontendCategories.includes('cs2markets'));
});
