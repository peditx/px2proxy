import test from 'node:test';
import assert from 'node:assert/strict';
import { effectiveCountry, effectiveRegion, regionFromCountry, subscriptionCountry } from './region.ts';
import type { ProxyNode, SubscriptionSource } from '../types/proxy.ts';

const node = (patch: Partial<ProxyNode>): ProxyNode => ({
  id: 'n1', name: 'x', country: '', city: '', region: 'Other', protocol: 'VLESS',
  core: 'xray', host: 'h', port: 443, latencyMs: 0, lossPercent: 0,
  loadPercent: 0, gamingReady: false, subscriptionId: 'sub1', ...patch,
});
const sub = (patch: Partial<SubscriptionSource>): SubscriptionSource => ({
  id: 'sub1', name: 's', url: 'u', userAgent: 'xray', updateIntervalHours: 24,
  lastUpdated: '', nodeCount: 1, usedGb: 0, totalGb: 0, ...patch,
});

test('region from detected country name or code', () => {
  assert.equal(regionFromCountry('Germany'), 'Europe');
  assert.equal(regionFromCountry('FI'), 'Europe');
  assert.equal(regionFromCountry('United Arab Emirates'), 'Middle East');
  assert.equal(regionFromCountry('Singapore'), 'Asia');
  assert.equal(regionFromCountry('United States'), 'North America');
  assert.equal(regionFromCountry('Iran (Islamic Republic of)'), 'Middle East');
  assert.equal(regionFromCountry('Australia'), 'Asia');
  assert.equal(regionFromCountry('NZ'), 'Asia');
  assert.equal(regionFromCountry('South Africa'), 'Asia');
  assert.equal(regionFromCountry('TÜRKIYE'), 'Europe');
  assert.equal(regionFromCountry(''), 'Other');
});

test('manual profile country beats subscription and auto', () => {
  const n = node({ manualCountry: 'Finland', detectedCountry: 'Germany' });
  assert.equal(effectiveCountry(n, [sub({ manualCountry: 'France' })]), 'Finland');
  assert.equal(effectiveRegion(n, [sub({ manualCountry: 'France' })]), 'Europe');
});

test('subscription country beats auto, auto used when neither manual', () => {
  const n = node({ detectedCountry: 'Singapore' });
  assert.equal(effectiveCountry(n, [sub({ manualCountry: 'Germany' })]), 'Germany');
  assert.equal(effectiveCountry(n, [sub({})]), 'Singapore');
  assert.equal(effectiveRegion(n, [sub({})]), 'Asia');
});

test('subscription label: manual, single detected, mixed', () => {
  const nodes = [node({ detectedCountry: 'Germany' }), node({ id: 'n2', detectedCountry: 'Finland' })];
  assert.equal(subscriptionCountry(sub({ manualCountry: 'France' }), nodes), 'France');
  assert.equal(subscriptionCountry(sub({}), nodes), 'Mixed');
  assert.equal(subscriptionCountry(sub({}), [nodes[0]]), 'Germany');
});
