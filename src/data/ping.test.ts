import { test } from 'node:test';
import assert from 'node:assert/strict';
import { applyProbeResult, formatPing, groupByPing, normalizePing } from './ping.ts';

test('normalize: untested is a dash, never 0 ms', () => {
  assert.deepEqual(normalizePing(0, 0), { band: 'untested', ms: null });
  assert.deepEqual(normalizePing(null), { band: 'untested', ms: null });
  assert.equal(formatPing(0, 0), '—');
});

test('normalize: failed probe is timeout, not a huge ping', () => {
  assert.deepEqual(normalizePing(0, 100), { band: 'timeout', ms: null });
  assert.deepEqual(normalizePing(18940, 0), { band: 'timeout', ms: null });
  assert.equal(formatPing(0, 100), 'timeout');
});

test('normalize: bands and rounding', () => {
  assert.equal(normalizePing(45.4).band, 'excellent');
  assert.equal(normalizePing(83).band, 'good');
  assert.equal(normalizePing(150).band, 'fair');
  assert.equal(normalizePing(423).band, 'poor');
  assert.equal(formatPing(83.6), '84 ms');
});

test('groupByPing: band order, ascending inside, stable ties', () => {
  const nodes = [
    { id: 'a', latencyMs: 150, lossPercent: 0 },
    { id: 'b', latencyMs: 0, lossPercent: 0 },
    { id: 'c', latencyMs: 40, lossPercent: 0 },
    { id: 'd', latencyMs: 90, lossPercent: 0 },
    { id: 'e', latencyMs: 0, lossPercent: 100 },
    { id: 'f', latencyMs: 90, lossPercent: 0 },
    { id: 'g', latencyMs: 300, lossPercent: 0 },
  ];
  const groups = groupByPing(nodes, (n) => n);
  assert.deepEqual(
    groups.map((g) => [g.band, g.items.map((n) => n.id)]),
    [
      ['excellent', ['c']],
      ['good', ['d', 'f']],
      ['fair', ['a']],
      ['poor', ['g']],
      ['untested', ['b']],
      ['timeout', ['e']],
    ],
  );
});

test('applyProbeResult: failure clears stale ping to timeout state', () => {
  assert.deepEqual(applyProbeResult({ ok: true, latencyMs: 83.6, lossPercent: 0 }), {
    latencyMs: 84,
    lossPercent: 0,
  });
  assert.deepEqual(applyProbeResult({ ok: false, latencyMs: 0, lossPercent: 100 }), {
    latencyMs: 0,
    lossPercent: 100,
  });
  assert.equal(applyProbeResult(undefined), null);
});

test('TCPing is labeled separately and never drives the green real-ping colour', async () => {
  const { readFile } = await import('node:fs/promises');
  const view = await readFile(new URL('../components/NodesView.tsx', import.meta.url), 'utf8');
  assert.match(view, /t\.profiles\.tcping/);
  assert.match(view, /t\.profiles\.realPing/);
  assert.match(view, /title=\{t\.profiles\.tcping\}/);
  assert.match(view, /text-\[#8B97AA\]" title=\{t\.profiles\.tcping\}/);
  assert.doesNotMatch(view, /tcpingMs[^\n]*A3E635/);
});


test('unstable measured ping is never a green band', () => {
  assert.deepEqual(normalizePing(45, 0, false), { band: 'unstable', ms: 45 });
  assert.equal(normalizePing(45, 0, true).band, 'excellent');
  const groups = groupByPing(
    [
      { id: 'fast-unstable', latencyMs: 40, lossPercent: 0, pingStable: false },
      { id: 'slow-stable', latencyMs: 150, lossPercent: 0, pingStable: true },
    ],
    (n) => n,
  );
  assert.deepEqual(groups.map((g) => g.band), ['fair', 'unstable']);
});

test('every config has a visible delete, including subscription configs', async () => {
  const { readFile } = await import('node:fs/promises');
  const view = await readFile(new URL('../components/NodesView.tsx', import.meta.url), 'utf8');
  assert.doesNotMatch(view, /node\.isCustom && \(/);
  assert.match(view, /t\.profiles\.deleteConfig/);
  assert.match(view, /onDeleteNode\(node\.id\)/);
});
