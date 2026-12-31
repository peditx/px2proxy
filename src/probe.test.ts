import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const api = readFileSync(new URL('./api.ts', import.meta.url), 'utf8');
const app = readFileSync(new URL('./App.tsx', import.meta.url), 'utf8');
const view = readFileSync(new URL('./components/NodesView.tsx', import.meta.url), 'utf8');
const i18n = readFileSync(new URL('./data/i18n.ts', import.meta.url), 'utf8');

test('single-config probe is wired from row button to backend command', () => {
  assert.match(api, /probeNode: \(nodeId: string\) => invoke<ProbeResult>\('probe_node_cmd', \{ nodeId \}\)/);
  assert.match(app, /api\.probeNode\(nodeId\)/);
  assert.match(app, /onProbeNode=\{handleProbeNode\}/);
  assert.match(view, /onClick=\{\(\) => onProbeNode\(node\.id\)\}/);
});

test('single and bulk probes disable each other, running row cancels', () => {
  assert.match(view, /disabled=\{isProbing && probingNodeId !== node\.id\}/);
  assert.match(view, /disabled=\{isProbing && probingNodeId !== null\}/);
  assert.match(app, /if \(probingRef\.current\) \{ await api\.cancelProbe\(\)/);
});

test('single probe labels exist in all four languages', () => {
  assert.equal([...i18n.matchAll(/probeOne:/g)].length, 5); // type + en/fa/ru/zh
  assert.equal([...i18n.matchAll(/probeCancel:/g)].length, 5);
});

test('exactly one delete button per config row, beside the name', () => {
  const nodes = readFileSync(new URL('./components/NodesView.tsx', import.meta.url), 'utf8');
  assert.equal((nodes.match(/onDeleteNode\(node\.id\)/g) ?? []).length, 1);
});
