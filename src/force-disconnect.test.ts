import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
const api = readFileSync(new URL('./api.ts', import.meta.url), 'utf8');
const app = readFileSync(new URL('./App.tsx', import.meta.url), 'utf8');
const i18n = readFileSync(new URL('./data/i18n.ts', import.meta.url), 'utf8');
test('force disconnect wired UI to backend and always in floating bar', () => {
  assert.match(api, /forceDisconnect: \(\) => invoke<ConnStatusPayload>\('force_disconnect'\)/);
  assert.match(app, /api\.forceDisconnect\(\)/);
  assert.match(app, /handleForceDisconnect/);
  assert.equal([...app.matchAll(/t\.forceDisconnect/g)].length >= 2, true);
});
test('force disconnect label in all four languages', () => {
  assert.equal([...i18n.matchAll(/forceDisconnect:/g)].length, 5);
});
