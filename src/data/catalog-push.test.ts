import { test } from 'node:test';
import assert from 'node:assert/strict';
import { pushCatalogWithRetry } from './catalog-push';

test('stale catalog retry never pushes after superseded', async () => {
  let current = true;
  const pushed: string[] = [];
  let calls = 0;
  const ok = await pushCatalogWithRetry(
    'old',
    async (v) => { calls += 1; if (calls === 1) throw new Error('boom'); pushed.push(v); },
    () => current,
    async () => { current = false; },
  );
  assert.equal(ok, false);
  assert.deepEqual(pushed, []);
});

test('current catalog retries then succeeds', async () => {
  let calls = 0;
  const ok = await pushCatalogWithRetry('new', async () => { calls += 1; if (calls < 3) throw new Error('x'); }, () => true, async () => {});
  assert.equal(ok, true);
  assert.equal(calls, 3);
});
