import { test } from 'node:test';
import assert from 'node:assert/strict';
import { hasFixedIcon } from './ServiceLogo';

test('muse and antigravity use fixed bundled icons', () => {
  assert.equal(hasFixedIcon('muse'), true);
  assert.equal(hasFixedIcon('antigravity'), true);
  assert.equal(hasFixedIcon('discord'), false);
});
