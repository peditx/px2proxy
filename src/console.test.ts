import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const app = readFileSync(new URL('./App.tsx', import.meta.url), 'utf8');
const view = readFileSync(new URL('./components/ConsoleView.tsx', import.meta.url), 'utf8');
const types = readFileSync(new URL('./types/proxy.ts', import.meta.url), 'utf8');

test('console core is a separate tab and off by default', () => {
  assert.match(types, /'consoles'/);
  assert.match(app, /consoleEnabled: false/);
  assert.match(app, /consolePort: 9292/);
  assert.match(app, /consoleDnsPort: 53/);
  assert.match(app, /activeTab === 'consoles'/);
});

test('console guidance covers PS, Xbox, DNS and UDP limits', () => {
  assert.match(view, /PlayStation 4 \/ 5/);
  assert.match(view, /Xbox One \/ Series X\|S/);
  assert.match(view, /Primary DNS/);
  assert.match(view, /HTTP proxy carries TCP only/);
  assert.match(view, /gameplay UDP/);
});

test('console strings cover all four languages', () => {
  for (const lang of ['en', 'fa', 'ru', 'zh']) {
    assert.match(view, new RegExp(`\\n  ${lang}: \\{`));
  }
  assert.match(view, /STR\[settings\.language\]/);
});
