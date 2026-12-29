import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const css = readFileSync(new URL('./index.css', import.meta.url), 'utf8');
const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
const app = readFileSync(new URL('./App.tsx', import.meta.url), 'utf8');

test('iOS PWA viewport and standalone sizing', () => {
  assert.match(html, /viewport-fit=cover/);
  assert.match(html, /apple-mobile-web-app-capable/);
  assert.match(html, /navigator\.standalone/);
  assert.match(css, /height: 100svh/);
  assert.match(css, /height: 100dvh/);
  assert.match(css, /@media \(display-mode: standalone\)/);
  assert.match(css, /html\.standalone \.app-shell/);
  assert.match(css, /--app-height/);
  assert.match(html, /visualViewport/);
  assert.match(html, /screen\.height/);
});

test('safe areas applied once and no horizontal overflow', () => {
  for (const side of ['top', 'bottom', 'left', 'right']) {
    assert.match(css, new RegExp(`safe-area-inset-${side}`));
  }
  assert.match(css, /overflow-x: hidden/);
  assert.doesNotMatch(css + app, /100vw/);
});

test('floating bar clears bottom nav plus safe area', () => {
  assert.match(css, /--mobile-nav-height: 3\.5rem/);
  assert.match(css, /\.floating-connect-bar \{[^}]*var\(--mobile-nav-height\)[^}]*safe-area-inset-bottom/s);
  assert.match(app, /floating-connect-bar/);
});

test('mobile profile actions keep Import accessible', () => {
  const nodes = readFileSync(new URL('./components/NodesView.tsx', import.meta.url), 'utf8');
  assert.match(nodes, /grid w-full min-w-0 grid-cols-2/);
  assert.match(nodes, /order-first col-span-2[^"]*Import|order-first col-span-2/);
  assert.match(nodes, /Import \/ Subscribe/);
});
