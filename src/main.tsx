import {createRoot} from 'react-dom/client';
import App from './App.tsx';
import './index.css';
import {api} from './api';

// Tauri webviews do not navigate target=_blank hyperlinks — every
// external link in the UI (Made by PeDitX, GitHub, update download) was
// dead. Intercept clicks on http(s) anchors and open them in the system
// browser through the backend; fall back to window.open in plain
// browser dev where the Tauri bridge is absent.
document.addEventListener('click', (event) => {
  const anchor = (event.target as HTMLElement).closest?.('a[href]');
  if (!anchor) return;
  const href = anchor.getAttribute('href') ?? '';
  if (!/^https?:\/\//i.test(href)) return;
  event.preventDefault();
  api.openExternal(href).catch(() => window.open(href, '_blank', 'noreferrer'));
});

// PWA service worker (LAN Remote). Service workers require a secure
// context: on plain-HTTP LAN addresses registration is unavailable and
// skipped silently — the manifest/apple-touch-icon still give Android
// and iOS a proper home-screen app; the worker activates only over
// HTTPS or localhost. Never register inside the Tauri webview.
if (
  'serviceWorker' in navigator &&
  window.isSecureContext &&
  !('__TAURI_INTERNALS__' in window)
) {
  window.addEventListener('load', () => {
    navigator.serviceWorker.register('/sw.js', {scope: '/'}).catch(() => {
      /* non-secure LAN origin or unsupported browser — app works without it */
    });
  });
}

createRoot(document.getElementById('root')!).render(<App />);
