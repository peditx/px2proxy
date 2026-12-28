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

createRoot(document.getElementById('root')!).render(<App />);
