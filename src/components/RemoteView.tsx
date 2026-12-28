import React, { useCallback, useEffect, useRef, useState } from 'react';
import QRCode from 'qrcode';
import { Check, Copy, Download, ExternalLink, RefreshCw, ShieldCheck, Wifi, WifiOff } from 'lucide-react';
import { api, isRemote, type RemoteStatus } from '../api';
import type { ProxySettings } from '../types/proxy';

interface RemoteViewProps {
  settings: ProxySettings;
  onUpdateSettings: (patch: Partial<ProxySettings>) => void;
}

const STR = {
  en: {
    title: 'Remote (LAN)',
    desc: 'Serve the full px2proxy UI on your local network. Open the address below from your phone or another PC on the same network.',
    enable: 'Enable Remote',
    running: 'Running',
    stopped: 'Stopped',
    port: 'Port',
    apply: 'Apply',
    token: 'Token (optional)',
    tokenHint:
      'Leave empty if your router/LAN is your trust boundary. When set, it protects the API; QR links carry it automatically.',
    generate: 'Generate',
    clear: 'Clear',
    addresses: 'Fixed address',
    addressHint:
      'The first detected LAN address is preselected by default and saved as the fixed address; pick another any time and it then stays fixed, even if the detected list changes. 9191 is only the default port — change it above any time.',
    customHost: 'Custom IP / hostname',
    unavailable:
      'Your chosen address is not detected right now. It is kept as-is (never switched automatically) — check the cable/Wi-Fi or pick another.',
    notChosen: 'Not chosen yet — pick one to lock it in. Until then the first detected address is previewed.',
    open: 'Open',
    previewOff: 'Preview — enable Remote to activate this address and QR.',
    noHost: 'No LAN address detected yet. Connect to your network or type a custom IP/hostname.',
    copy: 'Copy',
    copied: 'Copied',
    scan: 'Scan with your phone',
    desktopOnly:
      'You are viewing this remotely. File dialogs and Restart as Admin stay on the desktop app; everything else works here.',
    lanNote: 'LAN only by design: the firewall rule allows the local subnet on any network profile (Private/Public). Do not port-forward this.',
    https: 'HTTPS (local certificate)',
    httpsHint:
      'Optional and off by default. Turn it on only if you want installable PWA/encryption: the phone treats the Remote UI as a secure context (installable as an app) and traffic is encrypted. Install the CA below on the phone once; plain HTTP stays on the same port for that download and as a fallback.',
    httpsOnTitle: 'HTTPS on — what you get',
    httpsOnBody:
      'Android/Chrome can install Remote as an app (PWA: home-screen icon, full-screen, no browser bars) — browsers only allow that over HTTPS. Traffic between phone and PC is encrypted. Cost: a one-time CA install on each phone (steps below); without it the browser shows a certificate warning.',
    httpsOffTitle: 'HTTPS off (plain HTTP) — simpler',
    httpsOffBody:
      'Nothing to install: open the address and it works, no certificate warnings. But the browser will not offer “Install app” on Android, and traffic on your LAN is unencrypted. Fine on a trusted home network if you only open it in the browser.',
    caTitle: 'Install the CA on your phone (once)',
    caDesc:
      'Open this plain-HTTP link on the phone, download the CA, install it with the steps below, then open the HTTPS address / QR above. Without the CA the browser shows a certificate warning.',
    downloadCa: 'Download CA (.crt)',
    androidTitle: 'Android',
    androidSteps:
      'Settings → Security & privacy → More security settings → Encryption & credentials → Install a certificate → CA certificate → choose px2proxy-ca.crt (menu names vary by brand).',
    iosTitle: 'iPhone / iPad',
    diag: 'Connection diagnostics',
    httpFallback: 'Plain-HTTP fallback (works without CA install):',
    iosSteps:
      'Open the link in Safari and download the profile → Settings → Profile Downloaded → Install. Then Settings → General → About → Certificate Trust Settings → enable full trust for “px2proxy Remote CA”.',
  },
  fa: {
    title: 'ریموت (شبکه‌ی داخلی)',
    desc: 'کل رابط px2proxy روی شبکه‌ی داخلی سرو می‌شود. آدرس زیر را از گوشی یا کامپیوتر دیگری روی همان شبکه باز کن.',
    enable: 'فعال‌کردن ریموت',
    running: 'در حال اجرا',
    stopped: 'متوقف',
    port: 'پورت',
    apply: 'اعمال',
    token: 'توکن (اختیاری)',
    tokenHint:
      'اگر روتر و شبکه‌ی داخلی مرز اعتماد توست خالی بگذار. اگر تنظیم شود از API محافظت می‌کند و لینک QR خودش آن را دارد.',
    generate: 'ساخت توکن',
    clear: 'پاک‌کردن',
    addresses: 'آدرس ثابت',
    addressHint:
      'اولین آدرس شناسایی‌شده‌ی شبکه‌ی داخلی به‌صورت پیش‌فرض انتخاب و به‌عنوان آدرس ثابت ذخیره می‌شود؛ هر وقت خواستی آدرس دیگری انتخاب کن و از آن به بعد ثابت می‌ماند، حتی اگر لیست شناسایی‌شده عوض شود. 9191 فقط پورت پیش‌فرض است و هر وقت خواستی از بالا عوضش کن.',
    customHost: 'IP / هاست‌نیم دلخواه',
    unavailable:
      'آدرس انتخابی‌ات الان شناسایی نمی‌شود. همان‌طور نگه داشته شده و خودکار عوض نمی‌شود؛ کابل/Wi-Fi را چک کن یا آدرس دیگری انتخاب کن.',
    notChosen: 'هنوز انتخاب نشده؛ یکی را انتخاب کن تا قفل شود. تا آن موقع اولین آدرس شناسایی‌شده پیش‌نمایش داده می‌شود.',
    open: 'بازکردن',
    previewOff: 'پیش‌نمایش — برای فعال‌شدن این آدرس و QR، ریموت را روشن کن.',
    noHost: 'هنوز آدرس شبکه‌ی داخلی شناسایی نشده. به شبکه وصل شو یا IP/هاست‌نیم دلخواه وارد کن.',
    copy: 'کپی',
    copied: 'کپی شد',
    scan: 'با گوشی اسکن کن',
    desktopOnly:
      'داری ریموت می‌بینی. انتخاب فایل و اجرای ادمین روی اپ دسکتاپ می‌ماند؛ بقیه همین‌جا کار می‌کند.',
    lanNote: 'فقط شبکه‌ی داخلی: قانون فایروال ساب‌نت محلی را روی هر پروفایل شبکه (Private/Public) اجازه می‌دهد. پورت‌فوروارد نکن.',
    https: 'HTTPS (گواهی محلی)',
    httpsHint:
      'اختیاری و به‌صورت پیش‌فرض خاموش است. فقط اگر نصب مثل اپ و رمزنگاری می‌خواهی روشنش کن: گوشی رابط ریموت را امن حساب می‌کند (قابل نصب مثل اپ) و ترافیک رمزنگاری می‌شود. CA زیر را یک‌بار روی گوشی نصب کن؛ HTTP ساده روی همان پورت برای دانلود CA و به‌عنوان جایگزین می‌ماند.',
    httpsOnTitle: 'HTTPS روشن — چه چیزی می‌گیری',
    httpsOnBody:
      'اندروید/کروم می‌تواند ریموت را مثل اپ نصب کند (PWA: آیکون روی صفحه‌ی اصلی، تمام‌صفحه، بدون نوار مرورگر)؛ مرورگرها این را فقط روی HTTPS اجازه می‌دهند. ترافیک بین گوشی و کامپیوتر هم رمزنگاری می‌شود. هزینه‌اش: نصب یک‌باره‌ی CA روی هر گوشی (قدم‌های پایین)؛ بدون آن مرورگر هشدار گواهی نشان می‌دهد.',
    httpsOffTitle: 'HTTPS خاموش (HTTP ساده) — ساده‌تر',
    httpsOffBody:
      'هیچ چیزی برای نصب نیست: آدرس را باز می‌کنی و کار می‌کند، بدون هشدار گواهی. اما مرورگر روی اندروید گزینه‌ی «نصب اپ» را نمی‌دهد و ترافیک روی شبکه‌ی داخلی رمزنگاری نمی‌شود. روی شبکه‌ی خانگی مطمئن، اگر فقط در مرورگر بازش می‌کنی، کافی است.',
    caTitle: 'نصب CA روی گوشی (یک‌بار)',
    caDesc:
      'این لینک HTTP ساده را روی گوشی باز کن، CA را دانلود و با قدم‌های زیر نصب کن، بعد آدرس/QR HTTPS بالا را باز کن. بدون CA مرورگر هشدار گواهی نشان می‌دهد.',
    downloadCa: 'دانلود CA ‏(.crt)',
    androidTitle: 'اندروید',
    androidSteps:
      'Settings ← Security & privacy ← More security settings ← Encryption & credentials ← Install a certificate ← CA certificate ← فایل px2proxy-ca.crt را انتخاب کن (اسم منوها بسته به برند فرق می‌کند).',
    iosTitle: 'آیفون / آیپد',
    diag: 'تشخیص اتصال',
    httpFallback: 'جایگزین HTTP ساده (بدون نصب CA کار می‌کند):',
    iosSteps:
      'لینک را در Safari باز کن و پروفایل را دانلود کن ← Settings ← Profile Downloaded ← Install. بعد Settings ← General ← About ← Certificate Trust Settings ← اعتماد کامل به «px2proxy Remote CA» را فعال کن.',
  },
} as const;

export const RemoteView: React.FC<RemoteViewProps> = ({ settings, onUpdateSettings }) => {
  const t = settings.language === 'fa' ? STR.fa : STR.en;
  const [status, setStatus] = useState<RemoteStatus | null>(null);
  const [portText, setPortText] = useState(String(settings.remotePort));
  const [tokenText, setTokenText] = useState(settings.remoteToken);
  const [qr, setQr] = useState<string>('');
  const [copied, setCopied] = useState<string>('');
  const [hostText, setHostText] = useState(settings.remoteHost);
  useEffect(() => setHostText(settings.remoteHost), [settings.remoteHost]);

  useEffect(() => setPortText(String(settings.remotePort)), [settings.remotePort]);
  useEffect(() => setTokenText(settings.remoteToken), [settings.remoteToken]);

  const refresh = useCallback(async () => {
    try {
      setStatus(await api.getRemoteStatus());
    } catch {
      setStatus(null);
    }
  }, []);

  useEffect(() => {
    void refresh();
    const id = window.setInterval(() => void refresh(), 2000);
    return () => window.clearInterval(id);
  }, [refresh, settings.remoteEnabled, settings.remotePort, settings.remoteToken, settings.remoteHost, settings.remoteHttps]);

  // The fixed address: the user's saved choice always wins and never
  // moves; before a choice, preview the first detected host.
  const hosts = status?.hosts ?? [];
  const chosenHost = settings.remoteHost || status?.chosenHost || '';
  const effectiveHost = chosenHost || hosts[0] || '';
  // Older persisted settings may lack remoteHttps; default is off.
  const https = settings.remoteHttps ?? false;
  const scheme = https ? 'https' : 'http';
  // Backend chosenUrl already follows the setting; rewrite the scheme
  // locally so QR/links flip instantly when the toggle changes, before
  // the next status poll lands.
  const primaryUrl = status?.chosenUrl
    ? status.chosenUrl.replace(/^https?:/, `${scheme}:`)
    : effectiveHost
      ? `${scheme}://${effectiveHost}:${settings.remotePort}/`
      : '';
  // CA bootstrap is always plain HTTP on the same port.
  const caUrl = https
    ? status?.caUrl ||
      (effectiveHost
        ? `http://${effectiveHost}:${settings.remotePort}/px2proxy-ca.crt`
        : '')
    : '';
  const shareUrl = primaryUrl
    ? settings.remoteToken
      ? `${primaryUrl}?token=${encodeURIComponent(settings.remoteToken)}`
      : primaryUrl
    : '';
  const hostOptions =
    chosenHost && !hosts.includes(chosenHost) ? [chosenHost, ...hosts] : hosts;

  // If no address was preselected at startup (network came up later),
  // persist the first detected LAN address as the fixed default once.
  const preselectTried = useRef(false);
  useEffect(() => {
    if (!settings.remoteHost && hosts.length > 0 && !preselectTried.current) {
      preselectTried.current = true;
      onUpdateSettings({ remoteHost: hosts[0] });
    }
  }, [settings.remoteHost, hosts, onUpdateSettings]);

  useEffect(() => {
    if (!shareUrl) {
      setQr('');
      return;
    }
    let alive = true;
    QRCode.toDataURL(shareUrl, { width: 220, margin: 1 })
      .then((url) => {
        if (alive) setQr(url);
      })
      .catch(() => setQr(''));
    return () => {
      alive = false;
    };
  }, [shareUrl]);

  const copy = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(text);
      window.setTimeout(() => setCopied(''), 1500);
    } catch {
      /* clipboard unavailable (plain HTTP on some phones) */
    }
  };

  const generateToken = () => {
    const bytes = new Uint8Array(18);
    crypto.getRandomValues(bytes);
    const token = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
    setTokenText(token);
    onUpdateSettings({ remoteToken: token });
  };

  return (
    <div className="space-y-4">
      <section className="rounded-xl border border-[#232B36] bg-[#11151B] p-4 sm:p-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <h2 className="flex items-center gap-2 font-display text-base font-semibold text-[#F1F5F9]">
              {status?.running ? (
                <Wifi className="h-5 w-5 text-[#A3E635]" />
              ) : (
                <WifiOff className="h-5 w-5 text-[#6C7787]" />
              )}
              {t.title}
            </h2>
            <p className="mt-1 max-w-xl text-xs leading-5 text-[#9BA6B6]">{t.desc}</p>
          </div>
          <span
            className={`inline-flex shrink-0 items-center gap-1.5 rounded-md border px-2 py-1 font-mono text-[10px] font-bold uppercase ${
              status?.running
                ? 'border-[#A3E635]/40 bg-[#121A13] text-[#A3E635]'
                : 'border-[#313C4B] text-[#8B97AA]'
            }`}
          >
            {status?.running ? t.running : t.stopped}
            {status?.running ? ` · ${status.port}` : ''}
          </span>
        </div>

        <div className="mt-4 flex items-center justify-between gap-4 border-t border-[#232B36]/80 py-3">
          <div className="text-xs font-semibold text-[#F1F5F9]">{t.enable}</div>
          <button
            role="switch"
            aria-checked={settings.remoteEnabled}
            aria-label={t.enable}
            onClick={() => onUpdateSettings({ remoteEnabled: !settings.remoteEnabled })}
            className={`relative inline-flex h-5.5 w-10 shrink-0 cursor-pointer items-center rounded-full border transition-colors ${
              settings.remoteEnabled
                ? 'border-[#A3E635] bg-[#A3E635]'
                : 'border-[#313C4B] bg-[#0B0D10]'
            }`}
          >
            <span
              className={`inline-block h-3.5 w-3.5 transform rounded-full transition-transform ${
                settings.remoteEnabled
                  ? 'translate-x-5 bg-[#0B0D10] rtl:-translate-x-5'
                  : 'translate-x-0.5 bg-[#6C7787] rtl:-translate-x-0.5'
              }`}
            />
          </button>
        </div>

        <div className="flex items-center justify-between gap-4 border-t border-[#232B36]/80 py-3">
          <div className="min-w-0">
            <div className="flex items-center gap-1.5 text-xs font-semibold text-[#F1F5F9]">
              <ShieldCheck className="h-4 w-4 text-[#A3E635]" />
              {t.https}
            </div>
            <p className="mt-1 max-w-xl text-[11px] leading-5 text-[#6C7787]">{t.httpsHint}</p>
            <div className="mt-2 grid max-w-xl gap-2 sm:grid-cols-2">
              <div
                className={`rounded-lg border p-2.5 ${
                  https ? 'border-[#A3E635]/50 bg-[#121A13]' : 'border-[#232B36] bg-[#0B0D10]'
                }`}
              >
                <div className="text-[11px] font-semibold text-[#F1F5F9]">{t.httpsOnTitle}</div>
                <p className="mt-1 text-[11px] leading-5 text-[#9BA6B6]">{t.httpsOnBody}</p>
              </div>
              <div
                className={`rounded-lg border p-2.5 ${
                  https ? 'border-[#232B36] bg-[#0B0D10]' : 'border-[#A3E635]/50 bg-[#121A13]'
                }`}
              >
                <div className="text-[11px] font-semibold text-[#F1F5F9]">{t.httpsOffTitle}</div>
                <p className="mt-1 text-[11px] leading-5 text-[#9BA6B6]">{t.httpsOffBody}</p>
              </div>
            </div>
          </div>
          <button
            role="switch"
            aria-checked={https}
            aria-label={t.https}
            onClick={() => onUpdateSettings({ remoteHttps: !https })}
            className={`relative inline-flex h-5.5 w-10 shrink-0 cursor-pointer items-center rounded-full border transition-colors ${
              https
                ? 'border-[#A3E635] bg-[#A3E635]'
                : 'border-[#313C4B] bg-[#0B0D10]'
            }`}
          >
            <span
              className={`inline-block h-3.5 w-3.5 transform rounded-full transition-transform ${
                https
                  ? 'translate-x-5 bg-[#0B0D10] rtl:-translate-x-5'
                  : 'translate-x-0.5 bg-[#6C7787] rtl:-translate-x-0.5'
              }`}
            />
          </button>
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <label className="block">
            <span className="text-[11px] font-semibold text-[#9BA6B6]">{t.port}</span>
            <span className="mt-1 flex gap-2">
              <input
                dir="ltr"
                inputMode="numeric"
                value={portText}
                onChange={(e) => setPortText(e.target.value.replace(/[^0-9]/g, ''))}
                className="h-9 min-w-0 flex-1 rounded-lg border border-[#313C4B] bg-[#0B0D10] px-3 font-mono text-sm text-[#F1F5F9] outline-none focus:border-[#A3E635]/60"
              />
              <button
                onClick={() => {
                  const port = Number(portText);
                  if (port >= 1024 && port <= 65535) onUpdateSettings({ remotePort: port });
                }}
                className="h-9 shrink-0 rounded-lg bg-[#A3E635] px-3 text-xs font-bold text-[#0B0D10] hover:bg-[#BEF264]"
              >
                {t.apply}
              </button>
            </span>
          </label>

          <label className="block">
            <span className="text-[11px] font-semibold text-[#9BA6B6]">{t.token}</span>
            <span className="mt-1 flex gap-2">
              <input
                dir="ltr"
                value={tokenText}
                onChange={(e) => setTokenText(e.target.value)}
                placeholder="—"
                className="h-9 min-w-0 flex-1 rounded-lg border border-[#313C4B] bg-[#0B0D10] px-3 font-mono text-sm text-[#F1F5F9] outline-none focus:border-[#A3E635]/60"
              />
              <button
                onClick={() => onUpdateSettings({ remoteToken: tokenText.trim() })}
                className="h-9 shrink-0 rounded-lg border border-[#313C4B] px-3 text-xs font-semibold text-[#E2E8F0] hover:border-[#A3E635]/60"
              >
                {t.apply}
              </button>
            </span>
            <span className="mt-2 flex gap-2">
              <button
                onClick={generateToken}
                className="inline-flex h-7 items-center gap-1 rounded-md border border-[#313C4B] px-2 text-[11px] text-[#9BA6B6] hover:text-[#F1F5F9]"
              >
                <RefreshCw className="h-3 w-3" /> {t.generate}
              </button>
              <button
                onClick={() => {
                  setTokenText('');
                  onUpdateSettings({ remoteToken: '' });
                }}
                className="h-7 rounded-md border border-[#313C4B] px-2 text-[11px] text-[#9BA6B6] hover:text-[#F1F5F9]"
              >
                {t.clear}
              </button>
            </span>
          </label>
        </div>
        <p className="mt-2 text-[11px] leading-5 text-[#6C7787]">{t.tokenHint}</p>

        {status?.error && (
          <p role="alert" className="mt-3 rounded-lg border border-[#7F1D1D] bg-[#2A0E0E] px-3 py-2 text-xs text-[#FCA5A5]">
            {status.error}
          </p>
        )}
        {status?.firewall && (
          <p className="mt-3 font-mono text-[11px] text-[#6C7787]">{status.firewall}</p>
        )}
        {status && status.diagnostics.length > 0 && (
          <div className="mt-3 rounded-lg border border-[#232B36] bg-[#0B0D10] p-3">
            <div className="text-[11px] font-semibold text-[#9BA6B6]">{t.diag}</div>
            <ul dir="ltr" className="mt-1 space-y-0.5 text-left font-mono text-[11px] leading-5 text-[#6C7787]">
              {status.diagnostics.map((d) => (
                <li key={d}>{d}</li>
              ))}
            </ul>
          </div>
        )}
        <p className="mt-2 text-[11px] text-[#6C7787]">{t.lanNote}</p>
        {isRemote && <p className="mt-1 text-[11px] text-[#FCD34D]">{t.desktopOnly}</p>}
      </section>

      <section className="rounded-xl border border-[#232B36] bg-[#11151B] p-4 sm:p-5">
        <h3 className="font-display text-sm font-semibold text-[#F1F5F9]">{t.addresses}</h3>
        <p className="mt-1 text-[11px] leading-5 text-[#6C7787]">{t.addressHint}</p>
        {!chosenHost && <p className="mt-2 text-[11px] text-[#FCD34D]">{t.notChosen}</p>}
        {chosenHost && status && !status.chosenAvailable && (
          <p role="alert" className="mt-2 rounded-lg border border-[#713F12] bg-[#2A1E0E] px-3 py-2 text-xs text-[#FCD34D]">
            {t.unavailable}
          </p>
        )}
        <div className="mt-3 flex flex-wrap items-start gap-5">
          <div className="min-w-0 flex-1">
            {hostOptions.length > 0 ? (
              <ul className="space-y-2">
                {hostOptions.map((host) => {
                  const selected = host === chosenHost;
                  const url = `${scheme}://${host}:${settings.remotePort}/`;
                  return (
                    <li key={host}>
                      <button
                        onClick={() => onUpdateSettings({ remoteHost: host })}
                        aria-pressed={selected}
                        className={`flex w-full items-center gap-2 rounded-lg border px-3 py-2 text-start ${
                          selected
                            ? 'border-[#A3E635]/70 bg-[#121A13]'
                            : 'border-[#313C4B] hover:border-[#A3E635]/40'
                        }`}
                      >
                        <span
                          className={`flex h-4 w-4 shrink-0 items-center justify-center rounded-full border ${
                            selected ? 'border-[#A3E635] bg-[#A3E635] text-[#0B0D10]' : 'border-[#313C4B]'
                          }`}
                        >
                          {selected && <Check className="h-3 w-3" />}
                        </span>
                        <span dir="ltr" className="min-w-0 flex-1 truncate font-mono text-sm text-[#F1F5F9]">
                          {url}
                        </span>
                      </button>
                    </li>
                  );
                })}
              </ul>
            ) : (
              <p className="text-xs text-[#FCD34D]">{t.noHost}</p>
            )}
            <span className="mt-3 flex gap-2">
              <input
                dir="ltr"
                value={hostText}
                onChange={(e) => setHostText(e.target.value)}
                placeholder={t.customHost}
                className="h-9 min-w-0 flex-1 rounded-lg border border-[#313C4B] bg-[#0B0D10] px-3 font-mono text-sm text-[#F1F5F9] outline-none focus:border-[#A3E635]/60"
              />
              <button
                onClick={() => {
                  const host = hostText.trim().replace(/^https?:\/\//, '').replace(/[/:].*$/, '');
                  if (host) onUpdateSettings({ remoteHost: host });
                }}
                className="h-9 shrink-0 rounded-lg border border-[#313C4B] px-3 text-xs font-semibold text-[#E2E8F0] hover:border-[#A3E635]/60"
              >
                {t.apply}
              </button>
            </span>
            {primaryUrl && (
              <div className="mt-4 flex flex-wrap items-center gap-2">
                <a
                  href={shareUrl}
                  target="_blank"
                  rel="noreferrer"
                  dir="ltr"
                  className="min-w-0 flex-1 truncate font-mono text-sm font-semibold text-[#A3E635] hover:underline"
                >
                  {primaryUrl}
                </a>
                <button
                  onClick={() => void copy(shareUrl)}
                  className="inline-flex h-7 shrink-0 items-center gap-1 rounded-md border border-[#313C4B] px-2 text-[11px] text-[#9BA6B6] hover:text-[#F1F5F9]"
                >
                  {copied === shareUrl ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                  {copied === shareUrl ? t.copied : t.copy}
                </button>
                <a
                  href={shareUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex h-7 shrink-0 items-center gap-1 rounded-md border border-[#313C4B] px-2 text-[11px] text-[#9BA6B6] hover:text-[#F1F5F9]"
                >
                  <ExternalLink className="h-3 w-3" /> {t.open}
                </a>
              </div>
            )}
            {!settings.remoteEnabled && primaryUrl && (
              <p className="mt-2 text-[11px] text-[#6C7787]">{t.previewOff}</p>
            )}
            {https && effectiveHost && (
              <p className="mt-2 text-[11px] text-[#6C7787]">
                {t.httpFallback}{' '}
                <a
                  dir="ltr"
                  className="font-mono font-semibold text-[#A3E635] hover:underline"
                  href={`http://${effectiveHost}:${settings.remotePort}/`}
                  target="_blank"
                  rel="noreferrer"
                >
                  {`http://${effectiveHost}:${settings.remotePort}/`}
                </a>
              </p>
            )}
          </div>
          {qr ? (
            <figure className={`shrink-0 text-center ${settings.remoteEnabled ? '' : 'opacity-60'}`}>
              <img src={qr} alt={shareUrl} width={180} height={180} className="rounded-lg bg-white p-1" />
              <figcaption dir="ltr" className="mt-1.5 max-w-[188px] truncate font-mono text-[11px] text-[#9BA6B6]">
                {primaryUrl}
              </figcaption>
              <figcaption className="text-[11px] text-[#9BA6B6]">{t.scan}</figcaption>
            </figure>
          ) : (
            <div className="flex h-[180px] w-[180px] shrink-0 items-center justify-center rounded-lg border border-dashed border-[#313C4B] px-3 text-center text-[11px] text-[#6C7787]">
              {t.noHost}
            </div>
          )}
        </div>
      </section>

      {https && (
        <section className="rounded-xl border border-[#232B36] bg-[#11151B] p-4 sm:p-5">
          <h3 className="flex items-center gap-2 font-display text-sm font-semibold text-[#F1F5F9]">
            <ShieldCheck className="h-4 w-4 text-[#A3E635]" />
            {t.caTitle}
          </h3>
          <p className="mt-1 text-[11px] leading-5 text-[#6C7787]">{t.caDesc}</p>
          {!settings.remoteEnabled && caUrl && (
            <p className="mt-2 text-[11px] text-[#6C7787]">{t.previewOff}</p>
          )}
          {caUrl ? (
            <div className="mt-3 flex flex-wrap items-center gap-2">
              <a
                href={caUrl}
                download="px2proxy-ca.crt"
                dir="ltr"
                className="min-w-0 flex-1 truncate font-mono text-sm font-semibold text-[#A3E635] hover:underline"
              >
                {caUrl}
              </a>
              <button
                onClick={() => void copy(caUrl)}
                className="inline-flex h-7 shrink-0 items-center gap-1 rounded-md border border-[#313C4B] px-2 text-[11px] text-[#9BA6B6] hover:text-[#F1F5F9]"
              >
                {copied === caUrl ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                {copied === caUrl ? t.copied : t.copy}
              </button>
              <a
                href={caUrl}
                download="px2proxy-ca.crt"
                className="inline-flex h-7 shrink-0 items-center gap-1 rounded-md border border-[#313C4B] px-2 text-[11px] text-[#9BA6B6] hover:text-[#F1F5F9]"
              >
                <Download className="h-3 w-3" /> {t.downloadCa}
              </a>
            </div>
          ) : (
            <p className="mt-2 text-xs text-[#FCD34D]">{t.noHost}</p>
          )}
          <div className="mt-4 grid gap-3 sm:grid-cols-2">
            <div className="rounded-lg border border-[#232B36] bg-[#0B0D10] p-3">
              <h4 className="text-xs font-semibold text-[#F1F5F9]">{t.androidTitle}</h4>
              <p className="mt-1 text-[11px] leading-5 text-[#9BA6B6]">{t.androidSteps}</p>
            </div>
            <div className="rounded-lg border border-[#232B36] bg-[#0B0D10] p-3">
              <h4 className="text-xs font-semibold text-[#F1F5F9]">{t.iosTitle}</h4>
              <p className="mt-1 text-[11px] leading-5 text-[#9BA6B6]">{t.iosSteps}</p>
            </div>
          </div>
        </section>
      )}
    </div>
  );
};
