import React, { useEffect, useState } from 'react';
import { Check, Copy, ExternalLink, RefreshCw } from 'lucide-react';
import type { ProxyNode, ProxySettings } from '../types/proxy';
import type { TranslationDict } from '../data/i18n';
import { api, type UpdateInfo } from '../api';

interface HelpViewProps {
  t: TranslationDict;
  settings: ProxySettings;
  activeNode: ProxyNode;
  routedCount: number;
}

export const HelpView: React.FC<HelpViewProps> = ({
  t,
  settings,
  activeNode,
  routedCount,
}) => {
  const [updateState, setUpdateState] = useState<'idle' | 'checking' | 'done' | 'error'>('idle');
  const [updateInfo, setUpdateInfo] = useState<UpdateInfo | null>(null);
  const [copiedDiag, setCopiedDiag] = useState(false);

  const handleCheckUpdates = async () => {
    setUpdateState('checking');
    try {
      setUpdateInfo(await api.checkUpdates());
      setUpdateState('done');
    } catch {
      setUpdateState('error');
    }
  };

  // Auto-check once on open when the user asked for it.
  useEffect(() => {
    if (settings.autoCheckUpdates && updateState === 'idle') {
      void handleCheckUpdates();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [settings.autoCheckUpdates]);

  const handleCopyDiag = async () => {
    const diag = [
      `App: px2proxy (Windows Desktop Split-Tunnel Manager)`,
      `Core: ${settings.coreEngine}`,
      `TUN Mode: ${settings.tunMode} (MTU ${settings.tunMtu})`,
      `Routing Mode: ${settings.routingMode}`,
      `DNS Mode: ${settings.dnsMode}`,
      `IPv6 Block: ${settings.ipv6Protection}`,
      `Kill Switch: ${settings.killSwitch}`,
      `Active Protocol: ${activeNode.protocol}`,
      `Routed Apps: ${routedCount}`,
      `Credentials: [REDACTED]`,
    ].join('\n');
    try {
      await navigator.clipboard.writeText(diag);
    } catch {
      // ignore
    }
    setCopiedDiag(true);
    window.setTimeout(() => setCopiedDiag(false), 1500);
  };

  const shortcuts = [
    { keys: 'Alt + C', label: 'Connect / Disconnect tunnel' },
    { keys: 'Ctrl + 1', label: 'Dashboard' },
    { keys: 'Ctrl + 2', label: 'Apps & Games' },
    { keys: 'Ctrl + 3', label: 'Profiles' },
    { keys: 'Ctrl + 4', label: 'Split Routes' },
    { keys: 'Ctrl + 5', label: 'Logs & Traffic' },
    { keys: 'Ctrl + ,', label: 'Settings' },
  ];

  return (
    <div className="space-y-4">
      <div>
        <h1 className="font-display text-xl font-bold text-[#F1F5F9]">{t.help.title}</h1>
        <p className="text-xs text-[#9BA6B6]">{t.help.subtitle}</p>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <section className="rounded-xl border border-[#232B36] bg-[#11151B] p-4 space-y-3">
          <h2 className="font-display text-sm font-semibold text-[#F1F5F9]">
            {t.help.versionTitle}
          </h2>
          <div className="font-mono text-xs text-[#9BA6B6]">
            px2proxy Desktop · GPL-3.0 · {settings.coreEngine}
            {updateInfo ? ` · v${updateInfo.current}` : ''}
          </div>
          <div className="flex flex-wrap items-center gap-2.5">
            <button
              onClick={handleCheckUpdates}
              disabled={updateState === 'checking'}
              className="inline-flex h-8.5 items-center gap-1.5 rounded-lg bg-[#A3E635] px-3.5 text-xs font-semibold text-[#0B0D10] hover:bg-[#BEF264] disabled:opacity-60"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${updateState === 'checking' ? 'animate-spin' : ''}`}
              />
              <span>
                {updateState === 'checking' ? t.help.checking : t.help.checkUpdates}
              </span>
            </button>
            <button
              onClick={handleCopyDiag}
              className="inline-flex h-8.5 items-center gap-1.5 rounded-lg border border-[#232B36] bg-[#0B0D10] px-3.5 text-xs text-[#F1F5F9] hover:border-[#313C4B]"
            >
              {copiedDiag ? (
                <Check className="h-3.5 w-3.5 text-[#A3E635]" />
              ) : (
                <Copy className="h-3.5 w-3.5" />
              )}
              <span>{copiedDiag ? t.help.copied : t.help.copySanitizedDiag}</span>
            </button>
          </div>
          {updateState === 'done' && updateInfo && !updateInfo.available && (
            <p className="text-xs text-[#A3E635]">{t.help.upToDate}</p>
          )}
          {updateState === 'done' && updateInfo?.available && (
            <p className="text-xs text-[#FBBF24]">
              {t.help.updateAvailable} v{updateInfo.latest}
              {updateInfo.downloadUrl && (
                <>
                  {' · '}
                  <a
                    href={updateInfo.downloadUrl}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1 font-semibold text-[#A3E635] hover:underline"
                  >
                    {t.help.download}
                    <ExternalLink className="h-3 w-3" />
                  </a>
                </>
              )}
            </p>
          )}
          {updateState === 'error' && (
            <p className="text-xs text-[#F87171]">{t.help.updateError}</p>
          )}
        </section>

        <section className="rounded-xl border border-[#232B36] bg-[#11151B] p-4 space-y-3">
          <h2 className="font-display text-sm font-semibold text-[#F1F5F9]">
            {t.help.licenseTitle}
          </h2>
          <p className="text-xs leading-relaxed text-[#9BA6B6]">{t.help.licenseDesc}</p>
          <a
            href="https://github.com/peditx/px2proxy"
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#A3E635] hover:underline"
          >
            <span>{t.help.repoLink}</span>
            <ExternalLink className="h-3.5 w-3.5" />
          </a>
        </section>
      </div>

      <section className="rounded-xl border border-[#232B36] bg-[#11151B] p-4">
        <h2 className="mb-3 font-display text-sm font-semibold text-[#F1F5F9]">
          {t.help.shortcutsTitle}
        </h2>
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
          {shortcuts.map((s) => (
            <div
              key={s.keys}
              className="flex items-center justify-between rounded-lg border border-[#232B36] bg-[#0B0D10] px-3 py-2 text-xs"
            >
              <span className="text-[#9BA6B6]">{s.label}</span>
              <kbd className="rounded border border-[#313C4B] bg-[#161B22] px-1.5 py-0.5 font-mono text-[10px] text-[#F1F5F9]">
                {s.keys}
              </kbd>
            </div>
          ))}
        </div>
      </section>

      {/* Made by PeDitX */}
      <footer className="flex flex-col items-center justify-center gap-1 rounded-xl border border-[#232B36] bg-[#11151B] px-4 py-5 text-center">
        <div className="inline-flex items-center gap-1.5 font-display text-sm font-bold tracking-wide text-[#F1F5F9]">
          <span>{t.help.madeBy}</span>
          <a
            href="https://peditx.ir"
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1.5 hover:text-[#A3E635]"
          >
            PeDitX
            <ExternalLink className="h-3.5 w-3.5 text-[#A3E635]" />
          </a>
        </div>
        <a
          href="https://peditx.ir"
          target="_blank"
          rel="noreferrer"
          className="font-mono text-[11px] text-[#6C7787] hover:text-[#A3E635]"
        >
          peditx.ir
        </a>
      </footer>
    </div>
  );
};
