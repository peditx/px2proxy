import React, { useMemo, useState } from 'react';
import { AlertTriangle, Check, Copy, Trash2 } from 'lucide-react';
import type { AppRuleState, LogEntry, ServiceApp } from '../types/proxy';
import type { TranslationDict } from '../data/i18n';
import { sanitizeLogMessage } from '../data/nodes';
import { ServiceLogo } from './ServiceLogo';

interface LogsViewProps {
  t: TranslationDict;
  logs: LogEntry[];
  sanitizeEnabled: boolean;
  services: ServiceApp[];
  appRules: Record<string, AppRuleState>;
  onClearLogs: () => void;
}

function formatBytes(bytes: number): string {
  if (bytes <= 0) return '0 MB';
  const mb = bytes / (1024 * 1024);
  if (mb >= 1024) return `${(mb / 1024).toFixed(2)} GB`;
  return `${mb.toFixed(1)} MB`;
}

export const LogsView: React.FC<LogsViewProps> = ({
  t,
  logs,
  sanitizeEnabled,
  services,
  appRules,
  onClearLogs,
}) => {
  const [copiedKey, setCopiedKey] = useState<'none' | 'all' | 'error'>('none');

  const topTrafficApps = useMemo(
    () =>
      services
        .map((app) => ({
          app,
          down: appRules[app.id]?.bytesDown ?? 0,
          up: appRules[app.id]?.bytesUp ?? 0,
        }))
        .filter((x) => x.down + x.up > 0)
        .sort((a, b) => b.down + b.up - (a.down + a.up))
        .slice(0, 12),
    [services, appRules],
  );

  const formatLine = (l: LogEntry) => {
    const body = sanitizeEnabled ? sanitizeLogMessage(l.message) : l.message;
    return `[${l.timestamp}] [${l.level}] [${l.module}] ${body}`;
  };

  const handleCopyAll = async () => {
    const text = logs.map(formatLine).join('\n');
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      // ignore
    }
    setCopiedKey('all');
    window.setTimeout(() => setCopiedKey('none'), 1500);
  };

  const handleCopyError = async () => {
    const latestErr = [...logs].reverse().find((l) => l.level === 'ERROR' || l.level === 'WARN');
    const text = latestErr ? formatLine(latestErr) : 'No errors recorded.';
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      // ignore
    }
    setCopiedKey('error');
    window.setTimeout(() => setCopiedKey('none'), 1500);
  };

  const maxTotal = Math.max(
    1,
    ...topTrafficApps.map((item) => item.down + item.up),
  );

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="font-display text-xl font-bold text-[#F1F5F9]">{t.logs.title}</h1>
          <p className="text-xs text-[#9BA6B6]">{t.logs.subtitle}</p>
        </div>

        {/* Compact localized log action buttons */}
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={handleCopyError}
            className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[#232B36] bg-[#11151B] px-3 text-xs font-medium text-[#F59E0B] hover:border-[#F59E0B]/50"
          >
            {copiedKey === 'error' ? (
              <Check className="h-3.5 w-3.5" />
            ) : (
              <AlertTriangle className="h-3.5 w-3.5" />
            )}
            <span>{copiedKey === 'error' ? t.logs.copied : t.logs.copyError}</span>
          </button>

          <button
            onClick={handleCopyAll}
            className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[#232B36] bg-[#11151B] px-3 text-xs font-medium text-[#F1F5F9] hover:border-[#313C4B]"
          >
            {copiedKey === 'all' ? (
              <Check className="h-3.5 w-3.5 text-[#A3E635]" />
            ) : (
              <Copy className="h-3.5 w-3.5" />
            )}
            <span>{copiedKey === 'all' ? t.logs.copied : t.logs.copyAll}</span>
          </button>

          <button
            onClick={onClearLogs}
            className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[#232B36] bg-[#11151B] px-3 text-xs font-medium text-[#9BA6B6] hover:border-[#EF4444]/50 hover:text-[#FCA5A5]"
          >
            <Trash2 className="h-3.5 w-3.5" />
            <span>{t.logs.clearLogs}</span>
          </button>
        </div>
      </div>

      {/* Console Buffer */}
      <div className="rounded-xl border border-[#232B36] bg-[#0B0D10]">
        <div className="flex items-center justify-between border-b border-[#232B36] px-4 py-2 text-[11px] text-[#6C7787]">
          <span>{t.logs.sanitizeNotice}</span>
          <span className="font-mono tnum">{logs.length} lines</span>
        </div>
        <div
          dir="ltr"
          className="max-h-64 overflow-y-auto p-3 font-mono text-[11px] leading-relaxed"
        >
          {logs.length === 0 ? (
            <div className="py-8 text-center text-[#6C7787]">{t.logs.emptyLogs}</div>
          ) : (
            logs.map((entry) => (
              <div
                key={entry.id}
                className="flex gap-2.5 border-b border-[#161B22] py-1 last:border-b-0"
              >
                <span className="shrink-0 tnum text-[#6C7787]">{entry.timestamp}</span>
                <span
                  className={`w-12 shrink-0 font-semibold ${
                    entry.level === 'ERROR'
                      ? 'text-[#F87171]'
                      : entry.level === 'WARN'
                        ? 'text-[#FBBF24]'
                        : entry.level === 'DEBUG'
                          ? 'text-[#94A3B8]'
                          : 'text-[#A3E635]'
                  }`}
                >
                  {entry.level}
                </span>
                <span className="w-20 shrink-0 text-[#38BDF8]">[{entry.module}]</span>
                <span className="text-[#E2E8F0] break-all">{entry.message}</span>
              </div>
            ))
          )}
        </div>
      </div>

      {/* Per-App Traffic Byte Counters */}
      <section className="space-y-3">
        <h2 className="font-display text-sm font-semibold text-[#F1F5F9]">
          {t.logs.perAppTraffic}
        </h2>
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
          {topTrafficApps.map(({ app, down, up }) => {
            const pct = Math.max(4, Math.round(((down + up) / maxTotal) * 100));
            return (
              <div
                key={app.id}
                className="rounded-xl border border-[#232B36] bg-[#11151B] p-3"
              >
                <div className="flex items-center gap-2.5">
                  <ServiceLogo
                    logoKey={app.logoKey}
                    brandColor={app.brandColor}
                    name={app.name}
                    domain={app.domains[0]}
                    iconUrl={app.iconUrl}
                    iconSlug={app.iconSlug}
                    steamAppId={app.steamAppId}
                    cacheKey={app.id}
                    size="sm"
                  />
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-xs font-semibold text-[#F1F5F9]">
                      {app.name}
                    </div>
                    <div className="font-mono text-[10px] tnum text-[#9BA6B6]">
                      ↓ {formatBytes(down)} · ↑ {formatBytes(up)}
                    </div>
                  </div>
                </div>
                <div className="mt-2.5 h-1.5 w-full overflow-hidden rounded-full bg-[#0B0D10]">
                  <div
                    className="h-full rounded-full bg-[#A3E635]"
                    style={{ width: `${pct}%` }}
                  />
                </div>
              </div>
            );
          })}
        </div>
      </section>
    </div>
  );
};
