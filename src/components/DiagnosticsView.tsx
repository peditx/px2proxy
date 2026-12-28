import React, { useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  Globe,
  Loader2,
  ShieldAlert,
  XCircle,
} from 'lucide-react';
import { save } from '@tauri-apps/plugin-dialog';
import { api, downloadText, isRemote, type DiagnosticsNode, type DiagnosticsReport } from '../api';
import type { TranslationDict } from '../data/i18n';
import { formatPing } from '../data/ping';

interface DiagnosticsViewProps {
  t: TranslationDict;
}

type BundleState = 'none' | 'copied' | 'exported' | 'error';

const chipBase =
  'inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold';

function OkChip({ ok, okLabel, failLabel }: { ok: boolean; okLabel: string; failLabel: string }) {
  return ok ? (
    <span className={`${chipBase} border-[#A3E635]/40 bg-[#121A13] text-[#A3E635]`}>
      <CheckCircle2 className="h-3 w-3" />
      {okLabel}
    </span>
  ) : (
    <span className={`${chipBase} border-[#EF4444]/40 bg-[#1D1214] text-[#FCA5A5]`}>
      <XCircle className="h-3 w-3" />
      {failLabel}
    </span>
  );
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-3 py-1">
      <span className="text-[11px] text-[#9BA6B6]">{label}</span>
      <span className="min-w-0 text-end font-mono text-[11px] tnum text-[#E2E8F0]">{children}</span>
    </div>
  );
}

export const DiagnosticsView: React.FC<DiagnosticsViewProps> = ({ t }) => {
  const d = t.diagnostics;
  const [report, setReport] = useState<DiagnosticsReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [bundleBusy, setBundleBusy] = useState(false);
  const [bundleState, setBundleState] = useState<BundleState>('none');

  const flashBundle = (state: BundleState) => {
    setBundleState(state);
    window.setTimeout(() => setBundleState('none'), 2000);
  };

  const handleRun = async () => {
    if (loading) return;
    setLoading(true);
    setError(null);
    try {
      setReport(await api.runDiagnostics());
    } catch (e) {
      setError(String(e));
    } finally {
      setLoading(false);
    }
  };

  const handleExportBundle = async () => {
    if (bundleBusy) return;
    setBundleBusy(true);
    try {
      if (isRemote) {
        downloadText('px2proxy-diagnostics.txt', await api.getDiagnosticsBundle());
        flashBundle('exported');
        return;
      }
      const path = await save({
        defaultPath: 'px2proxy-diagnostics.txt',
        filters: [{ name: 'Diagnostics', extensions: ['txt', 'json'] }],
      });
      if (!path) return;
      await api.exportDiagnostics(path);
      flashBundle('exported');
    } catch {
      flashBundle('error');
    } finally {
      setBundleBusy(false);
    }
  };

  const handleCopyBundle = async () => {
    if (bundleBusy) return;
    setBundleBusy(true);
    try {
      await navigator.clipboard.writeText(await api.getDiagnosticsBundle());
      flashBundle('copied');
    } catch {
      flashBundle('error');
    } finally {
      setBundleBusy(false);
    }
  };

  // Tunnel exit = first running node that measured one (fall back to any node).
  const tunnelNode: DiagnosticsNode | undefined =
    report?.nodes.find((n) => n.running && n.exitIp) ?? report?.nodes.find((n) => n.exitIp);
  const sameExit =
    !!report?.directExitIp && !!tunnelNode?.exitIp && report.directExitIp === tunnelNode.exitIp;

  const exitCard = (label: string, ip: string | null | undefined, country: string | null | undefined) => (
    <div className="rounded-xl border border-[#232B36] bg-[#11151B] p-3">
      <div className="flex items-center gap-1.5 text-[11px] font-semibold text-[#9BA6B6]">
        <Globe className="h-3.5 w-3.5 shrink-0" />
        <span className="truncate">{label}</span>
      </div>
      <div dir="ltr" className="mt-1.5 truncate text-start font-mono text-sm font-bold tnum text-[#F1F5F9]">
        {ip ?? '—'}
      </div>
      <div className="text-[11px] text-[#6C7787]">{country ?? d.unknown}</div>
    </div>
  );

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="font-display text-xl font-bold text-[#F1F5F9]">{d.title}</h1>
          <p className="text-xs text-[#9BA6B6]">{d.subtitle}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={handleCopyBundle}
            disabled={bundleBusy}
            className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[#232B36] bg-[#11151B] px-3 text-xs font-medium text-[#F1F5F9] hover:border-[#313C4B] disabled:opacity-50"
          >
            {bundleState === 'copied' ? (
              <Check className="h-3.5 w-3.5 text-[#A3E635]" />
            ) : (
              <Copy className="h-3.5 w-3.5" />
            )}
            <span>{bundleState === 'copied' ? d.copied : d.copyBundle}</span>
          </button>
          <button
            onClick={handleExportBundle}
            disabled={bundleBusy}
            className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[#232B36] bg-[#11151B] px-3 text-xs font-medium text-[#F1F5F9] hover:border-[#313C4B] disabled:opacity-50"
          >
            {bundleState === 'exported' ? (
              <Check className="h-3.5 w-3.5 text-[#A3E635]" />
            ) : (
              <Download className="h-3.5 w-3.5" />
            )}
            <span>{bundleState === 'exported' ? d.exported : d.exportBundle}</span>
          </button>
          <button
            onClick={handleRun}
            disabled={loading}
            className="chamfer-sm inline-flex h-8 items-center gap-1.5 border border-[#A3E635]/50 bg-[#121A13] px-3 font-display text-[11px] font-bold uppercase tracking-wide text-[#A3E635] hover:bg-[#182214] disabled:opacity-50"
          >
            {loading ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Activity className="h-3.5 w-3.5" />
            )}
            <span>{loading ? d.running : report ? d.rerun : d.run}</span>
          </button>
        </div>
      </div>

      {bundleState === 'error' && (
        <div className="flex items-center gap-2 rounded-xl border border-[#EF4444]/40 bg-[#1D1214] px-3 py-2 text-xs text-[#FCA5A5]">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>{d.bundleFailed}</span>
        </div>
      )}

      {error && (
        <div className="flex items-start gap-2 rounded-xl border border-[#EF4444]/40 bg-[#1D1214] px-3 py-2 text-xs text-[#FCA5A5]">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          <span className="min-w-0 break-words">
            {d.runFailed}: <span dir="ltr">{error}</span>
          </span>
        </div>
      )}

      {!report && !loading && !error && (
        <div className="rounded-xl border border-[#232B36] bg-[#0B0D10] px-4 py-10 text-center text-xs text-[#6C7787]">
          {d.neverRun}
        </div>
      )}

      {loading && !report && (
        <div className="flex items-center justify-center gap-2 rounded-xl border border-[#232B36] bg-[#0B0D10] px-4 py-10 text-xs text-[#9BA6B6]">
          <Loader2 className="h-4 w-4 animate-spin text-[#A3E635]" />
          <span>{d.running}</span>
        </div>
      )}

      {report && (
        <>
          <div className="flex flex-wrap items-center gap-2 text-[11px] text-[#6C7787]">
            <span className="font-mono tnum">
              {d.checkedAt}: {new Date(report.checkedAtMs).toLocaleTimeString()}
            </span>
            <OkChip ok={report.connected} okLabel={d.connected} failLabel={d.notConnected} />
          </div>

          {/* Direct vs tunnel exit */}
          <section className="space-y-2.5">
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              {exitCard(d.directExit, report.directExitIp, report.directCountry)}
              {exitCard(
                tunnelNode ? `${d.tunnelExit} · ${tunnelNode.name}` : d.tunnelExit,
                tunnelNode?.exitIp,
                tunnelNode?.country,
              )}
            </div>
            {sameExit ? (
              <div className="flex items-start gap-2 rounded-xl border border-[#F59E0B]/40 bg-[#1C1608] px-3 py-2 text-xs text-[#FCD34D]">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                <span>{d.sameExitWarning}</span>
              </div>
            ) : tunnelNode?.exitIp && report.directExitIp ? (
              <div className="flex items-start gap-2 rounded-xl border border-[#A3E635]/30 bg-[#121A13] px-3 py-2 text-xs text-[#BEF264]">
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
                <span>{d.differentExitOk}</span>
              </div>
            ) : (
              <p className="text-[11px] text-[#6C7787]">{d.noTunnelExit}</p>
            )}
          </section>

          {/* Per-node cards */}
          <section className="space-y-3">
            <h2 className="font-display text-sm font-semibold text-[#F1F5F9]">{d.nodesTitle}</h2>
            {report.nodes.length === 0 ? (
              <p className="text-xs text-[#6C7787]">{d.noNodes}</p>
            ) : (
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
                {report.nodes.map((node) => (
                  <div
                    key={node.nodeId}
                    className="rounded-xl border border-[#232B36] bg-[#11151B] p-3"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="min-w-0 truncate text-xs font-semibold text-[#F1F5F9]">
                        {node.name}
                      </span>
                      <OkChip ok={node.running} okLabel={d.runningBadge} failLabel={d.notRunning} />
                    </div>
                    <div className="mt-1.5 divide-y divide-[#161B22]">
                      <Row label={d.exitIp}>
                        <span dir="ltr">{node.exitIp ?? '—'}</span>
                      </Row>
                      <Row label={d.country}>{node.country ?? d.unknown}</Row>
                      <Row label={d.latency}>
                        {formatPing(node.latencyMs)}
                      </Row>
                      <Row label={d.socksPort}>
                        {node.socksPort !== null ? (
                          <span dir="ltr">127.0.0.1:{node.socksPort}</span>
                        ) : (
                          '—'
                        )}
                      </Row>
                      <div className="flex items-center justify-between gap-3 py-1">
                        <span className="text-[11px] text-[#9BA6B6]">{d.udp}</span>
                        {node.udpOk === null ? (
                          <span className={`${chipBase} border-[#232B36] bg-[#0B0D10] text-[#6C7787]`}>
                            {d.udpUnknown}
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1.5">
                            {node.udpOk && node.udpMs !== null && (
                              <span dir="ltr" className="font-mono text-[10px] tnum text-[#6C7787]">
                                {Math.round(node.udpMs)} ms
                              </span>
                            )}
                            <OkChip ok={node.udpOk} okLabel={d.udpPass} failLabel={d.udpFail} />
                          </span>
                        )}
                      </div>
                    </div>
                    {node.error && (
                      <p dir="ltr" className="mt-1.5 break-words text-start font-mono text-[10px] text-[#FCA5A5]">
                        {node.error}
                      </p>
                    )}
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* DNS panel */}
          <section className="space-y-3">
            <h2 className="font-display text-sm font-semibold text-[#F1F5F9]">{d.dnsTitle}</h2>
            <div className="rounded-xl border border-[#232B36] bg-[#11151B] p-3">
              <div className="divide-y divide-[#161B22]">
                <Row label={d.dnsMode}>
                  <span dir="ltr">{report.dns.mode ?? '—'}</span>
                </Row>
                <Row label={d.dnsRemote}>
                  <span dir="ltr" className="break-all">{report.dns.remote ?? '—'}</span>
                </Row>
                <Row label={d.dnsDirect}>
                  <span dir="ltr" className="break-all">{report.dns.direct ?? '—'}</span>
                </Row>
                {report.dns.path && (
                  <Row label={d.dnsPath}>
                    <span dir="ltr" className="break-all">{report.dns.path}</span>
                  </Row>
                )}
              </div>

              <div className="mt-2 grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                {(
                  [
                    { label: d.remoteAnswers, answers: report.dns.remoteAnswers, ok: report.dns.remoteOk },
                    { label: d.directAnswers, answers: report.dns.directAnswers, ok: report.dns.directOk },
                  ] as const
                ).map(({ label, answers, ok }) => (
                  <div key={label} className="rounded-lg border border-[#1E2736] bg-[#0B0D10] p-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate text-[11px] font-semibold text-[#9BA6B6]">{label}</span>
                      <OkChip ok={ok} okLabel={d.dnsOk} failLabel={d.dnsFail} />
                    </div>
                    {answers.length === 0 ? (
                      <p className="mt-1.5 text-[11px] text-[#6C7787]">{d.noAnswers}</p>
                    ) : (
                      <ul dir="ltr" className="mt-1.5 space-y-0.5 text-start font-mono text-[11px] tnum text-[#E2E8F0]">
                        {answers.map((a) => (
                          <li key={a} className="break-all">{a}</li>
                        ))}
                      </ul>
                    )}
                  </div>
                ))}
              </div>

              {report.dns.leakSuspected ? (
                <div className="mt-2.5 flex items-start gap-2 rounded-lg border border-[#F59E0B]/40 bg-[#1C1608] px-3 py-2 text-xs text-[#FCD34D]">
                  <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
                  <span>
                    <span className="font-semibold">{d.leakSuspected}</span>
                    {report.dns.detail && (
                      <span dir="ltr" className="mt-0.5 block break-words font-mono text-[10px]">
                        {report.dns.detail}
                      </span>
                    )}
                  </span>
                </div>
              ) : (
                <div className="mt-2.5 flex items-start gap-2 rounded-lg border border-[#A3E635]/30 bg-[#121A13] px-3 py-2 text-xs text-[#BEF264]">
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
                  <span>
                    <span className="font-semibold">{d.leakOk}</span>
                    {report.dns.detail && (
                      <span dir="ltr" className="mt-0.5 block break-words font-mono text-[10px] text-[#9BA6B6]">
                        {report.dns.detail}
                      </span>
                    )}
                  </span>
                </div>
              )}
              <p className="mt-2 text-[10px] leading-relaxed text-[#6C7787]">{d.leakCaveat}</p>
            </div>
          </section>

          {report.notes.length > 0 && (
            <section className="space-y-2">
              <h2 className="font-display text-sm font-semibold text-[#F1F5F9]">{d.notesTitle}</h2>
              <ul className="list-inside list-disc space-y-1 rounded-xl border border-[#232B36] bg-[#0B0D10] px-3 py-2.5 text-[11px] text-[#9BA6B6]">
                {report.notes.map((note, i) => (
                  <li key={i} className="break-words">{note}</li>
                ))}
              </ul>
            </section>
          )}
        </>
      )}
    </div>
  );
};
