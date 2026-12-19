import React, { useMemo, useState } from 'react';
import { Check, Copy, Download, Plus, ShieldCheck, Trash2 } from 'lucide-react';
import type {
  AppRuleState,
  CustomRule,
  ProxyNode,
  ProxySettings,
  ServiceApp,
} from '../types/proxy';
import type { TranslationDict } from '../data/i18n';
import { buildCoreConfigJson } from '../data/nodes';

interface RoutingViewProps {
  t: TranslationDict;
  settings: ProxySettings;
  activeNode: ProxyNode;
  services: ServiceApp[];
  appRules: Record<string, AppRuleState>;
  customRules: CustomRule[];
  onAddRule: (rule: CustomRule) => void;
  onDeleteRule: (id: string) => void;
}

export const RoutingView: React.FC<RoutingViewProps> = ({
  t,
  settings,
  activeNode,
  services,
  appRules,
  customRules,
  onAddRule,
  onDeleteRule,
}) => {
  const [listTab, setListTab] = useState<CustomRule['listType']>('include');
  const [ruleType, setRuleType] = useState<CustomRule['type']>('geosite');
  const [pattern, setPattern] = useState('');
  const [note, setNote] = useState('');
  const [copiedJson, setCopiedJson] = useState(false);

  const visibleRules = useMemo(
    () => customRules.filter((r) => r.listType === listTab),
    [customRules, listTab],
  );

  const generatedJson = useMemo(
    () => buildCoreConfigJson(settings, activeNode, services, appRules, customRules),
    [settings, activeNode, services, appRules, customRules],
  );

  const handleAdd = (e: React.FormEvent) => {
    e.preventDefault();
    if (!pattern.trim()) return;
    onAddRule({
      id: `rule-${Date.now()}`,
      listType: listTab,
      type: ruleType,
      pattern: pattern.trim(),
      note: note.trim() || listTab.toUpperCase(),
    });
    setPattern('');
    setNote('');
  };

  const handleCopyJson = async () => {
    try {
      await navigator.clipboard.writeText(generatedJson);
    } catch {
      // ignore
    }
    setCopiedJson(true);
    window.setTimeout(() => setCopiedJson(false), 1500);
  };

  const handleDownloadJson = () => {
    const blob = new Blob([generatedJson], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `px2proxy-${settings.coreEngine}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const tabCounts = useMemo(
    () => ({
      include: customRules.filter((r) => r.listType === 'include').length,
      exclude: customRules.filter((r) => r.listType === 'exclude').length,
      block: customRules.filter((r) => r.listType === 'block').length,
    }),
    [customRules],
  );

  return (
    <div className="space-y-4">
      <div>
        <h1 className="font-display text-xl font-bold text-[#F1F5F9]">{t.routes.title}</h1>
        <p className="text-xs text-[#9BA6B6]">{t.routes.subtitle}</p>
      </div>

      {/* Split Route Diagnostic Notice */}
      <div className="flex items-start gap-3 rounded-xl border border-[#A3E635]/30 bg-[#141A15] p-3.5 text-xs">
        <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-[#A3E635]" />
        <div>
          <div className="font-semibold text-[#F1F5F9]">{t.routes.diagnostics}</div>
          <div className="mt-0.5 text-[#9BA6B6]">{t.routes.stripDefault}</div>
        </div>
      </div>

      {/* INCLUDE / EXCLUDE / BLOCK Tabs */}
      <div className="flex items-center gap-1 border-b border-[#232B36]">
        {(
          [
            { id: 'include', label: t.routes.includeTab },
            { id: 'exclude', label: t.routes.excludeTab },
            { id: 'block', label: t.routes.blockTab },
          ] as Array<{ id: CustomRule['listType']; label: string }>
        ).map((tab) => {
          const active = listTab === tab.id;
          return (
            <button
              key={tab.id}
              onClick={() => setListTab(tab.id)}
              className={`inline-flex items-center gap-1.5 border-b-2 px-3.5 py-2 text-xs font-semibold transition-colors ${
                active
                  ? 'border-[#A3E635] text-[#F1F5F9]'
                  : 'border-transparent text-[#9BA6B6] hover:text-[#F1F5F9]'
              }`}
            >
              <span>{tab.label}</span>
              <span className="font-mono text-[10px] tnum text-[#6C7787]">
                {tabCounts[tab.id]}
              </span>
            </button>
          );
        })}
      </div>

      {/* Add Rule Form */}
      <form
        onSubmit={handleAdd}
        className="grid grid-cols-1 gap-2 rounded-xl border border-[#232B36] bg-[#11151B] p-3 sm:grid-cols-12"
      >
        <select
          value={ruleType}
          onChange={(e) => setRuleType(e.target.value as CustomRule['type'])}
          className="h-9 rounded-lg border border-[#232B36] bg-[#0B0D10] px-2.5 text-xs text-[#F1F5F9] sm:col-span-2 focus:border-[#A3E635] focus:outline-none"
        >
          <option value="geosite">GeoSite</option>
          <option value="domain">Domain</option>
          <option value="cidr">IP / CIDR</option>
          <option value="process">Process</option>
        </select>

        <input
          type="text"
          value={pattern}
          onChange={(e) => setPattern(e.target.value)}
          placeholder={t.routes.patternPlaceholder}
          className="h-9 rounded-lg border border-[#232B36] bg-[#0B0D10] px-3 font-mono text-xs text-[#F1F5F9] sm:col-span-5 focus:border-[#A3E635] focus:outline-none"
        />

        <input
          type="text"
          value={note}
          onChange={(e) => setNote(e.target.value)}
          placeholder={t.routes.notePlaceholder}
          className="h-9 rounded-lg border border-[#232B36] bg-[#0B0D10] px-3 text-xs text-[#F1F5F9] sm:col-span-3 focus:border-[#A3E635] focus:outline-none"
        />

        <button
          type="submit"
          className="inline-flex h-9 items-center justify-center gap-1.5 rounded-lg bg-[#A3E635] px-3 text-xs font-semibold text-[#0B0D10] hover:bg-[#BEF264] sm:col-span-2"
        >
          <Plus className="h-3.5 w-3.5" />
          <span>{t.routes.addRule}</span>
        </button>
      </form>

      {/* Rules Table */}
      <div className="overflow-x-auto rounded-xl border border-[#232B36] bg-[#11151B]">
        <table className="w-full min-w-[540px] border-collapse text-xs">
          <thead>
            <tr className="border-b border-[#232B36] text-[11px] font-medium text-[#9BA6B6]">
              <th className="px-4 py-2.5 text-start">Type</th>
              <th className="px-4 py-2.5 text-start">Destination / Pattern</th>
              <th className="px-4 py-2.5 text-start">Label</th>
              <th className="px-4 py-2.5 text-end" />
            </tr>
          </thead>
          <tbody className="divide-y divide-[#232B36]">
            {visibleRules.map((rule) => (
              <tr key={rule.id} className="hover:bg-[#161B22]">
                <td className="px-4 py-2.5 font-mono text-[11px] uppercase text-[#9BA6B6]">
                  {rule.type}
                </td>
                <td className="px-4 py-2.5 font-mono text-[#F1F5F9]">{rule.pattern}</td>
                <td className="px-4 py-2.5 text-[#9BA6B6]">{rule.note}</td>
                <td className="px-4 py-2.5 text-end">
                  <button
                    onClick={() => onDeleteRule(rule.id)}
                    aria-label="Delete rule"
                    className="p-1 text-[#6C7787] hover:text-[#EF4444]"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Live JSON Output */}
      <section className="space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="font-display text-sm font-semibold text-[#F1F5F9]">
            {t.routes.configPreview} ({settings.coreEngine})
          </h2>
          <div className="flex items-center gap-2">
            <button
              onClick={handleCopyJson}
              className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[#232B36] bg-[#11151B] px-3 text-xs text-[#F1F5F9] hover:border-[#313C4B]"
            >
              {copiedJson ? (
                <Check className="h-3.5 w-3.5 text-[#A3E635]" />
              ) : (
                <Copy className="h-3.5 w-3.5" />
              )}
              <span>{copiedJson ? t.routes.copied : t.routes.copyJson}</span>
            </button>
            <button
              onClick={handleDownloadJson}
              className="inline-flex h-8 items-center gap-1.5 rounded-lg bg-[#A3E635] px-3 text-xs font-semibold text-[#0B0D10] hover:bg-[#BEF264]"
            >
              <Download className="h-3.5 w-3.5" />
              <span>{t.routes.downloadJson}</span>
            </button>
          </div>
        </div>
        <pre
          dir="ltr"
          className="max-h-72 overflow-auto rounded-xl border border-[#232B36] bg-[#0B0D10] p-4 font-mono text-[11px] leading-relaxed text-[#CBD5E1]"
        >
          {generatedJson}
        </pre>
      </section>
    </div>
  );
};
