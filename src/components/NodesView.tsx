import React, { useMemo, useState } from 'react';
import { Activity, Pencil, Plus, RefreshCw, Rss, Trash2 } from 'lucide-react';
import type { CoreEngine, ProxyNode, SubscriptionSource } from '../types/proxy';
import type { TranslationDict } from '../data/i18n';
import { ImportProfileModal } from './ImportProfileModal';
import { parseProxyUri } from '../data/nodes';
import { api } from '../api';

const CORE_CHOICES: CoreEngine[] = ['sing-box', 'xray', 'wireguard', 'openvpn', 'hysteria2'];

const WORLD_MAP_SRC = '/src/assets/images/px2proxy_world_map_1797655410832.jpg';

interface NodesViewProps {
  t: TranslationDict;
  nodes: ProxyNode[];
  subscriptions: SubscriptionSource[];
  activeNodeId: string;
  onSelectNode: (id: string) => void;
  onImportNodes: (nodes?: ProxyNode[], subscription?: SubscriptionSource) => void;
  onDeleteNode: (id: string) => void;
  onSyncSubscription: (id: string) => void;
  onDeleteSubscription: (id: string) => void;
  onProbeAll: () => void;
  isProbing: boolean;
}

const REGIONS: Array<'All' | ProxyNode['region']> = [
  'All',
  'Europe',
  'Middle East',
  'Asia',
  'North America',
];

const NODE_REGIONS: Array<ProxyNode['region']> = [
  'Europe',
  'Middle East',
  'Asia',
  'North America',
];

/** Edit an existing profile: name/host/port/region/core, optionally re-import
 *  credentials from a fresh share link. Persists via the backend save_node upsert. */
const EditNodeModal: React.FC<{
  node: ProxyNode;
  onClose: () => void;
  onSaved: (node: ProxyNode) => void;
}> = ({ node, onClose, onSaved }) => {
  const [name, setName] = useState(node.name);
  const [host, setHost] = useState(node.host);
  const [port, setPort] = useState(node.port);
  const [region, setRegion] = useState<ProxyNode['region']>(node.region);
  const [core, setCore] = useState<CoreEngine>(node.core);
  const [link, setLink] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const inputCls =
    'mt-1 h-9 w-full rounded-md border border-[#242E3F] bg-[#07090D] px-3 text-xs text-[#F1F5F9] placeholder-[#5B677B] focus:border-[#A3E635] focus:outline-none';

  const handleSave = async () => {
    if (!host.trim()) {
      setError('Server host is required.');
      return;
    }
    setError('');
    setBusy(true);
    try {
      let updated: ProxyNode = {
        ...node,
        name: name.trim() || node.name,
        host: host.trim(),
        port: Number(port) || node.port,
        region,
        core,
      };
      if (link.trim()) {
        const parsed = parseProxyUri(link.trim());
        if (parsed) {
          updated = {
            ...updated,
            protocol: parsed.protocol,
            host: parsed.host || updated.host,
            port: parsed.port || updated.port,
            core: parsed.core,
            manualFields: parsed.manualFields ?? updated.manualFields,
            uri: link.trim(),
          };
        } else {
          setError('Could not parse the pasted share link.');
          setBusy(false);
          return;
        }
      }
      await api.saveNode(updated);
      onSaved(updated);
      onClose();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-sm">
      <div className="chamfer-card panel-ridge flex max-h-[88vh] w-full max-w-lg flex-col overflow-hidden border border-[#2F3C50] bg-[#0E131B]">
        <div className="flex items-center justify-between border-b border-[#212A39] bg-[#0A0D13] px-5 py-3.5">
          <h2 className="font-display text-base font-bold uppercase tracking-wide text-[#F1F5F9]">
            Edit Profile
          </h2>
          <button
            onClick={onClose}
            aria-label="Close"
            className="rounded-md p-1.5 text-[#8B97AA] hover:bg-[#1A2230] hover:text-[#F1F5F9]"
          >
            ✕
          </button>
        </div>
        <div className="flex-1 space-y-3.5 overflow-y-auto p-5">
          {error && (
            <div className="rounded-md border border-[#EF4444]/40 bg-[#EF4444]/10 px-3 py-2 text-xs text-[#FCA5A5]">
              {error}
            </div>
          )}
          <div className="grid grid-cols-2 gap-3">
            <div className="col-span-2">
              <label className="text-[11px] text-[#9BA6B6]">Profile Name</label>
              <input value={name} onChange={(e) => setName(e.target.value)} className={inputCls} />
            </div>
            <div>
              <label className="text-[11px] text-[#9BA6B6]">Host / IP</label>
              <input dir="ltr" value={host} onChange={(e) => setHost(e.target.value)} className={`${inputCls} font-mono`} />
            </div>
            <div>
              <label className="text-[11px] text-[#9BA6B6]">Port</label>
              <input
                dir="ltr"
                type="number"
                value={port}
                onChange={(e) => setPort(Number(e.target.value) || 0)}
                className={`${inputCls} font-mono tnum`}
              />
            </div>
            <div>
              <label className="text-[11px] text-[#9BA6B6]">Region</label>
              <select
                value={region}
                onChange={(e) => setRegion(e.target.value as ProxyNode['region'])}
                className={inputCls}
              >
                {NODE_REGIONS.map((r) => (
                  <option key={r} value={r}>{r}</option>
                ))}
              </select>
            </div>
            <div>
              <label className="text-[11px] text-[#9BA6B6]">Core Engine</label>
              <select
                value={core}
                onChange={(e) => setCore(e.target.value as CoreEngine)}
                className={inputCls}
              >
                {CORE_CHOICES.map((c) => (
                  <option key={c} value={c}>{c}</option>
                ))}
              </select>
            </div>
          </div>
          <div>
            <label className="text-[11px] text-[#9BA6B6]">
              Replace credentials from a share link (optional)
            </label>
            <textarea
              dir="ltr"
              rows={2}
              value={link}
              onChange={(e) => setLink(e.target.value)}
              placeholder="vless://uuid@host:port?...#name  — updates protocol/host/port/credentials"
              className="mt-1 w-full rounded-md border border-[#242E3F] bg-[#07090D] p-3 font-mono text-[11px] text-[#F1F5F9] placeholder-[#5B677B] focus:border-[#A3E635] focus:outline-none"
            />
            <p className="mt-1 text-[10px] text-[#6C7787]">
              Leave empty to keep the current protocol &amp; credentials; only the fields above change.
            </p>
          </div>
        </div>
        <div className="flex justify-end gap-2 border-t border-[#212A39] bg-[#0A0D13] px-5 py-3.5">
          <button
            type="button"
            onClick={onClose}
            className="h-9 rounded-md border border-[#242E3F] px-4 text-xs text-[#9BA6B6] hover:text-[#F1F5F9]"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleSave()}
            className="chamfer-sm h-9 bg-[#A3E635] px-5 font-display text-xs font-bold uppercase tracking-wide text-[#07090D] hover:bg-[#BEF264] disabled:opacity-40"
          >
            {busy ? 'Saving…' : 'Save Changes'}
          </button>
        </div>
      </div>
    </div>
  );
};

export const NodesView: React.FC<NodesViewProps> = ({
  t,
  nodes,
  subscriptions,
  activeNodeId,
  onSelectNode,
  onImportNodes,
  onDeleteNode,
  onSyncSubscription,
  onDeleteSubscription,
  onProbeAll,
  isProbing,
}) => {
  const [regionFilter, setRegionFilter] = useState<'All' | ProxyNode['region']>('All');
  const [showImportModal, setShowImportModal] = useState(false);
  const [editingNode, setEditingNode] = useState<ProxyNode | null>(null);

  const visibleNodes = useMemo(
    () =>
      regionFilter === 'All'
        ? nodes
        : nodes.filter((node) => node.region === regionFilter),
    [nodes, regionFilter],
  );

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="font-display text-xl font-bold uppercase tracking-wide text-[#F1F5F9]">
            {t.profiles.title}
          </h1>
          <p className="text-xs text-[#8B97AA]">{t.profiles.subtitle}</p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={onProbeAll}
            disabled={isProbing}
            className="inline-flex h-8.5 items-center gap-1.5 whitespace-nowrap shrink-0 rounded-md border border-[#242E3F] bg-[#0E131B] px-3 text-xs font-medium text-[#F1F5F9] hover:border-[#334155] disabled:opacity-60"
          >
            <Activity className="h-3.5 w-3.5 text-[#A3E635]" />
            <span>{isProbing ? t.profiles.probing : t.profiles.probeLatency}</span>
          </button>
          <button
            onClick={() => setShowImportModal(true)}
            className="chamfer-sm inline-flex h-8.5 items-center gap-1.5 whitespace-nowrap shrink-0 bg-[#A3E635] px-4 font-display text-xs font-bold uppercase tracking-wide text-[#07090D] hover:bg-[#BEF264]"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>Import / Subscribe</span>
          </button>
        </div>
      </div>

      {/* Saved Subscriptions Panel */}
      {subscriptions.length > 0 && (
        <section className="grid grid-cols-1 gap-3 md:grid-cols-2">
          {subscriptions.map((sub) => {
            const pct = sub.totalGb > 0 ? Math.min(100, Math.round((sub.usedGb / sub.totalGb) * 100)) : 0;
            return (
              <div
                key={sub.id}
                className="panel-ridge rounded-lg border border-[#242E3F] bg-[#0E131B] p-3.5 space-y-2.5"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5">
                      <Rss className="h-3.5 w-3.5 shrink-0 text-[#A3E635]" />
                      <span className="truncate font-display text-sm font-semibold text-[#F1F5F9]">
                        {sub.name}
                      </span>
                    </div>
                    <div className="mt-0.5 truncate font-mono text-[10px] text-[#6C7787]">
                      {sub.userAgent} · {sub.nodeCount} nodes · {sub.lastUpdated}
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-1">
                    <button
                      onClick={() => onSyncSubscription(sub.id)}
                      className="rounded border border-[#242E3F] bg-[#07090D] px-2 py-1 text-[10px] font-medium text-[#CBD5E1] hover:border-[#A3E635] hover:text-[#A3E635]"
                      title="Sync subscription"
                    >
                      <RefreshCw className="h-3 w-3" />
                    </button>
                    <button
                      onClick={() => onDeleteSubscription(sub.id)}
                      className="rounded border border-[#242E3F] bg-[#07090D] px-2 py-1 text-[#6C7787] hover:border-[#EF4444]/60 hover:text-[#F87171]"
                      title="Delete subscription"
                    >
                      <Trash2 className="h-3 w-3" />
                    </button>
                  </div>
                </div>
                <div className="space-y-1">
                  <div className="flex justify-between font-mono text-[10px] tnum text-[#8B97AA]">
                    <span>{sub.usedGb.toFixed(1)} GB / {sub.totalGb} GB</span>
                    <span>Every {sub.updateIntervalHours || 'manual'}h</span>
                  </div>
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#07090D]">
                    <div
                      className="h-full rounded-full bg-[#A3E635]"
                      style={{ width: `${Math.max(3, pct)}%` }}
                    />
                  </div>
                </div>
              </div>
            );
          })}
        </section>
      )}

      {/* World Topology Strip */}
      <section className="chamfer-card relative overflow-hidden border border-[#242E3F] bg-[#0A0E14]">
        <img
          src={WORLD_MAP_SRC}
          alt="Global routing map"
          referrerPolicy="no-referrer"
          className="h-36 w-full object-cover object-center opacity-80"
        />
        <div className="absolute inset-0 bg-gradient-to-t from-[#07090D] via-[#07090D]/25 to-transparent" />
        <div className="absolute bottom-0 inset-x-0 flex flex-wrap items-center justify-between gap-2 p-3">
          <div className="flex flex-wrap gap-1.5">
            {REGIONS.map((region) => (
              <button
                key={region}
                onClick={() => setRegionFilter(region)}
                className={`rounded px-2.5 py-1 font-display text-[11px] font-semibold uppercase tracking-wide transition-colors ${
                  regionFilter === region
                    ? 'bg-[#A3E635] text-[#07090D]'
                    : 'border border-[#242E3F] bg-[#07090D]/90 text-[#8B97AA] hover:text-[#F1F5F9]'
                }`}
              >
                {region === 'All' ? t.profiles.allRegions : region}
              </button>
            ))}
          </div>
          <span className="font-mono text-[11px] tnum text-[#9BA6B6]">
            {visibleNodes.length} endpoints
          </span>
        </div>
      </section>

      {/* Profiles Table */}
      <div className="overflow-x-auto rounded-lg border border-[#242E3F] bg-[#0E131B]">
        <table className="w-full min-w-[680px] border-collapse text-xs">
          <thead>
            <tr className="border-b border-[#212A39] text-[10px] font-semibold uppercase tracking-wider text-[#6C7787]">
              <th className="px-4 py-2.5 text-start">Profile</th>
              <th className="px-4 py-2.5 text-start">Protocol / Core</th>
              <th className="px-4 py-2.5 text-start">Source</th>
              <th className="px-4 py-2.5 text-end">Ping</th>
              <th className="px-4 py-2.5 text-end">Loss</th>
              <th className="px-4 py-2.5 text-end">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1A2230]">
            {visibleNodes.map((node) => {
              const selected = node.id === activeNodeId;
              const pingColor =
                node.latencyMs <= 45
                  ? 'text-[#A3E635]'
                  : node.latencyMs <= 80
                    ? 'text-[#F59E0B]'
                    : 'text-[#F87171]';
              return (
                <tr key={node.id} className={selected ? 'bg-[#121A14]' : 'hover:bg-[#141B26]'}>
                  <td className="px-4 py-3">
                    <div className="font-display text-sm font-semibold text-[#F1F5F9]">
                      {node.name}
                    </div>
                    <div className="mt-0.5 font-mono text-[10px] text-[#6C7787]">
                      {node.host}:{node.port}
                      {node.gamingReady ? ` · ${t.profiles.gamingReady}` : ''}
                    </div>
                  </td>
                  <td className="px-4 py-3 font-mono text-[11px] text-[#CBD5E1]">
                    {node.protocol} · {node.core}
                  </td>
                  <td className="px-4 py-3 font-mono text-[10px] uppercase text-[#8B97AA]">
                    {node.source || 'preset'}
                  </td>
                  <td className={`px-4 py-3 text-end font-display text-sm font-bold tnum ${pingColor}`}>
                    {node.latencyMs} ms
                  </td>
                  <td className="px-4 py-3 text-end font-mono tnum text-[#8B97AA]">
                    {node.lossPercent.toFixed(1)}%
                  </td>
                  <td className="px-4 py-3 text-end">
                    <div className="inline-flex items-center gap-1.5">
                      <button
                        onClick={() => setEditingNode(node)}
                        className="p-1 text-[#6C7787] hover:text-[#A3E635]"
                        aria-label="Edit profile"
                        title="Edit profile"
                      >
                        <Pencil className="h-3.5 w-3.5" />
                      </button>
                      {node.isCustom && (
                        <button
                          onClick={() => onDeleteNode(node.id)}
                          className="p-1 text-[#6C7787] hover:text-[#EF4444]"
                          aria-label="Remove profile"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      )}
                      <button
                        onClick={() => onSelectNode(node.id)}
                        className={`chamfer-sm px-3 py-1 font-display text-[11px] font-bold uppercase tracking-wide transition-colors ${
                          selected
                            ? 'bg-[#A3E635] text-[#07090D]'
                            : 'border border-[#2F3C50] text-[#F1F5F9] hover:border-[#A3E635] hover:text-[#A3E635]'
                        }`}
                      >
                        {selected ? t.profiles.selected : t.profiles.select}
                      </button>
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {showImportModal && (
        <ImportProfileModal
          onClose={() => setShowImportModal(false)}
          onImportNodes={onImportNodes}
        />
      )}

      {editingNode && (
        <EditNodeModal
          node={editingNode}
          onClose={() => setEditingNode(null)}
          onSaved={(node) => onImportNodes([node])}
        />
      )}
    </div>
  );
};
