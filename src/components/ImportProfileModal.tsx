import React, { useMemo, useRef, useState } from 'react';
import {
  FileCode2,
  FileUp,
  Link2,
  Rss,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import { open } from '@tauri-apps/plugin-dialog';
import type {
  CoreEngine,
  ManualProtocolFields,
  ProtocolType,
  ProxyNode,
  SubscriptionSource,
} from '../types/proxy';
import { parseBulkUris, parseRawOrFileConfig, protocolToCore } from '../data/nodes';
import { api } from '../api';

type ImportTab = 'subscribe' | 'uri' | 'manual' | 'file' | 'raw';

interface ImportProfileModalProps {
  onClose: () => void;
  // Backend persists everything; this just tells the app to reload state.
  onImportNodes: (nodes?: ProxyNode[], subscription?: SubscriptionSource) => void;
}

const PROTOCOLS: ProtocolType[] = [
  'VLESS',
  'VMess',
  'Hysteria 2',
  'Trojan',
  'Shadowsocks',
  'WireGuard',
  'OpenVPN',
  'L2TP/IPsec',
  'SOCKS5',
  'HTTP',
];

const DEFAULT_PORT: Record<ProtocolType, number> = {
  VLESS: 443,
  VMess: 443,
  'Hysteria 2': 443,
  Trojan: 443,
  Shadowsocks: 8388,
  WireGuard: 51820,
  OpenVPN: 1194,
  'L2TP/IPsec': 1701,
  SOCKS5: 1080,
  HTTP: 8080,
};

// Protocols that can run on either the xray or the sing-box engine.
const CORE_SELECTABLE: ProtocolType[] = [
  'VLESS',
  'VMess',
  'Trojan',
  'Shadowsocks',
  'Hysteria 2',
];

export const ImportProfileModal: React.FC<ImportProfileModalProps> = ({
  onClose,
  onImportNodes,
}) => {
  const [tab, setTab] = useState<ImportTab>('subscribe');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  // 1. Subscription state
  const [subName, setSubName] = useState('');
  const [subUrl, setSubUrl] = useState('');
  const [subAgent, setSubAgent] = useState<'sing-box' | 'xray' | 'clash'>('sing-box');
  const [subInterval, setSubInterval] = useState(12);
  const [subPayload, setSubPayload] = useState('');

  // 2. Bulk URI state
  const [uriText, setUriText] = useState('');
  const previewUriNodes = useMemo(() => parseBulkUris(uriText), [uriText]);

  // 3. Manual protocol state
  const [protocol, setProtocol] = useState<ProtocolType>('Hysteria 2');
  const [manualName, setManualName] = useState('');
  const [manualHost, setManualHost] = useState('');
  const [manualPort, setManualPort] = useState(443);
  const [manualCore, setManualCore] = useState<CoreEngine | ''>('');
  const [manualRegion, setManualRegion] = useState<ProxyNode['region']>('Europe');
  const [fields, setFields] = useState<ManualProtocolFields>({
    transport: 'tcp',
    tls: 'reality',
    fingerprint: 'chrome',
    cipher: '2022-blake3-aes-128-gcm',
    localAddress: '10.0.0.2/32',
    allowedIps: '0.0.0.0/0',
    mtu: 1420,
    udpAssociate: true,
    upMbps: 100,
    downMbps: 200,
  });

  // 4. File state (native file picker via Tauri dialog)
  const [fileName, setFileName] = useState('');
  const [fileParsed, setFileParsed] = useState<{ nodes: ProxyNode[]; detectedFormat: string } | null>(null);

  // 5. Raw config state
  const [rawName, setRawName] = useState('');
  const [rawText, setRawText] = useState('');
  const rawPreview = useMemo(
    () => (rawText.trim() ? parseRawOrFileConfig(rawName || 'Raw Config', rawText) : null),
    [rawName, rawText],
  );

  const handleProtocolChange = (next: ProtocolType) => {
    setProtocol(next);
    setManualPort(DEFAULT_PORT[next]);
    setManualCore('');
    setFields((prev) => ({
      ...prev,
      transport: next === 'OpenVPN' ? 'udp' : prev.transport === 'udp' ? 'tcp' : prev.transport,
    }));
  };

  // Manual tab → OpenVPN/WireGuard: load a standard config file (.ovpn/.conf)
  // and import it through the backend parser (same path as the File tab).
  const handleLoadConfigFile = async (exts: string[]) => {
    setError('');
    setBusy(true);
    try {
      const path = await open({
        multiple: false,
        directory: false,
        filters: [
          { name: 'Config files', extensions: exts },
          { name: 'All files', extensions: ['*'] },
        ],
      });
      if (!path || typeof path !== 'string') return;
      const res = await api.importFile(path);
      if (res.nodes.length === 0) {
        setError('Could not detect a valid server config inside this file.');
        return;
      }
      onImportNodes(res.nodes);
      onClose();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleFileChange = async () => {
    setError('');
    setBusy(true);
    try {
      const path = await open({
        multiple: false,
        directory: false,
        filters: [
          { name: 'Config files', extensions: ['json', 'ovpn', 'conf', 'yaml', 'yml', 'txt'] },
          { name: 'All files', extensions: ['*'] },
        ],
      });
      if (!path || typeof path !== 'string') return;
      setFileName(path.split(/[\\/]/).pop() || path);
      const res = await api.importFile(path);
      if (res.nodes.length === 0) {
        setError('Could not detect any valid server nodes inside this file.');
        return;
      }
      setFileParsed({
        nodes: res.nodes,
        detectedFormat: `${res.nodes.length} node(s) imported`,
      });
      onImportNodes(res.nodes);
      onClose();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleSubmitSubscribe = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!subUrl.trim() && !subPayload.trim()) {
      setError('Enter a subscription URL or paste a Base64 subscription payload.');
      return;
    }
    setError('');
    setBusy(true);
    try {
      if (subUrl.trim()) {
        // Real fetch + parse happens in the backend (no CORS limits there).
        const res = await api.addSubscription(
          subUrl.trim(),
          subName.trim() || null,
          subAgent,
          subInterval > 0 ? subInterval : null,
        );
        if (res.warnings.length > 0) setError(res.warnings.join(' · '));
      } else {
        const res = await api.importText(subPayload);
        if (res.nodes.length === 0) {
          setError('No valid configs found in the pasted payload.');
          return;
        }
      }
      onImportNodes();
      onClose();
    } catch (e2) {
      setError(String(e2));
    } finally {
      setBusy(false);
    }
  };

  const handleSubmitUri = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!uriText.trim()) {
      setError('Paste at least one valid URI (vless://, vmess://, hysteria2://, hy2://, trojan://, ss://, socks5://, http://, wg://).');
      return;
    }
    setError('');
    setBusy(true);
    try {
      const res = await api.importText(uriText);
      if (res.nodes.length === 0) {
        setError('None of the pasted URIs could be parsed.');
        return;
      }
      onImportNodes(res.nodes);
      onClose();
    } catch (e2) {
      setError(String(e2));
    } finally {
      setBusy(false);
    }
  };

  const handleSubmitManual = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!manualHost.trim()) {
      setError('Server hostname or IP address is required.');
      return;
    }
    setError('');
    setBusy(true);
    try {
      const node: ProxyNode = {
        id: `manual-${Date.now()}`,
        name: manualName.trim() || `${protocol} ${manualHost.trim().slice(0, 18)}`,
        country: manualRegion,
        city: manualHost.trim().slice(0, 22),
        region: manualRegion,
        protocol,
        core: manualCore || protocolToCore(protocol),
        host: manualHost.trim(),
        port: Number(manualPort) || DEFAULT_PORT[protocol],
        latencyMs: 0,
        lossPercent: 0,
        loadPercent: 0,
        gamingReady: protocol === 'Hysteria 2' || protocol === 'WireGuard' || Boolean(fields.udpAssociate),
        source: 'manual',
        manualFields: { ...fields },
        isCustom: true,
      };
      await api.saveNode(node);
      onImportNodes([node]);
      onClose();
    } catch (e2) {
      setError(String(e2));
    } finally {
      setBusy(false);
    }
  };

  const handleSubmitRaw = async () => {
    if (!rawText.trim()) return;
    setError('');
    setBusy(true);
    try {
      const res = await api.importText(rawText);
      if (res.nodes.length === 0) {
        setError('No valid configs found in the pasted text.');
        return;
      }
      onImportNodes(res.nodes);
      onClose();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const tabs: Array<{ id: ImportTab; label: string; icon: React.FC<{ className?: string }> }> = [
    { id: 'subscribe', label: 'Subscribe', icon: Rss },
    { id: 'uri', label: 'URI Links', icon: Link2 },
    { id: 'manual', label: 'Manual', icon: SlidersHorizontal },
    { id: 'file', label: 'File', icon: FileUp },
    { id: 'raw', label: 'Raw Config', icon: FileCode2 },
  ];

  const inputCls =
    'mt-1 h-9 w-full rounded-md border border-[#242E3F] bg-[#07090D] px-3 text-xs text-[#F1F5F9] placeholder-[#5B677B] focus:border-[#A3E635] focus:outline-none';
  const monoInputCls = `${inputCls} font-mono`;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-sm">
      <div className="chamfer-card panel-ridge flex max-h-[88vh] w-full max-w-2xl flex-col overflow-hidden border border-[#2F3C50] bg-[#0E131B]">
        {/* Header */}
        <div className="flex items-center justify-between border-b border-[#212A39] bg-[#0A0D13] px-5 py-3.5">
          <div>
            <h2 className="font-display text-base font-bold tracking-wide uppercase text-[#F1F5F9]">
              Import Profile / Config
            </h2>
            <p className="text-[11px] text-[#8B97AA]">
              Subscription URL · Bulk URI · Manual per-protocol · File (.json/.ovpn/.conf) · Raw
            </p>
          </div>
          <button
            onClick={onClose}
            aria-label="Close"
            className="rounded-md p-1.5 text-[#8B97AA] hover:bg-[#1A2230] hover:text-[#F1F5F9]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* 5 Import Method Tabs */}
        <div className="flex items-center gap-1 overflow-x-auto border-b border-[#212A39] bg-[#0A0D13]/60 px-4">
          {tabs.map(({ id, label, icon: Icon }) => {
            const active = tab === id;
            return (
              <button
                key={id}
                type="button"
                onClick={() => {
                  setTab(id);
                  setError('');
                }}
                className={`inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 border-b-2 px-3.5 py-2.5 font-display text-xs font-semibold uppercase tracking-wide transition-colors ${
                  active
                    ? 'border-[#A3E635] text-[#A3E635]'
                    : 'border-transparent text-[#8B97AA] hover:text-[#F1F5F9]'
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                <span>{label}</span>
              </button>
            );
          })}
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto p-5">
          {error && (
            <div className="mb-4 rounded-md border border-[#EF4444]/40 bg-[#EF4444]/10 px-3 py-2 text-xs text-[#FCA5A5]">
              {error}
            </div>
          )}

          {/* TAB 1: SUBSCRIPTION */}
          {tab === 'subscribe' && (
            <form onSubmit={handleSubmitSubscribe} className="space-y-4">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="text-[11px] font-medium text-[#9BA6B6]">Subscription Name</label>
                  <input
                    type="text"
                    value={subName}
                    onChange={(e) => setSubName(e.target.value)}
                    placeholder="My Gaming Pack"
                    className={inputCls}
                  />
                </div>
                <div className="grid grid-cols-2 gap-2.5">
                  <div>
                    <label className="text-[11px] font-medium text-[#9BA6B6]">User-Agent</label>
                    <select
                      value={subAgent}
                      onChange={(e) => setSubAgent(e.target.value as 'sing-box' | 'xray' | 'clash')}
                      className={inputCls}
                    >
                      <option value="sing-box">sing-box</option>
                      <option value="xray">Xray / v2rayN</option>
                      <option value="clash">Clash Meta</option>
                    </select>
                  </div>
                  <div>
                    <label className="text-[11px] font-medium text-[#9BA6B6]">Auto Update</label>
                    <select
                      value={subInterval}
                      onChange={(e) => setSubInterval(Number(e.target.value))}
                      className={inputCls}
                    >
                      <option value={0}>Manual</option>
                      <option value={6}>Every 6h</option>
                      <option value={12}>Every 12h</option>
                      <option value={24}>Every 24h</option>
                      <option value={48}>Every 48h</option>
                    </select>
                  </div>
                </div>
              </div>

              <div>
                <label className="text-[11px] font-medium text-[#9BA6B6]">Subscription URL</label>
                <input
                  type="url"
                  dir="ltr"
                  value={subUrl}
                  onChange={(e) => setSubUrl(e.target.value)}
                  placeholder="https://panel.example.com/sub/your-token"
                  className={monoInputCls}
                />
              </div>

              <div>
                <label className="text-[11px] font-medium text-[#9BA6B6]">
                  Optional: Paste Base64 / Multi-URI Subscription Body
                </label>
                <textarea
                  rows={4}
                  dir="ltr"
                  value={subPayload}
                  onChange={(e) => setSubPayload(e.target.value)}
                  placeholder="dmxlc3M6Ly8uLi4K (or paste decoded URI lines)"
                  className="mt-1 w-full rounded-md border border-[#242E3F] bg-[#07090D] p-3 font-mono text-[11px] text-[#F1F5F9] placeholder-[#5B677B] focus:border-[#A3E635] focus:outline-none"
                />
              </div>

              <div className="flex justify-end gap-2 pt-1">
                <button
                  type="button"
                  onClick={onClose}
                  className="h-9 rounded-md border border-[#242E3F] px-4 text-xs text-[#9BA6B6] hover:text-[#F1F5F9]"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={busy}
                  className="chamfer-sm h-9 bg-[#A3E635] px-5 font-display text-xs font-bold uppercase tracking-wide text-[#07090D] hover:bg-[#BEF264] disabled:opacity-40"
                >
                  Save & Sync Subscription
                </button>
              </div>
            </form>
          )}

          {/* TAB 2: BULK URI LINKS */}
          {tab === 'uri' && (
            <form onSubmit={handleSubmitUri} className="space-y-4">
              <div>
                <div className="flex items-center justify-between">
                  <label className="text-[11px] font-medium text-[#9BA6B6]">
                    Paste one or more proxy URIs (one per line or Base64)
                  </label>
                  <span className="font-mono text-[11px] tnum text-[#A3E635]">
                    {previewUriNodes.length} detected
                  </span>
                </div>
                <textarea
                  rows={6}
                  dir="ltr"
                  value={uriText}
                  onChange={(e) => setUriText(e.target.value)}
                  placeholder={`hysteria2://pass@de.px2proxy.net:443?sni=de.px2proxy.net#Frankfurt-HY2\nvless://uuid@nl.px2proxy.net:443?security=reality#Amsterdam-Reality\nsocks5://user:pass@1.2.3.4:1080#Fast-SOCKS`}
                  className="mt-1.5 w-full rounded-md border border-[#242E3F] bg-[#07090D] p-3 font-mono text-[11px] leading-relaxed text-[#F1F5F9] placeholder-[#5B677B] focus:border-[#A3E635] focus:outline-none"
                />
              </div>

              {previewUriNodes.length > 0 && (
                <div className="max-h-32 space-y-1.5 overflow-y-auto rounded-md border border-[#212A39] bg-[#0A0D13] p-2.5">
                  {previewUriNodes.map((n) => (
                    <div
                      key={n.id}
                      className="flex items-center justify-between text-[11px] font-mono"
                    >
                      <span className="truncate text-[#F1F5F9]">{n.name}</span>
                      <span className="text-[#A3E635]">
                        {n.protocol} · {n.host}:{n.port}
                      </span>
                    </div>
                  ))}
                </div>
              )}

              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={onClose}
                  className="h-9 rounded-md border border-[#242E3F] px-4 text-xs text-[#9BA6B6] hover:text-[#F1F5F9]"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={busy}
                  className="chamfer-sm h-9 bg-[#A3E635] px-5 font-display text-xs font-bold uppercase tracking-wide text-[#07090D] hover:bg-[#BEF264] disabled:opacity-40"
                >
                  Import {previewUriNodes.length || ''} Node{previewUriNodes.length === 1 ? '' : 's'}
                </button>
              </div>
            </form>
          )}

          {/* TAB 3: MANUAL PER-PROTOCOL FORM */}
          {tab === 'manual' && (
            <form onSubmit={handleSubmitManual} className="space-y-4">
              {/* Protocol selector grid */}
              <div className="flex flex-wrap gap-1.5">
                {PROTOCOLS.map((p) => (
                  <button
                    key={p}
                    type="button"
                    onClick={() => handleProtocolChange(p)}
                    className={`rounded-md border px-2.5 py-1.5 font-mono text-[11px] font-medium transition-colors ${
                      protocol === p
                        ? 'border-[#A3E635] bg-[#A3E635] text-[#07090D]'
                        : 'border-[#242E3F] bg-[#07090D] text-[#9BA6B6] hover:text-[#F1F5F9]'
                    }`}
                  >
                    {p}
                  </button>
                ))}
              </div>

              {/* Shared Server Fields */}
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-12">
                <div className="sm:col-span-4">
                  <label className="text-[11px] text-[#9BA6B6]">Profile Name</label>
                  <input
                    type="text"
                    value={manualName}
                    onChange={(e) => setManualName(e.target.value)}
                    placeholder={`My ${protocol} Node`}
                    className={inputCls}
                  />
                </div>
                <div className="sm:col-span-4">
                  <label className="text-[11px] text-[#9BA6B6]">Server Address / IP</label>
                  <input
                    type="text"
                    required
                    dir="ltr"
                    value={manualHost}
                    onChange={(e) => setManualHost(e.target.value)}
                    placeholder="de1.example.com"
                    className={monoInputCls}
                  />
                </div>
                <div className="sm:col-span-2">
                  <label className="text-[11px] text-[#9BA6B6]">Port</label>
                  <input
                    type="number"
                    dir="ltr"
                    min={1}
                    max={65535}
                    value={manualPort}
                    onChange={(e) => setManualPort(Number(e.target.value) || 443)}
                    className={`${monoInputCls} tnum`}
                  />
                </div>
                <div className="sm:col-span-2">
                  <label className="text-[11px] text-[#9BA6B6]">Region</label>
                  <select
                    value={manualRegion}
                    onChange={(e) => setManualRegion(e.target.value as ProxyNode['region'])}
                    className={inputCls}
                  >
                    <option value="Europe">Europe</option>
                    <option value="Middle East">ME</option>
                    <option value="Asia">Asia</option>
                    <option value="North America">NA</option>
                  </select>
                </div>
              </div>

              {/* Core engine override (xray ↔ sing-box) for core-based protocols */}
              {CORE_SELECTABLE.includes(protocol) && (
                <div className="rounded-lg border border-[#212A39] bg-[#0A0D13] p-3.5">
                  <label className="text-[11px] text-[#9BA6B6]">Core Engine</label>
                  <select
                    value={manualCore}
                    onChange={(e) => setManualCore(e.target.value as CoreEngine | '')}
                    className={inputCls}
                  >
                    <option value="">Auto — {protocolToCore(protocol)} (recommended)</option>
                    <option value="sing-box">sing-box</option>
                    <option value="xray">xray</option>
                  </select>
                  <p className="mt-1 text-[10px] text-[#6C7787]">
                    Which engine runs this profile. “Auto” follows the protocol default.
                  </p>
                </div>
              )}

              {/* Protocol-specific dynamic fields */}
              {(protocol === 'VLESS' || protocol === 'VMess') && (
                <div className="grid grid-cols-1 gap-3 rounded-lg border border-[#212A39] bg-[#0A0D13] p-3.5 sm:grid-cols-2">
                  <div className="sm:col-span-2">
                    <label className="text-[11px] text-[#9BA6B6]">UUID</label>
                    <input
                      type="text"
                      dir="ltr"
                      value={fields.uuid || ''}
                      onChange={(e) => setFields({ ...fields, uuid: e.target.value })}
                      placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
                      className={monoInputCls}
                    />
                  </div>
                  <div>
                    <label className="text-[11px] text-[#9BA6B6]">Transport</label>
                    <select
                      value={fields.transport || 'tcp'}
                      onChange={(e) =>
                        setFields({ ...fields, transport: e.target.value as ManualProtocolFields['transport'] })
                      }
                      className={inputCls}
                    >
                      <option value="tcp">TCP</option>
                      <option value="ws">WebSocket</option>
                      <option value="grpc">gRPC</option>
                      <option value="h2">HTTP/2</option>
                    </select>
                  </div>
                  <div>
                    <label className="text-[11px] text-[#9BA6B6]">TLS / Reality</label>
                    <select
                      value={fields.tls || 'reality'}
                      onChange={(e) =>
                        setFields({ ...fields, tls: e.target.value as ManualProtocolFields['tls'] })
                      }
                      className={inputCls}
                    >
                      <option value="reality">Reality</option>
                      <option value="tls">TLS</option>
                      <option value="none">None</option>
                    </select>
                  </div>
                  <div>
                    <label className="text-[11px] text-[#9BA6B6]">SNI / Server Name</label>
                    <input
                      type="text"
                      dir="ltr"
                      value={fields.sni || ''}
                      onChange={(e) => setFields({ ...fields, sni: e.target.value })}
                      placeholder="www.cloudflare.com"
                      className={monoInputCls}
                    />
                  </div>
                  <div>
                    <label className="text-[11px] text-[#9BA6B6]">Fingerprint</label>
                    <select
                      value={fields.fingerprint || 'chrome'}
                      onChange={(e) => setFields({ ...fields, fingerprint: e.target.value })}
                      className={inputCls}
                    >
                      <option value="chrome">chrome</option>
                      <option value="firefox">firefox</option>
                      <option value="safari">safari</option>
                      <option value="randomized">randomized</option>
                    </select>
                  </div>
                  {fields.tls === 'reality' && (
                    <>
                      <div>
                        <label className="text-[11px] text-[#9BA6B6]">Reality Public Key</label>
                        <input
                          type="text"
                          dir="ltr"
                          value={fields.publicKey || ''}
                          onChange={(e) => setFields({ ...fields, publicKey: e.target.value })}
                          placeholder="pbk..."
                          className={monoInputCls}
                        />
                      </div>
                      <div>
                        <label className="text-[11px] text-[#9BA6B6]">Short ID</label>
                        <input
                          type="text"
                          dir="ltr"
                          value={fields.shortId || ''}
                          onChange={(e) => setFields({ ...fields, shortId: e.target.value })}
                          placeholder="6ba85179e30d"
                          className={monoInputCls}
                        />
                      </div>
                    </>
                  )}
                </div>
              )}

              {protocol === 'Hysteria 2' && (
                <div className="grid grid-cols-1 gap-3 rounded-lg border border-[#212A39] bg-[#0A0D13] p-3.5 sm:grid-cols-2">
                  <div>
                    <label className="text-[11px] text-[#9BA6B6]">Auth Password</label>
                    <input
                      type="password"
                      dir="ltr"
                      value={fields.password || ''}
                      onChange={(e) => setFields({ ...fields, password: e.target.value })}
                      placeholder="Hysteria2 password"
                      className={monoInputCls}
                    />
                  </div>
                  <div>
                    <label className="text-[11px] text-[#9BA6B6]">SNI</label>
                    <input
                      type="text"
                      dir="ltr"
                      value={fields.sni || ''}
                      onChange={(e) => setFields({ ...fields, sni: e.target.value })}
                      placeholder="de.example.com"
                      className={monoInputCls}
                    />
                  </div>
                  <div>
                    <label className="text-[11px] text-[#9BA6B6]">Obfuscation</label>
                    <select
                      value={fields.obfs || 'none'}
                      onChange={(e) => setFields({ ...fields, obfs: e.target.value })}
                      className={inputCls}
                    >
                      <option value="none">None</option>
                      <option value="salamander">Salamander</option>
                    </select>
                  </div>
                  <div>
                    <label className="text-[11px] text-[#9BA6B6]">Obfs Password</label>
                    <input
                      type="text"
                      dir="ltr"
                      value={fields.obfsPassword || ''}
                      onChange={(e) => setFields({ ...fields, obfsPassword: e.target.value })}
                      placeholder="Optional"
                      className={monoInputCls}
                    />
                  </div>
                  <div>
                    <label className="text-[11px] text-[#9BA6B6]">Upload Mbps</label>
                    <input
                      type="number"
                      dir="ltr"
                      value={fields.upMbps || 100}
                      onChange={(e) => setFields({ ...fields, upMbps: Number(e.target.value) })}
                      className={`${monoInputCls} tnum`}
                    />
                  </div>
                  <div>
                    <label className="text-[11px] text-[#9BA6B6]">Download Mbps</label>
                    <input
                      type="number"
                      dir="ltr"
                      value={fields.downMbps || 200}
                      onChange={(e) => setFields({ ...fields, downMbps: Number(e.target.value) })}
                      className={`${monoInputCls} tnum`}
                    />
                  </div>
                </div>
              )}

              {protocol === 'Trojan' && (
                <div className="grid grid-cols-1 gap-3 rounded-lg border border-[#212A39] bg-[#0A0D13] p-3.5 sm:grid-cols-2">
                  <div>
                    <label className="text-[11px] text-[#9BA6B6]">Password</label>
                    <input
                      type="password"
                      dir="ltr"
                      value={fields.password || ''}
                      onChange={(e) => setFields({ ...fields, password: e.target.value })}
                      className={monoInputCls}
                    />
                  </div>
                  <div>
                    <label className="text-[11px] text-[#9BA6B6]">SNI</label>
                    <input
                      type="text"
                      dir="ltr"
                      value={fields.sni || ''}
                      onChange={(e) => setFields({ ...fields, sni: e.target.value })}
                      className={monoInputCls}
                    />
                  </div>
                </div>
              )}

              {protocol === 'Shadowsocks' && (
                <div className="grid grid-cols-1 gap-3 rounded-lg border border-[#212A39] bg-[#0A0D13] p-3.5 sm:grid-cols-2">
                  <div>
                    <label className="text-[11px] text-[#9BA6B6]">Cipher Method</label>
                    <select
                      value={fields.cipher || '2022-blake3-aes-128-gcm'}
                      onChange={(e) => setFields({ ...fields, cipher: e.target.value })}
                      className={monoInputCls}
                    >
                      <option value="2022-blake3-aes-128-gcm">2022-blake3-aes-128-gcm</option>
                      <option value="aes-256-gcm">aes-256-gcm</option>
                      <option value="chacha20-ietf-poly1305">chacha20-ietf-poly1305</option>
                    </select>
                  </div>
                  <div>
                    <label className="text-[11px] text-[#9BA6B6]">Password / Key</label>
                    <input
                      type="password"
                      dir="ltr"
                      value={fields.password || ''}
                      onChange={(e) => setFields({ ...fields, password: e.target.value })}
                      className={monoInputCls}
                    />
                  </div>
                </div>
              )}

              {protocol === 'WireGuard' && (
                <div className="grid grid-cols-1 gap-3 rounded-lg border border-[#212A39] bg-[#0A0D13] p-3.5 sm:grid-cols-2">
                  <div className="sm:col-span-2 flex flex-wrap items-center justify-between gap-2 rounded-md border border-[#242E3F] bg-[#07090D] px-3 py-2">
                    <span className="text-[11px] text-[#9BA6B6]">
                      Have a standard WireGuard <span className="font-mono text-[#E2E8F0]">.conf</span> file?
                    </span>
                    <button
                      type="button"
                      onClick={() => void handleLoadConfigFile(['conf', 'wg'])}
                      disabled={busy}
                      className="h-7 rounded border border-[#242E3F] px-2.5 text-[11px] font-medium text-[#A3E635] hover:border-[#A3E635] disabled:opacity-50"
                    >
                      Choose file…
                    </button>
                  </div>
                  <div>
                    <label className="text-[11px] text-[#9BA6B6]">Private Key</label>
                    <input
                      type="password"
                      dir="ltr"
                      value={fields.privateKey || ''}
                      onChange={(e) => setFields({ ...fields, privateKey: e.target.value })}
                      placeholder="Base64 private key"
                      className={monoInputCls}
                    />
                  </div>
                  <div>
                    <label className="text-[11px] text-[#9BA6B6]">Peer Public Key</label>
                    <input
                      type="text"
                      dir="ltr"
                      value={fields.peerPublicKey || ''}
                      onChange={(e) => setFields({ ...fields, peerPublicKey: e.target.value })}
                      placeholder="Base64 server public key"
                      className={monoInputCls}
                    />
                  </div>
                  <div>
                    <label className="text-[11px] text-[#9BA6B6]">Local Address</label>
                    <input
                      type="text"
                      dir="ltr"
                      value={fields.localAddress || '10.0.0.2/32'}
                      onChange={(e) => setFields({ ...fields, localAddress: e.target.value })}
                      className={monoInputCls}
                    />
                  </div>
                  <div>
                    <label className="text-[11px] text-[#9BA6B6]">MTU</label>
                    <input
                      type="number"
                      dir="ltr"
                      value={fields.mtu || 1420}
                      onChange={(e) => setFields({ ...fields, mtu: Number(e.target.value) })}
                      className={`${monoInputCls} tnum`}
                    />
                  </div>
                </div>
              )}

              {protocol === 'OpenVPN' && (
                <div className="grid grid-cols-1 gap-3 rounded-lg border border-[#212A39] bg-[#0A0D13] p-3.5 sm:grid-cols-2">
                  <div className="sm:col-span-2 flex flex-wrap items-center justify-between gap-2 rounded-md border border-[#242E3F] bg-[#07090D] px-3 py-2">
                    <span className="text-[11px] text-[#9BA6B6]">
                      Have a standard OpenVPN <span className="font-mono text-[#E2E8F0]">.ovpn</span> file?
                    </span>
                    <button
                      type="button"
                      onClick={() => void handleLoadConfigFile(['ovpn'])}
                      disabled={busy}
                      className="h-7 rounded border border-[#242E3F] px-2.5 text-[11px] font-medium text-[#A3E635] hover:border-[#A3E635] disabled:opacity-50"
                    >
                      Choose file…
                    </button>
                  </div>
                  <div>
                    <label className="text-[11px] text-[#9BA6B6]">Username</label>
                    <input
                      type="text"
                      dir="ltr"
                      value={fields.username || ''}
                      onChange={(e) => setFields({ ...fields, username: e.target.value })}
                      className={inputCls}
                    />
                  </div>
                  <div>
                    <label className="text-[11px] text-[#9BA6B6]">Password</label>
                    <input
                      type="password"
                      dir="ltr"
                      value={fields.password || ''}
                      onChange={(e) => setFields({ ...fields, password: e.target.value })}
                      className={inputCls}
                    />
                  </div>
                  <div>
                    <label className="text-[11px] text-[#9BA6B6]">Protocol</label>
                    <select
                      value={fields.transport || 'udp'}
                      onChange={(e) =>
                        setFields({ ...fields, transport: e.target.value as ManualProtocolFields['transport'] })
                      }
                      className={inputCls}
                    >
                      <option value="udp">UDP (Recommended)</option>
                      <option value="tcp">TCP</option>
                    </select>
                  </div>
                  <div>
                    <label className="text-[11px] text-[#9BA6B6]">Cipher</label>
                    <select
                      value={fields.cipher || 'AES-256-GCM'}
                      onChange={(e) => setFields({ ...fields, cipher: e.target.value })}
                      className={monoInputCls}
                    >
                      <option value="AES-256-GCM">AES-256-GCM</option>
                      <option value="CHACHA20-POLY1305">CHACHA20-POLY1305</option>
                    </select>
                  </div>
                </div>
              )}

              {protocol === 'L2TP/IPsec' && (
                <div className="grid grid-cols-1 gap-3 rounded-lg border border-[#212A39] bg-[#0A0D13] p-3.5 sm:grid-cols-2">
                  <div>
                    <label className="text-[11px] text-[#9BA6B6]">Username</label>
                    <input
                      type="text"
                      dir="ltr"
                      value={fields.username || ''}
                      onChange={(e) => setFields({ ...fields, username: e.target.value })}
                      className={inputCls}
                    />
                  </div>
                  <div>
                    <label className="text-[11px] text-[#9BA6B6]">Password</label>
                    <input
                      type="password"
                      dir="ltr"
                      value={fields.password || ''}
                      onChange={(e) => setFields({ ...fields, password: e.target.value })}
                      className={inputCls}
                    />
                  </div>
                  <div className="sm:col-span-2">
                    <label className="text-[11px] text-[#9BA6B6]">IPsec Pre-Shared Key (PSK)</label>
                    <input
                      type="password"
                      dir="ltr"
                      value={fields.ipsecPsk || ''}
                      onChange={(e) => setFields({ ...fields, ipsecPsk: e.target.value })}
                      className={monoInputCls}
                    />
                  </div>
                </div>
              )}

              {(protocol === 'SOCKS5' || protocol === 'HTTP') && (
                <div className="grid grid-cols-1 gap-3 rounded-lg border border-[#212A39] bg-[#0A0D13] p-3.5 sm:grid-cols-2">
                  <div>
                    <label className="text-[11px] text-[#9BA6B6]">Username (optional)</label>
                    <input
                      type="text"
                      dir="ltr"
                      value={fields.username || ''}
                      onChange={(e) => setFields({ ...fields, username: e.target.value })}
                      className={inputCls}
                    />
                  </div>
                  <div>
                    <label className="text-[11px] text-[#9BA6B6]">Password (optional)</label>
                    <input
                      type="password"
                      dir="ltr"
                      value={fields.password || ''}
                      onChange={(e) => setFields({ ...fields, password: e.target.value })}
                      className={inputCls}
                    />
                  </div>
                  {protocol === 'SOCKS5' && (
                    <label className="sm:col-span-2 flex items-center gap-2 text-xs text-[#CBD5E1]">
                      <input
                        type="checkbox"
                        checked={Boolean(fields.udpAssociate)}
                        onChange={(e) => setFields({ ...fields, udpAssociate: e.target.checked })}
                        className="accent-[#A3E635]"
                      />
                      <span>Enable UDP Associate for gaming & Discord voice</span>
                    </label>
                  )}
                </div>
              )}

              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={onClose}
                  className="h-9 rounded-md border border-[#242E3F] px-4 text-xs text-[#9BA6B6] hover:text-[#F1F5F9]"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={busy}
                  className="chamfer-sm h-9 bg-[#A3E635] px-5 font-display text-xs font-bold uppercase tracking-wide text-[#07090D] hover:bg-[#BEF264] disabled:opacity-40"
                >
                  Save {protocol} Profile
                </button>
              </div>
            </form>
          )}

          {/* TAB 4: FILE IMPORT */}
          {tab === 'file' && (
            <div className="space-y-4">
              <button
                onClick={() => void handleFileChange()}
                disabled={busy}
                className="flex w-full cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed border-[#2F3C50] bg-[#07090D] px-6 py-10 text-center transition-colors hover:border-[#A3E635] disabled:opacity-60"
              >
                <FileUp className="h-9 w-9 text-[#A3E635]" />
                <div className="mt-3 font-display text-sm font-semibold text-[#F1F5F9]">
                  {fileName || (busy ? 'Importing…' : 'Click to choose config file')}
                </div>
                <p className="mt-1 text-xs text-[#8B97AA]">
                  Supports .json (sing-box / Xray), .ovpn (OpenVPN), .conf (WireGuard), .txt (URI list)
                </p>
              </button>

              {fileParsed && fileParsed.nodes.length > 0 && (
                <div className="rounded-lg border border-[#A3E635]/35 bg-[#121A13] p-3.5 text-xs">
                  <div className="font-semibold text-[#A3E635]">
                    {fileParsed.detectedFormat}
                  </div>
                  <div className="mt-1.5 space-y-1 font-mono text-[11px] text-[#CBD5E1]">
                    {fileParsed.nodes.slice(0, 5).map((n) => (
                      <div key={n.id}>
                        {n.name} — {n.host}:{n.port} ({n.protocol})
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* TAB 5: RAW CONFIG */}
          {tab === 'raw' && (
            <div className="space-y-4">
              <div>
                <label className="text-[11px] text-[#9BA6B6]">Config Name (optional)</label>
                <input
                  type="text"
                  value={rawName}
                  onChange={(e) => setRawName(e.target.value)}
                  placeholder="Custom WireGuard / OpenVPN / JSON"
                  className={inputCls}
                />
              </div>
              <div>
                <div className="flex items-center justify-between">
                  <label className="text-[11px] text-[#9BA6B6]">
                    Paste sing-box JSON, Xray JSON, WireGuard .conf, or OpenVPN .ovpn
                  </label>
                  {rawPreview && (
                    <span className="font-mono text-[11px] text-[#A3E635]">
                      {rawPreview.detectedFormat}
                    </span>
                  )}
                </div>
                <textarea
                  rows={8}
                  dir="ltr"
                  value={rawText}
                  onChange={(e) => setRawText(e.target.value)}
                  placeholder={`[Interface]\nPrivateKey = ...\nAddress = 10.0.0.2/32\nMTU = 1420\n\n[Peer]\nPublicKey = ...\nEndpoint = de.example.com:51820`}
                  className="mt-1.5 w-full rounded-md border border-[#242E3F] bg-[#07090D] p-3 font-mono text-[11px] leading-relaxed text-[#F1F5F9] placeholder-[#5B677B] focus:border-[#A3E635] focus:outline-none"
                />
              </div>

              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={onClose}
                  className="h-9 rounded-md border border-[#242E3F] px-4 text-xs text-[#9BA6B6] hover:text-[#F1F5F9]"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  disabled={busy || (!rawPreview || rawPreview.nodes.length === 0)}
                  onClick={() => void handleSubmitRaw()}
                  className="chamfer-sm h-9 bg-[#A3E635] px-5 font-display text-xs font-bold uppercase tracking-wide text-[#07090D] hover:bg-[#BEF264] disabled:opacity-40"
                >
                  Parse & Import
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
