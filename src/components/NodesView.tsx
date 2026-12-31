import React, { useMemo, useRef, useState } from 'react';
import { Activity, Check, Cloud, Copy, Pencil, Plus, RefreshCw, Rss, Star, Trash2 } from 'lucide-react';
import { effectiveCore, type AetherOptions, type CoreEngine, type ProxyNode, type SubscriptionSource } from '../types/proxy';
import type { TranslationDict } from '../data/i18n';
import { ImportProfileModal } from './ImportProfileModal';
import { parseProxyUri } from '../data/nodes';
import { api, type ConnStatusPayload } from '../api';
import { formatPing, groupByPing, normalizePing, type PingBand } from '../data/ping';
import { COUNTRY_SUGGESTIONS, countrySource, effectiveCountry, effectiveRegion, regionFromCountry, subscriptionCountry } from '../data/region';

const CORE_CHOICES: CoreEngine[] = ['sing-box', 'xray', 'wireguard', 'hysteria2', 'aether'];

const WORLD_MAP_SRC = '/src/assets/images/px2proxy_world_map_1797655410832.jpg';

interface NodesViewProps {
  t: TranslationDict;
  nodes: ProxyNode[];
  subscriptions: SubscriptionSource[];
  activeNodeId: string;
  status: ConnStatusPayload;
  onSelectNode: (id: string) => void;
  onImportNodes: (nodes?: ProxyNode[], subscription?: SubscriptionSource) => void;
  onDeleteNode: (id: string) => void;
  onSyncSubscription: (id: string) => void;
  onDeleteSubscription: (id: string) => void;
  nodeFavorites: string[];
  onToggleNodeFavorite: (id:string)=>void;
  onProbeAll: () => void;
  onProbeNode: (id: string) => void;
  probingNodeId: string | null;
  isProbing: boolean;
  probeProgress?: {done:number;total:number};
}

const REGIONS: Array<'All' | ProxyNode['region']> = [
  'All',
  'Europe',
  'Middle East',
  'Asia',
  'North America',
  'Other',
];

const NODE_REGIONS: Array<ProxyNode['region']> = [
  'Europe',
  'Middle East',
  'Asia',
  'North America',
  'Other',
];

// Aether tunnel options — labels are human-readable; the values map 1:1 to
// verified Aether CLI flags (see the backend `engine::start_core`).
const AETHER_PROTOCOLS: Array<{ value: NonNullable<AetherOptions['protocol']>; label: string }> = [
  { value: 'masque', label: 'MASQUE (QUIC/HTTP3) — default' },
  { value: 'wg', label: 'WireGuard — classic WARP' },
  { value: 'gool', label: 'Gool — WARP-in-WARP (strict networks)' },
  { value: 'mim', label: 'MIM — MASQUE-in-MASQUE' },
];
const AETHER_TRANSPORTS: Array<{ value: NonNullable<AetherOptions['transport']>; label: string }> = [
  { value: 'h3', label: 'HTTP/3 (QUIC/UDP) — default' },
  { value: 'h2', label: 'HTTP/2 (TCP) — when QUIC is cut' },
];
const AETHER_SCANS: Array<{ value: NonNullable<AetherOptions['scan']>; label: string }> = [
  { value: 'turbo', label: 'Turbo — first gateway that answers' },
  { value: 'balanced', label: 'Balanced — default' },
  { value: 'thorough', label: 'Thorough — sweeps whole ranges' },
  { value: 'verified', label: 'Verified — only measured edges' },
  { value: 'ironclad', label: 'Ironclad — real tunnel per candidate' },
];
const AETHER_OPENERS: Array<{ value: NonNullable<AetherOptions['opener']>; label: string }> = [
  { value: 'auto', label: 'Auto — STUN + QUIC v2 (default)' },
  { value: 'stun', label: 'STUN request first' },
  { value: 'quic-v2', label: 'QUIC v2 packet first' },
  { value: 'off', label: 'Off — plain handshake' },
];
const AETHER_NOIZES: Array<{ value: NonNullable<AetherOptions['noize']>; label: string }> = [
  { value: 'auto', label: 'Auto — per-protocol default' },
  { value: 'off', label: 'Off' },
  { value: 'light', label: 'Light' },
  { value: 'firewall', label: 'Firewall' },
  { value: 'balanced', label: 'Balanced' },
  { value: 'gfw', label: 'GFW — for heavy filtering' },
  { value: 'aggressive', label: 'Aggressive' },
];
const AETHER_IPS: Array<{ value: NonNullable<AetherOptions['ip']>; label: string }> = [
  { value: 'v4', label: 'IPv4 — default' },
  { value: 'v6', label: 'IPv6' },
  { value: 'both', label: 'Both' },
];

const DEFAULT_AETHER: AetherOptions = {
  protocol: 'masque',
  scan: 'balanced',
  noize: 'auto',
  opener: 'auto',
  ip: 'v4',
  fragment: true,
  exitLoc: '',
};

const aeSel =
  'mt-1 h-9 w-full rounded-md border border-[#242E3F] bg-[#07090D] px-2 text-xs text-[#F1F5F9] focus:border-[#A3E635] focus:outline-none';
const aeInput =
  'mt-1 h-9 w-full rounded-md border border-[#242E3F] bg-[#07090D] px-2 font-mono text-xs text-[#F1F5F9] placeholder-[#5B677B] focus:border-[#A3E635] focus:outline-none';
const aeLbl = 'block text-[11px] text-[#9BA6B6]';

function AetherSelect<T extends string>({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: T;
  options: Array<{ value: T; label: string }>;
  onChange: (v: T) => void;
}) {
  return (
    <div>
      <label className={aeLbl}>{label}</label>
      <select className={aeSel} value={value} onChange={(e) => onChange(e.target.value as T)}>
        {options.map((o) => (
          <option key={o.value} value={o.value}>{o.label}</option>
        ))}
      </select>
    </div>
  );
}

function AetherText({
  label,
  value,
  placeholder,
  hint,
  onChange,
}: {
  label: string;
  value: string;
  placeholder?: string;
  hint?: string;
  onChange: (v: string) => void;
}) {
  return (
    <div>
      <label className={aeLbl}>{label}</label>
      <input
        dir="ltr"
        className={aeInput}
        placeholder={placeholder}
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
      {hint && <p className="mt-1 text-[10px] text-[#5B677B]">{hint}</p>}
    </div>
  );
}

function AetherCheck({
  label,
  hint,
  checked,
  onChange,
}: {
  label: string;
  hint?: string;
  checked: boolean;
  onChange: (v: boolean) => void;
}) {
  return (
    <label className="flex cursor-pointer items-start gap-2 rounded-md border border-[#242E3F] bg-[#07090D] px-2.5 py-2 hover:border-[#334155]">
      <input
        type="checkbox"
        checked={checked}
        onChange={(e) => onChange(e.target.checked)}
        className="mt-0.5 h-3.5 w-3.5 accent-[#A3E635]"
      />
      <span>
        <span className="block text-[11px] text-[#F1F5F9]">{label}</span>
        {hint && <span className="mt-0.5 block text-[10px] text-[#5B677B]">{hint}</span>}
      </span>
    </label>
  );
}

function AetherSection({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="col-span-2">
      <div className="mb-2 border-b border-[#212A39] pb-1 font-display text-[10px] font-bold uppercase tracking-wider text-[#6C7787]">
        {title}
      </div>
      <div className="grid grid-cols-2 gap-3">{children}</div>
    </div>
  );
}

/** The full Aether settings panel — complete parity with the Aether client,
 *  shared by the add flow and the node editor. */
const AetherFields: React.FC<{
  value: AetherOptions;
  onChange: (patch: Partial<AetherOptions>) => void;
}> = ({ value, onChange }) => {
  const viaSet = Boolean(value.handshakeVia?.trim());
  const isWg = (value.protocol ?? 'masque') === 'wg';
  const bothLayers = value.tor === true && value.psiphon === true;
  return (
    <div className="grid grid-cols-2 gap-3">
      <AetherSection title="Connection">
        <AetherSelect
          label="Protocol"
          value={value.protocol ?? 'masque'}
          options={AETHER_PROTOCOLS}
          onChange={(v) => onChange({ protocol: v })}
        />
        <AetherSelect
          label="MASQUE transport"
          value={value.transport ?? 'h3'}
          options={AETHER_TRANSPORTS}
          onChange={(v) => onChange({ transport: v })}
        />
        <AetherSelect
          label="Gateway scan"
          value={value.scan ?? 'balanced'}
          options={AETHER_SCANS}
          onChange={(v) => onChange({ scan: v })}
        />
        <AetherText
          label="Force gateway (optional)"
          placeholder="162.159.192.1:443"
          hint="ip:port of a known WARP edge — skips scanning"
          value={value.peer ?? ''}
          onChange={(v) => onChange({ peer: v })}
        />
        <AetherSelect
          label="IP version"
          value={value.ip ?? 'v4'}
          options={AETHER_IPS}
          onChange={(v) => onChange({ ip: v })}
        />
      </AetherSection>

      <AetherSection title="Censorship evasion">
        <AetherSelect
          label="Obfuscation"
          value={value.noize ?? 'auto'}
          options={AETHER_NOIZES}
          onChange={(v) => onChange({ noize: v })}
        />
        <AetherSelect
          label="Handshake prefix"
          value={value.opener ?? 'auto'}
          options={AETHER_OPENERS}
          onChange={(v) => onChange({ opener: v })}
        />
        <AetherCheck
          label="Fragment ClientHello"
          hint="Splits the TLS hello — helps where firewalls reset cloudflareclient.com SNI (Iran)"
          checked={value.fragment !== false}
          onChange={(v) => onChange({ fragment: v })}
        />
        <AetherText
          label="Handshake via (optional)"
          placeholder="DE  —  or  socks5://user:pass@host:port"
          hint="MASQUE/Gool/MIM only — WireGuard has no HTTP/3 handshake, so it is dropped there. Forces HTTP/3; ignores IP version."
          value={value.handshakeVia ?? ''}
          onChange={(v) => onChange({ handshakeVia: v })}
        />
        <AetherText
          label="Dial via existing proxy (optional)"
          placeholder="socks5://10.1.1.1:1072"
          hint="Relays WARP registration and the tunnel through a proxy that already works on your network — for filtered networks where Cloudflare's API is cut (Iran)."
          value={value.upstream ?? ''}
          onChange={(v) => onChange({ upstream: v })}
        />
      </AetherSection>

      <AetherSection title="Routing">
        <AetherText
          label="Exit country filter"
          placeholder="DE,SE  —  or  !IR,RU to block"
          hint="List countries to allow only those, or prefix with ! to block them. Empty = no filter."
          value={value.exitLoc ?? ''}
          onChange={(v) => onChange({ exitLoc: v })}
        />
        <AetherText
          label="Bypass tunnel (optional)"
          placeholder="example.com, 10.0.0.0/8"
          hint="Destinations that go out directly, skipping WARP."
          value={value.routeDirect ?? ''}
          onChange={(v) => onChange({ routeDirect: v })}
        />
      </AetherSection>

      <AetherSection title="Extra layers">
        <AetherCheck
          label="Tor inside the tunnel"
          hint="aether → WARP → Tor → internet. This node's traffic exits via Tor. TCP only — no UDP, not for games; expect slow bootstrap."
          checked={value.tor === true}
          onChange={(v) => onChange({ tor: v })}
        />
        <AetherCheck
          label="Psiphon inside the tunnel"
          hint="aether → WARP → Psiphon → internet. This node's traffic exits via Psiphon. TCP only — no UDP, not for games. Companion binary is fetched/repaired automatically."
          checked={value.psiphon === true}
          onChange={(v) => onChange({ psiphon: v })}
        />
        <AetherCheck
          label="Tor bridges immediately"
          hint="Skip direct Tor relays and use bridges from the start (only with Tor on). Custom bridge lines / pluggable transports go in Extra arguments."
          checked={value.torBridges === true}
          onChange={(v) => onChange({ torBridges: v })}
        />
        <AetherText
          label="Psiphon exit country (optional)"
          placeholder="DE"
          hint="Two-letter country code for the Psiphon exit. Empty = Psiphon picks."
          value={value.psiphonRegion ?? ''}
          onChange={(v) => onChange({ psiphonRegion: v })}
        />
        <AetherSelect
          label="Psiphon mode"
          value={value.psiphonMode ?? 'auto'}
          options={[
            { value: 'auto', label: 'Auto — default' },
            { value: 'cdn', label: 'CDN fronting' },
            { value: 'direct', label: 'Direct' },
          ]}
          onChange={(v) => onChange({ psiphonMode: v })}
        />
      </AetherSection>

      <AetherSection title="Advanced">
        <div className="col-span-2">
          <AetherText
            label="Extra arguments"
            placeholder="--dns 1.1.1.1 --reconnect-secs 5"
            hint="Raw Aether CLI flags, appended verbatim — anything not covered above. App-managed flags (bind/config) always win."
            value={value.extraArgs ?? ''}
            onChange={(v) => onChange({ extraArgs: v })}
          />
        </div>
      </AetherSection>

      {viaSet && !isWg && (
        <p className="col-span-2 -mt-1 text-[10px] text-[#A3E635]">
          Handshake via is set: HTTP/3 is forced and the IP version choice is ignored — Aether
          rejects the two together.
        </p>
      )}
      {viaSet && isWg && (
        <p className="col-span-2 -mt-1 rounded-md border border-[#F59E0B]/40 bg-[#F59E0B]/10 px-2.5 py-2 text-[10px] text-[#FCD34D]">
          Handshake via does not work with WireGuard (it hands over an HTTP/3 connection, which
          WireGuard does not have) — it will be dropped with a warning. Switch the protocol to
          MASQUE, Gool or MIM to use it.
        </p>
      )}
      {isWg && (
        <p className="col-span-2 -mt-1 text-[10px] text-[#8B97AA]">
          WireGuard ignores the MASQUE transport (HTTP/2/HTTP/3) and handshake-prefix choices.
        </p>
      )}
      {bothLayers && (
        <p className="col-span-2 -mt-1 rounded-md border border-[#F59E0B]/40 bg-[#F59E0B]/10 px-2.5 py-2 text-[10px] text-[#FCD34D]">
          Tor and Psiphon are both on: this node exits via Psiphon and Tor is not in the routed
          path. Enable only one for a single clear exit. Neither carries UDP.
        </p>
      )}
    </div>
  );
};

/** Edit an existing profile: name/host/port/region/core, optionally re-import
 *  credentials from a fresh share link. Persists via the backend save_node upsert. */
const EditNodeModal: React.FC<{
  t: TranslationDict;
  node: ProxyNode;
  onClose: () => void;
  onSaved: (node: ProxyNode) => void;
}> = ({ t, node, onClose, onSaved }) => {
  const [name, setName] = useState(node.name);
  const [host, setHost] = useState(node.host);
  const [port, setPort] = useState(node.port);
  const [manualCountry, setManualCountry] = useState(node.manualCountry ?? '');
  const [region, setRegion] = useState<ProxyNode['region'] | 'Auto'>(node.manualRegion ?? 'Auto');
  const [core, setCore] = useState<CoreEngine>(node.core);
  const [aether, setAether] = useState<AetherOptions>(node.aether ?? DEFAULT_AETHER);
  const [link, setLink] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const inputCls =
    'mt-1 h-9 w-full rounded-md border border-[#242E3F] bg-[#07090D] px-3 text-xs text-[#F1F5F9] placeholder-[#5B677B] focus:border-[#A3E635] focus:outline-none';
  const realitySelected =
    node.manualFields?.tls === 'reality' || /[?&]security=reality/i.test(link);
  const showRealityWarning = realitySelected && core === 'sing-box';

  const handleSave = async () => {
    // Aether has no server host — only the protocol-based engines need one.
    if (core !== 'aether' && !host.trim()) {
      setError('Server host is required.');
      return;
    }
    setError('');
    setBusy(true);
    try {
      let updated: ProxyNode = {
        ...node,
        name: name.trim() || node.name,
        host: core === 'aether' ? '' : host.trim(),
        port: core === 'aether' ? 0 : Number(port) || node.port,
        manualCountry: manualCountry.trim() || null,
        manualRegion: region === 'Auto' ? null : region,
        country: manualCountry.trim() || node.detectedCountry || '',
        region: region === 'Auto' ? regionFromCountry(manualCountry.trim() || node.detectedCountry) : region,
        core,
        aether: core === 'aether' ? aether : node.aether,
        gamingReady:
          core === 'aether' && (aether.tor === true || aether.psiphon === true)
            ? false
            : node.gamingReady,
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
            exitIp: null,
            detectedCountry: null,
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
      <div className="chamfer-card panel-ridge flex max-h-[88dvh] w-full max-w-lg flex-col overflow-hidden border border-[#2F3C50] bg-[#0E131B]">
        <div className="flex items-center justify-between border-b border-[#212A39] bg-[#0A0D13] px-5 py-3.5">
          <h2 className="font-display text-base font-bold uppercase tracking-wide text-[#F1F5F9]">
            {t.profiles.editProfile}
          </h2>
          <button
            onClick={onClose}
            aria-label={t.profiles.close}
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
              <label className="text-[11px] text-[#9BA6B6]">{t.profiles.profileName}</label>
              <input value={name} onChange={(e) => setName(e.target.value)} className={inputCls} />
            </div>
            <div>
              <label className="text-[11px] text-[#9BA6B6]">{t.profiles.coreEngine}</label>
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
            <div>
              <label className="text-[11px] text-[#9BA6B6]">{t.profiles.countryBlankAuto}</label>
              <input
                value={manualCountry}
                onChange={(e) => setManualCountry(e.target.value)}
                list="px2-country-suggestions"
                placeholder={node.detectedCountry ? `${t.profiles.auto}: ${node.detectedCountry}` : t.profiles.autoRunPing}
                className={inputCls}
              />
              <datalist id="px2-country-suggestions">
                {COUNTRY_SUGGESTIONS.map((c) => <option key={c} value={c} />)}
              </datalist>
              {node.exitIp && (
                <p className="mt-1 font-mono text-[10px] text-[#6C7787]">
                  {t.profiles.exitIp} {node.exitIp}{node.detectedCountry ? ` · ${node.detectedCountry}` : ''}
                </p>
              )}
            </div>
            <div>
              <label className="text-[11px] text-[#9BA6B6]">{t.profiles.regionGroup}</label>
              <select
                value={region}
                onChange={(e) => setRegion(e.target.value as ProxyNode['region'] | 'Auto')}
                className={inputCls}
              >
                <option value="Auto">{t.profiles.autoFromCountry}</option>
                {NODE_REGIONS.map((r) => (
                  <option key={r} value={r}>{r}</option>
                ))}
              </select>
            </div>
            {core !== 'aether' && (
              <>
                <div>
                  <label className="text-[11px] text-[#9BA6B6]">{t.profiles.hostIp}</label>
                  <input dir="ltr" value={host} onChange={(e) => setHost(e.target.value)} className={`${inputCls} font-mono`} />
                </div>
                <div>
                  <label className="text-[11px] text-[#9BA6B6]">{t.profiles.port}</label>
                  <input
                    dir="ltr"
                    type="number"
                    value={port}
                    onChange={(e) => setPort(Number(e.target.value) || 0)}
                    className={`${inputCls} font-mono tnum`}
                  />
                </div>
              </>
            )}
          </div>
          {showRealityWarning && (
            <div className="rounded-md border border-[#F59E0B]/40 bg-[#F59E0B]/10 px-3 py-2 text-xs text-[#FCD34D]">
              This is a Reality config: it will run on Xray regardless of the selected core,
              because sing-box-extended Reality is broken. The node list shows the effective core.
            </div>
          )}
          {core === 'aether' ? (
            <AetherFields
              value={aether}
              onChange={(patch) => setAether((a) => ({ ...a, ...patch }))}
            />
          ) : (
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
          )}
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

/** Explicit, opt-in creation of a Cloudflare WARP (Aether) node. Aether is a
 *  standalone client — no server to fill in — so this is a self-contained form
 *  with just a name and the full tunnel-option panel. */
const AetherModal: React.FC<{
  t: TranslationDict;
  onClose: () => void;
  onSaved: (node: ProxyNode) => void;
}> = ({ t, onClose, onSaved }) => {
  const [name, setName] = useState('');
  const [aether, setAether] = useState<AetherOptions>(DEFAULT_AETHER);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const inputCls =
    'mt-1 h-9 w-full rounded-md border border-[#242E3F] bg-[#07090D] px-3 text-xs text-[#F1F5F9] placeholder-[#5B677B] focus:border-[#A3E635] focus:outline-none';

  const handleAdd = async () => {
    setError('');
    setBusy(true);
    try {
      const node: ProxyNode = {
        id: `aether-${Date.now()}`,
        name: name.trim() || 'Cloudflare WARP (Aether)',
        country: 'Cloudflare',
        city: 'WARP',
        region: 'Other',
        // Placeholder protocol — the backend resolves the engine from `core`,
        // and Aether ignores host/port entirely.
        protocol: 'VLESS',
        core: 'aether',
        host: '',
        port: 0,
        latencyMs: 0,
        lossPercent: 0,
        loadPercent: 0,
        gamingReady: !(aether.tor === true || aether.psiphon === true),
        source: 'manual',
        aether,
      };
      await api.saveNode(node);
      onSaved(node);
      onClose();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-sm">
      <div className="chamfer-card panel-ridge flex max-h-[88dvh] w-full max-w-lg flex-col overflow-hidden border border-[#2F3C50] bg-[#0E131B]">
        <div className="flex items-center justify-between border-b border-[#212A39] bg-[#0A0D13] px-5 py-3.5">
          <h2 className="flex items-center gap-2 font-display text-base font-bold uppercase tracking-wide text-[#F1F5F9]">
            <Cloud className="h-4 w-4 text-[#A3E635]" />
            {t.profiles.addWarpTitle}
          </h2>
          <button
            onClick={onClose}
            aria-label={t.profiles.close}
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
          <p className="text-[11px] leading-relaxed text-[#9BA6B6]">
            Cloudflare WARP needs no server: Aether registers an identity and tunnels your
            traffic. Pick the profile that fits your network, or keep the defaults. You can add
            as many WARP nodes as you like with different profiles.
          </p>
          <div>
            <label className="block text-[11px] text-[#9BA6B6]">
              Profile name <span className="text-[#5B677B]">(optional)</span>
            </label>
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              className={inputCls}
              placeholder="Cloudflare WARP (Aether)"
            />
          </div>
          <AetherFields value={aether} onChange={(patch) => setAether((a) => ({ ...a, ...patch }))} />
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
            onClick={() => void handleAdd()}
            className="chamfer-sm h-9 bg-[#A3E635] px-5 font-display text-xs font-bold uppercase tracking-wide text-[#07090D] hover:bg-[#BEF264] disabled:opacity-40"
          >
            {busy ? 'Adding…' : 'Add WARP node'}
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
  status,
  onSelectNode,
  onImportNodes,
  onDeleteNode,
  onSyncSubscription,
  onDeleteSubscription,
  nodeFavorites,
  onToggleNodeFavorite,
  onProbeAll,
  onProbeNode,
  probingNodeId,
  isProbing,
  probeProgress,
}) => {
  const [regionFilter, setRegionFilter] = useState<'All' | ProxyNode['region']>('All');
  const [showImportModal, setShowImportModal] = useState(false);
  const [showAetherModal, setShowAetherModal] = useState(false);
  const [editingNode, setEditingNode] = useState<ProxyNode | null>(null);
  const [copiedSocksNodeId, setCopiedSocksNodeId] = useState<string | null>(null);
  const [groupPing, setGroupPing] = useState(true);
  const [onlyFavorites,setOnlyFavorites]=useState(false);
  const [subCountryDraft,setSubCountryDraft]=useState<Record<string,string>>({});

  const handleCopySocks = async (nodeId: string, port: number) => {
    try {
      await navigator.clipboard.writeText(`127.0.0.1:${port}`);
    } catch {
      return;
    }
    setCopiedSocksNodeId(nodeId);
    window.setTimeout(
      () => setCopiedSocksNodeId((cur) => (cur === nodeId ? null : cur)),
      1500,
    );
  };

  const visibleNodes = useMemo(()=>nodes.filter(n=>(regionFilter==='All'||effectiveRegion(n,subscriptions)===regionFilter)&&(!onlyFavorites||nodeFavorites.includes(n.id))).slice().sort((a,b)=>Number(nodeFavorites.includes(b.id))-Number(nodeFavorites.includes(a.id))),[nodes,subscriptions,regionFilter,onlyFavorites,nodeFavorites]);

  // Group by ping band (best first). The order is frozen while a probe
  // run is in flight or a node is being edited, so rows never jump
  // under the user's cursor mid-interaction; it re-sorts once, when
  // the probe finishes.
  const frozenGroups = useRef<Array<{ band: PingBand; items: ProxyNode[] }> | null>(null);
  const pingGroups = useMemo(() => {
    if (!groupPing) return null;
    if ((isProbing || editingNode) && frozenGroups.current) {
      const byId = new Map(visibleNodes.map((n) => [n.id, n]));
      return frozenGroups.current
        .map((g) => ({
          band: g.band,
          items: g.items.map((n) => byId.get(n.id)).filter((n): n is ProxyNode => !!n),
        }))
        .filter((g) => g.items.length > 0);
    }
    const groups = groupByPing(visibleNodes, (n) => n);
    frozenGroups.current = groups;
    return groups;
  }, [groupPing, visibleNodes, isProbing, editingNode]);

  const bandLabel: Record<PingBand, string> = {
    excellent: t.profiles.pingExcellent,
    good: t.profiles.pingGood,
    fair: t.profiles.pingFair,
    poor: t.profiles.pingPoor,
    unstable: t.profiles.pingUnstable,
    untested: t.profiles.pingUntested,
    timeout: t.profiles.pingTimeout,
  };
  const bandColor: Record<PingBand, string> = {
    excellent: 'text-[#A3E635]',
    good: 'text-[#BEF264]',
    fair: 'text-[#F59E0B]',
    poor: 'text-[#F87171]',
    unstable: 'text-[#F59E0B]',
    untested: 'text-[#6C7787]',
    timeout: 'text-[#F87171]',
  };

  const renderNodeRow = (node: ProxyNode) => {
              const selected = node.id === activeNodeId;
              // A failed probe (timeout / unreachable) reports loss=100 and
              // latency=0 — show it red as "timeout", never a misleading green
              // "0 ms". Nodes not probed yet (latency 0, loss 0) show a dash.
              const ping = normalizePing(node.latencyMs, node.lossPercent, node.pingStable ?? false);
              const failed = ping.band === 'timeout';
              const pingColor = bandColor[ping.band];
              return (
                <tr key={node.id} className={selected ? 'bg-[#121A14]' : 'hover:bg-[#141B26]'}>
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-1.5 font-display text-sm font-semibold text-[#F1F5F9]">
                      <button onClick={()=>onToggleNodeFavorite(node.id)} aria-label={t.profiles.toggleFavorite} title={t.profiles.favorite} className="shrink-0 text-white/70 hover:text-[#FACC15]"><Star className={`h-4 w-4 ${nodeFavorites.includes(node.id)?'fill-[#FACC15] text-[#FACC15]':''}`}/></button><span className="min-w-0 break-words">{node.name}</span><button onClick={() => { if (window.confirm(`${t.profiles.deleteConfig}: ${node.name}?`)) onDeleteNode(node.id); }} aria-label={`${t.profiles.deleteConfig}: ${node.name}`} title={t.profiles.deleteConfig} className="inline-flex shrink-0 items-center gap-1 rounded border border-[#EF4444]/40 px-1.5 py-0.5 text-[10px] font-medium text-[#F87171] hover:bg-[#EF4444]/10"><Trash2 className="h-3.5 w-3.5" /><span>{t.profiles.deleteConfig}</span></button><button onClick={() => onProbeNode(node.id)} disabled={isProbing && probingNodeId !== node.id} aria-label={`${probingNodeId === node.id ? t.profiles.probeCancel : t.profiles.probeOne}: ${node.name}`} title={probingNodeId === node.id ? t.profiles.probeCancel : t.profiles.probeLatency} className="inline-flex shrink-0 items-center gap-1 rounded border border-[#A3E635]/40 px-1.5 py-0.5 text-[10px] font-medium text-[#A3E635] hover:bg-[#A3E635]/10 disabled:cursor-not-allowed disabled:opacity-40"><Activity className={`h-3.5 w-3.5 ${probingNodeId === node.id ? 'animate-pulse' : ''}`} /><span>{probingNodeId === node.id ? t.profiles.probing : t.profiles.probeOne}</span></button>
                    </div>
                    <div className="mt-0.5 font-mono text-[10px] text-[#6C7787]">
                      {node.core === 'aether' ? 'Cloudflare WARP' : `${node.host}:${node.port}`}
                      {node.gamingReady ? ` · ${t.profiles.gamingReady}` : ''}
                    </div>
                    <div className="mt-0.5 text-[10px] text-[#8B97AA]">
                      {effectiveCountry(node, subscriptions)
                        ? `${effectiveCountry(node, subscriptions)} · ${effectiveRegion(node, subscriptions)}${countrySource(node, subscriptions) === 'auto' ? ` (${t.profiles.auto})` : countrySource(node, subscriptions) ? ` (${t.profiles.manual})` : ''}${node.exitIp ? ` · ${node.exitIp}` : ''}`
                        : t.profiles.countryAutoRunPing}
                    </div>
                    {(status.status === 'connected' || status.status === 'connecting') &&
                      status.nodeSocks?.[node.id] === undefined &&
                      (status.nodeErrors?.[node.id] ? (
                        <div className="mt-1.5 text-[10px] leading-relaxed text-[#F87171]">
                          {t.profiles.nodeFailed}: {status.nodeErrors[node.id]}
                        </div>
                      ) : (
                        <div className="mt-1.5 text-[10px] leading-relaxed text-[#6C7787]">
                          {t.profiles.nodeNotStarted}
                        </div>
                      ))}
                    {status.nodeSocks?.[node.id] !== undefined && (
                      <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                        <span className="text-[10px] font-medium uppercase tracking-wide text-[#6C7787]">
                          {t.profiles.socksEndpoint}
                        </span>
                        <span dir="ltr" className="font-mono text-[11px] tnum text-[#A3E635]">
                          127.0.0.1:{status.nodeSocks[node.id]}
                        </span>
                        <button
                          onClick={() =>
                            void handleCopySocks(node.id, status.nodeSocks[node.id])
                          }
                          aria-label={`${t.profiles.copySocksEndpoint}: 127.0.0.1:${status.nodeSocks[node.id]}`}
                          title={t.profiles.copySocksEndpoint}
                          className="inline-flex items-center gap-1 rounded border border-[#242E3F] bg-[#07090D] px-1.5 py-0.5 text-[10px] font-medium text-[#9BA6B6] hover:border-[#A3E635]/60 hover:text-[#A3E635]"
                        >
                          {copiedSocksNodeId === node.id ? (
                            <Check className="h-3 w-3 text-[#A3E635]" />
                          ) : (
                            <Copy className="h-3 w-3" />
                          )}
                          <span>
                            {copiedSocksNodeId === node.id
                              ? t.profiles.socksCopied
                              : t.profiles.socksCopy}
                          </span>
                        </button>
                      </div>
                    )}
                  </td>
                  <td className="px-4 py-3 font-mono text-[11px] text-[#CBD5E1]">
                    {effectiveCore(node) === 'aether'
                      ? `WARP · ${node.aether?.protocol ?? 'masque'}${node.aether?.psiphon ? ' · Psiphon' : node.aether?.tor ? ' · Tor' : ''}`
                      : `${node.protocol} · ${effectiveCore(node)}`}
                  </td>
                  <td className="px-4 py-3 font-mono text-[10px] uppercase text-[#8B97AA]">
                    {node.source || 'preset'}
                  </td>
                  <td className="px-4 py-3 text-end font-mono tnum text-[#8B97AA]" title={t.profiles.tcping}>
                    {node.tcpingMs && node.tcpingMs > 0 ? `${Math.round(node.tcpingMs)} ms` : '—'}
                  </td>
                  <td className={`px-4 py-3 text-end font-display text-sm font-bold tnum ${pingColor}`} title={t.profiles.realPing}>
                    {formatPing(node.latencyMs, node.lossPercent)}
                    {(node.stabilityRounds ?? 0) > 0 && ping.ms !== null && (
                      <div className={`mt-0.5 font-mono text-[10px] font-medium ${node.pingStable ? 'text-[#A3E635]' : 'text-[#F59E0B]'}`}>
                        {node.pingStable ? t.profiles.pingStable : t.profiles.pingUnstable}
                        {` · ${t.profiles.jitter} ${Math.round(node.jitterMs ?? 0)} ms · ${t.profiles.udpLoss} ${Math.round(node.udpLossPercent ?? 0)}%`}
                      </div>
                    )}
                  </td>
                  <td className={`px-4 py-3 text-end font-mono tnum ${failed ? 'text-[#F87171]' : 'text-[#8B97AA]'}`}>
                    {node.lossPercent.toFixed(1)}%
                  </td>
                  <td className="px-4 py-3 text-end">
                    <div className="inline-flex items-center gap-1.5">
                      <button
                        onClick={() => setEditingNode(node)}
                        className="p-1 text-[#6C7787] hover:text-[#A3E635]"
                        aria-label={t.profiles.editProfile}
                        title={t.profiles.editProfile}
                      >
                        <Pencil className="h-3.5 w-3.5" />
                      </button>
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
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-col gap-3 lg:flex-row lg:flex-wrap lg:items-center lg:justify-between">
        <div className="min-w-0">
          <h1 className="font-display text-xl font-bold uppercase tracking-wide text-[#F1F5F9]">
            {t.profiles.title}
          </h1>
          <p className="text-xs text-[#8B97AA]">{t.profiles.subtitle}</p>
        </div>

        <div className="grid w-full min-w-0 grid-cols-2 gap-2 sm:flex sm:flex-wrap sm:items-center lg:w-auto">
          <button
            onClick={onProbeAll}
            disabled={isProbing && probingNodeId !== null}
            className="inline-flex h-9 min-w-0 items-center justify-center gap-1.5 rounded-md border border-[#242E3F] bg-[#0E131B] px-2 text-center text-[11px] font-medium leading-tight text-[#F1F5F9] hover:border-[#334155] disabled:opacity-60 sm:h-8.5 sm:shrink-0 sm:whitespace-nowrap sm:px-3 sm:text-xs"
          >
            <Activity className="h-3.5 w-3.5 text-[#A3E635]" />
            <span>{isProbing ? `${t.profiles.probing} ${probeProgress?.done ?? 0}/${probeProgress?.total ?? 0} · ${t.profiles.probeCancel}` : t.profiles.probeLatency}</span>
          </button>
          <button
            onClick={() => setGroupPing((v) => !v)}
            aria-pressed={groupPing}
            className={`inline-flex h-9 min-w-0 items-center justify-center gap-1.5 rounded-md border px-2 text-center text-[11px] font-medium leading-tight sm:h-8.5 sm:shrink-0 sm:whitespace-nowrap sm:px-3 sm:text-xs ${
              groupPing
                ? 'border-[#A3E635]/60 bg-[#121A14] text-[#A3E635]'
                : 'border-[#242E3F] bg-[#0E131B] text-[#F1F5F9] hover:border-[#334155]'
            }`}
          >
            <span>{t.profiles.groupByPing}</span>
          </button>
          <button onClick={()=>setOnlyFavorites(v=>!v)} aria-pressed={onlyFavorites} className={`inline-flex h-9 min-w-0 items-center justify-center gap-1.5 rounded-md border px-2 text-center text-[11px] leading-tight sm:h-8.5 sm:px-3 sm:text-xs ${onlyFavorites?'border-[#FACC15]/60 text-[#FACC15]':'border-[#242E3F] text-[#F1F5F9]'}`}><Star className="h-3.5 w-3.5"/>{t.profiles.favorites}</button>
          <button
            onClick={() => setShowAetherModal(true)}
            title={t.profiles.addWarpTitle}
            className="inline-flex h-9 min-w-0 items-center justify-center gap-1.5 rounded-md border border-[#242E3F] bg-[#0E131B] px-2 text-center text-[11px] font-medium leading-tight text-[#F1F5F9] hover:border-[#A3E635] disabled:opacity-60 sm:h-8.5 sm:shrink-0 sm:whitespace-nowrap sm:px-3 sm:text-xs"
          >
            <Cloud className="h-3.5 w-3.5 text-[#A3E635]" />
            <span>WARP (Aether)</span>
          </button>
          <button
            onClick={() => setShowImportModal(true)}
            className="chamfer-sm order-first col-span-2 inline-flex h-10 min-w-0 items-center justify-center gap-1.5 bg-[#A3E635] px-4 text-center font-display text-xs font-bold uppercase tracking-wide text-[#07090D] hover:bg-[#BEF264] sm:order-none sm:col-span-1 sm:h-8.5 sm:shrink-0 sm:whitespace-nowrap"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>{t.profiles.importSubscribe}</span>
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
                      {sub.userAgent} · {sub.nodeCount} {t.profiles.nodes} · {sub.lastUpdated}
                    </div>
                    <div className="mt-1 text-[10px] text-[#8B97AA]">
                      {t.profiles.country}: {subscriptionCountry(sub, nodes) === 'Mixed' ? t.profiles.mixed : subscriptionCountry(sub, nodes) ?? t.profiles.autoRunPing}
                      {sub.manualCountry ? ` (${t.profiles.manual})` : subscriptionCountry(sub, nodes) ? ` (${t.profiles.auto})` : ''}
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-1">
                    <button
                      onClick={() => onSyncSubscription(sub.id)}
                      className="rounded border border-[#242E3F] bg-[#07090D] px-2 py-1 text-[10px] font-medium text-[#CBD5E1] hover:border-[#A3E635] hover:text-[#A3E635]"
                      title={t.profiles.syncSubscription}
                    >
                      <RefreshCw className="h-3 w-3" />
                    </button>
                    <button
                      onClick={() => onDeleteSubscription(sub.id)}
                      className="rounded border border-[#242E3F] bg-[#07090D] px-2 py-1 text-[#6C7787] hover:border-[#EF4444]/60 hover:text-[#F87171]"
                      title={t.profiles.deleteSubscription}
                    >
                      <Trash2 className="h-3 w-3" />
                    </button>
                  </div>
                </div>
                <div className="flex gap-1.5">
                  <input
                    value={subCountryDraft[sub.id] ?? sub.manualCountry ?? ''}
                    onChange={(e)=>setSubCountryDraft((d)=>({...d,[sub.id]:e.target.value}))}
                    list="px2-country-suggestions"
                    placeholder={t.profiles.subscriptionCountryBlank}
                    aria-label={t.profiles.subscriptionCountry}
                    className="h-8 min-w-0 flex-1 rounded-md border border-[#242E3F] bg-[#07090D] px-2 text-[11px] text-[#F1F5F9] placeholder-[#5B677B] focus:border-[#A3E635] focus:outline-none"
                  />
                  <datalist id="px2-country-suggestions">
                    {COUNTRY_SUGGESTIONS.map((c) => <option key={c} value={c} />)}
                  </datalist>
                  <button
                    onClick={async()=>{ await api.setSubscriptionCountry(sub.id,(subCountryDraft[sub.id] ?? sub.manualCountry ?? '').trim() || null); onImportNodes(); }}
                    className="h-8 shrink-0 rounded-md border border-[#2F3C50] px-2.5 text-[11px] font-medium text-[#F1F5F9] hover:border-[#A3E635] hover:text-[#A3E635]"
                  >
                    Set country
                  </button>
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
            {visibleNodes.length} {t.profiles.endpoints}
          </span>
        </div>
      </section>

      {/* Profiles Table */}
      <div className="overflow-x-auto rounded-lg border border-[#242E3F] bg-[#0E131B]">
        <table className="w-full min-w-[760px] border-collapse text-xs">
          <thead>
            <tr className="border-b border-[#212A39] text-[10px] font-semibold uppercase tracking-wider text-[#6C7787]">
              <th className="px-4 py-2.5 text-start">{t.profiles.profile}</th>
              <th className="px-4 py-2.5 text-start">{t.profiles.protocolCore}</th>
              <th className="px-4 py-2.5 text-start">{t.profiles.source}</th>
              <th className="px-4 py-2.5 text-end">{t.profiles.tcping}</th>
              <th className="px-4 py-2.5 text-end">{t.profiles.realPing}</th>
              <th className="px-4 py-2.5 text-end">{t.profiles.loss}</th>
              <th className="px-4 py-2.5 text-end">{t.profiles.action}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1A2230]">
            {pingGroups
              ? pingGroups.map((group) => (
                  <React.Fragment key={group.band}>
                    <tr className="bg-[#0A0E14]">
                      <td colSpan={7} className={`px-4 py-1.5 font-display text-[10px] font-bold uppercase tracking-wider ${bandColor[group.band]}`}>
                        {bandLabel[group.band]} · {group.items.length}
                      </td>
                    </tr>
                    {group.items.map(renderNodeRow)}
                  </React.Fragment>
                ))
              : visibleNodes.map(renderNodeRow)}
            {visibleNodes.length === 0 && (
              <tr>
                <td colSpan={7} className="px-4 py-12 text-center">
                  <div className="flex flex-col items-center gap-3">
                    <p className="max-w-md text-xs leading-relaxed text-[#8B97AA]">
                      {nodes.length === 0
                        ? t.profiles.noProfiles
                        : t.profiles.noProfilesFilter}
                    </p>
                    {nodes.length === 0 && (
                      <div className="flex flex-wrap justify-center gap-2">
                        <button
                          onClick={() => setShowAetherModal(true)}
                          className="chamfer-sm inline-flex h-8.5 items-center gap-1.5 bg-[#A3E635] px-4 font-display text-xs font-bold uppercase tracking-wide text-[#07090D] hover:bg-[#BEF264]"
                        >
                          <Cloud className="h-3.5 w-3.5" />
                          {t.profiles.addWarpTitle}
                        </button>
                        <button
                          onClick={() => setShowImportModal(true)}
                          className="inline-flex h-8.5 items-center gap-1.5 rounded-md border border-[#242E3F] bg-[#0E131B] px-3 text-xs font-medium text-[#F1F5F9] hover:border-[#334155]"
                        >
                          <Plus className="h-3.5 w-3.5" />
                          {t.profiles.importSubscribe}
                        </button>
                      </div>
                    )}
                  </div>
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {showImportModal && (
        <ImportProfileModal
          onClose={() => setShowImportModal(false)}
          onImportNodes={onImportNodes}
        />
      )}

      {showAetherModal && (
        <AetherModal
          t={t}
          onClose={() => setShowAetherModal(false)}
          onSaved={(node) => onImportNodes([node])}
        />
      )}

      {editingNode && (
        <EditNodeModal
          t={t}
          node={editingNode}
          onClose={() => setEditingNode(null)}
          onSaved={(node) => onImportNodes([node])}
        />
      )}
    </div>
  );
};
