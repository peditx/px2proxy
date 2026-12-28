import React, { useEffect, useState } from 'react';
import { Download, RotateCcw } from 'lucide-react';
import type { CoreEngine, Language, ProxySettings } from '../types/proxy';
import type { TranslationDict } from '../data/i18n';
import { api, isRemote } from '../api';

// Tunnel cores the user can download (backend `install_core_cmd` ids).
const CORE_ROWS = [
  { id: 'sing-box', label: 'sing-box', match: 'singbox', needs: 'Hysteria2, WireGuard, TUN mode' },
  { id: 'xray', label: 'Xray-core', match: 'xray', needs: 'VLESS, VMess, Trojan' },
  { id: 'aether', label: 'Aether (WARP)', match: 'aether', needs: 'Cloudflare WARP — no server needed' },
  { id: 'pattn', label: 'PattN (Xray)', match: 'pattn', needs: 'Unencrypted VLESS/Trojan + cipherSuites' },
];

interface SettingsViewProps {
  t: TranslationDict;
  settings: ProxySettings;
  admin: boolean;
  onRestartAdmin: () => void;
  onUpdateSettings: (patch: Partial<ProxySettings>) => void;
  onExportBackup: () => void;
  onResetDefaults: () => void;
}

function ToggleRow({
  title,
  desc,
  checked,
  onChange,
}: {
  title: string;
  desc?: string;
  checked: boolean;
  onChange: () => void;
}) {
  return (
    <div className="flex items-center justify-between gap-4 border-b border-[#232B36]/80 py-3 last:border-b-0">
      <div className="min-w-0">
        <div className="text-xs font-semibold text-[#F1F5F9]">{title}</div>
        {desc && <p className="mt-0.5 text-[11px] text-[#9BA6B6]">{desc}</p>}
      </div>
      <button
        role="switch"
        aria-checked={checked}
        onClick={onChange}
        className={`relative inline-flex h-5.5 w-10 shrink-0 cursor-pointer items-center rounded-full border transition-colors ${
          checked
            ? 'border-[#A3E635] bg-[#A3E635]'
            : 'border-[#313C4B] bg-[#0B0D10]'
        }`}
      >
        <span
          className={`inline-block h-3.5 w-3.5 transform rounded-full transition-transform ${
            checked
              ? 'translate-x-5 bg-[#0B0D10] rtl:-translate-x-5'
              : 'translate-x-0.5 bg-[#6C7787] rtl:-translate-x-0.5'
          }`}
        />
      </button>
    </div>
  );
}

export const SettingsView: React.FC<SettingsViewProps> = ({
  t,
  settings,
  admin,
  onRestartAdmin,
  onUpdateSettings,
  onExportBackup,
  onResetDefaults,
}) => {
  const [resetDone, setResetDone] = useState(false);
  const [cores, setCores] = useState<Array<{ engine: string; bin: string; installed: boolean; path: string | null }>>([]);
  const [installing, setInstalling] = useState<string | null>(null);
  const [coreMsg, setCoreMsg] = useState('');
  // Text/number settings commit on blur/Enter, not per keystroke: the
  // backend validates them (and reconnects if connected), so intermediate
  // values like "2" while typing "2080" must never be sent.
  const [localHostText, setLocalHostText] = useState(settings.localHost);
  const [localPortText, setLocalPortText] = useState(String(settings.localPort));
  const [tunAddressText, setTunAddressText] = useState(settings.tunAddress);
  useEffect(() => setLocalHostText(settings.localHost), [settings.localHost]);
  useEffect(() => setLocalPortText(String(settings.localPort)), [settings.localPort]);
  useEffect(() => setTunAddressText(settings.tunAddress), [settings.tunAddress]);
  const [remoteDnsText, setRemoteDnsText] = useState(settings.remoteDns);
  const [directDnsText, setDirectDnsText] = useState(settings.directDns);
  useEffect(() => setRemoteDnsText(settings.remoteDns), [settings.remoteDns]);
  useEffect(() => setDirectDnsText(settings.directDns), [settings.directDns]);
  const commitOnEnter = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter') e.currentTarget.blur();
  };

  const refreshCores = () => {
    void api.coreStatus().then(setCores).catch(() => undefined);
  };
  useEffect(refreshCores, []);

  const handleInstallCore = async (engine: string) => {
    setInstalling(engine);
    setCoreMsg('');
    try {
      const path = await api.installCore(engine);
      setCoreMsg(`Installed → ${path}`);
    } catch (e) {
      setCoreMsg(String(e));
    } finally {
      setInstalling(null);
      refreshCores();
    }
  };

  const handleReset = () => {
    onResetDefaults();
    setResetDone(true);
    window.setTimeout(() => setResetDone(false), 1800);
  };

  return (
    <div className="space-y-4">
      <div>
        <h1 className="font-display text-xl font-bold text-[#F1F5F9]">{t.settings.title}</h1>
        <p className="text-xs text-[#9BA6B6]">{t.settings.subtitle}</p>
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        {/* 1. Language & Interface */}
        <section className="rounded-xl border border-[#232B36] bg-[#11151B] p-4">
          <h2 className="font-display text-sm font-semibold text-[#F1F5F9]">
            {t.settings.secGeneral}
          </h2>
          <p className="mt-0.5 text-[11px] text-[#9BA6B6]">{t.settings.languageDesc}</p>
          <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
            {(
              [
                { id: 'en', label: 'English' },
                { id: 'fa', label: 'فارسی (RTL)' },
                { id: 'ru', label: 'Русский' },
                { id: 'zh', label: '简体中文' },
              ] as Array<{ id: Language; label: string }>
            ).map((lang) => {
              const active = settings.language === lang.id;
              return (
                <button
                  key={lang.id}
                  onClick={() => onUpdateSettings({ language: lang.id })}
                  className={`h-9 rounded-lg border text-xs font-semibold transition-colors ${
                    active
                      ? 'border-[#A3E635] bg-[#A3E635] text-[#0B0D10]'
                      : 'border-[#232B36] bg-[#0B0D10] text-[#9BA6B6] hover:text-[#F1F5F9]'
                  }`}
                >
                  {lang.label}
                </button>
              );
            })}
          </div>
        </section>

        {/* 2. Core & Virtual Adapter (Wintun / WinDivert) */}
        <section className="rounded-xl border border-[#232B36] bg-[#11151B] p-4 space-y-3">
          <h2 className="font-display text-sm font-semibold text-[#F1F5F9]">
            {t.settings.secTunnel}
          </h2>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-[11px] text-[#9BA6B6]">{t.settings.coreEngine}</label>
              <select
                value={settings.coreEngine}
                onChange={(e) => onUpdateSettings({ coreEngine: e.target.value as CoreEngine })}
                className="mt-1 h-9 w-full rounded-lg border border-[#232B36] bg-[#0B0D10] px-2.5 font-mono text-xs text-[#F1F5F9] focus:border-[#A3E635] focus:outline-none"
              >
                <option value="sing-box">sing-box</option>
                <option value="xray">Xray-core</option>
                <option value="hysteria2">Hysteria 2</option>
                <option value="wireguard">WireGuard</option>
                <option value="aether">Aether (WARP)</option>
                <option value="pattn">PattN (Xray)</option>
              </select>
            </div>
            <div>
              <label className="block text-[11px] text-[#9BA6B6]">{t.settings.tunMode}</label>
              <select
                value={settings.tunMode}
                onChange={(e) =>
                  onUpdateSettings({
                    tunMode: e.target.value as ProxySettings['tunMode'],
                  })
                }
                className="mt-1 h-9 w-full rounded-lg border border-[#232B36] bg-[#0B0D10] px-2.5 font-mono text-xs text-[#F1F5F9] focus:border-[#A3E635] focus:outline-none"
              >
                <option value="wintun">Wintun (Layer 3)</option>
                <option value="windivert">WinDivert (Process)</option>
                <option value="system-proxy">System Proxy</option>
              </select>
            </div>
            <div>
              <label className="block text-[11px] text-[#9BA6B6]">{t.settings.localHost}</label>
              <input
                type="text"
                dir="ltr"
                value={localHostText}
                onChange={(e) => setLocalHostText(e.target.value)}
                onBlur={() => {
                  if (localHostText !== settings.localHost)
                    onUpdateSettings({ localHost: localHostText.trim() });
                }}
                onKeyDown={commitOnEnter}
                className="mt-1 h-9 w-full rounded-lg border border-[#232B36] bg-[#0B0D10] px-2.5 font-mono text-xs text-[#F1F5F9] focus:border-[#A3E635] focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-[11px] text-[#9BA6B6]">{t.settings.localPort}</label>
              <input
                type="number"
                dir="ltr"
                min={1024}
                max={65535}
                value={localPortText}
                onChange={(e) => setLocalPortText(e.target.value)}
                onBlur={() => {
                  const port = Number(localPortText);
                  if (port !== settings.localPort) onUpdateSettings({ localPort: port });
                }}
                onKeyDown={commitOnEnter}
                className="mt-1 h-9 w-full rounded-lg border border-[#232B36] bg-[#0B0D10] px-2.5 font-mono text-xs tnum text-[#F1F5F9] focus:border-[#A3E635] focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-[11px] text-[#9BA6B6]">{t.settings.tunAddress}</label>
              <input
                type="text"
                dir="ltr"
                value={tunAddressText}
                onChange={(e) => setTunAddressText(e.target.value)}
                onBlur={() => {
                  if (tunAddressText !== settings.tunAddress)
                    onUpdateSettings({ tunAddress: tunAddressText.trim() });
                }}
                onKeyDown={commitOnEnter}
                className="mt-1 h-9 w-full rounded-lg border border-[#232B36] bg-[#0B0D10] px-2.5 font-mono text-xs tnum text-[#F1F5F9] focus:border-[#A3E635] focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-[11px] text-[#9BA6B6]">{t.settings.tunMtu}</label>
              <select
                value={settings.tunMtu}
                onChange={(e) => onUpdateSettings({ tunMtu: Number(e.target.value) })}
                className="mt-1 h-9 w-full rounded-lg border border-[#232B36] bg-[#0B0D10] px-2.5 font-mono text-xs tnum text-[#F1F5F9] focus:border-[#A3E635] focus:outline-none"
              >
                <option value={1400}>1400 (Gaming)</option>
                <option value={1420}>1420 (WireGuard)</option>
                <option value={1500}>1500 (Standard)</option>
              </select>
            </div>
          </div>
          {settings.tunMode === 'system-proxy' && (
            <p className="text-[11px] leading-relaxed text-[#9BA6B6]">
              {t.settings.systemProxyHint}
            </p>
          )}
          <ToggleRow
            title={t.settings.autoReset}
            desc={t.settings.autoResetDesc}
            checked={settings.autoResetListener}
            onChange={() =>
              onUpdateSettings({ autoResetListener: !settings.autoResetListener })
            }
          />

          {/* Tunnel cores: status + one-click download from GitHub releases */}
          <div className="space-y-2 border-t border-[#232B36]/80 pt-3">
            <div className="text-[11px] font-semibold uppercase tracking-wide text-[#9BA6B6]">
              Tunnel Cores
            </div>
            {CORE_ROWS.map((row) => {
              const st = cores.find((c) => c.engine.toLowerCase() === row.match);
              return (
                <div key={row.id} className="flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="font-mono text-xs text-[#F1F5F9]">{row.label}</div>
                    <div className="truncate text-[10px] text-[#6C7787]">
                      {st?.installed
                        ? st.path || 'installed'
                        : `not installed — ${row.needs}`}
                    </div>
                  </div>
                  <button
                    onClick={() => void handleInstallCore(row.id)}
                    disabled={installing !== null}
                    className="chamfer-sm inline-flex h-8 shrink-0 items-center gap-1.5 border border-[#A3E635]/50 bg-[#121A13] px-3 font-display text-[10px] font-bold uppercase tracking-wide text-[#A3E635] hover:bg-[#182214] disabled:opacity-50"
                  >
                    <Download className="h-3 w-3" />
                    <span>
                      {installing === row.id
                        ? 'Downloading…'
                        : st?.installed
                          ? 'Reinstall'
                          : 'Install'}
                    </span>
                  </button>
                </div>
              );
            })}
            {coreMsg && <div className="break-all font-mono text-[10px] text-[#9BA6B6]">{coreMsg}</div>}
          </div>
        </section>

        {/* 3. DNS, IPv6 & Protection */}
        <section className="rounded-xl border border-[#232B36] bg-[#11151B] p-4">
          <h2 className="mb-2 font-display text-sm font-semibold text-[#F1F5F9]">
            {t.settings.secDnsProtection}
          </h2>
          <div className="mb-3 grid grid-cols-2 gap-3">
            <div>
              <label className="block text-[11px] text-[#9BA6B6]">{t.settings.dnsMode}</label>
              <select
                value={settings.dnsMode}
                onChange={(e) =>
                  onUpdateSettings({
                    dnsMode: e.target.value as ProxySettings['dnsMode'],
                  })
                }
                className="mt-1 h-9 w-full rounded-lg border border-[#232B36] bg-[#0B0D10] px-2.5 text-xs text-[#F1F5F9] focus:border-[#A3E635] focus:outline-none"
              >
                <option value="split-dns">Split DNS</option>
                <option value="remote-dns">Remote DoH</option>
                <option value="direct-dns">Direct DNS</option>
              </select>
            </div>
            <div>
              <label className="block text-[11px] text-[#9BA6B6]">{t.settings.remoteDns}</label>
              <input
                type="text"
                dir="ltr"
                value={remoteDnsText}
                onChange={(e) => setRemoteDnsText(e.target.value)}
                onBlur={() => {
                  if (remoteDnsText !== settings.remoteDns)
                    onUpdateSettings({ remoteDns: remoteDnsText.trim() });
                }}
                onKeyDown={commitOnEnter}
                className="mt-1 h-9 w-full rounded-lg border border-[#232B36] bg-[#0B0D10] px-2.5 font-mono text-xs text-[#F1F5F9] focus:border-[#A3E635] focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-[11px] text-[#9BA6B6]">{t.settings.directDns}</label>
              <input
                type="text"
                dir="ltr"
                value={directDnsText}
                onChange={(e) => setDirectDnsText(e.target.value)}
                onBlur={() => {
                  if (directDnsText !== settings.directDns)
                    onUpdateSettings({ directDns: directDnsText.trim() });
                }}
                onKeyDown={commitOnEnter}
                className="mt-1 h-9 w-full rounded-lg border border-[#232B36] bg-[#0B0D10] px-2.5 font-mono text-xs text-[#F1F5F9] focus:border-[#A3E635] focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-[11px] text-[#9BA6B6]">
                {t.settings.directDnsStrategy}
              </label>
              <select
                value={settings.directDnsStrategy}
                onChange={(e) =>
                  onUpdateSettings({
                    directDnsStrategy: e.target.value as ProxySettings['directDnsStrategy'],
                  })
                }
                className="mt-1 h-9 w-full rounded-lg border border-[#232B36] bg-[#0B0D10] px-2.5 font-mono text-xs text-[#F1F5F9] focus:border-[#A3E635] focus:outline-none"
              >
                <option value="tcp-udp">TCP + UDP</option>
                <option value="udp">UDP</option>
                <option value="tcp">TCP</option>
              </select>
            </div>
          </div>
          <p className="mb-3 text-[11px] leading-relaxed text-[#9BA6B6]">{t.settings.dnsHint}</p>

          <ToggleRow
            title={t.settings.udpQuic}
            desc={t.settings.udpQuicDesc}
            checked={settings.udpQuicForward}
            onChange={() => onUpdateSettings({ udpQuicForward: !settings.udpQuicForward })}
          />
          <ToggleRow
            title={t.settings.lanBypass}
            desc={t.settings.lanBypassDesc}
            checked={settings.lanBypass}
            onChange={() => onUpdateSettings({ lanBypass: !settings.lanBypass })}
          />
          <ToggleRow
            title={t.settings.ipv6Block}
            desc={t.settings.ipv6BlockDesc}
            checked={settings.ipv6Protection}
            onChange={() => onUpdateSettings({ ipv6Protection: !settings.ipv6Protection })}
          />
          <ToggleRow
            title={t.settings.killSwitch}
            desc={t.settings.killSwitchDesc}
            checked={settings.killSwitch}
            onChange={() => onUpdateSettings({ killSwitch: !settings.killSwitch })}
          />
          <ToggleRow
            title={t.settings.stripDefaultRoute}
            desc={t.settings.stripDefaultRouteDesc}
            checked={settings.stripDefaultRouteInSplit}
            onChange={() =>
              onUpdateSettings({
                stripDefaultRouteInSplit: !settings.stripDefaultRouteInSplit,
              })
            }
          />
        </section>

        {/* 4. Connectivity Health Check & Windows System / Tray */}
        <div className="space-y-4">
          <section className="rounded-xl border border-[#232B36] bg-[#11151B] p-4">
            <h2 className="mb-2 font-display text-sm font-semibold text-[#F1F5F9]">
              {t.settings.secHealth}
            </h2>
            <div className="mb-3 grid grid-cols-2 gap-3">
              <div>
                <label className="block text-[11px] text-[#9BA6B6]">{t.settings.healthHost}</label>
                <input
                  type="text"
                  dir="ltr"
                  value={settings.healthCheckHost}
                  onChange={(e) => onUpdateSettings({ healthCheckHost: e.target.value })}
                  className="mt-1 h-9 w-full rounded-lg border border-[#232B36] bg-[#0B0D10] px-2.5 font-mono text-xs text-[#F1F5F9] focus:border-[#A3E635] focus:outline-none"
                />
              </div>
              <div>
                <label className="block text-[11px] text-[#9BA6B6]">
                  {t.settings.healthInterval}
                </label>
                <input
                  type="number"
                  dir="ltr"
                  min={5}
                  max={300}
                  value={settings.healthCheckIntervalSec}
                  onChange={(e) =>
                    onUpdateSettings({
                      healthCheckIntervalSec: Number(e.target.value) || 30,
                    })
                  }
                  className="mt-1 h-9 w-full rounded-lg border border-[#232B36] bg-[#0B0D10] px-2.5 font-mono text-xs tnum text-[#F1F5F9] focus:border-[#A3E635] focus:outline-none"
                />
              </div>
            </div>
            <ToggleRow
              title={t.settings.healthEnabled}
              checked={settings.healthCheckEnabled}
              onChange={() =>
                onUpdateSettings({ healthCheckEnabled: !settings.healthCheckEnabled })
              }
            />
            <ToggleRow
              title={t.settings.autoReconnect}
              checked={settings.autoReconnect}
              onChange={() => onUpdateSettings({ autoReconnect: !settings.autoReconnect })}
            />
          </section>

          <section className="rounded-xl border border-[#232B36] bg-[#11151B] p-4">
            <h2 className="mb-2 font-display text-sm font-semibold text-[#F1F5F9]">
              {t.settings.secSystem}
            </h2>
            <ToggleRow
              title={t.settings.startWithWindows}
              checked={settings.startWithWindows}
              onChange={() => onUpdateSettings({ startWithWindows: !settings.startWithWindows })}
            />
            <ToggleRow
              title={t.settings.minimizeToTray}
              checked={settings.minimizeToTray}
              onChange={() => onUpdateSettings({ minimizeToTray: !settings.minimizeToTray })}
            />
            <ToggleRow
              title={t.settings.trayNotifications}
              checked={settings.trayNotifications}
              onChange={() =>
                onUpdateSettings({ trayNotifications: !settings.trayNotifications })
              }
            />
            <ToggleRow
              title={t.settings.runAsAdmin}
              checked={settings.runAsAdmin}
              onChange={() => onUpdateSettings({ runAsAdmin: !settings.runAsAdmin })}
            />
            <div className="flex items-center justify-between gap-4 border-b border-[#232B36]/80 py-3">
              <div className="min-w-0">
                <div className="text-xs font-semibold text-[#F1F5F9]">{t.settings.adminStatus}</div>
                <p className="mt-0.5 text-[11px] text-[#9BA6B6]">
                  {admin ? t.settings.adminRunning : t.settings.adminNotRunning}
                </p>
              </div>
              {!admin && !isRemote && (
                <button
                  onClick={onRestartAdmin}
                  className="chamfer-sm inline-flex h-8 shrink-0 items-center gap-1.5 border border-[#A3E635]/50 bg-[#121A13] px-3 font-display text-[10px] font-bold uppercase tracking-wide text-[#A3E635] hover:bg-[#182214]"
                >
                  {t.settings.restartAsAdmin}
                </button>
              )}
            </div>
            <ToggleRow
              title={t.settings.autoCheckUpdates}
              checked={settings.autoCheckUpdates}
              onChange={() => onUpdateSettings({ autoCheckUpdates: !settings.autoCheckUpdates })}
            />
            <ToggleRow
              title={t.settings.sanitizeLogs}
              checked={settings.sanitizeLogs}
              onChange={() => onUpdateSettings({ sanitizeLogs: !settings.sanitizeLogs })}
            />
          </section>

          <section className="rounded-xl border border-[#232B36] bg-[#11151B] p-4">
            <h2 className="font-display text-sm font-semibold text-[#F1F5F9]">
              {t.settings.secBackup}
            </h2>
            <div className="mt-3 flex flex-wrap items-center gap-2.5">
              <button
                onClick={onExportBackup}
                className="inline-flex h-8.5 items-center gap-1.5 rounded-lg bg-[#A3E635] px-3.5 text-xs font-semibold text-[#0B0D10] hover:bg-[#BEF264]"
              >
                <Download className="h-3.5 w-3.5" />
                <span>{t.settings.exportBackup}</span>
              </button>
              <button
                onClick={handleReset}
                className="inline-flex h-8.5 items-center gap-1.5 rounded-lg border border-[#232B36] px-3.5 text-xs font-medium text-[#9BA6B6] hover:border-[#EF4444]/60 hover:text-[#FCA5A5]"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                <span>{t.settings.resetDefaults}</span>
              </button>
              {resetDone && (
                <span className="text-xs text-[#A3E635]">{t.settings.resetDone}</span>
              )}
            </div>
          </section>
        </div>
      </div>
    </div>
  );
};
