import React, { useMemo, useRef, useState } from 'react';
import {
  Check,
  Copy,
  FolderSearch,
  HardDrive,
  Plus,
  Radar,
  Terminal,
} from 'lucide-react';
import type { AppRuleState, ServiceApp } from '../types/proxy';
import { ServiceLogo, guessDomainFromName } from './ServiceLogo';
import { api } from '../api';

interface ScannerViewProps {
  services: ServiceApp[];
  appRules: Record<string, AppRuleState>;
  onRouteDetected: (existingIds: string[], newApps: ServiceApp[]) => void;
}

interface DetectedItem {
  id: string;
  name: string;
  exe: string;
  source: 'folder' | 'steam-manifest' | 'process';
  matchedService?: ServiceApp;
  steamAppId?: number;
  selected: boolean;
}

const POWERSHELL_CMD =
  'Get-Process | Where-Object { $_.Path } | Select-Object -Unique Name | Sort-Object Name';

export const ScannerView: React.FC<ScannerViewProps> = ({
  services,
  appRules,
  onRouteDetected,
}) => {
  const folderInputRef = useRef<HTMLInputElement | null>(null);
  const [detected, setDetected] = useState<DetectedItem[]>([]);
  const [scanSummary, setScanSummary] = useState<string>('');
  const [scanning, setScanning] = useState(false);
  const [tasklistText, setTasklistText] = useState('');
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [addedBanner, setAddedBanner] = useState('');
  const [errorText, setErrorText] = useState('');

  // Index executables & names for fast real matching
  const matchers = useMemo(() => {
    const byExe = new Map<string, ServiceApp>();
    const bySteamId = new Map<number, ServiceApp>();
    for (const s of services) {
      for (const exe of s.executables) {
        byExe.set(exe.toLowerCase(), s);
        byExe.set(exe.toLowerCase().replace(/\.exe$/i, ''), s);
      }
      if (s.steamAppId) bySteamId.set(s.steamAppId, s);
    }
    return { byExe, bySteamId };
  }, [services]);

  const handleFolderSelected = async (files: FileList | null) => {
    if (!files || files.length === 0) return;
    setScanning(true);
    setAddedBanner('');
    const found = new Map<string, DetectedItem>();
    let scannedCount = 0;

    for (const file of Array.from(files)) {
      scannedCount += 1;
      const lower = file.name.toLowerCase();

      // 1. Parse real Steam appmanifest_*.acf files
      if (lower.startsWith('appmanifest_') && lower.endsWith('.acf')) {
        try {
          const text = await file.text();
          const idMatch = text.match(/"appid"\s+"(\d+)"/i);
          const nameMatch = text.match(/"name"\s+"([^"]+)"/i);
          if (idMatch && nameMatch) {
            const appId = Number(idMatch[1]);
            const gameName = nameMatch[1];
            const matched = matchers.bySteamId.get(appId);
            const key = matched ? `svc-${matched.id}` : `steam-${appId}`;
            if (!found.has(key)) {
              found.set(key, {
                id: key,
                name: matched?.name || gameName,
                exe: matched?.executables[0] || `${gameName.replace(/[^a-zA-Z0-9]/g, '')}.exe`,
                source: 'steam-manifest',
                matchedService: matched,
                steamAppId: appId,
                selected: true,
              });
            }
          }
        } catch {
          // skip unreadable manifest
        }
        continue;
      }

      // 2. Match real Windows .exe files
      if (lower.endsWith('.exe')) {
        const matched = matchers.byExe.get(lower);
        if (matched) {
          const key = `svc-${matched.id}`;
          if (!found.has(key)) {
            found.set(key, {
              id: key,
              name: matched.name,
              exe: file.name,
              source: 'folder',
              matchedService: matched,
              steamAppId: matched.steamAppId,
              selected: true,
            });
          }
        }
      }
    }

    const list = Array.from(found.values());
    setDetected(list);
    setScanSummary(`Scanned ${scannedCount} file(s) · Found ${list.length} games & apps`);
    setScanning(false);
  };

  const handleAnalyzeProcessList = () => {
    const lines = tasklistText
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    if (lines.length === 0) return;
    setAddedBanner('');

    const found = new Map<string, DetectedItem>();
    for (const line of lines) {
      // Handle both `tasklist` CSV/table output and `Get-Process` plain names
      const token = line.split(/[\s,"]+/)[0]?.toLowerCase();
      if (!token || token.length < 2) continue;
      const cleanToken = token.replace(/\.exe$/i, '');
      const matched = matchers.byExe.get(token) || matchers.byExe.get(cleanToken);
      if (matched) {
        const key = `svc-${matched.id}`;
        if (!found.has(key)) {
          found.set(key, {
            id: key,
            name: matched.name,
            exe: matched.executables[0] || `${token}.exe`,
            source: 'process',
            matchedService: matched,
            steamAppId: matched.steamAppId,
            selected: true,
          });
        }
      }
    }

    const list = Array.from(found.values());
    setDetected(list);
    setScanSummary(`Analyzed ${lines.length} process line(s) · Matched ${list.length} known apps`);
  };

  const handleCopyCommand = async () => {
    try {
      await navigator.clipboard.writeText(POWERSHELL_CMD);
    } catch {
      // ignore
    }
    setCopiedCmd(true);
    window.setTimeout(() => setCopiedCmd(false), 1500);
  };

  const handleToggleItem = (id: string) => {
    setDetected((prev) =>
      prev.map((item) => (item.id === id ? { ...item, selected: !item.selected } : item)),
    );
  };

  const handleApplySelected = () => {
    const picked = detected.filter((d) => d.selected);
    const existingIds: string[] = [];
    const newApps: ServiceApp[] = [];

    for (const item of picked) {
      if (item.matchedService) {
        existingIds.push(item.matchedService.id);
      } else {
        newApps.push({
          id: `scanned-${item.steamAppId || Date.now()}-${Math.random().toString(36).slice(2, 5)}`,
          name: item.name,
          category: 'games',
          logoKey: item.name.toLowerCase().replace(/[^a-z0-9]/g, ''),
          brandColor: '#A3E635',
          executables: [item.exe],
          domains: [guessDomainFromName(item.name)].filter(Boolean),
          steamAppId: item.steamAppId,
          udpRecommended: true,
          isCustom: true,
        });
      }
    }

    onRouteDetected(existingIds, newApps);
    setAddedBanner(`Added & routed ${existingIds.length + newApps.length} detected item(s) to your Split Tunnel!`);
  };

  const handleAutoDetect = async () => {
    setScanning(true);
    setAddedBanner('');
    setErrorText('');
    try {
      const found = await api.detectApps(services);
      const list: DetectedItem[] = found.map((a) => {
        const matched = services.find((s) => s.id === a.matchedServiceId);
        return {
          id: a.id,
          name: a.name,
          exe: a.executable,
          source: a.running ? 'process' : 'folder',
          matchedService: matched,
          steamAppId: matched?.steamAppId,
          selected: true,
        };
      });
      setDetected(list);
      setScanSummary(
        `Auto-scan: ${list.filter((d) => d.source === 'process').length} running · ${list.length} total known app(s) matched`,
      );
    } catch (e) {
      setErrorText(String(e));
    } finally {
      setScanning(false);
    }
  };

  const selectedCount = detected.filter((d) => d.selected).length;

  return (
    <div className="space-y-4">
      <div>
        <h1 className="font-display text-xl font-bold uppercase tracking-wide text-[#F1F5F9]">
          PC Game & App Scanner
        </h1>
        <p className="text-xs text-[#8B97AA]">
          Scan your real Steam library, game folders, or running Windows processes to detect games, Discord, launchers, and AI apps automatically.
        </p>
      </div>

      {/* One-click backend auto-scan (running processes + installed executables) */}
      <button
        onClick={() => void handleAutoDetect()}
        disabled={scanning}
        className="chamfer-sm inline-flex h-10 items-center gap-2 bg-[#A3E635] px-5 font-display text-xs font-bold uppercase tracking-wider text-[#07090D] hover:bg-[#BEF264] disabled:opacity-60"
      >
        <Radar className="h-4 w-4" />
        <span>{scanning ? 'Scanning PC…' : 'Auto-Detect Running & Installed Apps'}</span>
      </button>

      {errorText && (
        <div className="rounded-md border border-[#EF4444]/40 bg-[#EF4444]/10 px-3 py-2 text-xs text-[#FCA5A5]">
          {errorText}
        </div>
      )}

      {/* Two Real Client-Side Scan Methods */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* Method 1: Folder / Steamapps Scan */}
        <section className="chamfer-card panel-ridge flex flex-col justify-between gap-4 border border-[#242E3F] bg-[#0E131B] p-5">
          <div className="space-y-2">
            <div className="flex items-center gap-2 font-display text-sm font-bold uppercase tracking-wide text-[#A3E635]">
              <FolderSearch className="h-4 w-4" />
              <span>Scan Installed Folder / Steam Library</span>
            </div>
            <p className="text-xs leading-relaxed text-[#9BA6B6]">
              Select your <span className="font-mono text-[#E2E8F0]">steamapps</span>,{' '}
              <span className="font-mono text-[#E2E8F0]">Epic Games</span>,{' '}
              <span className="font-mono text-[#E2E8F0]">Riot Games</span>, or{' '}
              <span className="font-mono text-[#E2E8F0]">Program Files</span> folder.
              px2proxy reads real <span className="font-mono text-[#A3E635]">.exe</span> names and{' '}
              <span className="font-mono text-[#A3E635]">appmanifest_*.acf</span> Steam manifests directly on your PC.
            </p>
          </div>

          <div>
            <input
              ref={folderInputRef}
              type="file"
              webkitdirectory="true"
              multiple
              className="hidden"
              onChange={(e) => handleFolderSelected(e.target.files)}
            />
            <button
              onClick={() => folderInputRef.current?.click()}
              disabled={scanning}
              className="chamfer-sm inline-flex h-10 w-full items-center justify-center gap-2 bg-[#A3E635] px-4 font-display text-xs font-bold uppercase tracking-wider text-[#07090D] hover:bg-[#BEF264] disabled:opacity-60"
            >
              <HardDrive className="h-4 w-4" />
              <span>{scanning ? 'Scanning Files...' : 'Choose PC Folder to Scan'}</span>
            </button>
          </div>
        </section>

        {/* Method 2: Paste Windows tasklist / PowerShell Get-Process */}
        <section className="chamfer-card panel-ridge flex flex-col gap-3 border border-[#242E3F] bg-[#0E131B] p-5">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-display text-sm font-bold uppercase tracking-wide text-[#38BDF8]">
              <Terminal className="h-4 w-4" />
              <span>Import Running Windows Processes</span>
            </div>
            <button
              onClick={handleCopyCommand}
              className="inline-flex items-center gap-1 rounded border border-[#242E3F] bg-[#07090D] px-2.5 py-1 font-mono text-[10px] text-[#CBD5E1] hover:border-[#38BDF8]"
            >
              {copiedCmd ? <Check className="h-3 w-3 text-[#A3E635]" /> : <Copy className="h-3 w-3" />}
              <span>{copiedCmd ? 'Copied' : 'Copy PS Command'}</span>
            </button>
          </div>

          <textarea
            rows={4}
            dir="ltr"
            value={tasklistText}
            onChange={(e) => setTasklistText(e.target.value)}
            placeholder={`Paste output of tasklist or Get-Process, e.g.:\nVALORANT-Win64-Shipping.exe\ncs2.exe\nproject8.exe\nNeedForSpeedUnbound.exe\nDiscord.exe\nSpotify.exe`}
            className="w-full rounded-md border border-[#242E3F] bg-[#07090D] p-2.5 font-mono text-[11px] text-[#F1F5F9] placeholder-[#5B677B] focus:border-[#38BDF8] focus:outline-none"
          />

          <button
            onClick={handleAnalyzeProcessList}
            className="chamfer-sm h-9 border border-[#38BDF8]/50 bg-[#0E2030] font-display text-xs font-bold uppercase tracking-wide text-[#38BDF8] hover:bg-[#143048]"
          >
            Detect Games & Apps
          </button>
        </section>
      </div>

      {/* Results Banner */}
      {addedBanner && (
        <div className="rounded-lg border border-[#A3E635]/40 bg-[#121C14] px-4 py-2.5 text-xs font-medium text-[#A3E635]">
          {addedBanner}
        </div>
      )}

      {/* Detected List */}
      {detected.length > 0 && (
        <section className="chamfer-card panel-ridge border border-[#242E3F] bg-[#0E131B] p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="font-display text-sm font-bold uppercase tracking-wide text-[#F1F5F9]">
                Detected Installations ({detected.length})
              </h2>
              <p className="text-[11px] text-[#8B97AA]">{scanSummary}</p>
            </div>
            <button
              onClick={handleApplySelected}
              disabled={selectedCount === 0}
              className="chamfer-sm inline-flex h-8.5 items-center gap-1.5 bg-[#A3E635] px-4 font-display text-xs font-bold uppercase tracking-wide text-[#07090D] hover:bg-[#BEF264] disabled:opacity-40"
            >
              <Plus className="h-3.5 w-3.5" />
              <span>Route Selected ({selectedCount})</span>
            </button>
          </div>

          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {detected.map((item) => {
              const alreadyRouted = item.matchedService
                ? appRules[item.matchedService.id]?.action === 'proxy'
                : false;
              return (
                <button
                  key={item.id}
                  onClick={() => handleToggleItem(item.id)}
                  className={`flex items-center gap-3 rounded-lg border p-2.5 text-start transition-colors ${
                    item.selected
                      ? 'border-[#A3E635]/60 bg-[#131C14]'
                      : 'border-[#1E2736] bg-[#07090D] opacity-65'
                  }`}
                >
                  <ServiceLogo
                    logoKey={item.matchedService?.logoKey || item.name}
                    brandColor={item.matchedService?.brandColor || '#A3E635'}
                    name={item.name}
                    domain={item.matchedService?.domains[0]}
                    iconSlug={item.matchedService?.iconSlug}
                    steamAppId={item.steamAppId}
                    size="md"
                  />
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-xs font-semibold text-[#F1F5F9]">
                      {item.name}
                    </div>
                    <div className="truncate font-mono text-[10px] text-[#6C7787]">
                      {item.exe} · {alreadyRouted ? 'Already routed' : item.source}
                    </div>
                  </div>
                </button>
              );
            })}
          </div>
        </section>
      )}
    </div>
  );
};
