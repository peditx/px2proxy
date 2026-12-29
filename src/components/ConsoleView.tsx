import React, { useCallback, useEffect, useState } from 'react';
import { Check, Copy, Gamepad2, Info, Wifi, WifiOff } from 'lucide-react';
import { api, type ConsoleStatus } from '../api';
import type { ProxyNode, ProxySettings } from '../types/proxy';

interface ConsoleViewProps {
  settings: ProxySettings;
  nodes: ProxyNode[];
  activeNodeId: string;
  onUpdateSettings: (patch: Partial<ProxySettings>) => void;
}

const STR = {
  en: {
    title: 'Consoles (PS / Xbox)',
    desc: 'An isolated console core in its own process and ports. It is off by default and, only when you enable it, dials the selected config SOCKS. It never changes the main engine, routes, TUN or WinDivert rules.',
    enable: 'Enable console core',
    running: 'Running',
    stopped: 'Stopped',
    config: 'Config for consoles',
    followActive: 'Follow active config',
    httpPort: 'HTTP proxy port',
    dnsPort: 'DNS port',
    apply: 'Apply',
    pcAddress: 'PC address on your LAN',
    noHost: 'No LAN address detected yet. Connect the PC to the same network as the console.',
    copy: 'Copy',
    copied: 'Copied',
    upstreamReady: 'Selected config SOCKS is up.',
    upstreamWaiting:
      'Selected config SOCKS is not up yet. Connect px2proxy with that config active (or assigned to an enabled app) first.',
    dnsTitle: 'DNS setup (recommended first)',
    dnsBody:
      'On the console choose manual DNS. Primary DNS = the PC address above. Secondary DNS = 1.1.1.1 only as a fallback; if the console uses the secondary, name resolution bypasses px2proxy. DNS helps sign-in/services that check region by resolver, but it does not tunnel gameplay traffic.',
    psTitle: 'PlayStation 4 / 5',
    psSteps:
      'Settings → Network → Settings → Set Up Internet Connection → your network → Advanced Settings → DNS Settings: Manual → Primary DNS = PC address. For the HTTP proxy instead: Proxy Server: Use → Address = PC address, Port = HTTP proxy port above.',
    xboxTitle: 'Xbox One / Series X|S',
    xboxSteps:
      'Settings → General → Network settings → Advanced settings → DNS settings → Manual → Primary DNS = PC address. Xbox has no system HTTP-proxy field, so use DNS there; the HTTP proxy is for PlayStation and other devices that expose one.',
    limitsTitle: 'Important limits',
    limits:
      'HTTP proxy carries TCP only. DNS only resolves names. Neither carries console gameplay UDP, voice UDP or NAT traversal, so region-locked gameplay can still fail even when sign-in/store/downloads work. Keep the PC awake, on the same LAN, and do not port-forward these ports.',
    dnsPortNote:
      'Consoles cannot enter a DNS port, so DNS defaults to 53. If DNS shows stopped, port 53 is busy or the app needs admin rights; HTTP can still run.',
  },
  fa: {
    title: 'کنسول‌ها (PS / Xbox)',
    desc: 'کر کنسول کاملاً ایزوله است: پروسس و پورت‌های خودش را دارد، به‌صورت پیش‌فرض خاموش است و فقط وقتی روشنش می‌کنی به SOCKS کانفیگ انتخابی وصل می‌شود. موتور اصلی، روت‌ها، TUN و قانون‌های WinDivert را تغییر نمی‌دهد.',
    enable: 'فعال‌کردن کر کنسول',
    running: 'در حال اجرا',
    stopped: 'متوقف',
    config: 'کانفیگ کنسول‌ها',
    followActive: 'دنبال‌کردن کانفیگ فعال',
    httpPort: 'پورت HTTP proxy',
    dnsPort: 'پورت DNS',
    apply: 'اعمال',
    pcAddress: 'آدرس کامپیوتر روی شبکه‌ی داخلی',
    noHost: 'هنوز آدرس شبکه‌ی داخلی شناسایی نشده. کامپیوتر را به همان شبکه‌ی کنسول وصل کن.',
    copy: 'کپی',
    copied: 'کپی شد',
    upstreamReady: 'SOCKS کانفیگ انتخابی بالاست.',
    upstreamWaiting:
      'SOCKS کانفیگ انتخابی هنوز بالا نیست. اول px2proxy را با همان کانفیگ به‌عنوان کانفیگ فعال (یا اختصاص‌یافته به یک اپ فعال) وصل کن.',
    dnsTitle: 'تنظیم DNS (اول این را امتحان کن)',
    dnsBody:
      'روی کنسول DNS دستی را انتخاب کن. DNS اصلی = آدرس کامپیوتر در بالا. DNS دوم را فقط برای جایگزین 1.1.1.1 بگذار؛ اگر کنسول از دومی استفاده کند، حل نام از px2proxy رد نمی‌شود. DNS برای لاگین و سرویس‌هایی که منطقه را از روی resolver چک می‌کنند کمک می‌کند، ولی ترافیک گیم‌پلی را تونل نمی‌کند.',
    psTitle: 'PlayStation 4 / 5',
    psSteps:
      'Settings ← Network ← Settings ← Set Up Internet Connection ← شبکه‌ات ← Advanced Settings ← DNS Settings: Manual ← Primary DNS = آدرس کامپیوتر. برای HTTP proxy به‌جای آن: Proxy Server: Use ← Address = آدرس کامپیوتر، Port = پورت HTTP proxy در بالا.',
    xboxTitle: 'Xbox One / Series X|S',
    xboxSteps:
      'Settings ← General ← Network settings ← Advanced settings ← DNS settings ← Manual ← Primary DNS = آدرس کامپیوتر. ایکس‌باکس فیلد HTTP proxy سیستمی ندارد، پس آنجا از DNS استفاده کن؛ HTTP proxy برای پلی‌استیشن و دستگاه‌هایی است که چنین گزینه‌ای دارند.',
    limitsTitle: 'محدودیت‌های مهم',
    limits:
      'HTTP proxy فقط TCP را رد می‌کند. DNS فقط نام‌ها را حل می‌کند. هیچ‌کدام UDP گیم‌پلی، UDP ویس یا NAT traversal کنسول را رد نمی‌کنند؛ پس ممکن است لاگین/استور/دانلود کار کند ولی گیم‌پلی منطقه‌قفل هنوز وصل نشود. کامپیوتر را بیدار و روی همان شبکه نگه دار و این پورت‌ها را پورت‌فوروارد نکن.',
    dnsPortNote:
      'کنسول‌ها نمی‌توانند پورت DNS وارد کنند، برای همین DNS پیش‌فرض 53 است. اگر DNS متوقف نشان داده شد، پورت 53 اشغال است یا برنامه به دسترسی ادمین نیاز دارد؛ HTTP همچنان می‌تواند کار کند.',
  },
  ru: {
    title: 'Консоли (PS / Xbox)',
    desc: 'Изолированное консольное ядро в собственном процессе и на собственных портах. По умолчанию выключено и только при включении подключается к SOCKS выбранной конфигурации. Оно никогда не меняет основной движок, маршруты, TUN или правила WinDivert.',
    enable: 'Включить консольное ядро',
    running: 'Работает',
    stopped: 'Остановлено',
    config: 'Конфигурация для консолей',
    followActive: 'Использовать активную конфигурацию',
    httpPort: 'Порт HTTP-прокси',
    dnsPort: 'Порт DNS',
    apply: 'Применить',
    pcAddress: 'Адрес ПК в вашей локальной сети',
    noHost: 'Адрес в локальной сети пока не определён. Подключите ПК к той же сети, что и консоль.',
    copy: 'Копировать',
    copied: 'Скопировано',
    upstreamReady: 'SOCKS выбранной конфигурации работает.',
    upstreamWaiting:
      'SOCKS выбранной конфигурации пока не работает. Сначала подключите px2proxy с этой конфигурацией активной (или назначенной включённому приложению).',
    dnsTitle: 'Настройка DNS (рекомендуется сначала)',
    dnsBody:
      'На консоли выберите ручной DNS. Основной DNS = адрес ПК выше. Вторичный DNS = 1.1.1.1 только как запасной; если консоль использует вторичный, разрешение имён идёт мимо px2proxy. DNS помогает входу и сервисам, проверяющим регион по резолверу, но не туннелирует игровой трафик.',
    psTitle: 'PlayStation 4 / 5',
    psSteps:
      'Настройки → Сеть → Настройки → Установить соединение с Интернетом → ваша сеть → Дополнительные настройки → Настройки DNS: Вручную → Основной DNS = адрес ПК. Для HTTP-прокси вместо этого: Прокси-сервер: Использовать → Адрес = адрес ПК, Порт = порт HTTP-прокси выше.',
    xboxTitle: 'Xbox One / Series X|S',
    xboxSteps:
      'Параметры → Общие → Параметры сети → Дополнительные параметры → Параметры DNS → Вручную → Основной DNS = адрес ПК. У Xbox нет системного поля HTTP-прокси, поэтому там используйте DNS; HTTP-прокси предназначен для PlayStation и других устройств, где он есть.',
    limitsTitle: 'Важные ограничения',
    limits:
      'HTTP-прокси передаёт только TCP. DNS только разрешает имена. Ни то ни другое не передаёт игровой UDP, голосовой UDP или NAT traversal консоли, поэтому игра с региональным ограничением может не работать, даже если вход/магазин/загрузки работают. Не давайте ПК засыпать, держите его в той же локальной сети и не пробрасывайте эти порты.',
    dnsPortNote:
      'Консоли не могут вводить порт DNS, поэтому DNS по умолчанию 53. Если DNS показан остановленным, порт 53 занят или приложению нужны права администратора; HTTP всё равно может работать.',
  },
  zh: {
    title: '主机 (PS / Xbox)',
    desc: '隔离的主机核心，运行在自己的进程和端口上。默认关闭，只有启用时才连接所选配置的 SOCKS。它绝不会更改主引擎、路由、TUN 或 WinDivert 规则。',
    enable: '启用主机核心',
    running: '运行中',
    stopped: '已停止',
    config: '主机使用的配置',
    followActive: '跟随当前配置',
    httpPort: 'HTTP 代理端口',
    dnsPort: 'DNS 端口',
    apply: '应用',
    pcAddress: '电脑在局域网中的地址',
    noHost: '尚未检测到局域网地址。请将电脑连接到与主机相同的网络。',
    copy: '复制',
    copied: '已复制',
    upstreamReady: '所选配置的 SOCKS 已启动。',
    upstreamWaiting:
      '所选配置的 SOCKS 尚未启动。请先让 px2proxy 使用该配置作为当前配置（或分配给已启用的应用）连接。',
    dnsTitle: 'DNS 设置（建议先试）',
    dnsBody:
      '在主机上选择手动 DNS。主 DNS = 上面的电脑地址。辅助 DNS = 1.1.1.1 仅作备用；如果主机使用辅助 DNS，域名解析将绕过 px2proxy。DNS 有助于通过解析器检查区域的登录/服务，但不会隧道传输游戏流量。',
    psTitle: 'PlayStation 4 / 5',
    psSteps:
      '设置 → 网络 → 设置 → 设定互联网连接 → 你的网络 → 高级设置 → DNS 设置：手动 → 主 DNS = 电脑地址。如改用 HTTP 代理：代理服务器：使用 → 地址 = 电脑地址，端口 = 上面的 HTTP 代理端口。',
    xboxTitle: 'Xbox One / Series X|S',
    xboxSteps:
      '设置 → 常规 → 网络设置 → 高级设置 → DNS 设置 → 手动 → 主 DNS = 电脑地址。Xbox 没有系统 HTTP 代理字段，所以在那里使用 DNS；HTTP 代理适用于 PlayStation 和其他提供该选项的设备。',
    limitsTitle: '重要限制',
    limits:
      'HTTP 代理仅传输 TCP。DNS 仅解析域名。两者都不传输主机的游戏 UDP、语音 UDP 或 NAT 穿透，因此即使登录/商店/下载正常，区域锁定的游戏仍可能失败。保持电脑唤醒、位于同一局域网，不要转发这些端口。',
    dnsPortNote:
      '主机无法输入 DNS 端口，因此 DNS 默认为 53。如果 DNS 显示已停止，说明 53 端口被占用或应用需要管理员权限；HTTP 仍可运行。',
  },
} as const;

export const ConsoleView: React.FC<ConsoleViewProps> = ({
  settings,
  nodes,
  activeNodeId,
  onUpdateSettings,
}) => {
  const t = STR[settings.language] ?? STR.en;
  const enabled = settings.consoleEnabled ?? false;
  const httpPort = settings.consolePort ?? 9292;
  const dnsPort = settings.consoleDnsPort ?? 53;
  const selectedNodeId = settings.consoleNodeId ?? '';
  const [status, setStatus] = useState<ConsoleStatus | null>(null);
  const [httpText, setHttpText] = useState(String(httpPort));
  const [dnsText, setDnsText] = useState(String(dnsPort));
  const [copied, setCopied] = useState('');

  useEffect(() => setHttpText(String(httpPort)), [httpPort]);
  useEffect(() => setDnsText(String(dnsPort)), [dnsPort]);

  const refresh = useCallback(async () => {
    try {
      setStatus(await api.getConsoleStatus());
    } catch {
      setStatus(null);
    }
  }, []);

  useEffect(() => {
    void refresh();
    const id = window.setInterval(() => void refresh(), 2000);
    return () => window.clearInterval(id);
  }, [refresh, enabled, httpPort, dnsPort, selectedNodeId, activeNodeId]);

  const hosts = status?.hosts ?? [];
  const primaryHost = hosts[0] ?? '';

  const copy = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(text);
      window.setTimeout(() => setCopied(''), 1500);
    } catch {
      /* clipboard unavailable */
    }
  };

  const toggle = (
    checked: boolean,
    label: string,
    onClick: () => void,
  ) => (
    <button
      role="switch"
      aria-checked={checked}
      aria-label={label}
      onClick={onClick}
      className={`relative inline-flex h-5.5 w-10 shrink-0 cursor-pointer items-center rounded-full border transition-colors ${
        checked ? 'border-[#A3E635] bg-[#A3E635]' : 'border-[#313C4B] bg-[#0B0D10]'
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
  );

  return (
    <div className="space-y-4">
      <section className="rounded-xl border border-[#232B36] bg-[#11151B] p-4 sm:p-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <h2 className="flex items-center gap-2 font-display text-base font-semibold text-[#F1F5F9]">
              <Gamepad2 className="h-5 w-5 text-[#A3E635]" />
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
            {status?.running ? <Wifi className="h-3 w-3" /> : <WifiOff className="h-3 w-3" />}
            {status?.running ? t.running : t.stopped}
            {status?.running ? ` · HTTP ${status.httpPort} · DNS ${status.dnsPort}` : ''}
          </span>
        </div>

        <div className="mt-4 flex items-center justify-between gap-4 border-t border-[#232B36]/80 py-3">
          <div className="text-xs font-semibold text-[#F1F5F9]">{t.enable}</div>
          {toggle(enabled, t.enable, () =>
            onUpdateSettings({ consoleEnabled: !enabled }),
          )}
        </div>

        <div className="grid gap-4 sm:grid-cols-3">
          <label className="block">
            <span className="text-[11px] font-semibold text-[#9BA6B6]">{t.config}</span>
            <select
              value={selectedNodeId}
              onChange={(event) =>
                onUpdateSettings({ consoleNodeId: event.target.value })
              }
              className="mt-1 h-9 w-full rounded-lg border border-[#313C4B] bg-[#0B0D10] px-2 text-sm text-[#F1F5F9] outline-none focus:border-[#A3E635]/60"
            >
              <option value="">{t.followActive}</option>
              {nodes.map((node) => (
                <option key={node.id} value={node.id}>
                  {node.name}
                </option>
              ))}
            </select>
          </label>

          <label className="block">
            <span className="text-[11px] font-semibold text-[#9BA6B6]">{t.httpPort}</span>
            <span className="mt-1 flex gap-2">
              <input
                dir="ltr"
                inputMode="numeric"
                value={httpText}
                onChange={(event) => setHttpText(event.target.value.replace(/[^0-9]/g, ''))}
                className="h-9 min-w-0 flex-1 rounded-lg border border-[#313C4B] bg-[#0B0D10] px-3 font-mono text-sm text-[#F1F5F9] outline-none focus:border-[#A3E635]/60"
              />
              <button
                onClick={() => {
                  const port = Number(httpText);
                  if (port >= 1024 && port <= 65535) {
                    onUpdateSettings({ consolePort: port });
                  }
                }}
                className="h-9 shrink-0 rounded-lg bg-[#A3E635] px-3 text-xs font-bold text-[#0B0D10] hover:bg-[#BEF264]"
              >
                {t.apply}
              </button>
            </span>
          </label>

          <label className="block">
            <span className="text-[11px] font-semibold text-[#9BA6B6]">{t.dnsPort}</span>
            <span className="mt-1 flex gap-2">
              <input
                dir="ltr"
                inputMode="numeric"
                value={dnsText}
                onChange={(event) => setDnsText(event.target.value.replace(/[^0-9]/g, ''))}
                className="h-9 min-w-0 flex-1 rounded-lg border border-[#313C4B] bg-[#0B0D10] px-3 font-mono text-sm text-[#F1F5F9] outline-none focus:border-[#A3E635]/60"
              />
              <button
                onClick={() => {
                  const port = Number(dnsText);
                  if (port === 53 || (port >= 1024 && port <= 65535)) {
                    onUpdateSettings({ consoleDnsPort: port });
                  }
                }}
                className="h-9 shrink-0 rounded-lg border border-[#313C4B] px-3 text-xs font-semibold text-[#E2E8F0] hover:border-[#A3E635]/60"
              >
                {t.apply}
              </button>
            </span>
          </label>
        </div>
        <p className="mt-2 text-[11px] leading-5 text-[#6C7787]">{t.dnsPortNote}</p>

        {enabled && (
          <p
            className={`mt-3 rounded-lg border px-3 py-2 text-xs ${
              status?.upstreamReady
                ? 'border-[#A3E635]/40 bg-[#121A13] text-[#BEF264]'
                : 'border-[#713F12] bg-[#2A1E0E] text-[#FCD34D]'
            }`}
          >
            {status?.upstreamReady ? t.upstreamReady : t.upstreamWaiting}
            {status?.selectedNodeName ? ` · ${status.selectedNodeName}` : ''}
            {status?.socksPort ? ` · SOCKS 127.0.0.1:${status.socksPort}` : ''}
          </p>
        )}
        {status?.error && enabled && (
          <p role="alert" className="mt-3 rounded-lg border border-[#7F1D1D] bg-[#2A0E0E] px-3 py-2 text-xs text-[#FCA5A5]">
            {status.error}
          </p>
        )}
        {status?.firewall && (
          <p className="mt-3 font-mono text-[11px] text-[#6C7787]">{status.firewall}</p>
        )}
      </section>

      <section className="rounded-xl border border-[#232B36] bg-[#11151B] p-4 sm:p-5">
        <h3 className="font-display text-sm font-semibold text-[#F1F5F9]">{t.pcAddress}</h3>
        {hosts.length > 0 ? (
          <ul className="mt-3 space-y-2">
            {hosts.map((host) => (
              <li
                key={host}
                className="flex flex-wrap items-center gap-2 rounded-lg border border-[#313C4B] px-3 py-2"
              >
                <span dir="ltr" className="min-w-0 flex-1 font-mono text-sm text-[#F1F5F9]">
                  {host}
                </span>
                <span dir="ltr" className="font-mono text-[11px] text-[#9BA6B6]">
                  HTTP {host}:{httpPort} · DNS {host}
                  {dnsPort === 53 ? '' : `:${dnsPort}`}
                </span>
                <button
                  onClick={() => void copy(host)}
                  className="inline-flex h-7 shrink-0 items-center gap-1 rounded-md border border-[#313C4B] px-2 text-[11px] text-[#9BA6B6] hover:text-[#F1F5F9]"
                >
                  {copied === host ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                  {copied === host ? t.copied : t.copy}
                </button>
              </li>
            ))}
          </ul>
        ) : (
          <p className="mt-2 text-xs text-[#FCD34D]">{t.noHost}</p>
        )}
        {primaryHost && (
          <p dir="ltr" className="mt-3 text-left font-mono text-[11px] text-[#6C7787]">
            Primary DNS: {primaryHost} · HTTP proxy: {primaryHost}:{httpPort}
          </p>
        )}
      </section>

      <section className="grid gap-4 lg:grid-cols-2">
        <div className="rounded-xl border border-[#232B36] bg-[#11151B] p-4 sm:p-5">
          <h3 className="font-display text-sm font-semibold text-[#F1F5F9]">{t.dnsTitle}</h3>
          <p className="mt-2 text-xs leading-6 text-[#9BA6B6]">{t.dnsBody}</p>
        </div>
        <div className="rounded-xl border border-[#713F12] bg-[#171208] p-4 sm:p-5">
          <h3 className="flex items-center gap-2 font-display text-sm font-semibold text-[#FCD34D]">
            <Info className="h-4 w-4" />
            {t.limitsTitle}
          </h3>
          <p className="mt-2 text-xs leading-6 text-[#E7D8B7]">{t.limits}</p>
        </div>
        <div className="rounded-xl border border-[#232B36] bg-[#11151B] p-4 sm:p-5">
          <h3 className="font-display text-sm font-semibold text-[#F1F5F9]">{t.psTitle}</h3>
          <p className="mt-2 text-xs leading-6 text-[#9BA6B6]">{t.psSteps}</p>
        </div>
        <div className="rounded-xl border border-[#232B36] bg-[#11151B] p-4 sm:p-5">
          <h3 className="font-display text-sm font-semibold text-[#F1F5F9]">{t.xboxTitle}</h3>
          <p className="mt-2 text-xs leading-6 text-[#9BA6B6]">{t.xboxSteps}</p>
        </div>
      </section>
    </div>
  );
};
