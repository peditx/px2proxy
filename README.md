<div align="center">

# px2proxy

**Modern Windows proxy client & tunnel manager** — per-app routing UI, subscription
management, multi-protocol support and full UDP forwarding.

Built with [Tauri 2](https://tauri.app) + React.

Made by [PeDitX](https://peditx.ir)

**English** | [فارسی](README-fa.md)

![PX2PROXY](sc/SC-en.jpg)

</div>

---

## Features

### Per-config SOCKS5
- **Every config gets its own local SOCKS5 port** (shown on the node, stable
  across restarts). Connecting starts all configs at once: sing-box-family
  configs share one sing-box process with an outbound + mixed inbound each,
  Xray/Aether configs run as their own process on their assigned port.
- **Each game/app can be assigned its own config** in the Apps catalog;
  unassigned apps use the active config. Captured game traffic (TCP + UDP)
  goes straight to that config's SOCKS/TUN outbound — never through the
  internal mixed proxy.
- The single-port **SOCKS5 + HTTP** mixed proxy (default `127.0.0.1:2080`)
  still exists for manually-configured apps and exits via the active config.
- **Per-app TCP/UDP routing**: Full (both via config — required for
  region-blocked games like Overwatch), Gameplay-direct (TCP via config,
  UDP direct — Fortnite/CS2/Dota 2/GTA V preset), Shunt (selective
  PC-Shunt rules: listed domains, game TCP ports and most UDP via config,
  gameplay UDP ranges direct), or Custom (TCP and UDP routes — and even
  configs — picked separately).
- **Full UDP forwarding** via SOCKS5 UDP ASSOCIATE (games, Discord voice,
  QUIC/HTTP3), verified per config with a real UDP DNS round-trip — the
  gaming-ready badge means UDP actually carried, not just TCP reachability.

### Protocols & engines
- VLESS (incl. Reality), VMess, Trojan-GFW, Shadowsocks, Hysteria2, WireGuard, SOCKS5, HTTP.
- Tunnel engines **sing-box** ([sing-box-extended](https://github.com/shtorm-7/sing-box-extended), for XHTTP) and **Xray-core** are managed as child processes — configs are
  generated from your node automatically. Cores are downloaded on demand (one click in
  Settings → Engines) or picked up from the app directory / PATH.

### Subscriptions & import
- Subscription URLs with User-Agent profiles (`sing-box` / `Xray` / `Clash Meta`),
  profile-title & traffic-quota headers, scheduled sync with stable node reconciliation
  (ids and measured latency survive updates).
- Bulk share links (`vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`, `socks5://`, …),
  config files (`.json`, `.conf`, `.txt`), raw-config paste, and a manual
  per-protocol form.

### Connectivity tools
- Node latency probing (parallel, bounded), health checks through the tunnel
  (Google / Cloudflare / custom targets), **exit IP + country** detection.
- **Diagnostics page**: per-config exit IP/country, real latency and UDP
  probe, direct-vs-tunnel exit comparison, DNS resolver-path and leak
  heuristic check, and a redacted diagnostics bundle export (no secrets).
- **Auto-reconnect** with backoff after a verified session drops (core
  death or failed end-to-end probe), per-app session traffic stats
  (WinDivert), and a Windows Firewall kill switch that blocks proxied
  apps while the tunnel is not verified, with crash-recovery cleanup.

### Routing & apps
- Per-app catalog (games, Discord, launchers, AI, music, social) with proxy / direct / block
  actions, UDP-boost toggle, per-app config selection and custom app entries.
- Auto-detect running & installed apps on your PC.
- Custom routing rules: domain / geosite / CIDR / process lists (include, exclude, block).

### App
- Multilingual UI: English, فارسی, Русский, 中文 (RTL-aware).
- System tray, minimize-to-tray, single instance, backup export / import, reset to defaults.
- Windows 11-styled custom title bar, NSIS installer (per-user, no admin required for install).

## Roadmap

- WinDivert-based per-app split-tunnel enforcement (rules UI is ready; driver enforcement is landing next).
- System-proxy mode and per-second traffic telemetry.

## Build from source

Requires **Windows**, Node.js 20+ and Rust stable.

```bash
npm install
cargo tauri build        # or: npm run tauri build
```

The installer lands in `src-tauri/target/release/bundle/nsis/`.

> TUN mode (system-wide tunnel) needs administrator rights and the Wintun driver, which the
> sing-box core fetches automatically. The local mixed proxy works without admin.

## Copyright & License

**Copyright © 2026 PeDitX (PeDram).** px2proxy is PeDitX's original
project, licensed under the **PolyForm Noncommercial License 1.0.0**
(see [LICENSE](LICENSE)).

You may use, modify, and share px2proxy for personal and other
**noncommercial** purposes, as long as the copyright and license notices
stay in place. **Commercial use is not permitted** without prior written
permission from PeDitX (PeDram) — that includes selling px2proxy or a
derivative of it, charging people for it, bundling it into a paid product
or service, or otherwise monetizing this code. Unauthorized commercial use
is copyright infringement and may be reported for takedown (for example,
a DMCA notice) on the platform hosting or selling it.

Third-party components (sing-box, Xray-core, Aether, WinDivert, Wintun, …)
remain under their own licenses. For a commercial license, contact the
copyright holder through https://peditx.ir.

**خلاصه‌ی فارسی:** px2proxy پروژه‌ی اصلی PeDitX (پدرام) است و تحت
PolyForm Noncommercial License 1.0.0 منتشر می‌شود. استفاده‌ی شخصی و
غیرتجاری، تغییر و اشتراک‌گذاری با حفظ نوتیس‌ها مجاز است؛ فروش، پول
گرفتن از مردم، گنجاندن در محصول یا سرویس پولی و هر کسب درآمد از این
کد بدون اجازه‌ی کتبی قبلی ممنوع است و می‌تواند برای حذف (DMCA)
گزارش شود. متن رسمی انگلیسی در [LICENSE](LICENSE) حاکم است.

## Disclaimer

px2proxy is a network tool for managing your own proxy connections. You are responsible
for how you use it and for complying with the laws and terms of service applicable in your
jurisdiction.
