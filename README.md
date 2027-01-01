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
- Tunnel engines **sing-box** ([sing-box-extended](https://github.com/shtorm-7/sing-box-extended); XHTTP nodes run on Xray) and **Xray-core** are managed as child processes — configs are
  generated from your node automatically. **Xray-core, sing-box-extended and Wintun are bundled in the installer** and are
  ready on first launch — no core download is needed to start. PattN and Aether remain
  optional downloads. Every core can be **imported from a local ZIP/EXE file** and
  **updated from inside the app** with the Update core button (user-triggered only,
  never automatic); downloads resume after interruptions and verify pinned SHA-256
  checksums, with mirror fallback when GitHub is throttled.

### Subscriptions & import
- Subscription URLs with User-Agent profiles (`sing-box` / `Xray` / `Clash Meta`),
  profile-title & traffic-quota headers, scheduled sync with stable node reconciliation
  (ids and measured latency survive updates).
- Subscription fetching is resilient: direct connection (never through a dead
  system proxy), retries with backoff, streamed bodies up to 16 MB and exact error
  details naming the host and cause.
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
- **Banner-card catalog by default** (small-icon and table views are optional): every
  game/app is a large card with official artwork fetched from its catalog address
  (Steam headers and service CDNs), cached after first load, with a designed brand
  poster fallback so a card is never blank. Fixed offline brand icons are built in.
- **Category chips** across the top — games (with genre filters), AI, launchers,
  consoles (Xbox / PlayStation), NVIDIA, music, **music production (DAW)** such as
  FL Studio and Ableton plus plugin managers, **video editing** such as CapCut,
  Premiere Pro and the Adobe/Sony suites, **financial** services such as Binance,
  OKX and TradingView, Discord and social — plus Muse, Google Antigravity and
  Suno / Google Flow Music support.
- **Floating connect bar** over the bottom menu: connect/disconnect and Stop all
  stay one tap away, with live status and the number of active routes.
- Per-app catalog with proxy / direct / block actions, UDP-boost toggle, per-app
  config selection and custom app entries.
- Auto-detect running & installed apps on your PC.
- Custom routing rules: domain / geosite / CIDR / process lists (include, exclude, block).

### Remote & app
- **LAN Remote**: the full app is served from your own PC on a fixed user-chosen
  address (default port **9191**, changeable) with an always-visible QR code and
  installable PWA support on Android/iOS. **HTTPS is optional** and explained in
  the app: turn it on (with the local CA) for a real PWA install, or keep plain
  HTTP on your trusted home network — no password/token is required on LAN.
- **Isolated console core (PS/Xbox)**: off by default, in its own child
  process and ports (HTTP proxy **9292**, DNS **53**). Only when enabled does
  it dial the selected config's local SOCKS; it never changes the main
  engine, routes, TUN or WinDivert rules. The Consoles tab gives manual-DNS
  and PlayStation HTTP-proxy steps. HTTP is TCP-only and DNS only resolves
  names — neither carries gameplay/voice UDP.
- **No console-window flashes**: the installer and every background helper run
  fully hidden; opening Remote or Settings never pops CMD windows.
- **Mixed-proxy port conflicts heal themselves**: an orphaned px2proxy core is
  cleaned up and its port reclaimed; if another program owns the port, px2proxy
  moves to the next free port, saves it and names the owning process in the log.
- Multilingual UI: English, فارسی, Русский, 中文 (RTL-aware).
- System tray, minimize-to-tray, single instance, backup export / import, reset to defaults.
- Windows 11-styled custom title bar, NSIS installer (per-user, no admin required for install).

## Known limitations

- **The kill switch is fail-open if px2proxy itself crashes while
  connected.** While the tunnel is verified, the kill switch's firewall
  block rules are disabled (left enabled, they would block proxied apps
  even through the tunnel) and traffic capture is held by the running
  px2proxy process. If px2proxy crashes or is force-killed in that state,
  nothing remains to re-enable the blocking rules or keep capturing
  traffic, so proxied apps can fall back to a direct connection and send
  traffic outside the tunnel until px2proxy is restarted and reconnected.
  Crash-recovery cleanup on the next launch removes leftover rules, but
  it cannot block traffic retroactively during that gap. The kill switch
  protects against tunnel drops and failures while px2proxy itself stays
  running; it is not crash-proof. (A crash while the tunnel is *not*
  verified leaves the blocking rules enabled until that next-launch
  cleanup, so that case stays blocked.)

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

For the Persian version, see [README-fa.md](README-fa.md) and [NOTICE-fa.md](NOTICE-fa.md).

## Disclaimer

px2proxy is a network tool for managing your own proxy connections. You are responsible
for how you use it and for complying with the laws and terms of service applicable in your
jurisdiction.
