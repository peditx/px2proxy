<div align="center">

# px2proxy

**کلاینت مدرن پروکسی و تانل برای ویندوز** — رابط per-app، مدیریت اشتراک‌ها،
پروتکل‌های چندگانه و فورواردینگ کامل UDP.

ساخته‌شده با [Tauri 2](https://tauri.app) + React.

طراحی‌شده توسط [PeDitX](https://peditx.ir)

[English](README.md) | **فارسی**

![PX2PROXY](sc/SC-fa.jpg)
</div>

---

## امکانات

### پروکسی محلی mixed
- پروکسی **SOCKS5 + HTTP** روی یک پورت (پیش‌فرض `127.0.0.1:2080`) — هر برنامه‌ای را به آن وصل کنید.
- **فورواردینگ کامل UDP** از طریق SOCKS5 UDP ASSOCIATE، زنجیرشده به نود بالادستی
  (بازی‌ها، صدای Discord، QUIC/HTTP3 همه کار می‌کنند).

### پروتکل‌ها و موتورهای تانل
- VLESS (شامل Reality)، VMess، Trojan-GFW، Shadowsocks، Hysteria2، WireGuard، SOCKS5، HTTP.
- موتورهای تانل **sing-box** (نسخه [sing-box-extended](https://github.com/shtorm-7/sing-box-extended) برای XHTTP) و **Xray-core** به‌صورت child process مدیریت می‌شوند — کانفیگ به‌صورت خودکار از نود شما تولید می‌شود. هسته‌ها در صورت نیاز دانلود می‌شوند (یک کلیک در Settings → Tunnel Cores) یا از پوشه برنامه / PATH برداشته می‌شوند.

### اشتراک‌ها و ایمپورت
- آدرس اشتراک با پروفایل‌های User-Agent (‏`sing-box` / `Xray` / `Clash Meta`)، هدرهای عنوان و سهمیه ترافیک، و sync زمان‌بندی‌شده با تطبیق پایدار نودها (شناسه و تأخیر اندازه‌گیری‌شده بعد از آپدیت‌ها حفظ می‌شوند).
- لینک‌های گروهی (‏`vless://`، `vmess://`، `trojan://`، `ss://`، `hysteria2://`، `socks5://`، …)، فایل کانفیگ (‏`.json`، `.ovpn`، `.conf`، `.txt`)، raw paste، و فرم دستی per-protocol.

### ابزارهای اتصال
- پروب تأخیر نودها (موازی و محدود)، health check از داخل تانل (Google / Cloudflare / مقصد سفارشی)، و تشخیص **IP خروجی + کشور**.

### مسیریابی و برنامه‌ها
- کاتالوگ per-app (بازی، Discord، لانچرها، هوش مصنوعی، موزیک، شبکه‌های اجتماعی) با عملیات proxy / direct / block، کلید UDP-boost و ورود اپ سفارشی.
- تشخیص خودکار برنامه‌های در حال اجرا و نصب‌شده روی کامپیوتر شما.
- ruleهای مسیریابی سفارشی: لیست دامنه / geosite / CIDR / پروسه (include، exclude، block).

### برنامه
- رابط چهارزبانه: English، فارسی، Русский، 中文 (با پشتیبانی RTL).
- tray سیستمی، minimize-to-tray، single instance، خروجی/ورودی بکاپ، و reset به تنظیمات پیش‌فرض.
- titlebar سفارشی به سبک ویندوز 11، نصب‌کننده NSIS (per-user، برای نصب ادمین لازم نیست).

## نقشه راه

- اعمال واقعی per-app split-tunnel با درایور WinDivert (رابط ruleها آماده است؛ اعمال با درایور در مرحله بعد).
- حالت system-proxy و آمار ترافیک ثانیه‌به‌ثانیه.

## ساخت از سورس

نیازمند **ویندوز**، Node.js 20+ و Rust stable.

```bash
npm install
cargo tauri build        # یا: npm run tauri build
```

نصب‌کننده در `src-tauri/target/release/bundle/nsis/` قرار می‌گیرد.

> حالت TUN (تانل سراسری) به دسترسی ادمین و درایور Wintun نیاز دارد؛ هسته sing-box آن را خودکار دریافت می‌کند. پروکسی mixed محلی بدون ادمین کار می‌کند.

## سلب مسئولیت

px2proxy یک ابزار شبکه برای مدیریت اتصالات پروکسی خودتان است. مسئولیت نحوه استفاده و رعایت قوانین و شرایط سرویس‌های معتبر در حوزه قضایی شما بر عهده کاربر است.
