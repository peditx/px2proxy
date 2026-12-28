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

### SOCKS5 جدا برای هر کانفیگ
- **هر کانفیگ پورت SOCKS5 محلی خودش را دارد** (روی نود نمایش داده می‌شود و بین
  ری‌استارت‌ها ثابت می‌ماند). با اتصال، همه‌ی کانفیگ‌ها هم‌زمان بالا می‌آیند:
  کانفیگ‌های خانواده‌ی sing-box در یک پروسس sing-box با outbound و inbound جدا،
  و کانفیگ‌های Xray/Aether به‌صورت پروسس جدا روی پورت خودشان.
- **برای هر بازی/اپ می‌شود کانفیگ جدا انتخاب کرد**؛ اپ‌های بدون انتخاب از کانفیگ
  فعال استفاده می‌کنند. ترافیک گرفته‌شده‌ی بازی (TCP + UDP) مستقیم به SOCKS/TUN
  همان کانفیگ می‌رود، نه از پروکسی داخلی برنامه.
- پروکسی **SOCKS5 + HTTP** روی یک پورت (پیش‌فرض `127.0.0.1:2080`) برای برنامه‌هایی
  که دستی تنظیم می‌شوند باقی می‌ماند و از کانفیگ فعال خارج می‌شود.
- **مسیریابی جدا برای TCP و UDP هر برنامه**: کامل (هر دو از کانفیگ — برای بازی‌های منطقه‌بسته مثل Overwatch)، گیم‌پلی مستقیم (TCP از کانفیگ، UDP مستقیم — پیش‌فرض Fortnite/CS2/Dota 2/GTA V)، شانت (قانون انتخابی PC-Shunt) یا سفارشی (مسیر و حتی کانفیگ TCP و UDP جدا).
- **فورواردینگ کامل UDP** از طریق SOCKS5 UDP ASSOCIATE، با تست واقعی رفت‌وبرگشت
  UDP برای هر کانفیگ؛ نشان آماده‌ی بازی یعنی UDP واقعاً رد شده، نه فقط TCP.

### پروتکل‌ها و موتورهای تانل
- VLESS (شامل Reality)، VMess، Trojan-GFW، Shadowsocks، Hysteria2، WireGuard، SOCKS5، HTTP.
- موتورهای تانل **sing-box** (نسخه [sing-box-extended](https://github.com/shtorm-7/sing-box-extended) برای XHTTP) و **Xray-core** به‌صورت child process مدیریت می‌شوند — کانفیگ به‌صورت خودکار از نود شما تولید می‌شود. هسته‌ها در صورت نیاز دانلود می‌شوند (یک کلیک در Settings → Tunnel Cores) یا از پوشه برنامه / PATH برداشته می‌شوند.

### اشتراک‌ها و ایمپورت
- آدرس اشتراک با پروفایل‌های User-Agent (‏`sing-box` / `Xray` / `Clash Meta`)، هدرهای عنوان و سهمیه ترافیک، و sync زمان‌بندی‌شده با تطبیق پایدار نودها (شناسه و تأخیر اندازه‌گیری‌شده بعد از آپدیت‌ها حفظ می‌شوند).
- لینک‌های گروهی (‏`vless://`، `vmess://`، `trojan://`، `ss://`، `hysteria2://`، `socks5://`، …)، فایل کانفیگ (‏`.json`، `.ovpn`، `.conf`، `.txt`)، raw paste، و فرم دستی per-protocol.

### ابزارهای اتصال
- پروب تأخیر نودها (موازی و محدود)، health check از داخل تانل (Google / Cloudflare / مقصد سفارشی)، و تشخیص **IP خروجی + کشور**.

### مسیریابی و برنامه‌ها
- کاتالوگ per-app (بازی، Discord، لانچرها، هوش مصنوعی، موزیک، شبکه‌های اجتماعی) با عملیات proxy / direct / block، کلید UDP-boost، انتخاب کانفیگ برای هر اپ و ورود اپ سفارشی.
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

## کپی‌رایت و لایسنس

**Copyright © 2026 PeDitX (PeDram).** ‏px2proxy پروژه‌ی اصلی PeDitX است و
تحت **PolyForm Noncommercial License 1.0.0** منتشر می‌شود (فایل
[LICENSE](LICENSE)).

استفاده‌ی شخصی و هر استفاده‌ی **غیرتجاری** دیگر، تغییر و اشتراک‌گذاری
مجاز است، به شرطی که نوتیس‌های کپی‌رایت و لایسنس حفظ شوند. **استفاده‌ی
تجاری بدون اجازه‌ی کتبی قبلی PeDitX (PeDram) ممنوع است**؛ از جمله فروش
px2proxy یا نسخه‌ی مشتق آن، پول گرفتن از مردم بابت آن، گنجاندنش در محصول
یا سرویس پولی، یا هر نوع کسب درآمد از این کد. استفاده‌ی تجاری غیرمجاز
نقض کپی‌رایت است و می‌تواند برای حذف (مثلاً با اخطار DMCA) به پلتفرمی که
آن را میزبانی یا می‌فروشد گزارش شود.

کامپوننت‌های شخص ثالث (sing-box، Xray-core، Aether، WinDivert، Wintun و …)
تحت لایسنس خودشان باقی می‌مانند. برای لایسنس تجاری از طریق
https://peditx.ir با صاحب کپی‌رایت تماس بگیرید.

**English summary:** px2proxy is the original project of PeDitX
(PeDram), licensed under the PolyForm Noncommercial License 1.0.0.
Personal/noncommercial use, modification, and sharing are permitted
with notices kept; selling it, charging people for it, bundling it
into paid products/services, or any other monetization without prior
written permission is prohibited and may be reported for takedown
(DMCA). The official English text in [LICENSE](LICENSE) controls.

## سلب مسئولیت

px2proxy یک ابزار شبکه برای مدیریت اتصالات پروکسی خودتان است. مسئولیت نحوه استفاده و رعایت قوانین و شرایط سرویس‌های معتبر در حوزه قضایی شما بر عهده کاربر است.
