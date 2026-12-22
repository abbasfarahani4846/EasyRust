# بازبینی کامل پایداری اتصال EasyVpn (ویندوز ۱۰ و اندروید)

تاریخ بررسی: ۲۰۲۶-۱۲-۲۰
دامنه: کد فعلی مخزن + اجرای محلی روی ویندوز + مستندات و ایشوهای GitHub

---

## خلاصه اجرایی

1. **مشکل ویندوز ۱۰ عمدتاً از Wintun/آداپتور شبکه و نحوهٔ مدیریت پروسه است، نه از پروتکل یا سرور.**
   - sing-tun وقتی `interface_name` تنظیم نشده باشد، نام `tun0` (یا اولین `tunN` آزاد) را انتخاب می‌کند (`CalculateInterfaceName`). روی ویندوز ۱۰ اگر آداپتور Wintun قبلی بعد از خروج غیرتمیز در سیستم باقی مانده باشد اما در `net.Interfaces()` دیده نشود، همان `tun0` دوباره انتخاب می‌شود و `WintunCreateAdapter` با خطای `Cannot create a file when that file already exists` شکست می‌خورد؛ سپس `OpenAdapter` هم با `The system cannot find the file specified` شکست می‌خورد. این دقیقاً الگوی خطای گزارش‌شده در [sing-box #716](https://github.com/SagerNet/sing-box/issues/716) (صریحاً Windows 10/8/7)، [sing-box #4143](https://github.com/SagerNet/sing-box/issues/4143)، و لاگ واقعی [Clash Verge #8303](https://github.com/clash-verge-rev/clash-verge-rev/issues/8303) روی Windows 10 19045 است.
   - کد ما در `config/singbox.rs::tun_inbound()` هیچ `interface_name` تعیین نمی‌کند؛ پروسه‌های core را با `TerminateProcess`/Job Object (`KILL_ON_JOB_CLOSE`) می‌کشد (`core.rs`)، قبل از هر اتصال `reclaim_stale_cores()` دوباره همه را با `TerminateProcess` می‌کشد و فقط یک بار بعد از ۳۵۰ms retry می‌کند؛ هیچ پاکسازی آداپتور قدیمی Wintun وجود ندارد. این ترکیب روی ویندوز ۱۰ مستقیماً منجر به خطای ساخت/initialize آداپتور می‌شود.
   - `auto_detect_interface: true` روی سیستم‌هایی با آداپتورهای قدیمی/قطع‌شده یا PPPoE/RAS می‌تواند نام درست را پیدا نکند یا اشتباه انتخاب کند ([#4143](https://github.com/SagerNet/sing-box/issues/4143)، [#4666](https://github.com/SagerNet/sing-box/issues/4666)، [mihomo #3531](https://github.com/MetaCubeX/mihomo/issues/3531)). کد `netif::active_interface()` وجود دارد ولی به‌عنوان fallback در کانفیگ استفاده نمی‌شود.
   - نسخهٔ نصب‌شدهٔ sing-box روی این سیستم `1.14.8` است (آخرین نسخه `1.14.10`، ۲۰۲۶-۱۲-۱۸). `1.14.8` اصلاح PPPoE/RAS (`sing-tun #102`) را دارد و در اجرای محلی routes را به‌صورت sub-range (`0.0.0.0/1`، `128.0.0.0/3`، ...) می‌سازد که مشکل metric 0 را دور می‌زند؛ اما mihomo نصب‌شده (`1.19.34`) و حتی `1.19.35` از fork قدیمی‌تر `metacubex/sing-tun v0.4.29/0.4.30` استفاده می‌کنند که منطق `DisableDefaultRoutes` را ندارد.
   - یک باگ باز upstream در `sing-tun` ([#69](https://github.com/SagerNet/sing-tun/issues/69)): بارگذاری in-memory (`memmod`) فایل `wintun.dll` قلاب `RtlPcToFileHeader` را در کل پروسه نصب می‌کند و روی برخی سیستم‌ها حدود ۱ از هر ۶ تا ۱۴ استارت باعث deadlock کل sing-box می‌شود (حتی sing-box.exe معمولی). این هنوز در dev هم با memmod است.
   - `strict_route` + WFP و TLS/DNS در برخی نسخه‌ها باگ‌هایی داشته‌اند که در ۱٫۱۴٫۴+ و ۱٫۱۳٫۲۰+ فیکس شده‌اند ([#4455](https://github.com/SagerNet/sing-box/issues/4455)، [#4602](https://github.com/SagerNet/sing-box/issues/4602)).

2. **مشکل اندروید ترکیبی از موتور tun2proxy قدیمی/ناقص و معماری چرخهٔ عمر است.**
   - پروژه روی `tun2proxy = "=0.8.7"` پین شده (`crates/easyvpn-android/Cargo.toml:17`)؛ در حالی که `0.8.8` (۲۰۲۶-۱۲-۱۲) باگ از دست رفتن دادهٔ اولیه بعد از handshake ساکس (SSH/SMTP/FTP/MySQL) را فیکس کرد و `0.8.10` (۲۰۲۶-۱۲-۱۷) پاسخ/فوروارد رکوردهای DNS بدون آدرس را در حالت virtual DNS فیکس کرد. در `0.8.7` هر query غیر A/AAAA (مثل SRV/TXT/HTTPS) پاسخ خالی NOERROR می‌گیرد (`virtual_dns.rs::generate_query`).
   - `Args::default()` در `crates/easyvpn-android/src/lib.rs:496` مقدار `max_sessions = 200` (پیش‌فرض tun2proxy) و `tcp_mss = None` دارد. با بیش از ۲۰۰ session هم‌زمان، sessionهای جدید drop می‌شوند؛ و نبود MSS در SYN-ACK باعث می‌شود اندروید از MSS پیش‌فرض کوچک استفاده کند و TLS ClientHello بزرگ قطعه‌قطعه شود.
   - **VPN و core به Activity گره خورده‌اند:** با Destroy شدن Activity (سوایپ از Recents، فعال بودن «Don't keep activities»، یا kill شدن Activity توسط سیستم) `vendor/winit` رویداد `Destroy` را به خروج حلقهٔ رویداد تبدیل می‌کند (`vendor/winit/src/platform_impl/android/mod.rs:289-294`)؛ سپس `android_main` تمام می‌شود، `stop_tun()` صدا زده می‌شود و `App::drop` هم `platform.stop_vpn()` را صدا می‌زند (`app.rs:2095-2109`). یعنی سوایپ کردن اپ از Recents یا destroyed شدن Activity توسط سیستم، VPN و core را قطع می‌کند. اپ‌های اصلی (v2rayNG/SFA/Hiddify/CMFA) مالکیت core و VPN را در سرویس نگه می‌دارند، نه Activity.
   - **هیچ مدیریت تغییر شبکه/handover وجود ندارد:** در کل `android/` و `crates/easyvpn-android` هیچ استفاده‌ای از `ConnectivityManager`، `NetworkCallback`، `setUnderlyingNetworks`، `WakeLock` یا `PowerManager` نیست. با تغییر Wi-Fi ↔ داده همراه، core ممکن است به IP/مسیر قبلی گیر کند؛ v2rayNG برای همین `NetworkMonitor` دارد که `setUnderlyingNetworks` را صدا می‌زند و core را با resolve مجدد دامنهٔ سرور reload می‌کند. Hiddify هم مشکل مشابهی دارد ([#2863](https://github.com/hiddify/hiddify-app/issues/2863)).
   - **فرایند اجازهٔ VPN ناپایدار است:** `pendingPort/pendingSession/awaitingVpnPermission` فیلدهای نمونهٔ `MainActivity` هستند (`MainActivity.java:55-63`)؛ اگر Activity هنگام دیالوگ اجازه بازسازی شود state از بین می‌رود و Rust تا ابد در `AwaitingPermission` می‌ماند (چون `poll_platform_vpn` تایمر را هر بار reset می‌کند) یا ۱۷ ثانیه timeout می‌خورد. `awaitingVpnPermission` هم درخواست دوم را بدون پاسخ رها می‌کند.
   - **موفقیت VPN واقعی تأیید نمی‌شود:** probe اولیه روی موبایل از طریق پروکسی لوکال انجام می‌شود (`active_probe_route` موبایل را Local می‌کند) و بعد از `Running` شدن VpnService، `complete_verification` بدون تست ترافیک از داخل تونل اجرا می‌شود. اگر tun2proxy کار نکند (DNS/UDP/session limit)، UI باز هم Connected نشان می‌دهد؛ health checkهای بعدی هم از پروکسی لوکال هستند. لاگ‌های tun2proxy هم در صفحهٔ Logs اپ نیستند (فقط logcat).
   - **IPv6:** طبق مستندات Android، اگر برای خانوادهٔ IPv6 هیچ address/route/DNS اضافه نشود، کل ترافیک IPv6 آن family بلاک می‌شود. `EasyVpnService` فقط IPv4 (`172.19.0.1/30`، `0.0.0.0/0`، DNS=`1.1.1.1`) اضافه می‌کند. این برای جلوگیری از leak خوب است ولی روی شبکه‌ها/اپ‌های IPv6-only یا مقصدهای IPv6 hardcoded مشکل‌ساز است؛ tun2proxy هم `ipv6_enabled(false)` است.
   - **کانفیگ‌های حجیم:** با فعال بودن Bypass Iran، کانفیگ تولیدشدهٔ Xray برای همین سیستم کاربر ۶٬۰۳۹٬۳۱۱ بایت است (لیست ۵۷٬۵۵۹ دامنه دو بار داخل JSON: یک بار در routing و یک بار در DNS)؛ کانفیگ helper سینگ‌باکس ۱٬۵۹۶٬۲۳۰ بایت و فایل `rules-bypass.json` هم ۱٬۵۲۳٬۳۰۶ بایت. تست محلی روی دسکتاپ: `xray run -test` حدود ۷۴۹ms و `sing-box check` حدود ۶۵۶ms؛ روی گوشی‌های ضعیف چند برابر می‌شود و هر reconnect این هزینه را دارد.
   - **زنجیرهٔ fallback طولانی روی موبایل:** تا ۷ کاندید DNS/anti-DPI، هر کدام با ۴ تلاش ۶/۶/۸/۱۰ ثانیه‌ای (حدود ۳۴٫۵ ثانیه) روی موبایل اجرا می‌شود؛ خطاهای VPN/TUN هم در بعضی مسیرها این زنجیره را طولانی‌تر می‌کنند.

3. **مقایسهٔ روش‌ها و انتخاب پیشنهادی:**
   - **ویندوز:** روش غالب و پایدار در اکوسیستم = **sing-box native TUN روی Wintun** (v2rayN، Hiddify، Clash Verge همه از sing-tun/Wintun استفاده می‌کنند). Xray خودش TUN ندارد؛ برای پروفایل‌های XHTTP (که ۱۰ تا از ۲۲ پروفایل این کاربر هستند و sing-box پشتیبانی نمی‌کند) الگوی «Xray + sing-box TUN helper» درست است، ولی باید نام اینترفیس یکتا/پاکسازی آداپتور، retry هوشمند، fallback به system proxy و نسخهٔ به‌روز sing-box اضافه شود.
   - **اندروید:** روش غالب در اپ‌های بزرگ = **core درون‌پروسه + fd مستقیم VpnService** (SFA/Hiddify/NekoBox با libbox؛ ClashMetaForAndroid با mihomo JNI؛ v2rayNG با Xray درون‌پروسه + hev-socks5-tunnel JNI). tun2proxy ابزار عمومی دسکتاپ است (۱٫۵k ستاره) و در معماری فعلی ما حلقهٔ ضعیف است.
   - **مسیر عملی پیشنهادی:** فاز فوری = وصله‌های کم‌ریسک (tun2proxy 0.8.10 + تنظیمات؛ interface_name/پاکسازی/retry/fallback در ویندوز؛ رفع چرخهٔ عمر Activity). فاز اصلی اندروید = انتقال به **hev-socks5-tunnel JNI** (همان موتور v2rayNG با ۶۸k ستاره) و انتقال مالکیت VPN/core به سرویس/فرایند پس‌زمینه. فاز بلندمدت = libbox درون‌پروسه برای حذف child-process.

---

## ۱. روش بررسی

- بازبینی کد مسیرهای اتصال: `crates/easyvpn-core/src/core.rs`، `config/singbox.rs`، `config/mihomo.rs`، `config/xray.rs`، `crates/easyvpn-gui/src/app.rs`، `crates/easyvpn-gui/src/platform.rs`، `crates/easyvpn-android/src/lib.rs`، `android/app/src/main/java/com/easyvpn/app/*.java`، `vendor/winit/src/platform_impl/android/mod.rs`.
- اجرای محلی روی Windows 11 با هسته‌های نصب‌شدهٔ کاربر (sing-box 1.14.8، mihomo 1.19.34، xray 26.11.9)، بررسی `sing-box check` و `xray run -test` (هر دو OK)، اندازه‌گیری زمان parse، مشاهدهٔ routes و آداپتور فعال (`tun0`, interface description `sing-tun Tunnel`, sub-range routes).
- جمع‌آوری داده از GitHub API در تاریخ ۲۰۲۶-۱۲-۲۰ (ستاره‌ها، تعداد ایشوها با جست‌وجوی متنی، آخرین نسخه‌ها، متن ایشوها و سورس اپ‌های مرجع).

---

## ۲. یافته‌های ویندوز ۱۰

### ۲.۱ برخورد نام/آداپتور Wintun (بحرانی)
- **کد ما:** `tun_inbound()` در `config/singbox.rs:176-181` فقط `type/tag/address/auto_route/strict_route/stack` دارد و `interface_name` ندارد. `build_with` برای پروفایل‌های sing-box هم همین را استفاده می‌کند؛ helper برای Xray هم از همان تابع می‌آید.
- **رفتار upstream:** `CalculateInterfaceName` با نام خالی، `tun0` (اولین شمارهٔ آزاد بر اساس `net.Interfaces()`) را برمی‌گرداند. آداپتور Wintun باقی‌مانده از خروج غیرتمیز ممکن است در `net.Interfaces()` نباشد ولی در PnP/رجیستری موجود باشد؛ نتیجه:
  - `create adapter: Cannot create a file when that file already exists`
  - `open existing adapter: The system cannot find the file specified`
  - گاهی تا ~۱۵ ثانیه timeout.
- **شواهد بیرونی:**
  - [SagerNet/sing-box #716](https://github.com/SagerNet/sing-box/issues/716) — «Network adapter interface not generating in windows 10, 8, 7 but it work correctly in windows 11» با همان خطا؛ راه‌حل گزارش‌شده: تغییر `interface_name` در هر استارت.
  - [SagerNet/sing-box #4143](https://github.com/SagerNet/sing-box/issues/4143) — Windows 10 چند آداپتوری + permanent route؛ `configure tun interface: Cannot create a file when that file already exists`.
  - [Clash Verge Rev #8303](https://github.com/clash-verge-rev/clash-verge-rev/issues/8303) — Windows 10 19045؛ `create adapter: Cannot create a file when that file already exists` و سپس `The system cannot find the file specified`؛ همراه با ۲۰٬۸۴۷ خط هشدار `Auto detect interface ... get empty name` به‌خاطر وای‌فای قطع‌شده با IPv4 قدیمی.
  - [Clash Verge Rev #8873](https://github.com/clash-verge-rev/clash-verge-rev/issues/8873) — تجمع صدها آداپتور Wintun/مشکل reconnect.
  - [v2rayN #10368](https://github.com/2dust/v2rayN/issues/10368) — Windows 10 19045؛ شکست `pnputil /remove-device` و تجمع آداپتورهای `SWD\WINTUN`؛ تا وقتی دستی حذف نشوند TUN درست بالا نمی‌آید. [v2rayN #7870](https://github.com/2dust/v2rayN/issues/7870) هم آداپتور گیرکرده را نشان می‌دهد.
- **کد ما چرا تشدید می‌کند:**
  - `CoreProcess::stop` از `child.kill()` (روی ویندوز `TerminateProcess`) استفاده می‌کند (`core.rs:671-688`) و Job Object با `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (`core.rs:900-929`) حتی با کرش GUI پروسه‌ها را abruptly می‌کشد.
  - `reclaim_stale_cores()` (`core.rs:430-452`) در شروع هر اتصال همهٔ coreهای داخل پوشهٔ cores را با `TerminateProcess` می‌کشد و بعد فقط ۱۵۰ms صبر می‌کند؛ `Connection::start` هم فقط یک retry با ۳۵۰ms دارد (`core.rs:735-751`). روی ویندوز ۱۰ teardown آداپتور کندتر/ناقص‌تر است و همین retry کوتاه با همان نام `tun0` دوباره برخورد می‌کند.
  - هیچ graceful shutdown وجود ندارد؛ [sing-box #3806](https://github.com/SagerNet/sing-box/issues/3806) هم به نبود راه graceful روی ویندوز بدون console اشاره دارد.
- **اصلاح لازم:** نام اینترفیس یکتا در هر تلاش (مثلاً `EasyVpn-<4hex>` تولیدشده در هر build تا retry هم نام جدید بگیرد)، پاکسازی/PnP cleanup آداپتورهای قدیمی `EasyVpn-*`/`tun*` در شروع (با admin)، انتظار برای حذف آداپتور قبل از استارت مجدد، و retry با backoff بیشتر.

### ۲.۲ تشخیص خودکار اینترفیس پیش‌فرض / چند آداپتوری / PPPoE-RAS (بالا)
- `auto_detect_interface: true` در `config/singbox.rs:42` و `261` ست می‌شود؛ `default_interface` فقط اگر کاربر دستی انتخاب کرده باشد. UI انتخاب اینترفیس دارد (`pages/settings.rs:130-165`) ولی پیش‌فرض Auto است و `netif::active_interface()` که در Rust پیاده شده به‌عنوان fallback خودکار در کانفیگ استفاده نمی‌شود.
- شواهد:
  - [#4143](https://github.com/SagerNet/sing-box/issues/4143): permanent route به gateway غیرقابل‌دسترس + USB hotspot؛ استارت اول `missing default interface` و سپس خطای adapter؛ استارت دوم با آداپتور باقی‌مانده کار می‌کند.
  - [Clash Verge #8303](https://github.com/clash-verge-rev/clash-verge-rev/issues/8303): آداپتور وای‌فای Disconnected با IPv4 قدیمی باعث ۲۸ هزار خط warning و timeout 15 ثانیه‌ای می‌شود؛ با pin کردن اینترفیس یا غیرفعال کردن آداپتور مرده حل شد.
  - PPPoE/RAS: [sing-tun PR #102](https://github.com/SagerNet/sing-tun/pull/102) (merge 2026-11-03) منطق برگرداندن `DisableDefaultRoutes`/metric را اضافه کرد؛ [sing-box 1.14.8](https://github.com/SagerNet/sing-box/releases/tag/v1.14.8) این fix را دارد (sing-tun pseudo-version 2026-12-06) و در اجرای محلی هم routes به‌صورت sub-range دیده شد؛ ولی [mihomo #3531](https://github.com/MetaCubeX/mihomo/issues/3531) نشان می‌دهد mihomo `v1.19.34` با `metacubex/sing-tun v0.4.29` و `v1.19.35` با `v0.4.30` این منطق را ندارند (بررسی سورس tagها: `DisableDefaultRoutes` صفر مورد).
  - [sing-box #4747](https://github.com/SagerNet/sing-box/issues/4747) و [sing-tun #116](https://github.com/SagerNet/sing-tun/issues/116) دربارهٔ باخت default route به اینترفیس فیزیکی با metric 0؛ در 1.14.8 با sub-range routes دور زده می‌شود.
- **نتیجه:** برای TUN ویندوز، sing-box به‌روز (≥1.14.10) بهتر از mihomo است؛ در صورت خطای auto-detect باید fallback به `netif::active_interface()` یا اینترفیس انتخاب‌شده توسط کاربر انجام شود و خطا واضح نمایش داده شود (پیشنهاد غیرفعال‌کردن آداپتورهای قطع‌شده/قدیمی).

### ۲.۳ Admin/UAC و دادهٔ کاربر (بالا)
- `app.rs:1217-1219`: اگر TUN و non-admin باشد قبل از هر کاری خطای «TUN mode needs Administrator/root» برمی‌گردد؛ toast فقط ۳ ثانیه است و دکمهٔ «Restart as admin» در آن قرار دارد (`app.rs:1789, 2070-2080, 1794-1804, 2115-2131`). اگر کاربر toast را از دست بدهد یا بعداً بخواهد وصل شود، دکمهٔ دائمی وجود ندارد. لاگ محلی `%APPDATA%\EasyVpn\logs\easyvpn.log` هم آخرین خطایش همین `TUN mode needs Administrator/root` است.
- `launch_elevated()` با `ShellExecuteW "runas"` همان exe را با `--takeover` اجرا می‌کند. اگر کاربر ویندوز ۱۰ حساب استاندارد (non-admin) داشته باشد و UAC اعتبارنامهٔ یک ادمین دیگر را بگیرد، پروسهٔ elevated با پروفایل آن ادمین اجرا می‌شود؛ `dirs::data_dir()` مسیر `%APPDATA%` ادمین را می‌گیرد و پروفایل‌ها/هسته‌های نصب‌شدهٔ کاربر اصلی را نمی‌بیند (اپ ظاهراً خالی/خراب می‌شود). باید مسیر دادهٔ کاربر اصلی (مثلاً با آرگومان `--data-dir` یا env) به نسخهٔ elevated پاس داده شود.
- در `--takeover`، `terminate_hung_other_gui_instances()` پروسهٔ قبلی را kill و `reclaim_stale_cores()` را صدا می‌زند (`tray.rs:639-680`)؛ یعنی بعد از elevation هم احتمال باقی‌ماندن آداپتور Wintun و برخورد `tun0` وجود دارد.

### ۲.۴ باگ باز upstream در بارگذاری Wintun (متوسط تا بالا)
- [sing-tun #69](https://github.com/SagerNet/sing-tun/issues/69) (open): `memmod` برای load کردن `wintun.dll` هوک `RtlPcToFileHeader` را در کل پروسه می‌گذارد. گزارش‌دهنده روی sing-box 1.13.14 حتی بدون .NET، deadlock در ۱ از هر ۶ تا ۱۴ استارت را با minidump و schedtrace مستند کرده. سورس فعلی `sing-tun/dev/internal/wintun/dll_windows.go` همچنان فقط memmod را load می‌کند (بدون LoadLibraryEx از دیسک). این می‌تواند توضیح‌دهندهٔ «بعضی وقت‌ها وصل می‌شود، بعضی وقت‌ها گیر می‌کند» باشد. راه‌حل upstream ندارد؛ در اپ باید health-check و restart خودکار helper/core وجود داشته باشد (الان فقط تا حدی هست) و در صورت امکان از fallback system proxy استفاده شود.

### ۲.۵ حجم کانفیگ و زمان استارت (متوسط)
- با Bypass Iran فعال، ۵۷٬۵۵۹ دامنه در `RuleEntries.suffixes` است؛ `config/xray.rs` این لیست را در routing (`domains`) و در DNS (`direct_domains`) تکرار می‌کند → JSON ۶٬۰۳۹٬۳۱۱ بایتی. `config/singbox.rs` همان لیست را در DNS rules می‌نویسد → ۱٬۵۹۶٬۲۳۰ بایت، به‌علاوه `rules-bypass.json` ۱٬۵۲۳٬۳۰۶ بایت. تست روی دسکتاپ: ۷۴۹ms برای xray و ۶۵۶ms برای sing-box check؛ روی موبایل/ویندوز ۱۰ با HDD و Defender چند ثانیه طول می‌کشد.
- پیشنهاد: استفاده از rule-set باینری `srs` برای sing-box و `geosite.dat`/rule-set/فایل جدا برای Xray به‌جای embed ده‌ها هزار دامنه در JSON؛ یا حداقل روی موبایل لیست را سبک‌تر/آماده کش کرد.

### ۲.۶ نکات مثبت فعلی
- `sing-box check` و `xray run -test` روی کانفیگ‌های واقعی کاربر OK هستند.
- در اجرای محلی TUN با Xray + sing-box helper روی Windows 11 کار می‌کند (`tun0` Up، sub-range routes، 185.243.49.11/32 exclude).
- `1.14.8` فیکس‌های مهم ۱٫۱۴ را دارد؛ فقط به‌روزرسانی به ۱٫۱۴٫۱۰ توصیه می‌شود.

---

## ۳. یافته‌های اندروید

### ۳.۱ tun2proxy نسخهٔ قدیمی و تنظیمات پیش‌فرض نامناسب (بحرانی)
- `crates/easyvpn-android/Cargo.toml:17`: `tun2proxy = "=0.8.7"` (منتشرشده ۲۰۲۶-۱۰-۳۱).
  - [v0.8.8](https://github.com/tun2proxy/tun2proxy/releases/tag/v0.8.8) (۲۰۲۶-۱۲-۱۲): فیکس از دست رفتن دادهٔ اولیهٔ مقصد که همراه پاسخ handshake ساکس/HTTP می‌رسد (مشکل پروتکل‌هایی مثل SSH/SMTP/FTP/MySQL).
  - [v0.8.10](https://github.com/tun2proxy/tun2proxy/releases/tag/v0.8.10) (۲۰۲۶-۱۲-۱۷): فوروارد کردن queryهای DNS بدون رکورد آدرس در حالت virtual DNS. در کد `0.8.7` (`src/virtual_dns.rs::generate_query`) هر query غیر A/AAAA (SRV/TXT/HTTPS/SVCB و ...) پاسخ NOERROR خالی می‌گیرد؛ این می‌تواند اپ‌هایی که SRV/TXT لازم دارند را خراب کند.
- `start_tun` (`crates/easyvpn-android/src/lib.rs:491-539`) از `Args::default()` استفاده می‌کند:
  - `max_sessions = 200` (در `args.rs` صریحاً default) → بالای ۲۰۰ session هم‌زمان session جدید drop می‌شود (با مرورگرها/اپ‌های زیاد قابل رسیدن است).
  - `tcp_mss = None` → طبق توضیح خود tun2proxy، SYN-ACK بدون گزینهٔ MSS ارسال می‌شود و طرف مقابل به default کوچک (مثلاً ۵۱۲) برمی‌گردد و ClientHello بزرگ TLS قطعه‌قطعه می‌شود؛ روی موبایل می‌تواند performance/موفقیت handshake را خراب کند. باید `Some(mtu - 40)` ست شود.
  - `ArgDns::Virtual` + `ipv6_enabled(false)` + `setup(false)`.
- خطای `startTun` در Rust با پیام مشخص ذخیره می‌شود ولی Java در catch پیام عمومی `TUN forwarding failed: -1` را برمی‌گرداند و پیام اصلی را overwrite می‌کند (`EasyVpnService.java:215-217`، `lib.rs:551-559`)؛ عیب‌یابی سخت‌تر می‌شود.

### ۳.۲ چرخهٔ عمر: VPN وابسته به Activity (بحرانی)
- `vendor/winit/src/platform_impl/android/mod.rs:289-294`: با `MainEvent::Destroy`، حلقهٔ رویداد exit می‌شود.
- `crates/easyvpn-android/src/lib.rs:462-489`: بعد از خروج `android_main`، `stop_tun()` اجرا می‌شود.
- `crates/easyvpn-gui/src/app.rs:2095-2109`: `App::drop` روی موبایل `platform.stop_vpn()` را صدا می‌زند و core را هم `process.stop()` می‌کند. `AndroidPlatform::drop` هم دوباره `stop_vpn()` را صدا می‌زند (`lib.rs:141-145`).
- نتیجه: سوایپ از Recents، destroy شدن Activity توسط سیستم/OEM، یا «Don't keep activities» → قطع VPN + کشته شدن core. از طرفی اپ‌های شاخص، core و VpnService را در سرویس/فرایند مستقل از Activity نگه می‌دارند. این با رفتار Quick Settings tile و «minimize to background» هم ناسازگار است.
- نبود `WakeLock` و درخواست معافیت battery optimization: روی OEMهای سخت‌گیر (شیائومی/هواوی/…) احتمال kill شدن پس‌زمینه (مثل [Hiddify #2920](https://github.com/hiddify/hiddify-app/issues/2920)) را بالا می‌برد.

### ۳.۳ هندل نکردن تغییر شبکه (بالا)
- جست‌وجوی کد: هیچ `ConnectivityManager`/`NetworkCallback`/`setUnderlyingNetworks` در پروژه نیست.
- v2rayNG (`CoreServiceManager.kt`): `NetworkMonitor` ثبت می‌کند، با تغییر شبکه `setUnderlyingNetworks` را صدا می‌زند و core را reload می‌کند تا دامنهٔ سرور روی شبکهٔ جدید resolve شود.
- Hiddify مشکل واقعی Wi-Fi→4G را گزارش کرده ([#2863](https://github.com/hiddify/hiddify-app/issues/2863)).
- در کد ما `mobile_supervisor` فقط هر ۲۰ ثانیه از پروکسی لوکال probe می‌کند و در صورت خرابی، فقط وقتی اپ در پس‌زمینه است و بعد از ۸ خطا core را restart می‌کند؛ هیچ واکنشی به رویداد تغییر شبکه ندارد و در foreground به UI وابسته است.

### ۳.۴ جریان اجازهٔ VPN و timeout (متوسط تا بالا)
- `MainActivity.java:55-63` و `185-262`: state در فیلدهای Activity است؛ با recreate شدن Activity هنگام دیالوگ سیستم از بین می‌رود. `startActivityForResult` deprecated است و result به Activity جدید نمی‌رسد؛ Rust در حالت `AwaitingPermission` هر بار `since` را reset می‌کند (`app.rs:1439-1443`) پس ممکن است تا ابد منتظر بماند، یا در مسیر `Starting/Idle` بعد از ۱۵ ثانیه با پیام «Android VPN did not start within 15 seconds» خطا بدهد (همان الگوی «گاهی وصل نمی‌شود / خطا می‌دهد»).
- `awaitingVpnPermission` اگر true باشد درخواست‌های بعدی را بی‌پاسخ می‌گذارد؛ اگر Activity از بین برود یا دیالوگ هرگز برنگردد، تا ری‌استارت اپ گیر می‌کند.

### ۳.۵ تأیید نکردن ترافیک عبوری از VPN (متوسط تا بالا)
- جریان موبایل: probe از طریق پروکسی لوکال → `begin_platform_vpn` → با `VpnStatus::Running` مستقیم `complete_verification` (`app.rs:1409-1429`). هیچ probeای از داخل تونل/با یک اپ تست انجام نمی‌شود؛ supervisor هم فقط پروکسی لوکال را تست می‌کند (`app.rs:317-392`). پس اگر tun2proxy نتواند DNS/UDP/session را عبور دهد، UI همچنان Connected است و کاربر فقط «نت ندارم» می‌بیند.
- لاگ‌های tun2proxy (crate `log`) به logcat می‌روند و در بافر لاگ UI/گزارش خطا نیستند؛ عیب‌یابی کاربر عملاً کور است.

### ۳.۶ IPv6 و VpnService.Builder (متوسط)
- `EasyVpnService.java:152-160`: فقط `addAddress("172.19.0.1", 30)`، `addRoute("0.0.0.0", 0)`، `addDnsServer("1.1.1.1")` و `setMetered(false)` (تغییر uncommitted شما). هیچ IPv6 address/route، `allowFamily`، `excludeRoute` (API 33+)، یا `setUnderlyingNetworks` وجود ندارد.
- طبق [مستندات رسمی VpnService.Builder](https://developer.android.com/reference/android/net/VpnService.Builder): اگر برای یک family آدرس/روت/DNS اضافه نشود، کل آن family بلاک می‌شود. پس IPv6 همهٔ اپ‌ها بلاک است (ضد leak خوب، ولی روی اپ‌های IPv6-only یا شبکه‌های خاص می‌تواند مشکل درست کند). tun2proxy هم `ipv6_enabled(false)` است.
- `setBlocking` لازم نیست چون طبق docs پیش‌فرض non-blocking است و tun crate با async fd کار می‌کند (در بررسی کد مشکلی دیده نشد).

### ۳.۷ معماری خلاف جریان اصلی: child-process core + tun2proxy (بالا)
- در کد ما هسته‌ها (libxray.so/libsingbox.so/libmihomo.so) به‌صورت پروسهٔ فرزند از `nativeLibraryDir` اجرا می‌شوند (`binary_path` در `core.rs:24-38`) و ترافیک با tun2proxy به SOCKS لوکال forward می‌شود. این روی Android 10+ فقط به لطف `extractNativeLibs="true"` و مسیر nativeLibraryDir کار می‌کند، ولی از نظر چرخهٔ عمر، قابلیت اطمینان userspace stack و هم‌خوانی با VpnService شکننده است. اپ‌های بزرگ از core درون‌پروسه استفاده می‌کنند (بخش آمار).

### ۳.۸ زنجیرهٔ fallback طولانی و کانفیگ سنگین (متوسط)
- `dns::build_fallback_chain` برای موبایل هم فعال است؛ روی موبایل هر کاندید حدود ۳۴٫۵ ثانیه (۴ probe با timeout ۶/۶/۸/۱۰ + وقفه‌های ۱٫۵ ثانیه) طول می‌کشد و تا ۷ کاندید وجود دارد؛ یعنی خطای سرور می‌تواند دقیقه‌ها طول بکشد. کانفیگ ۶ مگابایتی Xray هم هر بار روی گوشی تولید/parse می‌شود.
- نکتهٔ امنیتی جانبی: `Allow LAN` در تنظیمات موبایل هم نمایش داده می‌شود (`pages/settings.rs:475`) و اگر روشن باشد core روی `0.0.0.0:10808/10809` بدون احراز هویت listen می‌کند؛ بهتر است روی موبایل مخفی/اجباری false شود (البته پیش‌فرض false است).

---

## ۴. آمار و مقایسهٔ روش‌ها (تا ۲۰۲۶-۱۲-۲۰)

> ستاره‌ها و تعداد ایشوها شاخص محبوبیت/توجه هستند، نه نرخ خطای دقیق. اعداد از GitHub API گرفته شده‌اند؛ جست‌وجوی ایشوها متنی است و شامل open+closed می‌شود.

### ۴.۱ اپ‌های مرجع و روش TUN آن‌ها

| اپ / پروژه | ستاره | روش TUN / هسته | وضعیت |
|---|---:|---|---|
| v2rayNG | 68,074 | Xray درون‌پروسه (`libv2ray`/Go mobile) + `hev-socks5-tunnel` JNI برای VpnService | فعال، 2.4.7 (2026-12-18) |
| ClashMetaForAndroid | 51,793 | mihomo درون‌پروسه (Go JNI) + fd مستقیم VpnService (`Clash.startTun`) | فعال |
| Hiddify | 35,227 | sing-box/hiddify-core درون‌پروسه (libbox) + `openTun` callback از VpnService | فعال |
| NekoBoxForAndroid | 23,738 | sing-box درون‌پروسه (libcore) + fd VpnService | آرشیو شده 2026-02-09 |
| SagerNet SFA (رسمی sing-box) | 1,479 | libbox + VpnService (`openTun` + `protect(fd)`) | فعال |
| hev-socks5-tunnel | 2,144 | کتابخانهٔ C (lwIP) tun→SOCKS5 با JNI/fd | فعال، 2.21.0 (2026-12-08) |
| tun2proxy | 1,481 | کتابخانهٔ Rust tun→SOCKS/HTTP عمومی | فعال، 0.8.10 (2026-12-17) |
| sing-box | 41,091 | هستهٔ مرجع؛ sing-tun/Wintun در دسکتاپ و libbox در موبایل | فعال، 1.14.10 (2026-12-18) |
| mihomo | 36,808 | هستهٔ Clash.Meta؛ TUN از fork `metacubex/sing-tun` | فعال، 1.19.35 (2026-12-12) |
| Xray-core | 43,573 | هستهٔ Xray؛ TUN بومی ندارد | فعال، 26.11.9 |
| Clash Verge Rev | 165,968 | GUI دسکتاپ روی mihomo (TUN/Wintun) | فعال |

### ۴.۲ شمارش ایشوهای مرتبط (نمونه)

| جست‌وجو | تعداد |
|---|---:|
| `repo:SagerNet/sing-box is:issue wintun` | 5 |
| `repo:SagerNet/sing-box is:issue "create adapter"` | 7 |
| `repo:SagerNet/sing-box is:issue "Cannot create a file when that file already exists"` | 3 |
| `repo:SagerNet/sing-box is:issue "configure tun interface"` | 40 |
| `repo:SagerNet/sing-tun is:issue` (open 29 / closed 24) | 53 |
| `repo:MetaCubeX/mihomo is:issue wintun` | 12 |
| `repo:MetaCubeX/mihomo is:issue "create adapter"` | 6 |
| `repo:clash-verge-rev/clash-verge-rev is:issue wintun` | 34 |
| `repo:clash-verge-rev/clash-verge-rev is:issue "create adapter"` | 5 |
| `repo:2dust/v2rayN is:issue wintun` | 37 |
| `repo:hiddify/hiddify-app is:issue wintun` | 4 |
| `repo:tun2proxy/tun2proxy is:issue` (open 2 / closed 162) | 164 |
| `repo:tun2proxy/tun2proxy is:issue android` | 19 |
| `repo:tun2proxy/tun2proxy is:issue dns` | 63 |
| `repo:heiher/hev-socks5-tunnel is:issue` (open 2 / closed 244) | 246 |
| `repo:heiher/hev-socks5-tunnel is:issue android` | 68 |
| `repo:2dust/v2rayNG is:issue hev-socks5-tunnel` | 17 |
| `repo:2dust/v2rayNG is:issue tun` | 71 |
| `repo:SagerNet/sing-box-for-android is:issue is:open` | 0 |

### ۴.۳ جمع‌بندی مقایسه

| گزینه | پذیرش/شواهد | نقاط قوت | نقاط ضعف / ریسک |
|---|---|---|---|
| **sing-box native TUN (Wintun) روی ویندوز** | هستهٔ ۴۱k★؛ v2rayN/Hiddify/Clash Verge | فیکس‌های جدید PPPoE/RAS و sub-range routes؛ پشتیبانی خوب؛ config سریع | برخورد نام آداپتور پس از خروج غیرتمیز (Win10)، auto-detect روی چند آداپتور، memmod (#69)، نیاز به admin |
| **mihomo TUN روی ویندوز** | ۳۶٫۸k★ هسته، ۵۱٫۸k★ CMFA | یکپارچه با Clash، gVisor | fork قدیمی‌تر sing-tun؛ بدون فیکس DisableDefaultRoutes تا v0.4.30؛ برای Win10/PPPoE مناسب‌تر نیست |
| **Xray + sing-box TUN helper روی ویندوز** | الگوی رایج برای Xray چون TUN ندارد | پوشش XHTTP/REALITY؛ جداسازی core | دو پروسه، ریسک‌های بالای sing-box helper، نیاز به exclude درست سرور و process rule |
| **tun2proxy روی اندروید** | ۱٫۵k★ عمومی؛ پروژهٔ ما با 0.8.7 قدیمی | ساده برای معماری child-process؛ virtual DNS | سقف ۲۰۰ session، MSS نامناسب، virtual DNS ناقص تا ۰٫۸٫۱۰، userspace stack، بدون VpnService-native، بدون per-app/handover |
| **hev-socks5-tunnel روی اندروید** | ۲٫۱k★، استفاده در v2rayNG ۶۸k★ | lwIP بالغ، JNI/fd، پایدار در عمل، سازگار با معماری SOCKS فعلی | باید DNS از طریق SOCKS5 UDP درست تنظیم شود؛ نیاز به تست با هر ۳ core (UDP) |
| **libbox/sing-box درون‌پروسه روی اندروید** | SFA/Hiddify/NekoBox (مجموع ~۶۰k★) | TUN بومی، IPv6، per-app، fake DNS، handover اصولی | نیاز به build Go/libbox و بازنویسی معماری؛ XHTTP را پشتیبانی نمی‌کند (نیاز به hybrid با Xray) |

---

## ۵. روش پیشنهادی و نقشهٔ راه

### ۵.۱ ویندوز (هدف: پایدار روی Windows 10/11)
1. **P0 — رفع برخورد آداپتور Wintun:**
   - تولید `interface_name` یکتا برای هر تلاش اتصال (مثلاً `EasyVpn-<hex4>`؛ در هر build/retry نام جدید).
   - قبل از استارت helper/core، آداپتورهای قدیمی `EasyVpn-*`/`tun*` را در صورت امکان پاکسازی کن (SetupAPI/pnputil با admin) و تا حذف کامل صبر کن.
   - روی خطای `already exists` / `file not found` retry با نام جدید و backoff (چند ثانیه)؛ لاگ کامل خطای core به UI.
2. **P0 — تشخیص اینترفیس:**
   - اگر `default_interface` خودکار است و auto-detect خطا داد/نام خالی برگرداند، از `netif::active_interface()` (که همین حالا در کد هست) به‌عنوان fallback استفاده کن؛ گزینهٔ انتخاب دستی هم در UI هست.
   - راهنمای کاربر برای آداپتورهای قطع‌شده/قدیمی و PPPoE.
3. **P0 — اپدیت هسته و انتخاب موتور:**
   - حداقل sing-box 1.14.10 روی ویندوز (1.14.8 فعلی هم fixهای مهم را دارد، ولی 1.14.10 جدیدتر است).
   - برای پروفایل‌های بدون XHTTP، TUN را با خود sing-box بزن (نه helper)؛ برای XHTTP همان Xray+helper.
   - از mihomo برای TUN ویندوز (به‌خصوص PPPoE/RAS) استفاده نکن یا هشدار بده.
4. **P1 — Elevation و fallback:**
   - دکمهٔ دائمی «Restart as Administrator» در کنار Connect (نه toast ۳ ثانیه‌ای) و انتقال مسیر دادهٔ کاربر اصلی به پروسهٔ elevated (`--data-dir`/env) برای حساب‌های استاندارد ویندوز ۱۰.
   - در صورت شکست TUN، پیشنهاد/fallback خودکار به System proxy (که برای مرورگرها پایدار است).
5. **P1 — مدیریت خروج/کرش:**
   - تا حد امکان خروج تمیز (فرستادن سیگنال/بستن graceful یا حداقل صبر کافی برای حذف آداپتور)، حذف قفل/کشتن اضافی core در `reclaim_stale_cores` وقتی پروسهٔ جدید در حال teardown است؛ خودبازیابی با health-check در برابر deadlock (#69).
6. **P2 — سبک‌سازی کانفیگ:**
   - استفاده از rule-set/srs و geosite به‌جای embed ۵۷k دامنه در JSON (کاهش ۶MB → چند صد KB و استارت سریع‌تر روی Win10).

### ۵.۲ اندروید (هدف: پایدار روی همهٔ گوشی‌ها/شبکه‌ها)
1. **فاز فوری (کم‌ریسک، بدون بازنویسی معماری):**
   - ارتقای `tun2proxy` به `0.8.10` (سازگاری jni `^0.22.4` حفظ شده؛ API قابل تست).
   - ست کردن `max_sessions` بالا (مثلاً ۴۰۹۶)، `tcp_mss = Some(mtu - 40)`.
   - پاس دادن پیام خطای واقعی `startTun` به Java/UI (خواندن `takeTunError` یا نگه داشتن پیام).
   - محدود کردن `fallback_chain` روی موبایل (۱–۲ کاندید و timeout کوتاه‌تر) و نگه داشتن `allow_lan=false` اجباری.
2. **فاز اصلی (توصیه‌شده): پایداری واقعی اندروید**
   - **خارج کردن مالکیت VPN/core از Activity:** VpnService/foreground service مالک core و tun باشد؛ `App::drop` دیگر VPN/core را نکشد؛ Activity فقط UI باشد و هنگام باز شدن دوباره به وضعیت Running وصل شود. (در معماری فعلی Rust می‌توان core را در static/service-owned نگه داشت یا به سرویس جدا منتقل کرد.)
   - **جایگزینی tun2proxy با hev-socks5-tunnel JNI** (همان روش v2rayNG): کتابخانهٔ C بالغ با fd؛ DNS را از طریق VpnService DNS server و SOCKS5 UDP عبور بده (نیاز به تست UDP برای xray/sing-box/mihomo). این کم‌ریسک‌ترین راه رسیدن به پایداری بدون بازنویسی core است.
   - **مدیریت شبکه/handover:** ثبت `ConnectivityManager.NetworkCallback`؛ `setUnderlyingNetworks`؛ در تغییر شبکه core را با resolve مجدد reload کن (مثل v2rayNG).
   - **اصلاح جریان اجازه:** ذخیرهٔ pending در `onSaveInstanceState`/SharedPreferences یا سرویس، پاک کردن `awaitingVpnPermission` در خطا/کنسل، timeout منطقی و پیام واضح؛ هندل درخواست‌های تکراری.
   - **قابلیت مشاهده و تأیید:** لاگ‌های tun2proxy/hev را در بافر لاگ اپ بیاور؛ در صورت امکان تأیید ترافیک از داخل تونل (یا حداقل watchdog روی خطای forwarding) تا UI الکی Connected نشان ندهد.
   - **WakeLock/معافیت باتری:** درخواست معافیت از battery optimization برای OEMهای سخت‌گیر و wake lock سبک در حد لازم.
3. **فاز بلندمدت (بهترین پایداری/هم‌راستایی با اکوسیستم):**
   - embed کردن **libbox (sing-box)** درون‌پروسه به‌عنوان TUN engine بومی (openTun callback + protect(fd) + IPv6 + route exclude + fake DNS). چون sing-box از XHTTP پشتیبانی نمی‌کند، برای پروفایل‌های XHTTP می‌توان hybrid کرد (libbox TUN → outbound socks به Xray درون‌پروسه/فرایند) یا Xray را نیز درون‌پروسه (مانند v2rayNG) آورد. این کار dependency به child-process/exec و tun2proxy را کامل حذف می‌کند.
4. **IPv6:** در صورت امکان IPv6 address/route/DNS اضافه شود (`ipv6_enabled(true)` در tun2proxy/hev و `addAddress`/`addRoute("::",0)` در Builder) یا حداقل مستند شود که IPv6 بلاک است؛ تست روی شبکه‌های IPv6-only.

### ۵.۳ معماری هدف (خلاصه)
```text
Windows/Linux/macOS:
  UI → sing-box native TUN (Wintun/utun/tun)  [برای پروفایل‌های عادی]
       └─ Xray core + sing-box TUN helper    [فقط برای XHTTP/KCP/QUIC]
       نام اینترفیس یکتا/پاکسازی آداپتور + fallback به system proxy + default-interface fallback

Android (هدف نهایی):
  Activity (فقط UI)  ⇄  VpnService/Foreground Service (مالک عمر VPN/core)
                           └─ core درون‌پروسه (libbox)  یا  core + hev-socks5-tunnel JNI
                           └─ NetworkCallback / setUnderlyingNetworks / reload core
                           └─ DNS+IPv6+per-app از طریق VpnService.Builder
```

---

## ۶. تغییرات پیاده‌سازی‌شده (فاز فوری + سخت‌سازی ویندوز)

- **ویندوز:**
  - `config/mod.rs::unique_tun_name()`: تولید نام یکتای `EasyVpn<8hex>` در هر ساخت کانفیگ؛ در `singbox::tun_inbound` (`interface_name`) و `mihomo` (`tun.device`) استفاده شد تا retryها هم نام جدید بگیرند و برخورد آداپتور باقی‌مانده روی ویندوز ۱۰ رخ ندهد.
  - `core.rs::Connection::start`: تا ۲ retry با تأخیر ۵۰۰/۱۰۰۰ms (مجموعاً ۳ تلاش) و هر تلاش با کانفیگ/نام جدید؛ اگر خطا مربوط به `default interface`/`auto detect interface` باشد و کاربر Auto را انتخاب کرده باشد، به `netif::active_interface()` سوییچ می‌کند (انتخاب دستی کاربر دست‌نخورده می‌ماند).
  - `app.rs::launch_elevated` + `main.rs::apply_data_dir_argument`: پاس دادن `--data-dir` به نسخهٔ elevated تا حساب‌های استاندارد ویندوز ۱۰ با UAC ادمین دیگر، پروفایل/هسته‌های کاربر اصلی را ببینند.
  - toast «Restart as admin» تا کلیک کاربر باقی می‌ماند (جایگزین نمایش ۳ ثانیه‌ای).
- **اندروید:**
  - ارتقای `tun2proxy` به `0.8.10` (شامل فیکس‌های early-data و virtual DNS غیر A/AAAA) و به‌روزرسانی `Cargo.lock`.
  - تنظیم `max_sessions = 4096` و `tcp_mss = MTU - 40` در `start_tun`.
  - انتقال پیام خطای دقیق `startTun` به Java/UI با `Native.takeTunError()`.
  - انتقال state درخواست اجازهٔ VPN در `MainActivity` به فیلدهای static (بقا هنگام recreate شدن Activity) + پاکسازی در stop/error + timeout ۱۸۰ ثانیه‌ای در `poll_platform_vpn` به‌جای انتظار بی‌پایان.
- **تست‌ها:** `cargo test -p easyvpn-core --lib` (۱۴۵ تست)، `cargo test -p easyvpn-gui --lib` (۶۷ تست)، `cargo ndk ... check -p easyvpn-android` و ساخت کامل APK arm64 با `tools/build_apk.py` موفق بودند. تست روی دستگاه اندروید واقعی انجام نشده است.
- **باقی‌مانده برای فاز بعد:** جایگزینی tun2proxy با hev-socks5-tunnel JNI، استقلال VPN/core از Activity، `NetworkCallback`/`setUnderlyingNetworks`، تأیید ترافیک از داخل تونل، IPv6 اختیاری، و پاکسازی PnP آداپتورهای قدیمی در ویندوز (فعلاً با نام یکتا از برخورد جلوگیری می‌شود).

---

## ۷. منابع

- sing-box #716: https://github.com/SagerNet/sing-box/issues/716
- sing-box #4143: https://github.com/SagerNet/sing-box/issues/4143
- sing-box #4666: https://github.com/SagerNet/sing-box/issues/4666
- sing-box #4747: https://github.com/SagerNet/sing-box/issues/4747
- sing-box #4455: https://github.com/SagerNet/sing-box/issues/4455
- sing-box #4602: https://github.com/SagerNet/sing-box/issues/4602
- sing-box #3806: https://github.com/SagerNet/sing-box/issues/3806
- sing-tun #69: https://github.com/SagerNet/sing-tun/issues/69
- sing-tun #116: https://github.com/SagerNet/sing-tun/issues/116
- sing-tun PR #102: https://github.com/SagerNet/sing-tun/pull/102
- mihomo #3531: https://github.com/MetaCubeX/mihomo/issues/3531
- Clash Verge #8241: https://github.com/clash-verge-rev/clash-verge-rev/issues/8241
- Clash Verge #8303: https://github.com/clash-verge-rev/clash-verge-rev/issues/8303
- Clash Verge #8873: https://github.com/clash-verge-rev/clash-verge-rev/issues/8873
- v2rayN #10368: https://github.com/2dust/v2rayN/issues/10368
- v2rayN #7870: https://github.com/2dust/v2rayN/issues/7870
- v2rayN #10539: https://github.com/2dust/v2rayN/issues/10539
- Hiddify #2576: https://github.com/hiddify/hiddify-app/issues/2576
- Hiddify #2863: https://github.com/hiddify/hiddify-app/issues/2863
- tun2proxy v0.8.8: https://github.com/tun2proxy/tun2proxy/releases/tag/v0.8.8
- tun2proxy v0.8.10: https://github.com/tun2proxy/tun2proxy/releases/tag/v0.8.10
- tun2proxy issues: https://github.com/tun2proxy/tun2proxy/issues
- v2rayNG CoreVpnService.kt: https://github.com/2dust/v2rayNG/blob/master/V2rayNG/app/src/main/java/com/v2ray/ang/service/CoreVpnService.kt
- v2rayNG TProxyService.kt: https://github.com/2dust/v2rayNG/blob/master/V2rayNG/app/src/main/java/com/v2ray/ang/service/TProxyService.kt
- v2rayNG CoreServiceManager.kt: https://github.com/2dust/v2rayNG/blob/master/V2rayNG/app/src/main/java/com/v2ray/ang/core/CoreServiceManager.kt
- SFA VPNService.kt: https://github.com/SagerNet/sing-box-for-android/blob/main/app/src/main/java/io/nekohasekai/sfa/bg/VPNService.kt
- Hiddify VPNService.kt: https://github.com/hiddify/hiddify-app/blob/main/android/app/src/main/kotlin/com/hiddify/hiddify/bg/VPNService.kt
- ClashMetaForAndroid TunModule.kt: https://github.com/MetaCubeX/ClashMetaForAndroid/blob/main/service/src/main/java/com/github/kr328/clash/service/clash/module/TunModule.kt
- Android VpnService.Builder docs: https://developer.android.com/reference/android/net/VpnService.Builder
- sing-tun tun_windows.go: https://github.com/SagerNet/sing-tun/blob/dev/tun_windows.go
- sing-tun wintun loader: https://github.com/SagerNet/sing-tun/blob/dev/internal/wintun/dll_windows.go
- sing-box releases: https://github.com/SagerNet/sing-box/releases
