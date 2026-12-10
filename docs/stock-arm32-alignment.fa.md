# کرنل ۳۲بیتی، شبیه به استوکِ Google Drive، ساخته‌شده برای Droidspaces

**وضعیت: بیلد و fit در هر دو بیس ۴.۹.۳۳۷ (`48581272496` با ۴/۴ probe، ۲۶/۲۸ = ۹۲٫۹٪) و ۴.۹.۱۱۳ (`48581268399` با ۵/۵ probe واقعی، ۲۷/۲۸ = ۹۶٫۴٪، ماژول سازگاری بدون اثر `hdr10_tmo_alg.ko` و سخت‌سازی بومی `xt_qtaguid.c`) سبز است؛ هیچ آزمون سخت‌افزاری یا بارگذاری باینری قدیمی vendor تأیید نشده است.**

سورس کرنل این صفحه همان ۴.۹.۳۳۷ است؛ نسخهٔ دانگریدشده روی ۴.۹.۱۱۳ Android Pie
(`99.645%` هم‌ترازی، تنها ۶ نماد غایب، `LOCALVERSION=""`، `xt_qtaguid.c` سخت‌سازی‌شده و پوشش ۲۷/۲۸ = ۹۶٫۴٪) در
[دانگرید سورس](stock-arm32-source-downgrade.fa.md) آمده است.

اجرای مرجع این صفحه:
[48497390721](https://github.com/amirmasoud15/3/actions/runs/48497390721) — هر ۱۴ گام
موفق، از جمله گیت هم‌ترازی. شواهد ماشین‌خوان در
[config/stock-arm32-kernel-build.json](../config/stock-arm32-kernel-build.json)
(کلید `stock-alignment`) ثبت شده است.

این صفحه به سه سؤال پاسخ می‌دهد: استوکِ Drive کدام تصویر است، کرنل ما چقدر به آن شبیه
است و چه چیزی هنوز شبیه نیست، و بیلد Droidspaces دقیقاً چه چیزی تولید می‌کند.

## ۱. استوکِ Drive، تأییدشده

| مورد | مقدار |
|---|---|
| فایل | `boot.img` در Drive، شناسهٔ `1Vb2bsHP-M2GCtCbLiaq2eKeriZ5nE3DO` |
| اندازه | دقیقاً ۱۶٬۷۷۷٬۲۱۶ بایت (کل پارتیشن boot) |
| SHA-256 | `90e23cfff387d53c78fde95276c24d87a0b6baef3de97cc2241ca37336c13a47` |
| SHA-256 کانفیگ جاسازی‌شده | `9cd48d72920143b14b4a1812851d2b31c17252105ad36c59887f355c796d473f` |
| دسترسی | خصوصی (فقط مالک) — لینک عمومی ندارد |

این هش **بایت‌به‌بایت** با `stock_boot_sha256` ثبت‌شده در
[target.json](../ports/android10-arm64/stock-first/target.json) برابر است؛ یعنی همان
تصویری است که همهٔ بیلدها و مقایسه‌های این مخزن به آن ارجاع می‌دهند. ثبت ماشین‌خوان در
[stock-arm32-drive-source.json](../config/stock-arm32-drive-source.json).

چون فایل Drive خصوصی است و runner اعتبارنامهٔ آن را ندارد، CI همان تصویر را از آینهٔ
عمومی (`amirmasoud15/2`) می‌گیرد و **قبل از هر کاری همان SHA-256 را کنترل می‌کند**.
بنابراین بیلد از نظر ورودی، دقیقاً از همان استوکِ Drive ساخته می‌شود.

## ۲. «شبیه بودن» در این بیلد چه معنایی دارد

نقطهٔ شروع بیلد، **کانفیگ استخراج‌شدهٔ خود استوک** است (۴٬۵۱۶ نماد)، نه
`meson64_a32_defconfig`. پس شباهت، از پایه ساخته شده است؛ فقط گزینه‌های کانتینر روی آن
اضافه می‌شوند. آخرین بیلد (`48397773942`):

| مقایسه | مقدار |
|---|---|
| نمادهای مشترک | ۴٬۵۰۰ |
| برابر | ۴٬۴۸۳ |
| متفاوت | **۱۷** |
| فقط در استوک | ۱۶ |
| فقط در سورس جدید | ۹۷ |
| درصد برابری در نمادهای مشترک | **۹۹٫۶۲۲٪** |

درصد برابری config اثبات هم‌ارزی سورس، رفتار سخت‌افزار یا ABI ماژول نیست.

### هر ۱۷ تفاوت، با دلیل دسته‌بندی‌شده

اعداد زیر خروجی همان گیت در بیلد `48495975848` است
(`classes: {container_required: 13, build_identity: 2, security_tradeoff: 1,
driver_variant: 1, off_in_target: 2, unavailable_in_source: 13,
available_but_off: 1}`, `unexplained_differences: 0`).

| کلاس | تعداد | نمونه‌ها | معنی |
|---|---|---|---|
| `container_required` | ۱۳ | `NAMESPACES`, `MEMCG`, `CGROUP_PIDS`, `OVERLAY_FS`, `VETH`, `NF_TABLES`, `SYSVIPC`, `FW_LOADER_USER_HELPER_FALLBACK` | Droidspaces لازم دارد؛ عمداً با استوک فرق دارد |
| `security_tradeoff` | ۱ | `ANDROID_PARANOID_NETWORK` | خاموش تا کانتینر بدون عضویت AID_INET بتواند سوکت باز کند |
| `driver_variant` | ۱ | `RESET_MESON` | استوک درایور generic را داشت؛ این سورس آن را پشت `COMPILE_TEST` پنهان کرده و provider وندور (`AMLOGIC_RESET_MESON`) فعال شده |
| `build_identity` | ۲ | `LOCALVERSION`, `LOCALVERSION_AUTO` | فقط نام release؛ روی رفتار اثری ندارد |

`AMLOGIC_USER_FAULT` دیگر تفاوت نیست: با ویرایش بازبینی‌شدهٔ Kconfig از choice آنتایندر
خارج و مثل استوک `y` شد؛ به همین دلیل کلاس `unwinder_choice` در این بیلد صفر است
(قبلاً یک مورد بود).

### ۱۶ نماد «فقط استوک»

- **۱۳ نماد در این سورس اصلاً وجود ندارند** و با هیچ کانفیگی برنمی‌گردند:
  `NETFILTER_XT_MATCH_QTAGUID` (تنها موردی که در استوک `y` بود و کارکردی است)،
  `AMLOGIC_RESET`, `AMLOGIC_LCD_SPI`, `ANON_INODES`, `CRYPTO_SPECK*`,
  `DM_VERITY_HASH_PREFETCH_*`, `FIQ_DEBUGGER`, `FIQ_WATCHDOG`, `INPUT_KEYCHORD`,
  `NVM`, `R3964`, `USB_RIO500`. بقیه در استوک هم `n` بودند، پس تفاوت عملی ندارند.
- **۳ نماد موجود ولی خاموش** (`available_but_off` + `off_in_target`): `ARM_UNWIND`
  (در این سورس داخل choice است و با frame-pointer unwinder جمع نمی‌شود)، `KS8851_MLL`
  و `R3964` (در استوک هم `n`).

## ۳. گیت جدید: هیچ تفاوت بی‌دلیل پذیرفته نمی‌شود

[`tools/stock_alignment.py`](../tools/stock_alignment.py) بعد از تولید کانفیگ نهایی،
هر تفاوت را با یک کلاس و دلیل دسته‌بندی می‌کند و در
`.github/workflows/stock-arm32-droidspaces-kernel.yml` به‌عنوان **گیت** اجرا می‌شود:
اگر تفاوتی بی‌دلیل (`unexpected`) ظاهر شود، بیلد متوقف می‌شود. گزارش در
`reports/stock-arm32/stock-alignment.json` و خلاصهٔ آن در
`config/stock-arm32-kernel-build.json` ثبت می‌شود. رشته‌های حساس در گزارش redact می‌شوند.

تست‌های آفلاین ابزار: `tests/test_stock_alignment.py` (۹ تست) — شامل رد شدن گیت روی
تفاوت بی‌دلیل، رد کردن overwrite گزارش، و redaction.

## ۴. آنچه با config حل نمی‌شود (مانع واقعی)

1. **ABI ماژول‌های vendor**: ۲۸ ماژول بارگذاری‌شدهٔ دستگاه (mali، wlan، btmtk، زنجیرهٔ
   media) با `CONFIG_MODVERSIONS=y` برای 4.9.113 ساخته شده‌اند؛ این کرنل 4.9.337 است.
   CRC و vermagic هر ۲۸ مورد نمی‌خواند. تنها راه درست، **بازسازی همان ماژول‌ها از
   سورس** است؛ force-load یا دست‌کاری vermagic انجام نشده و نمی‌شود.
2. **qtaguid**: درایور در این سورس نیست؛ حسابداری شبکهٔ اندروید قابل بازگردانی نیست.
   کاندید طراحی (هویت مبتنی بر `net_dev`) فقط به‌صورت object جداگانه کامپایل شده است.
3. **reset و GXLX در زمان اجرا**: `RESET_MESON` در دسترس نیست؛ رفتار reset روی برد
   تأیید نشده است.

## ۵. بیلد Droidspaces — خروجی واقعی

| مورد | مقدار (اجرای `48497390721`) |
|---|---|
| زبان/معماری | ELF32 / EM_ARM (کرنل ۳۲بیتی واقعی، نه ARM64) |
| zImage | ۹٬۹۷۰٬۶۲۴ بایت |
| کل boot با padding | ۱۱٬۶۴۰٬۸۳۲ از ۱۶٬۷۷۷٬۲۱۶ بایت (۵٬۱۳۶٬۳۸۴ بایت آزاد) |
| ramdisk / DTB / آدرس‌های استوک | حفظ‌شده و readback تأییدشده |
| ماژول‌های in-tree | ۷ مورد (از ۶۲ ماژول موجودی استوک، هیچ‌کدام جایگزین نیستند) |
| ۴ probe خارجی (BT/Mali/media/Wi-Fi) | هر ۴ کامپایل شد؛ نصب/ABI تأیید نشده |
| SHA-256 تصویر boot آزمایشی (خصوصی، حذف‌شده در CI) | `741e360c…d517` |
| تست سخت‌افزار / Droidspaces runtime | **۰** |

گزینه‌های کانتینر در [`container.config`](../ports/stock-arm32-droidspaces/container.config)
(۷۳ خط): namespaces، seccomp، cgroups + memcg + pids، overlayfs، veth/bridge،
nf_tables/nft NAT، macvlan، tun، loop، fuse، ext4، و حذف `ANDROID_PARANOID_NETWORK`.

**قابل فلش نیست.** zImage خروجی، تصویر پارتیشن boot نیست؛ نصب باید با همان روش دامپ
فایل‌محور و همراه آزمون برگشت‌پذیر انجام شود.

## ۶. اجرا و بازتولید

```sh
gh workflow run stock-arm32-droidspaces-kernel.yml --ref <شاخه>
```

گام‌ها: کنترل SHA استوک → استخراج کانفیگ → olddefconfig → افزودن گزینه‌های کانتینر →
olddefconfig → **گیت هم‌ترازی** → بیلد zImage+modules → fit در ۱۶ MiB → probeهای خارجی
و qtaguid → ثبت شواهد در `config/stock-arm32-kernel-build.json`.

## ۷. قدم بعدی برای نزدیک‌تر شدن به استوک

1. تأمین سورس/باینری ۲۸ ماژول vendor و بازسازی آن‌ها با همین کرنل (تنها راه، بزرگ‌ترین گیت).
2. تصمیم دربارهٔ `RESET_MESON`: نیازمند readback زندهٔ DT و شاهد trace استوک.
3. تصمیم دربارهٔ `ANDROID_PARANOID_NETWORK`: اگر امنیت استوک مهم‌تر از راحتی کانتینر بود،
   با گروه‌های درست در کانتینر قابل بازگردانی است.
4. آزمون واقعی روی دستگاه با مسیر برگشت.
