# برنامهٔ مرحله‌ای ساخت سه تصویر ARM64 برای Android 10

## هدف و محدودیت‌ها

هدف کاربر: سه فایل جداگانهٔ `boot.img`، `vendor.img` و `system.img` برای دستگاه Amlogic هدف؛ کرنل/کاربرفضای ۶۴بیتی، Android 10 / LineageOS 17.1، boot پچ‌شده با DTB متناسب با MPT جدید. اندازهٔ هدف boot دقیقاً 30 MiB (`31,457,280` بایت) و system برابر 3 GiB (`3,221,225,472` بایت) طبق layout گزارش‌شدهٔ کاربر است؛ raw-device readback و تأیید مستقل MPT هنوز موجود نیست.

**ایمنی:** تا پایان بررسی‌ها هیچ پارتیشنی روی دستگاه نوشته نمی‌شود. هیچ اندازه یا offset جدیدی از روی حدس تولید نمی‌شود. هر مرحله پس از اتمام متوقف می‌شود تا کاربر ادامه را تأیید کند. «بوت سالم» تنها پس از آزمون واقعی و مسیر بازیابی قابل ادعاست.

## گام‌ها و دروازه‌های تأیید

| گام | کار | معیار تکمیل | وضعیت | تأیید ادامه |
|---|---|---|---|---|
| ۱ | ممیزی سورس و دارایی‌های موجود ریپو/Drive: kernel64، init، DTB، vendor قدیمی/پورت‌شده و system | منشأ، ABI، نسخه/اندازه و موارد واقعاً موجود از موارد صرفاً آزمایشی جدا شوند | **تمام** | در این نوبت برای شروع مجاز بود |
| ۲ | ثبت layout گزارش‌شده و تطبیق arithmetics/fstab | ۲۰ پارتیشن مرتب، بدون هم‌پوشانی و تا انتهای ظرفیت گزارش‌شده؛ جدول کاربر offset/size/hex/end و سکتور ۵۱۲ را تأیید می‌کند، اما raw-device readback و MPT checksum/version ارائه نشده | **تطبیق جدول تکمیل؛ منشأ فیزیکی هنوز مستقل attested نیست** | تأیید کاربر برای ساخت آفلاین boot دریافت شد |
| ۳ | ساخت `boot.img`: kernel64 + init + فقط DTB variant هدف، با ظرفیت دقیق layout گزارش‌شده | header/اجزا/hash بررسی؛ دقیقاً 30 MiB؛ هیچ ادعای بوت‌پذیری بدون آزمون | **تمام؛ candidate آفلاین ساخته شد، بوت/فلش نشده** | پیش از گام ۴ تأیید صریح لازم است |
| ۴ | ممیزی و ساخت دو حالت `vendor.img` (dual-ABI و strict-ARM64) با GitHub Actions، به‌علاوهٔ boot هم‌خوان دقیقاً ۳۰ MiB | هر دو vendor variant و boot ساخته و hash-check شدند؛ آزمون سخت‌افزاری انجام نشده | **Action `49338197758` موفق؛ boot و هر دو vendor در prerelease** | گام ۵ با انتخاب صریح avS انجام شد |
| ۵ | تهیه و اعتبارسنجی `system.img` برای LineageOS 17.1 / Android 10 و userspace واقعاً AArch64 | سورس avS دانلود و هر سه checksum ناشر تطبیق داده شد؛ system خام 2,003,943,424 بایت، در 3 GiB جا می‌شود و بدون تغییر با AVB footer حفظ شده است. ARM64 ABI و libbinder/app_process ELF64 بررسی شدند | **Candidate سیستم در prerelease است؛ آزمون ایستا ناقص است: linker64 و zygote RC پیدا/تأیید نشدند و compatibility matrix پیدا نشد. بوت‌پذیری ادعا نمی‌شود** | انتخاب root‌دار avS تأیید شد؛ گام ۶ (یکپارچه‌سازی/بوت دستگاه) هنوز شروع نشده |
| ۶ | یکپارچه‌سازی و تحویل سه فایل + manifest | hash/اندازه/layout cross-check و گزارش موانع دستگاه؛ آزمون boot واقعی فقط با اجازهٔ جداگانه | شروع نشده | پس از بررسی ایستای candidate؛ هیچ مجوزی برای نوشتن/بوت دستگاه صادر نشده |
| ۶ | یکپارچه‌سازی و تحویل سه فایل + manifest | hash/اندازه/layout cross-check و آزمون‌های ایستا؛ گزارش موانع دستگاه | شروع نشده | پس از گام ۵ |

## نتیجهٔ گام ۱ — ۱۴ دسامبر ۲۰۲۶

### کرنل و boot

- خط پایهٔ تمیز `LineageOS/android_kernel_amlogic_linux-4.9-pie` در submodule مستقل `kernel/lineageos-4.9-android10/` روی commit `01f2925df36b70f0c250f9636ad811ee2d1e8bac` قرار دارد؛ Makefile نسخهٔ **4.9.113** را نشان می‌دهد. این commit branch رسمی `lineage-17.1` نیست و checkout تمیز است؛ در این گام کامپایل نشد.
- ریپو artifact کرنل `Image.gz` معماری ARM64 و آرشیو ماژول‌های ELF64 دارد، اما boot کامل نهایی متناسب با MPT جدید در deliverables ریپو موجود نیست.
- Drive شامل `emmc-boot-before-change.img` (۱۶ MiB؛ کرنل gzip ARM64 و `/init` استاتیک ELF64؛ multi-DTB استوک) و `boot-ARM64-fixed-debug.img` (۳۰ MiB؛ کرنل خام ۲۴٬۲۲۳٬۷۵۲ بایتی) است. تصویر debug داخل ظرفیت boot استوک ۱۶ MiB جا نمی‌شود. هیچ‌کدام صرفاً با نام فایل اثبات بوت سالم نیستند.
- کاندیدای ۱۶ MiB ساخته‌شده در گام قبلی مخصوص فرض layout استوک بود؛ تا دریافت MPT زنده **برای هدف ۳۰ MiB کاندیدای نهایی نیست و نباید فلش شود**.

### DTB و layout

- Drive شامل `dtb_a10.img` برای selector `gxlx2_p291_2g` است؛ یک FDT است و fstab آن برچسب‌های `system/vendor/odm/product` را دارد، اما MPT، offset و اندازهٔ پارتیشن‌ها را تعیین نمی‌کند.
- Drive فعلاً گزارش MPT کامل/جدید در اختیار این گام قرار نداده است. تنها layout ماشین‌خوان موجود، layout استوک ریپو است؛ اعداد ۳۰ و ۳ GB هنوز باید واحد دقیق و وضعیت live-readback پیدا کنند.

### vendor و system

- Drive، `vendor.img` استوک ۳۲۰ MiB و `system.img` استوک ۱۵۳۶ MiB دارد؛ این‌ها vendor/system قدیمی استوک‌اند، نه خروجی کامل ۶۴بیتی LineageOS.
- ریپو ابزار ساخت چند HAL/کتابخانهٔ ELF64 و audit وابستگی‌ها و دو mode آزمایشی dual-ABI/strict دارد. این با اثبات سلامت یا ساخت کامل vendor ۶۴بیتی برابر نیست؛ هیچ vendor64 نهایی در deliverables این checkout دیده نشد.
- ریپو system آزمایشی AOSP 10 slim را بررسی/ساخته است؛ این به‌تنهایی LineageOS 17.1 نیست. base تاریخی GSI ثبت‌شده نیز system کامل ۶۴بیتی/فیت‌شده برای اندازهٔ جدید دستگاه محسوب نمی‌شود.

## نتیجهٔ گام ۲ — layout ارسالی کاربر

ورودی این گام ابتدا رشتهٔ `ampart` و سپس جدول کامل offset/size/hex/end و سکتور ۵۱۲ کاربر بود. مقادیر جدول دوم با نرمال‌سازی باینری `M=MiB` و `G=GiB` تطبیق دارند:

- ۲۰ پارتیشن یکتا و مرتب هستند؛ هم‌پوشانی ندارند و gapهای MPT همان ۳۲ MiB پیش از reserved و سپس ۸ MiB بین رکوردها هستند.
- چیدمان تا انتهای ظرفیت شناخته‌شدهٔ `15,634,268,160` بایت (`14,910 MiB`) می‌رسد و فضای باقیمانده صفر است؛ این تطبیق عددی دلیل قوی برای تفسیر M/G به‌صورت MiB/GiB است.
- boot: offset=`1,438,646,272`, size=`31,457,280` بایت (30 MiB).
- vendor: offset=`1,581,252,608`, size=`335,544,320` بایت (320 MiB؛ از نظر offset همان +14 MiB بعد از بزرگ‌شدن boot).
- system: offset=`2,067,791,872`, size=`3,221,225,472` بایت (3 GiB).
- product: offset=`5,297,405,952`, size=`134,217,728` بایت؛ data از `5,440,012,288` تا انتهای دیسک، اندازه=`10,194,255,872` بایت (9,722 MiB).
- DTB هدف `gxlx2_p291_2g` از قبل fstab labelهای `system/vendor/odm/product` را دارد؛ آن‌ها با نام‌های MPT ارسالی یکی‌اند. DTB خودش offset/size جدول MPT را تعریف نمی‌کند.

جدول دوم کاربر حاوی offsetهای hex و شمارندهٔ سکتور ۵۱۲بایتی نیز بود و با مقادیر JSON تطبیق شد. با این حال، version/checksum MPT، شناسهٔ eMMC و read-back خام همچنان در دست نیست؛ این‌ها برای اثبات مستقل layout روی دستگاه لازم‌اند. اجرای تست‌های layout: `python3 -m unittest tests/test_target_emmc_layout.py -v`.

## نتیجهٔ گام ۳ — candidate boot آفلاین

ساخته شد: `candidate-output/boot-ARM64-android10-P291-2G-MPT30MiB-CANDIDATE.img`، دقیقاً **31,457,280 بایت (30 MiB)**. گزارش بازتولید و fingerprint در `config/android10-arm64-boot-mpt30-evidence.json` است.

- منبع: `emmc-boot-before-change.img` با SHA-256 `e9a17b0d811e12c2d345608c55935e80cb9287a0208fcbd9aa3720802f1c258d`؛ tail با صفر تا 30 MiB گسترش یافت.
- کرنل gzip شده 9,213,228 بایت است؛ uncompressed برابر 24,223,752 بایت و magic هدر Linux ARM64 برابر `ARMd` است.
- `/init` در ramdisk، ELF64 `EM_AARCH64` استاتیک است: `PT_INTERP` و `PT_DYNAMIC` ندارد.
- فقط selector هدف `gxlx2/p291/2g` در multi-DTB با `dtb_a10.img` جایگزین شد (FDT SHA-256 `666e29f537f1f22d94dd5852284ab3028328f726653717e173cd7acdd2029af3`)؛ دو selector دیگر بدون تغییر ماندند.
- Android v1, page size 2048؛ SHA-1 ID پس از تغییر DTB مجدداً محاسبه و مستقل بررسی شد. اجزای page-aligned تا 9,811,968 بایت مصرف می‌کنند و خروجی دقیقاً به ظرفیت 30 MiB padding شد.
- SHA-256 فایل خروجی: `f423b23eb1a8265eb1774b18660d5f97d1acfe9f3bfe223d6d17c8bb8e80eb0c`.
- تست‌های layout/packer/builder/bootstrap: **۱۵ passed، ۱ skipped** (fixture خصوصی موجود نبود). `device_written=false`, `device_tested=false`, `ready_for_flash=false`.

این فقط candidate بسته‌بندی‌شده است؛ صحت raw MPT روی دستگاه، سازگاری bootloader با kernel/DTB، اجرای init و boot کامل روی سخت‌افزار آزمون نشده‌اند. «بوت‌پذیر» یا «قابل فلش» ادعا نمی‌شود.

تا پیش از هرگونه فلش در آینده، گزارش کامل read-only `check_emmc_resize.py --device /dev/mmcblkN` همچنان مطلوب است؛ `--hypothetical_plan` مقادیر نمونه دارد و برای هدف فعلی استفاده نشود. دستور در `docs/emmc-resize-check.fa.md` آمده است.

## نتیجهٔ گام ۴ — ساخت vendor با GitHub Actions

به‌درخواست کاربر، workflow روی **همین شاخه** اجرا شد: run `49332376028`, نتیجهٔ موفق. برای دانلود از ID فایل Drive استفاده شد؛ Actions اندازه و MD5 منبع را دقیقاً تأیید کرد. هیچ prerelease عمومی جدیدی منتشر نشد (`publish_release=false`).

Artifact در صفحهٔ Actions قرار دارد: `Android10-ARM64-Experimental-Stack-NOT-FOR-FLASH` (artifact ID `16781575011`, حجم آرشیو 240,041,411 بایت). محیط این workspace به میزبان blob آرشیو GitHub دسترسی نداشت، پس فایل‌های binary در اینجا ذخیره یا بازبینی مجدد نشده‌اند؛ SHA-256های زیر از `SHA256SUMS` واقعی چاپ‌شده در run هستند:

- `vendor-ARM64-EXPERIMENTAL.img.xz`، پارتیشن خام پس از xz برابر 335,544,320 بایت (320 MiB)، SHA-256 آرشیو: `80fcfdcb792673c2cad98aaafa2b85086d8593c4ebf713042354c25d961b8582`.
- `vendor-ARM64-STRICT-EXPERIMENTAL.img.xz`، همان اندازهٔ خام؛ SHA-256 آرشیو: `997150292c77e31c617bd056133d1657165462c59d4599816a3aaeb1ac753f40`.
- گزارش auditها داخل همان artifact است: dual SHA-256 `5d435daa75dc93698ae53fc0e8eecac68e7fdc736e87541198d07462d3b55aa9`, strict SHA-256 `a0db6e79d929b60002367a0527d8c609d4a2386d79296f3da813acbb9fbb406e`.

Log موفقیت ابزار شامل بررسی ELF64/DT_NEEDED، 39 ماژول ELF64، 23 HAL اصلی ELF64، مجموعهٔ 530 کتابخانهٔ system/lib64، 10 کتابخانهٔ اختیاری پذیرفته‌شده و 15 مورد حذف‌شده به‌دلیل وابستگی‌های حل‌نشده بود. هر دو variant ساخته شدند: `dual-abi` برای نگه‌داری HALهای ۳۲بیتی استوک در کنار پشتیبانی ARM64، و `strict-arm64` با gate صفر ELF32. بنا بر تصمیم تازهٔ کاربر، هر دو حالت باید حفظ و ساخته شوند. حذف HALهای ۳۲بیتی در حالت strict ممکن است قابلیت‌هایی را از کار بیندازد؛ این موضوع روی دستگاه آزموده نشده است. این build از system آزمایشی AOSP 10 slim برای ممیزی وابستگی‌ها استفاده کرد، نه LineageOS 17.1 نهایی. هیچ‌کدام روی دستگاه تست نشده‌اند.

**نتیجهٔ Action هم‌خوان:** اجرای `49338197758` با هر دو vendor mode موفق شد. boot candidate `boot-ARM64-android10-P291-2G-MPT30MiB-CANDIDATE.img` دقیقاً 31,457,280 بایت است؛ SHA-256 آن `0a463b6c4a6be62c6c053f4321ab6a8c4af239544a22f3fd249ded1d32123319` است. گزارش workflow، DTB selector برابر `gxlx2_p291_2g`، ۳۹ ماژول ELF64 و کرنل با SHA-256 `45782f4e540e177070794b66d6afe92ff146337081f34f529a029d50274dc5f3` را ثبت کرده است. دو vendor خروجی همین اجرا: dual-ABI xz SHA-256 `58d32570838e50e2d2c1064252dc9cb5a273869966a97fa7c5f612f0b8a433e6`؛ strict-ARM64 xz SHA-256 `59da495362430320d5c16d2ba40957a34693b146b97dcef0e1bf48143673dbeb`. Artifact `16782109908` با عنوان `Android10-ARM64-Experimental-Stack-NOT-FOR-FLASH` در صفحهٔ [Action](https://github.com/amirmasoud15/3/actions/runs/49338197758) قرار دارد. دریافت مستقیم artifact به workspace با EOF از میزبان دانلود GitHub شکست خورد؛ خود Action و آپلود artifact موفق‌اند. این شواهد، هم‌منشأ بودن ساخت و بررسی ایستای بسته‌بندی را نشان می‌دهد، نه بوت‌پذیری یا سلامت سخت‌افزاری. گزارش: `config/android10-arm64-vendor-stage4-status.json`.

گام ۴ از نظر ساخت و audit ایستا تکمیل شد. گام ۵ نیز با انتخاب صریح کاربر برای گونهٔ روت‌دار `avS` انجام شد: فایل اصلی از catalog عمومی دریافت و MD5/SHA-1/SHA-256 آن تطبیق داده شد؛ system خام 2,003,943,424 بایت بود، با بودجهٔ 3 GiB سازگار است و چون از قبل جا می‌شد، byte-preserved ماند و AVB footer حذف نشد. Android 10/API 29، LineageOS 17.1، ABI برابر `arm64-v8a`، و `libbinder` و `app_process64` از نوع ELF64/AArch64 تأیید شدند. بااین‌حال، linker64 و RC مربوط به zygote در مسیرهای ایستای بررسی‌شده تأیید نشدند و framework compatibility matrix پیدا نشد؛ inventory VINTF ناقص است و `checkvintf`/بسته‌شدن کامل وابستگی‌ها انجام نشده است.

Boot 30 MiB، هر دو vendor mode و system LineageOS در prerelease زیر قرار دارند: [Android 10 ARM64 P291 Boot + Dual Vendor + LineageOS 17.1 System — UNTESTED](https://github.com/amirmasoud15/3/releases/tag/android10-arm64-boot-vendor-p291-30m-from-49338197758). Vendorها در برابر system آزمایشی slim AOSP 10 audit شده‌اند، نه این LineageOS image؛ جفت‌شدن و بوت مشترک اثبات نشده است. گام ۶ هنوز شروع نشده و هیچ تصویری روی دستگاه نوشته یا بوت نشده؛ `device_written=false`, `device_tested=false`, `ready_for_flash=false`.
