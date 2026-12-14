# برنامهٔ مرحله‌ای ساخت سه تصویر ARM64 برای Android 10

## هدف و محدودیت‌ها

هدف کاربر: سه فایل جداگانهٔ `boot.img`، `vendor.img` و `system.img` برای دستگاه Amlogic هدف؛ کرنل/کاربرفضای ۶۴بیتی، Android 10 / LineageOS 17.1، boot پچ‌شده با DTB متناسب با MPT جدید. اعداد اعلام‌شدهٔ فعلی: boot حدود ۳۰ MiB و system حدود ۳ GB؛ واحد دقیق، offsetهای MPT، اندازهٔ vendor و وضعیت اعمال‌شدن MPT هنوز باید با گزارش read-only دستگاه تثبیت شوند.

**ایمنی:** تا پایان بررسی‌ها هیچ پارتیشنی روی دستگاه نوشته نمی‌شود. هیچ اندازه یا offset جدیدی از روی حدس تولید نمی‌شود. هر مرحله پس از اتمام متوقف می‌شود تا کاربر ادامه را تأیید کند. «بوت سالم» تنها پس از آزمون واقعی و مسیر بازیابی قابل ادعاست.

## گام‌ها و دروازه‌های تأیید

| گام | کار | معیار تکمیل | وضعیت | تأیید ادامه |
|---|---|---|---|---|
| ۱ | ممیزی سورس و دارایی‌های موجود ریپو/Drive: kernel64، init، DTB، vendor قدیمی/پورت‌شده و system | منشأ، ABI، نسخه/اندازه و موارد واقعاً موجود از موارد صرفاً آزمایشی جدا شوند | **تمام** | در این نوبت برای شروع مجاز بود |
| ۲ | ثبت layout گزارش‌شده و تطبیق arithmetics/fstab | ۲۰ پارتیشن مرتب، بدون هم‌پوشانی و تا انتهای ظرفیت گزارش‌شده؛ جدول کاربر offset/size/hex/end و سکتور ۵۱۲ را تأیید می‌کند، اما raw-device readback و MPT checksum/version ارائه نشده | **تطبیق جدول تکمیل؛ منشأ فیزیکی هنوز مستقل attested نیست** | تأیید کاربر برای ساخت آفلاین boot دریافت شد |
| ۳ | ساخت `boot.img`: kernel64 + init + فقط DTB variant هدف، با ظرفیت دقیق layout گزارش‌شده | header/اجزا/hash بررسی؛ دقیقاً 30 MiB؛ هیچ ادعای بوت‌پذیری بدون آزمون | **تمام؛ candidate آفلاین ساخته شد، بوت/فلش نشده** | پیش از گام ۴ تأیید صریح لازم است |
| ۴ | ممیزی و ساخت `vendor.img` ۶۴بیتی | نیازمند image خام vendor، HAL overlay و تطبیق ABI ماژول‌ها با کرنل boot؛ هر ELF/DT_NEEDED/VINTF/init/SELinux بررسی شود | **ممیزی مقدماتی تمام؛ ساخت/ممیزی واقعی مسدود به‌دلیل نرسیدن vendor ۳۲۰ MiB و نبود شواهد ABI دقیق** | گام ۵ تا رفع موانع شروع نشود |
| ۵ | ساخت `system.img` برای LineageOS 17.1 / Android 10 و userspace واقعاً AArch64 | framework/linker/zygote/ABI/VINTF و اندازهٔ خام فایل‌سیستم در ظرفیت MPT تأیید شوند | شروع نشده | پس از گام ۴ |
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

این فقط candidate بسته‌بندی‌شده است؛ صحت raw MPT روی دستگاه، سازگاری bootloader با kernel/DTB، اجرای init و boot کامل روی سخت‌افزار آزمون نشده‌اند. «بوت‌پذیر» یا «قابل فلش» ادعا نمی‌شود. گام ۴ (ممیزی و ساخت vendor) هنوز شروع نشده است.

تا پیش از هرگونه فلش در آینده، گزارش کامل read-only `check_emmc_resize.py --device /dev/mmcblkN` همچنان مطلوب است؛ `--hypothetical_plan` مقادیر نمونه دارد و برای هدف فعلی استفاده نشود. دستور در `docs/emmc-resize-check.fa.md` آمده است.

## وضعیت گام ۴ — مانع دریافت vendor و تطبیق ABI

ممیزی مقدماتی انجام شد؛ گزارش ماشینی در `config/android10-arm64-vendor-stage4-status.json` است. تصویر خام Drive با اندازهٔ دقیق 320 MiB (MD5 اعلام‌شده در `config/stock-firmware.json`) برای این گام لازم است، اما اتصال Drive سقف دانلود 100 MiB برای هر فایل دارد و از ارسال آن خودداری کرد. هیچ byte از آن دریافت یا بررسی نشده است. release عمومی قدیمی با برچسب `android10-arm64-exp-48969034594` در metadata دو variant آزمایشی 320 MiB دارد، اما دریافت فایل و JSON audit از GitHub به‌علت EOF در میزبان asset ناموفق شد؛ بنابراین آن را به‌عنوان خروجی بازبینی‌شدهٔ این مرحله استفاده نمی‌کنیم.

تست‌های builder و audit HAL با vendor ساختگی: **۱۲ passed**؛ این‌ها صحت image واقعی را ثابت نمی‌کنند. یک مانع مستقل ABI هم پیدا شد: کرنل boot گام ۳ (`4.9.113`, raw SHA-256 `e4ec1c73…88ea3b59`, 24,223,752 B) با کرنل artifact موجود مخزن (SHA-256 `45782f4e…dc5f3`, 32,999,936 B) byte-identical نیست. اختلاف به‌تنهایی اثبات ناسازگاری نیست، اما `4.9.113` یکسان برای ادعای سازگاری module کافی نیست؛ `Module.symvers/config` و `.ko` متناظر با build دقیق کرنل boot در دست نیست. پس vendor فعلاً ساخته یا به‌عنوان سازگار معرفی نمی‌شود.

برای ادامهٔ گام ۴، vendor اصلی را خصوصی در حداقل چهار بخش کوچک‌تر از 100 MiB (مثلاً 4 قطعهٔ 80 MiB) فراهم کن، به‌علاوه archive ماژول‌ها و `Module.symvers`/config همان build کرنل boot. راه جایگزین این است که برای گام بعدی اجازهٔ بازسازی boot با کرنل 4.9.113 موجود مخزن و module set متناظر آن داده شود؛ این تغییر boot اکنون خودکار انجام نمی‌شود. تا رفع این ورودی‌ها، گام ۴ ناقص می‌ماند و گام ۵ آغاز نمی‌شود.
