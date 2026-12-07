# یکپارچه‌سازی Android 10 ARM64، init و ramdisk — هنوز قابل نصب نیست

هدف این مسیر **بوت و کارکرد همهٔ امکانات MBH-M302A با Android 10 ARM64** و نصب
از همان روش فایل dump است. تفاوت شمارهٔ نسخهٔ کرنل معیار رد/قبول نیست؛ رفتار واقعی
برد، سازگاری زنجیرهٔ بوت و امکانات اندروید معیارند.

## نتایج تأییدشده

- کرنل مرجع با دادهٔ pinctrl بازیابی‌شده از استوک و ماژول‌های ARM64 شبکه/بلوتوث/Mali
  لینک شده‌اند: [شواهد برد](../board/evidence.json). هنوز بوت همین کرنل روی دستگاه ثبت نشده است.
- CI [47823797595](https://github.com/amirmasoud15/3/actions/runs/47823797595)
  منبع واقعی `treble_arm64_avS` را دریافت و هش آرشیو و تصویر بازشده را کنترل کرد.
  API برابر ۲۹، Android برابر ۱۰ و Lineage برابر 17.1 است؛ `init`، `app_process64`،
  `libbinder.so` و linkerها واقعاً ELF64/AArch64 هستند؛ صرفاً به نام فایل تکیه نشده است.
- نام و هش منبع در [base.json](../userspace/base.json) قفل شده‌اند؛ دادهٔ ثبت‌شدهٔ CI
  در [intake-evidence.json](../userspace/intake-evidence.json) است. این قفل هش، امضای
  ناشر یا تأیید امنیت محتوای تصویر نیست. گونهٔ `S` ناشر نیز تا بازبینی سیاست root
  بستهٔ نهایی نباید انتشار عمومی/امن تلقی شود.
- [شاهد بوت استوک](evidence.json) بر اساس SHA-256 دقیق boot و هر سه DT ثبت شده است.
  `/init` استوک، ELF32 و فاقد interpreter/NEEDED است؛ فقط RC زایگوت ۳۲‌بیتی در ramdisk هست.
- قرارداد سورس Q در commit دقیق `6d27634866be5b646a8cea1f9abeae902fd831e5` بررسی شد:
  `init_first_stage` استاتیک در ramdisk نصب می‌شود و بعد از mountهای اولیه،
  `/system/bin/init selinux_setup` را اجرا می‌کند. **این بررسی سورس، ساخت باینری نیست**
  و اثبات نمی‌کند که همین commit منشأ باینری GSI سال ۲۰۲۱ بوده است.
- هر سه DT استوک، چهار ورودی system/vendor/odm/product با شکل فیلدهای مورد انتظار
  parser DT اندروید Q دارند. parser، DT را مثل fstab متنی بر اساس `first_stage_mount`
  فیلتر نمی‌کند؛ بنابراین افزودن کورکورانهٔ آن فلگ راه‌حل اثبات‌شده‌ای نیست.
  معتبر بودن ساختار، وجود block node، انتخاب DT فعال یا موفقیت mount را ثابت نمی‌کند.

## ورودی‌های واقعی RC و زایگوت در همین سیستم

بررسی جدید، این مسیرها را از تصویر **واقعی** خوانده است، نه از فرض قالب GSI:

- `/system/etc/init/apex-setup.rc` راه‌اندازی اولیهٔ APEX و import مسیر
  `/system/etc/init/zygote/init.${ro.zygote}.rc` را دارد.
- `init.zygote64_32.rc` در همان پوشه، `app_process64` را primary و
  `app_process32` را secondary معرفی می‌کند؛ باینری دومی واقعاً ELF32/ARM است.
  این نتیجه به معنی ۳۲‌بیتی بودن کل سیستم نیست؛ برای برنامه‌ها/HALهای قدیمی هر دو ABI لازم‌اند.
- `/system/etc/init/init.treble-environ.rc`، BOOTCLASSPATH مبتنی بر APEX و
  SYSTEMSERVERCLASSPATH شامل `org.lineageos.platform.jar` را export می‌کند.
  بنابراین classpath قدیمی ramdisk را نباید بی‌بررسی نگه داشت یا جایگزین کرد.
- `apexd` نیز ELF64 است و مثل init دوم، interpreter بوت‌استرپ دارد.

استوک از طرف دیگر `/init.${ro.zygote}.rc` را import می‌کند. اضافه‌کردن کورکورانهٔ
RC جدید در هر دو محل می‌تواند تعریف تکراری serviceهای zygote بسازد؛ انتخاب property،
محل import و ترتیب triggerها هنوز باید یکپارچه و آزموده شود. facts استخراج‌شده،
ترتیب اجرای کامل triggerها یا حل dependency/namespace را اثبات نمی‌کنند.

JSON کامل این بررسی برای عبور از محدودیت طول/تعداد annotationهای GitHub در سه
قطعهٔ base64 با SHA-256 یکسان انتقال یافت و پس از کنترل شمارش/ترتیب/هش بازسازی شد؛
نسخهٔ قابل‌خواندن در `bootstrap_files` گزارش intake ذخیره شده است. artifact تنها
facts دارد؛ هیچ تصویر یا باینری firmware منتشر نشده است.

## مانع اندازهٔ system و AVB

پارتیشن‌ها برای حفظ مسیر قبلی dump جابه‌جا نشده‌اند:

| مورد | اندازه |
|---|---:|
| پارتیشن system فعلی | 1536 MiB |
| فایل خام ARM64 ناشر | 1911.11 MiB |
| فایل‌سیستم ext4 داخل آن | 1880.88 MiB |
| تخمین read-only دستور `resize2fs -P` | 1823.79 MiB |

تخمین حداقل نیز حدود 287.79 MiB بزرگ‌تر از پارتیشن است. این تخمین، shrink واقعی
یا تضمین حداقل نهایی نیست. تصویر footer معتبر از نظر ساختار AVB دارد؛ صحت رمزنگاری
امضای آن بررسی نشده است. تصویر اصلی بدون تغییر باقی ماند و پس از ثبت facts در CI
پاک شد؛ هیچ footer، فایل برنامه/کتابخانه یا قابلیت استوک حذف نشده است.

پس «truncate تا 1536 MiB» یا حذف footer راه‌حل نیست. باید سیستم سازگار و کوچک‌تری
ساخته/تهیه شود، یا برنامهٔ بازسازی کنترل‌شدهٔ تصویر با سیاست AVB و حفظ قابلیت‌ها
طراحی و بررسی شود. تغییر نقشهٔ eMMC، سرقت فضا از vendor یا عبور از تأیید امنیتی،
در این مرحله انجام نشده و برای استفاده از روش dump قبلی فرض گرفته نمی‌شود.

## کارهای لازم پیش از بستهٔ نصب

1. تأمین یا ساخت `init_first_stage` استاتیک با منشأ مشخص، کنترل ELF/ABI/dependency و
   قرارداد handoff متناسب با سیستم منتخب. **init داینامیک سیستم را در `/init` کپی نکنید.**
2. تطبیق root `init.rc`، `init.environ.rc`، importها، serviceهای برد، ueventd، SELinux،
   mount namespace/APEX و classpath با محتوای واقعی سیستم ARM64. خواندن فایل‌ها و
   وجود یک دستور `apexd` معادل تست namespace یا راه‌اندازی ART نیست.
3. انتخاب `ro.zygote` و RC متناظر با `zygote64_32`، کنترل وجود و interpreter هر دو
   `app_process64/32` و ارتباط با HAL/vendor سی‌ودوبیتی استوک.
4. تکمیل و آزمون DT و مسیرهای GXLX2 CPU/VPU/HDMI/clocks، graphics/HAL/media/firmware،
   TEE، صدا، حرارت، suspend و شبکه؛ [شکاف‌های سورس](../board/source-gaps.json) بازند.
5. ساخت boot با قالب/آدرس‌های loader تأییدشده و اندازهٔ نهایی زیر سقف 16 MiB، بدون
   جایگزینی بوت‌لودر یا حدس دربارهٔ پشتیبانی از gzip/Image. اندازهٔ خام کرنل فعلی به‌تنهایی جا نمی‌شود.
6. ساخت **composer جدید فایل‌محور dump ARM64** که boot جدید و system جدید را با
   اندازه/هش کنترل‌شده بنویسد و تمام نواحی محافظت‌شده و بکاپ‌های فعلی را حفظ کند.
   `make_lineage_dump.py` قبلی عمداً boot استوک را نگه می‌دارد و ابزار این کار نیست.
7. کنترل برگشت‌پذیری، بوت روی دستگاه، تست Android و تمام امکانات، سپس تست پایداری
   و عدم پسرفت. تنها پس از این مرحله می‌توان «۱۰۰٪ آماده» گفت.

## بازاجرای بررسی بوت، بدون ساخت یا فلش

فایل‌های سورس فهرست‌شده در `source-contract.json` باید از همان commit تهیه شوند و
نام مسیرشان با جایگزینی `/` به `__` در پوشهٔ source ذخیره شود؛ هر هفت هش کنترل می‌شود.
فایل boot باید دقیقاً همان بکاپ مرجع باشد؛ فایل تغییرکرده یا symlink پذیرفته نمی‌شود.

```sh
PYTHONPATH=.cache/probe-python python3 tools/audit_android10_bootstrap.py \
  --stock-boot /path/to/exact-stock-boot.img \
  --source /path/to/pinned-core-source-files \
  --output /path/to/NEW-bootstrap-evidence.json
PATH=/usr/sbin:/sbin:$PATH PYTHONPATH=.cache/probe-python \
  python3 -m unittest discover -s tests -q
```

گزارش روی خروجی موجود بازنویسی نمی‌شود. تست وابسته به بکاپ خصوصی فقط در صورت وجود
fixture اجرا می‌شود. اجرای کامل فعلی: **۱۷۳ تست، ۱۷۱ موفق، ۲ skip و صفر شکست**.
این شمارش شامل تست‌های قدیمی با فایل‌های مصنوعی در پوشهٔ موقت است؛ خروجی آن‌ها dump
ARM64 یا نصب روی دستگاه نیست. ابزار audit، firmware را اجرا یا mount نمی‌کند و هیچ
دستگاهی را نمی‌نویسد.

## درصد پیشرفت

برآورد قبلی **۴۰–۵۰٪ برای کل پروژه صرفاً تخمین مهندسی** بود، نه درصد سخت‌افزار
تست‌شده یا آمادگی فلش. این intake و audit به‌تنهایی مجوز بالا بردن آن به ۱۰۰٪ نیستند.
در حال حاضر `first_stage_init_built`، `ramdisk_created`، `boot_image_created`،
`dump_created`، `hardware_tested` و `ready_for_dump_installation` همگی `false` هستند.
بستهٔ سالم ۳۲‌بیتی v1.3 و بکاپ‌های قبلی تغییر نکرده‌اند.

## مسیر جداگانهٔ Android 9

با مجوز جدید کاربر، [boot آزمایشی Android 9](../../android9-arm64/README.fa.md)
با همین کرنل ARM64 و ramdisk استوک ساخته و منتشر شد. این یک مسیر جداگانه با init
۳۲‌بیتی COMPAT است؛ فلگ‌های false بالا مربوط به پشتهٔ یکپارچهٔ Android 10 هستند
و ساخت این نمونه به معنی تکمیل آن پشته یا تأیید بوت روی دستگاه نیست.

**اصلاح هدف با دستور جدید کاربر:** مسیر Android 9 کنار گذاشته شده؛
[stock-first](../stock-first/README.fa.md) هدف فعلی Android 10 ARM64 است و فایل
آزمایشی Pie، خروجی مورد درخواست فعلی محسوب نمی‌شود.

## به‌روزرسانی: اصلاح مرحله‌ای RC برای AOSP10 منتخب

دو تداخل import زایگوت و exportهای classpath قدیمی، روی ورودی واقعی AOSP10 بررسی
و نسخهٔ اصلاح‌شدهٔ فایل‌های RC در CI تولید شد. [شرح و محدودیت‌ها](rc-fixes.fa.md)
و [شواهد اجرا](rc-reconciliation-evidence.json) را ببینید. این خروجی هنوز ramdisk/boot
کامل نیست؛ `/init` استاتیک ARM64 ساخته نشده و ادعای بوت سالم وجود ندارد.
اعداد اندازه و موانع LOS17 در بخش قدیمی بالا مربوط به آن نامزد هستند؛ system منتخب
AOSP10 اکنون به ۱۵۳۶ MiB رسیده است، مطابق `../userspace/slim-build-evidence.json`.
