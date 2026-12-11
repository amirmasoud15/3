# ARM64 + Android 9 — خروجی آزمایشی boot، نه نسخهٔ سالم تأییدشده

**این فایل تأیید بوت روی MBH-M302A ندارد. آن را به‌عنوان رام آمادهٔ فلش استفاده نکنید.**

این مسیر به درخواست کاربر برای بررسی Android 9 سبک‌تر و تهیهٔ فایل قابل‌دانلود boot
اضافه شده است. بیلد/لینک موفق کرنل، CRC درست، جا شدن تصویر و صحت بسته‌بندی با بوت
واقعی، سازگاری بوت‌لودر یا سالم بودن تمام سخت‌افزار یکسان نیستند.

## محتوای خروجی

- `boot.img`: کرنل واقعاً ARM64 با پورت مستقل pinctrl GXLX، gzip و wrapper استاندارد
  legacy uImage با arch=ARM64؛ Android boot header نسخهٔ ۱ و اندازهٔ 16 MiB.
- ramdisk و هر سه DT استوک **بایت‌به‌بایت حفظ می‌شوند**. init همان باینری استاتیک
  **۳۲‌بیتی Android 9 استوک** است و به `CONFIG_COMPAT` کرنل ARM64 متکی است. این
  خروجی، init کاملاً ARM64 یا init مرحلهٔ اول Android 10 نیست.
- آدرس کرنل از text_offset هدر ARM64 محاسبه می‌شود. آدرس ramdisk در header به
  `0x08000000` منتقل می‌شود تا با محدودهٔ بازشدهٔ کرنل هم‌پوشانی نداشته باشد.
  **پشتیبانی/رعایت این قالب و آدرس‌ها توسط loader همین دستگاه تأیید نشده است.**
- `boot-report.json`، `SHA256SUMS` و `kernel.config`: هش، کنترل CRCهای uImage،
  round-trip فشرده‌سازی، شناسهٔ SHA1 هدر v1، ELF و تنظیمات کرنل.
- سه ماژول native ARM64، در صورت وجود پوشهٔ `modules/`، پس از کنترل مجدد CRC و
  vermagic عرضه می‌شوند. ماژول‌های استوک ARM32 با این کرنل بارگذاری نمی‌شوند؛
  **هیچ نصب‌کننده یا patch سیستم/vendor برای جایگزینی آن‌ها در این خروجی نیست.**

## محدودیت‌های باز

1. هیچ تست روی دستگاه، انتخاب DT فعال، بوت Android، تست همهٔ قابلیت‌ها یا مجوز فلش ثبت نشده است.
2. شکاف‌های GXLX2 media/HDMI/clocks و EGL/HAL/firmware/TEE حل‌شده اعلام نمی‌شوند؛
   [گزارش دقیق](https://github.com/amirmasoud15/3/blob/arena/f2a80eb2-3/ports/android10-arm64/board/source-gaps.json) در repository موجود است.
3. این بسته `system.img` یا dump کامل ندارد. سازگاری یک system Android 9 ARM64
   انتخابی با این boot، vendor استوک، زایگوت و سیاست SELinux هنوز باید آزموده شود.
4. cmdline استوک userdebug/permissive حفظ شده است؛ این انتشار امنیتی/production نیست.
5. هیچ پارتیشن، بوت‌لودر، بکاپ، dump سالم v1.3 یا دستگاهی با ابزار ساخت تغییر نمی‌کند.

## منشأ و بازتولید

کرنل GPL-2.0 از `LineageOS/android_kernel_amlogic_linux-4.9`، commit
`f90a00481e81b9ac4ebeabb8e706a87e25249890` است؛ فایل COPYING همراه خروجی است.
تمام اسکریپت‌های بازسازی پورت، تغییرات سورس و تنظیمات بیلد در همین repository و
workflow `.github/workflows/arm64-pie-boot.yml` قرار دارند. نشانی آرشیو متناظر سورس:

https://codeload.github.com/LineageOS/android_kernel_amlogic_linux-4.9/tar.gz/f90a00481e81b9ac4ebeabb8e706a87e25249890

پورت تولیدشدهٔ `pinctrl-meson-gxlx.c` و گزارش منشأ ماژول‌ها هم کنار خروجی نگهداری
می‌شوند. برای بازتولید دقیق، revision مبدأ workflow در `build-provenance.json`،
تنظیمات `kernel.config` و نسخهٔ ابزارهای ثبت‌شده را به‌کار ببرید. هیچ حذف قابلیت برای
جا دادن کرنل صورت نمی‌گیرد؛ جا شدن آن با gzip بررسی می‌شود.

بررسی فایل روی رایانه، **بدون فلش**:

```sh
sha256sum -c SHA256SUMS
```

تا زمان آزمون برگشت‌پذیر روی دستگاه، وضعیت `hardware_tested`، `flash_approved` و
`full_stock_parity_verified` باید `false` باقی بماند. فایل صرفاً برای بررسی مهندسی است.


## بررسی مستقل LineageOS 16

به درخواست کاربر، فایل واقعی LineageOS16 ARM64 A-only نیز دانلود و فقط‌خواندنی
بررسی شد؛ [گزارش](lineage16-review.fa.md) و [شواهد CI](lineage16-intake-evidence.json).
دانلود حدود ۵۰۲ MiB، raw system برابر ۱۹۸۴ MiB و فایل‌سیستم/برآورد حداقل حدود
۱۹۵۳ MiB است. ظرفیت system دستگاه ۱۵۳۶ MiB است؛ این نسخه هم در وضع فعلی جا
نمی‌شود و AVB دارد. هیچ نصب یا مونتاژ دامپی انجام نشد؛ هدف فعلی Android10
به‌صورت خودکار عوض نشده است.
