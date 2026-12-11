# اصلاح مرحله‌ای RC برای ramdisk اندروید ۱۰

## چه چیزی واقعاً اصلاح شد؟

ابزار `tools/reconcile_android10_ramdisk.py` بر اساس بوت استوک با هش دقیق و یکی از
دو system شناخته‌شدهٔ AOSP10 (اصل یا slim تأییدشده)، دو تغییر محدود ایجاد می‌کند:

1. حذف `import /init.${ro.zygote}.rc` از `init.rc` قدیمی، پس از بررسی اینکه
   `apex-setup.rc` سیستم، import زایگوت را دارد و فایل RC متناظر، primary64 و secondary32 دارد.
2. حذف exportهای قدیمی `BOOTCLASSPATH` و `SYSTEMSERVERCLASSPATH` از
   `init.environ.rc`، پس از بررسی exportهای متعلق به سیستم Q و وجود مسیر APEX.

بقیهٔ محتوای این دو فایل حفظ می‌شود. فایل‌های خروجی فقط **برای ادغام بعدی** هستند؛
ابزار نه `/init` را جایگزین می‌کند، نه cpio و boot.img می‌سازد و نه دستگاهی می‌نویسد.
کپی init داینامیک سیستم به `/init` راه‌حل نیست: قبل از mount شدن system، linker و
کتابخانه‌های لازم در دسترس نیستند.

## اجرای واقعی

[CI 47869378244](https://github.com/amirmasoud15/3/actions/runs/47869378244)
روی revision `40411a8fb441a049e5ad9489a8f3d8a4dc0fe467` موفق شد؛ ورودی system در این اجرا
**اصل AOSP10 v222** با هش قفل‌شده بود، نه خروجی slim. فایل‌های تغییرکرده، patch و report
در artifact با نام `Android10-ramdisk-RC-PARTIAL-NOT-FOR-FLASH` قرار گرفتند.
موفقیت job فقط به معنی عبور این بررسی‌های متنی/ABI و تولید فایل‌های مرحله‌ای است، نه بوت.

آزمون‌های محلی: ۲۶۵ اجرا، ۲۶۴ موفق و ۱ skip؛ هر ۸ تست جدید موفق بود.
شواهد و محدودیت‌ها در `rc-reconciliation-evidence.json` ثبت شده است.

## بازاجرا روی لینوکس، از ریشهٔ checkout

پیش‌نیازها: Python 3.9+، e2fsprogs و pyelftools. system باید فایل خام ext4 با هش
شناخته‌شده باشد، نه XZ یا Android sparse. خروجی باید مسیر جدیدی خارج از `/ddbr` یا
در `.cache` باشد. بکاپ و system فقط خوانده می‌شوند.

```sh
python3 tools/reconcile_android10_ramdisk.py \
  --stock-boot /path/to/exact-stock-boot.img \
  --system /path/to/verified-system.img \
  --output .cache/q-ramdisk-NEW
```

کد خروج **۲ عمداً یعنی مرحلهٔ ناقص**؛ آن را موفقیت ساخت boot تفسیر نکنید.
فایل‌های `init.rc`، `init.environ.rc`، `changes.patch` و `report.json` تولید می‌شوند.
این ابزار روی خروجی قبلی بازنویسی نمی‌کند و ورودی با هش ناشناخته را نمی‌پذیرد.

## چه چیزی هنوز فیکس نشده است؟

- ساخت `/init` استاتیک ARM64 اندروید ۱۰ با منشأ مشخص؛
- مهاجرت کامل root init.rc و ترتیب triggerها، mount namespace، APEX و SELinux؛
- اثبات انتخاب `ro.zygote=zygote64_32` با ترتیب واقعی propertyها؛
- تکمیل کرنل/DT/ماژول‌های برد و اثبات قالب و آدرس‌های bootloader؛
- ساخت و بررسی نهایی ramdisk/boot و سپس بوت قابل‌بازگشت روی دستگاه.

**پیشرفت این دو اصلاح محدود: ۲ از ۲، کامل. بوت تأییدشده روی سخت‌افزار: هنوز ۰ مورد.
boot/ramdisk کامل و کل پروژه ۱۰۰٪ نیستند.**
