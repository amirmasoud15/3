# جایگذاری سه تصویر در دامپ eMMC با MPT هدف

`tools/repack_emmc_dump.py` یک فایل پایتون آفلاین است: از دامپ خام یا gzip‌شدهٔ کامل eMMC که **از قبل MPT مقصد** دارد، یک **فایل خروجی جدید** می‌سازد. فقط `boot`، `vendor` و `system` جایگزین می‌شوند؛ DTBهای multi-DTB داخل reserved نیز با `ampart etod` از MPT مقصد بازتولید و بررسی می‌شوند. تمام محدوده‌های دیگر به‌جز دو کپی 256KiBی DTB در reserved که عمداً بازنویسی می‌شوند، SHA-256 می‌شوند و readback خروجی بررسی می‌شود. ابزار به `/dev/...` دسترسی نمی‌گیرد و چیزی روی دستگاه نمی‌نویسد.

دامپ فعلی کاربر با checksum sidecar به‌عنوان کاندیدای قبلی remap شناسایی شده: MPT آن boot=30MiB/system=3GiB است، اما DTBهای reserved که با `ampart` بررسی شدند هنوز boot=16MiB/system=1.5GiB می‌خواهند. این اسکریپت برای همین ورودی target-layout است، نه بکاپ stock قدیمی. مقصد بر اساس جدول گزارش‌شدهٔ کاربر است و readback فیزیکی مستقل برای MPT مقصد نداریم.

> خروجی آزمایشی می‌ماند: ساخت فایل سازگاری سخت‌افزاری یا بوت را ثابت نمی‌کند؛ `device_tested=false` و `ready_for_flash=false` هستند.

## فایل‌های لازم در `/ddbr`

- دامپ کاندیدای remap‌شده: `BACKUP-arm-64-emmc.img.gz`
- boot جدید: `boot.img` (SHA-256: `323d5eb3479d43f6328c18839efe8e88ed5b1df26be33e72c8a41de76872c7aa`)
- vendor: `vendor.img.xz`
- system: `system.img.xz`

SHA-256 فایل‌های فعلی boot/vendor/system با assetهای موردانتظار release تطبیق دارد. دامپ اصلی و ورودی دست‌نخورده می‌مانند. `data` در این مرحله کوچک یا بازسازی نمی‌شود؛ کاندیدای ورودیِ قبلی گزارش می‌کند که فایل‌سیستم data روی کپی موقت کوچک شده است.

پیش‌نیاز build: Python 3، `ampart`، و حداقل حدود 37GiB فضای آزاد در فایل‌سیستم `/ddbr` برای تصویر خام موقت، سه overlay و خروجی. Armbian کاربر 113GiB فضای آزاد گزارش کرده است. `ampart` فقط روی فایل scratch اجرا می‌شود، نه روی eMMC.

## preflight، بدون ساخت خروجی

```bash
python3 /ddbr/repack_emmc_dump.py \
  --input /ddbr/BACKUP-arm-64-emmc.img.gz \
  --boot /ddbr/boot.img \
  --vendor /ddbr/vendor.img.xz \
  --system /ddbr/system.img.xz \
  --report /ddbr/P291-repack-preflight.json
```

خروجی باید `preflight-passed-no-output-created` باشد. این مرحله MPT داخل دامپ را با جدول مقصد تطبیق می‌دهد و payloadها، اندازه‌ها و hashها را بررسی می‌کند. اگر خطا داد، ادامه نده و layout را برای مجبورکردن عبور تغییر نده.

## ساخت کاندیدای تازه، فقط پس از preflight موفق

```bash
mkdir -p /ddbr/repacked
python3 /ddbr/repack_emmc_dump.py \
  --input /ddbr/BACKUP-arm-64-emmc.img.gz \
  --boot /ddbr/boot.img \
  --vendor /ddbr/vendor.img.xz \
  --system /ddbr/system.img.xz \
  --build \
  --output /ddbr/repacked/P291-30M-3G-DTB-DRAFT-UNTESTED.img.gz
```

خروجی و فایل‌های `.REPORT.json` و `.SHA256SUMS` باید مسیرهای تازه باشند؛ اسکریپت overwrite نمی‌کند. در build، تصاویر overlay می‌شوند، DTBهای reserved با `ampart etod` sync می‌شوند و هر سه ورودی باید در گزارش نهایی boot=30MiB/system=3GiB داشته باشند. این فرایند فلش نیست؛ تا زمانی که خروجی‌ها بازبینی و مراحل جداگانهٔ تأیید انجام نشده، فایل را روی eMMC ننویس. دامپ شامل دادهٔ خصوصی کاربر است و نباید عمومی منتشر شود.
