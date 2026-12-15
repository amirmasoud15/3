# انتقال دامپ قدیمی به MPT فعلی eMMC

`tools/remap_emmc_dump.py` برای وضعیت مشخص این دستگاه ساخته شده است: دامپ فشردهٔ قدیمی با MPT stock (boot=16 MiB/system=1.5 GiB) و MPT زندهٔ تأییدشده (boot=30 MiB/system=3 GiB). جدول مبدأ و مقصد و checksum مقصد در خود اسکریپت درج شده‌اند.

ابزار یک فایل خام eMMC جدید با قالب gzip (`.img.gz`) می‌سازد؛ MPT مقصد را در فایل خروجی قرار می‌دهد، پارتیشن‌های هم‌نام را با آفست‌های جدید منتقل می‌کند، فاصله‌های بین پارتیشن‌ها را حفظ می‌کند و boot/vendor/system پین‌شدهٔ release را جایگزین می‌کند. `data` فقط روی یک فایل کاری موقت به ext4 تبدیل/کوچک می‌شود؛ منبع اصلی و خود دستگاه تغییر نمی‌کنند. اگر ext4 خراب/رمزشده/ناسازگار باشد یا اندازهٔ مقصد کافی نباشد، اسکریپت متوقف می‌شود؛ هرگز انتهای پارتیشن data را کورکورانه قطع نمی‌کند.

پیش‌نیازها: Python 3، `gzip`, `e2fsck`, `resize2fs`, `dumpe2fs`, `debugfs` از e2fsprogs و فضای آزاد حدود 34 GB یا بیشتر در فایل‌سیستم پوشهٔ کاری. خروجی خصوصی است چون محتوای data قدیمی را حفظ می‌کند.

## روی Armbian

ابتدا اسکریپت را در `/ddbr/remap_emmc_dump.py` قرار بده. سپس preflight (بدون ساخت دامپ خروجی):

```bash
python3 /ddbr/remap_emmc_dump.py \
  --input /ddbr/BACKUP-arm-64-emmc.img.gz \
  --boot /ddbr/boot-ARM64-android10-P291-2G-MPT30MiB-CANDIDATE.img \
  --vendor /ddbr/vendor-ARM64-EXPERIMENTAL.img_2.xz \
  --system /ddbr/system-lineage17.1-arm64-avS-aonly-UNTESTED.img.xz
```

preflight کل بکاپ را می‌خواند، MPT مبدأ را کنترل می‌کند، فایل‌های release را با SHA-256 تطبیق می‌دهد، data و fstab vendor مبدأ را بررسی می‌کند و shrink آزمایشی را فقط روی فایل موقت انجام می‌دهد. فقط اگر `preflight-passed-no-output-created` چاپ شد، ساخت را با نام خروجی جدید اجرا کن:

```bash
python3 /ddbr/remap_emmc_dump.py \
  --input /ddbr/BACKUP-arm-64-emmc.img.gz \
  --boot /ddbr/boot-ARM64-android10-P291-2G-MPT30MiB-CANDIDATE.img \
  --vendor /ddbr/vendor-ARM64-EXPERIMENTAL.img_2.xz \
  --system /ddbr/system-lineage17.1-arm64-avS-aonly-UNTESTED.img.xz \
  --build --output /ddbr/BACKUP-arm-64-emmc-remapped-UNTESTED.img.gz
```

پس از ساخت، full gzip read-back، MPT مقصد و SHA-256 قطعات خروجی بررسی می‌شوند؛ گزارش و `SHA256SUMS` کنار فایل می‌آیند. این مرحله بوت و سازگاری سخت‌افزاری را تست نمی‌کند؛ `ready_for_flash=false` است. فایل خروجی را فلش نکن و عمومی منتشر نکن.
