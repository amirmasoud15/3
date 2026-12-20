# ساخت آفلاین دامپ eMMC با layout آزمایشی P291

این ابزار فقط از فایل‌های عادی می‌خواند و یک **فایل دامپ جدید** می‌سازد؛ هیچ block device را باز نمی‌کند یا نمی‌نویسد. جدول زنده‌ای که کاربر از eMMC گزارش کرد layout قدیمی boot=16MiB و system=1.5GiB را داشت. مقصد boot=30MiB و system=3GiB بر اساس layout گزارش‌شدهٔ کاربر محاسبه شده، اما خود MPT مقصد readback فیزیکی ندارد؛ خروجی برای بررسی آفلاین است و `ready_for_flash=false` می‌ماند.

ابزار MPT جدید را در تصویر خروجی می‌گذارد، پارتیشن‌ها را با آفست‌های جدید منتقل می‌کند، سه تصویر boot/vendor/system را جایگزین می‌کند، و با `ampart etod` پارتیشن‌نودهای هر سه DTB در reserved را از EPT مقصد بازتولید و بررسی می‌کند. دادهٔ `/data` فقط روی فایل موقت ext4 بررسی و در صورت امکان کوچک می‌شود؛ بکاپ اصلی دست‌نخورده می‌ماند. این کار بوت واقعی یا سازگاری سخت‌افزاری را تأیید نمی‌کند؛ DTB و boot هنوز آزمایش‌نشده‌اند.

پیش‌نیازها: Python 3، `ampart`، `gzip` و `e2fsck`, `resize2fs`, `dumpe2fs`, `debugfs` از e2fsprogs. برای build، دست‌کم حدود 50GB فضای آزاد در فایل‌سیستم `/ddbr` لازم است تا دامپ موقت خام و فایل‌های کاری جا شوند. دامپ خصوصی است و ممکن است دادهٔ کاربر را در خود نگه دارد.

## روی Armbian

نسخهٔ همین اسکریپت را با نام `/ddbr/remap_emmc_dump.py` قرار بده. ورودی‌ها طبق فایل‌های فعلی کاربر:

- `/ddbr/BACKUP-arm-64-emmc.img.gz`
- `/ddbr/boot.img` (SHA-256 موردانتظار: `323d5eb3479d43f6328c18839efe8e88ed5b1df26be33e72c8a41de76872c7aa`)
- `/ddbr/vendor.img.xz`
- `/ddbr/system.img.xz`

ابتدا فقط preflight را اجرا کن؛ بدون `--build` خروجی دامپ ساخته نمی‌شود:

```bash
python3 /ddbr/remap_emmc_dump.py \
  --input /ddbr/BACKUP-arm-64-emmc.img.gz \
  --boot /ddbr/boot.img \
  --vendor /ddbr/vendor.img.xz \
  --system /ddbr/system.img.xz
```

فقط اگر خروجی `preflight-passed-no-output-created` بود، با نام کاملاً تازه build کن تا بکاپ و خروجی‌های قبلی overwrite نشوند:

```bash
python3 /ddbr/remap_emmc_dump.py \
  --input /ddbr/BACKUP-arm-64-emmc.img.gz \
  --boot /ddbr/boot.img \
  --vendor /ddbr/vendor.img.xz \
  --system /ddbr/system.img.xz \
  --build --output /ddbr/BACKUP-arm64-P291-30M-3G-DTB-DRAFT-UNTESTED.img.gz
```

در پایان، CRC کامل gzip، اندازه و MPT مقصد، DTB هر سه entry، SHA-256 قطعات و checksum خروجی بررسی می‌شوند؛ کنار تصویر، report و checksum ساخته می‌شود. این مرحله فقط یک فایل می‌سازد؛ **چیزی روی eMMC نوشته نمی‌شود** و خروجی را تا تأیید مراحل بعدی فلش نکن.
