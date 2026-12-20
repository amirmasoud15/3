# ممیزی ایستای Android 10 ARM64 برای GXLX2 P291

تاریخ: ۱۴ دسامبر ۲۰۲۶. این گزارش در پاسخ به درخواست بررسی boot/vendor/system برای ریبوت حدود پنج ثانیه پس از `boot_completed` تهیه شده است. گزارش کاربر از زمان ریبوت ثبت شده، اما علت را مشخص نمی‌کند.

## نتیجهٔ اجرایی

**علت ریبوت هنوز نامعلوم است؛ هیچ تصویر USB-only جدیدی ساخته یا فلش نشده و دستگاه تست نشده است.** وضعیت‌ها همچنان `device_tested=false` و `ready_for_flash=false` هستند. eMMC دست‌نخورده مانده است.

یافتهٔ پرریسک و قابل‌تکرار در artifactهای کرنل موجود repo، ناسازگاری release بین کرنل و آرشیو ۳۹ ماژول است:

- `deliverables/stock-arm64-4.9.113/kernel-ARM64-EXPERIMENTAL.Image.gz` دارای banner کرنل `Linux version 4.9.113` است؛ `deliverables/stock-arm64-4.9.113/utsrelease.h` نیز `UTS_RELEASE "4.9.113"` می‌گوید.
- در مقابل، هر ۳۹ ماژول در `modules-ARM64-stripped.tar.gz` دارای `vermagic` با پیشوند `4.9.y` هستند (`4.9.y SMP preempt mod_unload modversions aarch64`).
- بنابراین این آرشیو ماژول‌ها را نمی‌توان با کرنلی که release آن `4.9.113` است به‌عنوان ABI منطبق پذیرفت؛ loader معمولاً vermagic نابرابر را رد می‌کند. این یک هشدار/مانع جدی برای استفاده از **همین جفت artifactهای repo** است، اما به‌تنهایی ثابت نمی‌کند vendor داخل Release از همین آرشیو استفاده کرده یا علت reboot همین است. ماژول‌های واقعی داخل دو image vendor را در این sandbox بازبینی نکردم.

## ممیزی انجام‌شده از فایل‌های موجود محلی

ابزار بازتولیدپذیر جدید `tools/audit_p291_android10_release.py`، روی کرنل، آرشیو ماژول و DTB پیش‌نویسِ محلی اجرا شد. خروجی خام در `/tmp/audit.json` بود؛ فایل موقت در repo ثبت نشده است.

| مورد | نتیجهٔ ایستا | تفسیر/محدودیت |
|---|---|---|
| استخراج ikconfig | از `Image.gz` با موفقیت استخراج شد؛ SHA-256 config: `589c1cd933d58574ff5b118fe2f7a3695a9b8280e308a3c6815071ff84a9d8d7` | شواهد config باینری محلی است، نه اثبات فعال‌شدن driver روی برد |
| Watchdog | `CONFIG_AMLOGIC_WDT=y`; `CONFIG_WATCHDOG=y` | built-in بودن config تأیید می‌شود؛ probe واقعی/نحوهٔ firmware handoff تأیید نشده |
| Pstore | `CONFIG_PSTORE=y`, `CONFIG_PSTORE_CONSOLE=y`, `CONFIG_PSTORE_RAM=y` | config سه گزینه را فعال اعلام می‌کند؛ ثبت crash قبلی و mount/خواندن pstore runtime آزمایش نشده |
| Binder / ABI | `CONFIG_ANDROID_BINDER_IPC=y`, `CONFIG_COMPAT=y`, ARM64؛ `CONFIG_ANDROID_BINDER_IPC_32BIT` در config موجود نیست | سازگاری Binder با system/vendor فقط پس از تحلیل ELFهای واقعی و ABI نیازمند تأیید است؛ از این گزینه به‌تنهایی نتیجهٔ مثبت نمی‌گیریم |
| آرشیو ماژول | ۳۹ فایل ELF64/EM_AARCH64؛ همه vermagic=`4.9.y ... aarch64` | با UTS_RELEASE گزارش‌شدهٔ `4.9.113` تطبیق ندارد؛ symbol CRC و بارگذاری سخت‌افزاری انجام نشده |
| DTB draft، watchdog | selector برابر `gxlx2_p291_2g`; status=`okay`; `firmware_timeout=<6>`؛ reg چهار سلولی `[0, 0xc11098d0, 0, 0x10]` با root address/size cells دو/دو | آدرسِ decodeشده با reg تک‌سلولی DTB کارخانه (`0xc11098d0`, طول `0x10`) برابر است؛ node name برابر `watchdog@0xffd0f0d0` با آدرس reg یکسان نیست، اما همین unit-address/reg در dump کارخانه هم وجود دارد. بدون شاهد سخت‌افزاری یا driver متفاوت، آدرس را حدسی تغییر ندهید. |
| DTB draft، ramoops | base=`0x07400000`, size=`0x00100000` با cells دو/دو | node و اندازه درست از دید دادهٔ ایستا؛ رزرو RAM روی برد/پایداری بین resetها تأیید نشده |
| DTB draft، `linux,secos` | `status="disable"`; reg در `0x05300000` با اندازهٔ `0x02000000` | طبق الزام کاربر disabled مانده؛ bootloader فاقد OP-TEE متناظر گزارش شده است |

## آنچه دربارهٔ system و vendor هنوز بررسی نشده است

Assetهای Release شامل system فشردهٔ ۶۵۸٬۴۷۹٬۱۸۰ بایتی و دو vendor فشردهٔ ۱۱۲٬۲۰۲٬۰۶۸ و ۱۱۱٬۳۵۲٬۲۱۶ بایتی هستند. تلاش برای دریافت آن‌ها از GitHub در sandbox با `EOF` از میزبان انتقال فایل Release شکست خورد؛ فایل ناقص/صفرطول وارد ممیزی نشد و هیچ imageای استخراج یا تغییر داده نشد.

گزارش‌های قبلی در repo برای ساخت می‌گویند system candidate از نوع ARM64 است و `libbinder`/`app_process64` با ELF64 گزارش شده‌اند، اما `linker64`, zygote init rc، framework compatibility matrix و formal `checkvintf` هنوز کامل/تأیید نشده‌اند. stage vendor از ساخت dual-ABI و strict-ARM64 خبر می‌دهد، اما گزارش build/نام asset معیار جایگزین تحلیل بایت‌های image Release نیست. بنابراین هنوز این موارد را **نمی‌توانم اعلام کنم**:

- فهرست واقعی `DT_NEEDED` برای همهٔ `vendor/lib64/hw/*.so` و `vendor/bin/hw/*` و resolution با system/VNDK/APEX؛
- vermagic واقعی ماژول‌های بسته‌شده در هر vendor و تطبیقشان با kernel همان boot؛
- VINTF واقعی جفت system/vendor و نتیجهٔ `checkvintf`؛
- fstabهای واقعی ramdisk و هر دو vendor، مسیرهای `/dev/block/sda2` (system)، `sda3` (vendor)، `sda4` (userdata)، نبود `avb`/`verify` و نبود اتکا به `s905_autoscript`؛
- سلامت/قابلیت boot مجموعهٔ USB-only.

محدودیت عملی: شمارهٔ `sda` به ترتیب شناسایی USB وابسته است و تضمین پایداری نیست. اگر سیاست نهایی اجباراً `sda2` تا `sda4` است، باید mapping در زمان بوت با دستگاه واقعی log و بررسی شود؛ این ممیزی آن را فرض یا تأیید نکرده است.

## Reproduction

ابزار تصویرهای ext4 را با `debugfs` فقط‌خواندنی و ELFها را با `pyelftools` بررسی می‌کند. برای imageهای فشرده، فایل خام جدا در scratch بسازید؛ ورودی Release را overwrite نکنید:

```sh
TAG=android10-arm64-boot-vendor-p291-30m-from-49338197758
mkdir -p .cache/p291-audit/input .cache/p291-audit/raw reports
gh release download "$TAG" --dir .cache/p291-audit/input \
  --pattern 'boot-ARM64-android10-P291-2G-MPT30MiB-CANDIDATE.img' \
  --pattern 'system-lineage17.1-arm64-avS-aonly-UNTESTED.img.xz' \
  --pattern 'vendor-ARM64-EXPERIMENTAL.img.xz' \
  --pattern 'vendor-ARM64-STRICT-EXPERIMENTAL.img.xz'
sha256sum .cache/p291-audit/input/*
xz -dc .cache/p291-audit/input/system-lineage17.1-arm64-avS-aonly-UNTESTED.img.xz > .cache/p291-audit/raw/system.img
xz -dc .cache/p291-audit/input/vendor-ARM64-EXPERIMENTAL.img.xz > .cache/p291-audit/raw/vendor-dual.img
xz -dc .cache/p291-audit/input/vendor-ARM64-STRICT-EXPERIMENTAL.img.xz > .cache/p291-audit/raw/vendor-strict.img
python3 -m pip install pyelftools==0.32
PATH="$PATH:/usr/sbin:/sbin" python3 tools/audit_p291_android10_release.py \
  --kernel deliverables/stock-arm64-4.9.113/kernel-ARM64-EXPERIMENTAL.Image.gz \
  --modules deliverables/stock-arm64-4.9.113/modules-ARM64-stripped.tar.gz \
  --expected-kernel-release 4.9.113 \
  --boot .cache/p291-audit/input/boot-ARM64-android10-P291-2G-MPT30MiB-CANDIDATE.img \
  --dtb ports/android10-arm64/dts/release-assets/gxlx2_p291_2g-arm64-dtb-DRAFT-UNTESTED.dtb \
  --system .cache/p291-audit/raw/system.img --vendor .cache/p291-audit/raw/vendor-dual.img \
  --output reports/p291-android10-dual-static-audit.json
```

همین اجرا را برای vendor strict جداگانه انجام دهید. پیش از تحلیل، SHA-256 compressed assets را با مقادیر رسمی/manifest مورد انتظار کنترل کنید. مسیر ELF این ابزار یک **scan ایستا و محدود** است: وجود نام فایل همنام فقط provider احتمالی است؛ symlink، namespace، symbol version، وابستگی‌های transitive، VNDK policy، APEX containerها و رفتار linker را به‌طور کامل اثبات نمی‌کند. XMLهای VINTF را parse می‌کند، ولی `checkvintf` را اجرا نمی‌کند. هیچ‌یک از این خروجی‌ها مجوز فلش نیست.

## USB logger و گام بعد

یک helper مستقل افزوده شد: `tools/android10_usb_bootlog.sh`. در حالت `--mount-fat32` با root فقط `/dev/block/sda1` را به‌صورت vfat در `/mnt/usb-bootlog` mount می‌کند؛ فرمت/پارتیشن‌بندی نمی‌کند. حالت دیگر فقط mountای را می‌پذیرد که به همان block device resolve شود. helper پیش از انتظار برای USB فایل‌های pstore را فقط‌خواندنی به `/dev` موقت می‌کپی می‌کند؛ بعد از mount شدن، آن‌ها را ذخیره می‌کند و `dmesg -w` و `logcat -b all -v threadtime` را جداگانه ثبت می‌کند و دوره‌ای `sync` می‌زند.

محدودیت‌های مهم: helper در این branch هنوز داخل ramdisk/init rc Release اجرا نشده و روی Android واقعی اعتبارسنجی نشده است. اگر USB block device دیر ظاهر شود، streamهای dmesg/logcat فقط بعد از mount شروع می‌شوند. helper پارتیشن دیگری را mount نمی‌کند، ولی مسیر `sda1` باید روی خود برد بررسی شود؛ این کار هیچ آزمون سخت‌افزاری را جایگزین نمی‌کند. گزارش pstore قبلی فقط در حدی باقی می‌ماند که خود kernel/ramoops آن را حفظ کند.

workflow قبلی `49828746523` در مرحلهٔ repack boot شکست خورد؛ دریافت log آن run نیز با EOF ناموفق بود، پس root cause همان failure مشخص نیست.

گام امن بعدی: اجرای ممیزی روی بایت‌های Release در محیطی که دسترسی download دارد، رفع اختلاف vermagic با rebuild جفت kernel/modules از یک `kernel.release` دقیق، سپس بازبینی USB fstab/init/logger و repack به پوشهٔ خروجی جدا با hash/report تازه. تا آن زمان، boot/vendor USB-ready تحویل‌شده محسوب نمی‌شوند و bootloop به watchdog، Binder، HAL یا init نسبت داده نمی‌شود.
