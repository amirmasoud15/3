# Stock Android firmware investigation

Read-only tooling for investigating the stock Amlogic Android images and experimental LineageOS 17.1 / Android 10 preparation.

**از این‌جا شروع کنید:** [وضعیت پروژه و هدف فعلی در یک نگاه](docs/status.fa.md) — هدف ثبت‌شده،
سه مسیر موازی (ARM64 stock-first، ARM32+Droidspaces، کاربرفضای Android 10 ARM32)،
گیت‌های سبز/باز با شاهد هرکدام، و آنچه فقط با ورودی/آزمون دستگاه ممکن است.

- [ابزار تک‌فایلی ساخت دامپ آزمایشی روی خود آرمبیان، بدون فلش](docs/local-emmc-dump-builder.fa.md)
- [بوت خارجی از USB، پیش‌نیازها و بررسی فقط‌خواندنی](docs/external-usb-boot.fa.md)
- [پورت اندروید ۱۰ در ۱۰ مرحله: شواهد، پیشرفت واقعی و موانع باقی‌مانده](docs/lineage17-ten-stages.fa.md)
- [راهنمای فارسی GitHub Actions و دسترسی خصوصی Drive](docs/github-actions-intake.fa.md)
- Audited stock kernel/boot invariants: `config/stock-boot-profile.json`
- Verified HAL/IR/keylayout evidence: `config/stock-hardware-profile.json`
- Android 10 port requirements and release gates: `config/lineage17-port.json`
- [Verified intake findings and remaining compatibility gates](docs/stock-firmware-intake.md)
- Workflow: `.github/workflows/stock-firmware-intake.yml`

No flashable firmware or working LineageOS build is claimed. Raw firmware, account keys and personal-data partitions must not be committed.

## هدف فعلی: پورت ARM64 مخصوص برد از روی کرنل استوک برای Android 10

[گزارش و قرارداد جدید stock-first](ports/android10-arm64/stock-first/README.fa.md):
مرجع اصلی، تنظیمات، DT و رفتار درایورهای **همان استوک دستگاه** است؛ خروجی generic
با `g12a_defconfig` پورت کامل محسوب نمی‌شود. نگاشت اختصاصی HDMI در استوک GXLX2 و
تفاوت مسیر type 16 با SC2 شناسایی و جدول عددی آن استخراج شد؛ اتصال کامل درایور،
کرنل مخصوص برد و boot یکپارچهٔ Android 10 هنوز تکمیل نشده‌اند.

نمونهٔ تاریخی `experimental/arm64-pie/boot.img` در ریپو باقی است، اما **خروجی مورد
درخواست فعلی نیست و boot سالم تأییدشدهٔ دستگاه/Android 10 محسوب نمی‌شود**.
[شواهد بیلد آزمایشی قبلی](ports/android9-arm64/boot-build-evidence.json) فقط برای
ردیابی حفظ شده‌اند. هیچ فایل جدیدی به‌عنوان پورت کامل یا مجاز برای فلش ارائه نشده است.

## سورس کرنل ۳۲بیتی Linux 4.9

[محل، هش و روش تأیید](docs/stock-arm32-kernel-source.fa.md): سورس مرجع `4.9.337` از
`LineageOS/android_kernel_amlogic_linux-4.9` در commit
`f90a00481e81b9ac4ebeabb8e706a87e25249890` است — نوک برنچ `lineage-22.2` — با
SHA-256 آرشیو `eb2e344d…` و پیکربندی AArch32 روی `arch/arm/configs/meson64_a32_defconfig`.
دریافت و کنترل خودکار:

```bash
./tools/fetch_arm32_kernel_source.sh   # .cache/arm32-kernel/src (git-ignored)
```

این درخت **سورس دقیق استوک 4.9.113 نیست** و DTهای GXLX/GXLX2 (`p291`, `p271`) را
ندارد. دانلود و تأیید هش، بیلد ARM32 یا تأیید بوت روی دستگاه محسوب نمی‌شود.

- [دانگرید سورس کرنل به ۴.۹.۱۱۳ و پورت آن](docs/stock-arm32-source-downgrade.fa.md):
  بیس سورس، بک‌پورت‌های Pie، پورت کامل GXLX2 (`0x2A`/`ic_type=16`)، ماژول واقعی `hdr10_tmo_alg.ko`، خروجی‌های مستقیم `deliverables/stock-arm32-4.9.113/`، سورس ویرایش‌شده در `source/stock-arm32-4.9.113/` و ساخت `boot.img`/بکاپ `/ddbr` با دستور خالص `git` (`tools/build_ddbr_boot_from_git.py`).
- [کرنل ۳۲بیتی شبیه استوکِ Drive و بیلد Droidspaces](docs/stock-arm32-alignment.fa.md):
  هش تأییدشدهٔ Drive، هر ۱۷ تفاوت config با دلیل، گیت خودکار هم‌ترازی، و مانع‌هایی که
  با config حل نمی‌شوند (CRC/vermagic ماژول‌های vendor، qtaguid).

### دریافت مستقیم بیلد و سورس ویرایش‌شدهٔ ۴.۹.۱۱۳ با `git` (بدون `gh`)

- خروجی‌های عمومی `4.9.113` (اجرای `48736622102`): `deliverables/stock-arm32-4.9.113/` (`kernel-ARM32-EXPERIMENTAL.zImage` + ۳۸ ماژول استریپ‌شده در `modules-ARM32-stripped.tar.gz`).
- تمامی فایل‌های تغییریافته و بک‌پورت‌شدهٔ سورس (`129` فایل کرنل + ۲۵ فایل درایور خارجی + کانفیگ‌های redacted): `source/stock-arm32-4.9.113/` (و آرشیو کامل کل سورس پچ‌شده در Release `stock-arm32-4.9.113-48760711466-1`).
- دستور بازسازی `boot.img` و پچ `/ddbr/BACKUP-arm-64-emmc.img.gz` روی آرمبیان (فقط `git` و `python3` استاندارد):

```bash
git clone --depth 1 https://github.com/amirmasoud15/3.git /ddbr/3-repo
cd /ddbr/3-repo
python3 tools/build_ddbr_boot_from_git.py \
  --backup /ddbr/BACKUP-arm-64-emmc.img.gz \
  --boot-output /ddbr/boot-ARM32-4.9.113.img \
  --output /ddbr/BACKUP-arm-64-emmc-4.9.113-EXPERIMENTAL.img.gz
```

### مخزن مستقل و تمیز کرنل ۴.۹.۱۱۳ به سبک LineageOS (۰ تا ۱۰۰ سورس)

- برای داشتن یک ریپازیتوری مستقلِ آمادهٔ بیلد (بدون نیاز به هیچ پچ‌اسکریپت خارجی) شامل سورس کامل کرنل پچ‌شدهٔ `4.9.113` روی پایهٔ تمیز `LineageOS/android_kernel_amlogic_linux-4.9-pie@01f2925df36b`، کانفیگ `arch/arm/configs/gxlx2_p291_droidspaces_defconfig` (`17,056` بایت، تأییدشده برای هر `4,545` نماد هدف)، هر ۶ درایور خارجی در `external-modules/` (`696` فایل ردیابی‌شده شامل `media`, `wifi`, `bluetooth`, `mali`, `tb_detect`, `hdr10_tmo_alg`) و اسکریپت بیلد یکپارچهٔ `./build_gxlx2_49113.sh`:
  - متادیتای تأییدشده در مخزن: `config/clean-lineage-repo-build.json` و `ports/stock-arm32-droidspaces/gxlx2_p291_droidspaces_defconfig`
  - بیلد و تست clean-room در CI (`48771076821`): کلون از `.bundle` + `LOCALVERSION=""` -> `kernel.release = 4.9.113`, `zImage` (`9,278,144` بایت), ۳۸ ماژول `.ko` استریپ‌شده مطابق `deliverables/stock-arm32-4.9.113/`، وضعیت کاملاً تمیز گیت و fit داخل ۱۶ MiB (`13,025,280 / 16,777,216` بایت).
  - ابزار بازساخت محلی: `tools/build_clean_lineage_kernel_repo.py`
  - **پوش مستقیم ۰ تا ۱۰۰ به یک ریپازیتوری خالی گیت‌هاب با `curl` و `git` خالص (بدون `gh`):**

```bash
curl -fL -o android_kernel_amlogic_linux-4.9-gxlx2-lineage.bundle \
  "https://github.com/amirmasoud15/3/releases/download/lineage-4.9.113-gxlx2-48771076821-1/android_kernel_amlogic_linux-4.9-gxlx2-lineage.bundle"
git clone android_kernel_amlogic_linux-4.9-gxlx2-lineage.bundle android_kernel_amlogic_4.9_gxlx2
cd android_kernel_amlogic_4.9_gxlx2
git remote set-url origin https://github.com/amirmasoud15/<NEW_EMPTY_REPO>.git
git push -u origin lineage-4.9-gxlx2
```

### کرنل بومی ۶۴بیتی ARM64 (`AArch64`) ۴.۹.۱۱۳ + مخزن مستقل و Release (برای Linux ۶۴بیتی / Android 10 ARM64)

- ورک‌فلو `.github/workflows/build-stock-arm64-4.9.113.yml` (اجرای موفق `48806519647`، `ready_for_flash=false`, `device_tested=false`):
  - **خروجی‌های عمومی در ریپو (`deliverables/stock-arm64-4.9.113/`):** `kernel-ARM64-EXPERIMENTAL.Image.gz` (`11,201,227` بایت، gzip خام بدون هدر `uImage`، `TEXT_OFFSET=0x01080000`)، `modules-ARM64-stripped.tar.gz` (**۳۹ ماژول ELF64 `EM_AARCH64`** شامل هر ۳۸ معادل درایور استوک + `efivarfs.ko` با پوشش **۲۸/۲۸ = ۱۰۰٪** نام ماژول‌های فعال و تطابق CRC کامل با `Module.symvers`)، `gxlx2_p291_droidspaces_arm64_defconfig` (`17,291` بایت، `4,227 / 4,267` نماد مشترک همسان با استوک + `CONFIG_COMPAT=y` و `ANDROID_BINDER_IPC` ۶۴بیتی)، و fit کامل در پارتیشن ۱۶ MiB (`14,981,120 / 16,777,216` بایت).
  - **مخزن مستقل و GitHub Release (`arm64-4.9.113-gxlx2-48806519647-1`):** کرنل غیرفشرده `Image` (`32,999,936` B)، `Image.gz`، `dtbs-amlogic-arm64.tar.gz`، `modules-ARM64-stripped.tar.gz`، باندل ۰ تا ۱۰۰ `android_kernel_amlogic_linux-4.9-gxlx2-arm64-lineage.bundle` (برنچ `lineage-4.9-gxlx2-arm64` با ۵ کامیت و ۶۹۶ فایل درایور خارجی پچ‌شده شامل فیکس ۶۴بیتی `mt7668` Wi-Fi و `btmtksdio` `.compat_ioctl` و `tbff_fwalg` ELF64) و آرشیو `.tar.xz`.
  - **بازسازی اختیاری پارتیشن `boot` از روی `git` (فقط پایتون استاندارد؛ `CONFIG_COMPAT` تجربی است و HALهای ۳۲بیتی Android 9 را تأیید نمی‌کند):**

```bash
python3 tools/build_ddbr_arm64_boot_from_git.py \
  --backup /ddbr/BACKUP-arm-64-emmc.img.gz \
  --boot-output /ddbr/boot-ARM64-4.9.113.img \
  --output /ddbr/BACKUP-arm-64-emmc-4.9.113-ARM64-EXPERIMENTAL.img.gz
```

## Offline tests

```bash
python3 -m unittest discover -s tests -v
```

## Network customization on the booted port

- [پنل تنظیمات شبکه، هات‌اسپات و بررسی هم‌زمانی LAN/Wi-Fi](docs/box-network-settings.fa.md)
- Non-privileged APK source: `apps/network-settings`; build: `.github/workflows/network-settings.yml`.
- Read-only Android diagnostics: `tools/collect_box_network.sh`; no root, ADB enablement, routing, firewall or firmware changes are automated.
- User reports successful boot/IR and Ethernet IP acquisition; hotspot and concurrent-link behavior remain unverified. This panel is not a driver fix or a firmware update.

- [بررسی واقعی محل firmware وای‌فای و AP، ماژول‌ها و hostapd](docs/wifi-firmware-review.fa.md) — structural evidence: `config/wifi-firmware-evidence.json`; active chipset and hotspot failure still need runtime evidence.

## پچ آفلاین شبکهٔ دامپ 1.2

[راهنمای نسخهٔ آزمایشی 1.3](docs/network-dump-v1.3.fa.md): ابزار تک‌فایلی برای اصلاح مسیر AP به ap0 و overlay شبکه، بدون تغییر کرنل/لوگو/IR. فقط vendor در فایل خروجی جدید تغییر می‌کند؛ موفقیت LAN/هات‌اسپات روی دستگاه هنوز تأیید نشده است.

## امکان‌سنجی ARM64 پس از موفقیت نسخهٔ فعلی

[گزارش بررسی کرنل و اندروید ۶۴‌بیتی](docs/arm64-feasibility.fa.md) و [شواهد پین‌شده](config/arm64-feasibility-evidence.json): ورود مشروط به نمونه‌سازی؛ نه رام قابل فلش. موفقیت نسخهٔ 1.3 طبق گزارش کاربر ثبت شده و نسخهٔ سالم، مبنای برگشت باقی می‌ماند. هیچ تصویر ARM64 در این مرحله ساخته یا نصب نشده است.

## پیاده‌سازی مرحله‌ای ARM64 برای Android 10

[وضعیت مراحل و دستور آماده‌سازی سورس](ports/android10-arm64/README.fa.md). کامپایل شیء ELF64/AArch64 برای P01 (Wi-Fi) و ۱۳ زیرمرحلهٔ P02 تا P08 شامل بلوتوث، LAN، storage/USB، IR، نمایش/HDMI، صدا و thermal/VPU در CI موفق شده است؛ این‌ها `.ko` قابل‌نصب یا رام کامل نیستند. کرنل/DT نهایی، GPU/EGL 64، decoderها و تست دستگاه باقی‌اند. [شواهد Wi-Fi](ports/android10-arm64/mt7668/evidence.json) و [شواهد بخش‌های بعدی](ports/android10-arm64/p02-p08-evidence.json). نسخهٔ سالم v1.3 تغییری نکرده است.

### مرحلهٔ لینک کامل کرنل مرجع ARM64

[گزارش و دریافت خروجی آزمایشی](ports/android10-arm64/kernel-link.fa.md): ساخت کامل
`4.9.337-arena-arm64-ref` و لینک `.ko`های Wi-Fi/BT، همراه تطابق CRC نمادها با همان
کرنل، موفق شد. **این خروجی برای فلش روی باکس نیست**؛ DT/boot نهایی، اندازهٔ بسته،
HALها و تست دستگاه باقی‌اند. کرنل ARM32 جدید ساخته نشده؛ برای داشتن ARM32 و ARM64
دو build مستقل لازم است. [شواهد](ports/android10-arm64/kernel-link-evidence.json).

### بررسی تکمیلی GPU، DT و ظرفیت boot

[گزارش و مانع‌های باقی‌ماندهٔ همهٔ خانواده‌ها](ports/android10-arm64/parity-audit.fa.md):
Mali-450/Utgard اکنون `.ko` ARM64 با ۱۸۷ import تطبیق‌داده‌شده با CRC کرنل مرجع دارد؛
property کلاک قدیمی DT و خطاهای init نیز اصلاح شدند. gzip در مدل حجمی زیر ظرفیت boot
است، ولی loader و DT دقیق GXLX، EGL/gralloc/HAL و آزمون دستگاه هنوز بازند.
**هنوز بستهٔ قابل‌فلش یا تأیید کامل سخت‌افزار نداریم.** نسخهٔ سالم v1.3 دست‌نخورده است.

### پورت مستقل GXLX از دادهٔ خود استوک

[گزارش و شواهد جدید](ports/android10-arm64/board/README.fa.md): اختلاف واقعی تعداد
بانک‌ها و شمارهٔ GPIO در GXLX بازیابی و یک درایور جداگانه ساخته شد؛ مقدار جدول‌ها
از خود object ARM64 بازخوانی و با استوک تطبیق داده شد. کرنل کامل و هر سه ماژول
Wi-Fi/BT/Mali با نسخهٔ `4.9.337-arena-gxlx-ref` لینک/CRC شدند.
**این هنوز نسخهٔ تمیز و کاملاً معادل استوک یا خروجی قابل‌فلش نیست**؛ مسیرهای اختصاصی
VPU/HDMI نوع GXLX2، DT فعال و آزمون دستگاه بازند.

### سیستم واقعی ARM64 و زنجیرهٔ init/ramdisk

[گزارش یکپارچه‌سازی](ports/android10-arm64/bootstrap/README.fa.md): دریافت و بررسی ELF64 واقعی
Android 10 موفق شد؛ تصویر ناشر از پارتیشن system بزرگ‌تر است و footer AVB دارد.
init داخل system مرحلهٔ دوم و داینامیک است؛ init اولیهٔ استاتیک و ramdisk/boot/dump جدید
هنوز ساخته نشده‌اند. مسیر نصب همچنان dump فایل‌محور با حفظ نواحی محافظت‌شده است؛
ابزار قدیمی ARM32 با حفظ boot استوک، نصب‌کنندهٔ این پشتهٔ ARM64 نیست.
