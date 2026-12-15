# وضعیت پروژه و هدف فعلی — ۲۰۲۶-۱۲-۱۴

این صفحه تصویر واحدِ «کجای کار هستیم» است. همهٔ ادعاها از JSON/گزارش‌های همین مخزن
گرفته شده‌اند و تاریخ آخرین اجرای CI هر مسیر کنارش آمده است.

## هدف رسمی (قرارداد ثبت‌شده)

منبع: [target.json](../ports/android10-arm64/stock-first/target.json)

| مورد | مقدار |
|---|---|
| هدف | کرنل مخصوص برد + `boot.img` برای **Android 10 ARM64** با رفتار هم‌ارز استوک |
| برد | `MBH-M302A / S905L3b`؛ هدف انتخابی کاربر: `GXLX2 / P291 / 2GB` |
| مرجع | **خود فریمور استوک** (`90e23cff…13a47`)؛ نسخهٔ کرنل معیار برابری نیست |
| کاربرفضا | `arm64-v8a` اصلی، API 29، حفظ `COMPAT` برای vendor ۳۲بیتی |
| ممنوع | `g12a_defconfig` به‌عنوان تنظیمات نهایی برد؛ فلش/تغییر v1.3؛ هر ادعای بدون تست دستگاه |

پرچم‌های وضعیت در همان فایل: `stock_equivalent_arm64_kernel_complete=false`,
`android10_boot_image_created=false`, `device_written=false`,
`working_v1_3_modified=false`, `flash_approved=false`.

### الحاقیهٔ بررسی Drive — ۱۴ دسامبر ۲۰۲۶

یک کاندیدای boot شانزده‌مگابایتی، با کرنل فشردهٔ AArch64 و `/init` استاتیک ELF64،
از فایل‌های Drive ساخته شد. فقط selector `gxlx2/p291/2g` با `dtb_a10.img` جایگزین شد؛
دو variant دیگر DTB استوک بدون تغییر ماندند. اندازهٔ کاندیدا `16 MiB` و SHA-256 آن
`cec92f17…c20b86a5` است. فایل خصوصی و خارج Git در
`candidate-output/boot-ARM64-android10-P291-2G-DTB-CANDIDATE.img` قرار دارد؛
**بوت دستگاه، فلش و سازگاری سخت‌افزار تأیید نشده‌اند** (`ready_for_flash=false`).

فایل `boot-ARM64-fixed-debug.img` در Drive سی MiB است و در پارتیشن boot استوک شانزده
MiB جا نمی‌شود. فایل `emmc-boot-before-change.img` فقط تصویر پارتیشن boot است، نه دامپ
eMMC یا MPT جدید؛ بنابراین اندازه/offset تازه‌ای برای پارتیشن‌ها در این نوبت اعمال نشد.
همچنین یک submodule تمیز و مستقل برای سورس LineageOS 4.9.113 در
`kernel/lineageos-4.9-android10/` با pin روی commit
`01f2925df36b70f0c250f9636ad811ee2d1e8bac` اضافه شد؛ این سورس هنوز در این نوبت کامپایل
نشده و branch رسمی LineageOS 17.1 محسوب نمی‌شود. کاندیدای boot نیز system کامل
LineageOS 17.1 یا پارتیشن کامل vendor64 نیست. شرح و اثر انگشت‌ها در
[گزارش کاندیدای DTB](arm64-android10-dtb-candidate.fa.md)،
[گزارش خط پایهٔ کرنل](lineageos-4.9-kernel-baseline.fa.md) و
`config/arm64-android10-p291-2g-dtb-candidate.json` آمده‌اند.

## سه مسیر موازی، نه یک مسیر

| مسیر | چیست | آخرین فعالیت | وضعیت |
|---|---|---|---|
| **A. ARM64 stock-first** (هدف رسمی) | پورت کرنل/DT/HDMI/VPU/init برای Android 10 ARM64 از دادهٔ استوک | **۸ دسامبر**، VPU integration `48047137013` | گیت‌های آفلاین زیاد سبز؛ بوت/فلش صفر |
| **B. ARM32 مشتق از استوک + Droidspaces** | کرنل ۳۲بیتی از config استخراج‌شدهٔ استوک روی **سورس ۴.۹.۱۱۳ Android Pie** (و ۴.۹.۳۳۷)، حفظ قابلیت‌های استوک + کانتینر | **۱۰–۱۱ دسامبر**، `48736622102` (۴.۹.۱۱۳ + GXLX2 + بک‌پورت‌های Q/Pie) و `48760711466` (انتشار گیت و Release) | کل پایپ‌لاین + **۶/۶ probe خارجی سبز (۲۸/۲۸ = ۱۰۰٪ پوشش نام ماژول‌های فعال)** + ماژول واقعی `hdr10_tmo_alg.ko` + بک‌پورت‌های کامل (`76` فایل، `38` ویرایش) + ۱۳ ویرایش بومی `xt_qtaguid.c` + **۱۲۰ ویرایش SoC/برد GXLX2 (`0x2A`/`ic_type=16`)** + **`boot.img` (`d50e4929…`, ۳۸ `.ko` استریپ‌شده، `13,025,280 / 16 MiB`)** + **`deliverables/stock-arm32-4.9.113/` و `source/stock-arm32-4.9.113/` در ریپو و آرشیو کامل در Release**؛ کاربر بوت و عملکرد روی باکس را مثبت گزارش کرده (`booted_ok`)، پرچم خودکار ابزارها همچنان `ready_for_flash=false` است |
| **C. کاربرفضای Android 10 ARM32 + TV RC1** | پایهٔ Android 10 ۳۲بیتی با GApps و Settings، پچ روی بکاپ خود کاربر | **۹ دسامبر ۱۱:۴۰**، `48293850589` | RC1 منتشر شد؛ `device_tested=false` |

**نکتهٔ مهم:** هدف رسمی مسیر A است، اما کار ۴۸ ساعت گذشته در مسیرهای B و C بوده.
هر دو مسیر B و C برای بوت واقعی به `boot`/ویندور استوک تکیه می‌کنند و به همین دلیل
گیت‌های کمتری دارند؛ مسیر A به کرنل و init کاملاً جدید نیاز دارد.

## مسیر A — چه چیزی سبز شده (آفلاین)

| گیت | نتیجه | شاهد |
|---|---|---|
| جدول pinctrl/GPIO نوع GXLX از استوک | پورت‌شده، لینک‌شده | `board/evidence.json` |
| نگاشت ۹ slot HDMI نوع ۱۶ | برابر با استوک در شیء واقعی و `vmlinux` | `arm64-data-evidence.json`, `mmio-build-evidence.json` (`47835161977`) |
| HPD/DDC و انتخاب pinmux | ۲۵۰۸ حالت مطابق trace استوک | `pinio-build-evidence.json` (`47838562302`) |
| کلاک/PHY (HPLL، بیت ۱۷، کلاک FE) | ۴۳۲ حالت مطابق استوک | `clock-build-evidence.json` (`47842321582`) |
| جدول‌های مد کلاک | ۵۵ ردیف / ۴ جدول در `hw_clk.o` و `vmlinux` | `mode-table-build-evidence.json` (`47846757977`) |
| سه اصلاح VPU (clk_level، tail کلاک، AO helper) | در کرنل کامل لینک شد | `p291-vpu-integration-evidence.json` (`48047137013`) |
| ماژول‌های Wi‑Fi/BT/Mali | لینک + CRC/ABI با همان release | ۱۹۹/۹۰/۱۸۷ import مطابق |

## مسیر A — گیت‌های باز (به ترتیب وابستگی)

1. **VPU power/ISO**: ترتیب/آرگومان مصرف‌کننده‌های `vpu_power_on/off` با استوک برابر
   نیست (۱۸ read خارج از محدودهٔ جدول در power-on، ۲۴ در power-off)؛ ادعای برابری
   عمداً `false` مانده. ([گزارش](../ports/android10-arm64/stock-first/p291-vpu-power-progress.fa.md))
2. **شناسایی GXLX2 در سطح پلتفرم**: `MESON_CPU_MAJOR_ID_GXLX2` و `vpu_data_gxlx2` و
   `reg_maps_gxlx2` در سورس مرجع نیستند؛ فقط بخشی پورت شده
   ([source-gaps.json](../ports/android10-arm64/board/source-gaps.json)).
3. **تنظیمات واقعی برد**: `g12a_defconfig` ممنوع است؛ ۴۶ گزینهٔ استوک باید یکی‌یکی
   طبقه‌بندی شود. هیچ بیلد «کرنل نهایی برد» با config مشتق‌شده از استوک وجود ندارد.
4. **یکپارچه‌سازی همهٔ پورت‌ها در یک کرنل**: HDMI/MMIO/pinio/clock/modes و VPU هر کدام
   جدا بیلد شده‌اند؛ ترکیب همه با هم هنوز اجرا نشده.
5. **init/ramdisk Android 10**: `init_first_stage` استاتیک ARM64 ساخته نشده
   (`android10_static_arm64_first_stage_init_built=false`)، RCها فقط «آماده» شده‌اند.
6. **بسته‌بندی boot**: `Image` خام ۲۵٬۲۱۲٬۹۳۶ بایت است و از سقف ۱۶ MiB پارتیشن
   بزرگ‌تر؛ قالب/فشرده‌سازی loader تأیید نشده.
7. **کامپوزر جدید دامپ** برای نوشتن boot+system جدید با حفظ نواحی محافظت‌شده؛
   ابزار فعلی عمداً boot استوک را دست نمی‌زند.
8. **تست دستگاه**: صفر مورد. درصد تست سخت‌افزاری مسیر A = **۰٪**.

تخمین خودِ مستندات برای کل پروژه: حدود **۴۰٪** (تخمین مهندسی، نه درصد کارکرد).

## مسیر B — وضعیت دقیق

- سورس ۴.۹.۱۱۳ به **`LineageOS/android_kernel_amlogic_linux-4.9-pie@01f2925df36b`** ارتقا یافت
  ([جزئیات](stock-arm32-source-downgrade.fa.md)). بررسی بنر `Image` استوک (`4.9.113-g209e59b9-dirty`،
  `s02@server01-PowerEdge-R730XD`)، Drive و GitHub نشان داد درخت دقیق `-dirty` استوک خصوصی
  و منتشرنشده است؛ این درخت Pie نزدیک‌ترین سورس عمومی تأییدشده است.
- بیلد ARM32 از **config استخراج‌شدهٔ خود استوک** در هر دو شاخه سبز است:
  - **بیس ۴.۹.۱۱۳ (`48736622102`، منتشرشده در `48760711466` و مخزن مستقل ۰ تا ۱۰۰ در `48771076821`)**: **۹۹٫۶۶۸٪ برابری** در ۴٬۵۱۶ نماد مشترک، ۱۵ تفاوت با دلیل، **۰ نماد غایب** (همهٔ نمادهای Android Q/Pie و `tunnel_sync` بک‌پورت شدند)، `0` تفاوت بی‌دلیل، `zImage` ۹٬۲۷۸٬۱۴۴ بایت (`c8948d9e…`, `LOCALVERSION=""`)، **۳۸ ماژول `.ko` استریپ‌شده (`5,693,056` B، ۶ داخلی + ۳۲ خارجی) با پوشش ۲۸/۲۸ = ۱۰۰٪ نام ماژول‌های فعال استوک** (از جمله ماژول واقعی GPL `hdr10_tmo_alg.ko` و `vdec_sync` داخل `decoder_common.ko`)، و **`boot-ARM32-EXPERIMENTAL-NOT-FOR-FLASH.img` (`d50e4929…110631`, `13,025,280 / 16,777,216` بایت)** با حفظ `/init` استاتیک استوک، `overlayfs` روی `/vendor/lib/modules`، و `swapaccount=1`. خروجی‌های عمومی (`deliverables/stock-arm32-4.9.113/`), تمامی ۱۲۹ فایل کرنل + ۲۵ فایل درایور خارجی ویرایش‌شده (`source/stock-arm32-4.9.113/`), ابزار خالص `git` آرمبیان (`tools/build_ddbr_boot_from_git.py`)، **و باندل کامل و کامپایل-تست‌شدهٔ مخزن مستقل به سبک LineageOS (`lineage-4.9.113-gxlx2-48771076821-1` شامل ۶ کامیت لایه‌بندی‌شده، `gxlx2_p291_droidspaces_defconfig`، `external-modules/` و `./build_gxlx2_49113.sh` ثبت‌شده در `config/clean-lineage-repo-build.json`)** در مخزن منتشر شده‌اند. کاربر بوت و عملکرد روی باکس خود را مثبت گزارش کرده است؛ پرچم ابزارها همچنان `ready_for_flash=false` می‌ماند.
  - **بیس ۴.۹.۱۱۳ ARM64 بومی (`AArch64`، اجرای موفق `48806519647`، Release `arm64-4.9.113-gxlx2-48806519647-1`)**: برای کاربرفضای خالص ۶۴بیتی (Android 10 ARM64 / Armbian / لینوکس ۶۴بیتی + Droidspaces) روی همان پایهٔ `LineageOS/android_kernel_amlogic_linux-4.9-pie@01f2925df36b` ساخته و clean-room تست شد: `Image` (`32,999,936` B)، `Image.gz` خام بدون `uImage` (`11,201,227` B)، **۳۹ ماژول ELF64 استریپ‌شده** (هر ۳۸ درایور معادل استوک + `efivarfs.ko`, پوشش ۲۸/۲۸ = ۱۰۰٪ نام ماژول‌های فعال و تطابق CRC با `Module.symvers`, شامل پچ‌های ۶۴بیتی `mt7668` Wi-Fi، `btmtksdio` `.compat_ioctl` و باینری `ELF64` `tbff_fwalg`)، fit داخل ۱۶ MiB (`14,981,120 / 16,777,216` B) و باندل مخزن مستقل `lineage-4.9-gxlx2-arm64` (`config/clean-lineage-arm64-repo-build.json`, `deliverables/stock-arm64-4.9.113/`). هنوز روی باکس تست نشده (`ready_for_flash=false`, `device_tested=false`).
  - **پشتهٔ آزمایشی Android 10 ARM64 (`build-android10-arm64-stack.yml`، آماده‌شده در `arena/cf209408-3`، PR #3):** `first_stage_init.c` استاتیک `ELF64` + `ramdisk-ARM64-android10.cpio.gz` (`0` باینری `ELF32` و `40` `ELF64` شامل ۳۹ `.ko`) + `boot-ARM64-android10-EXPERIMENTAL.img` (padding دقیق به `16,777,216` بایت، `13,912,064` بایت مصرفی، SHA-256 `c638c64c…5689`) + **۲۳ باینری/کتابخانهٔ اصلی `ELF64` وندور** (`libamgralloc_ext`, `gralloc.{amlogic,default}`, `mapper@2.0-impl-2.1`, `allocator@2.0`, `memtrack@1.0`, `power@1.0`, `light@2.0`, `ir@1.0`, `libge2d`, `libdroidaudiospdif`, `configstore@1.1-service`, `libwifi-hal-common-ext` و `libGLES_mali.so` `Mali-450 r8p0` ۶۴بیتی) ممیزی‌شده با **۰ `DT_NEEDED` گمشده** در برابر ۵۳۰ کتابخانهٔ واقعی `slim system.img` (`50235314…`، حجم دقیق `1,610,612,736` بایت) + فیلتر fixed-point روی ۲۵ کتابخانهٔ اختیاری رسانه (`10` سازگار، `15` Pie-only حذف‌شده) + ابزار کامل پچر و دانلودر خودکار Release `tools/patch_android10_arm64_dump.py` (دانلود خودکار `boot` + `system` + `vendor` از GitHub Release با `--release-tag latest`، راستی‌آزمایی SHA-256 و تطابق حجم دقیق پارتیشن‌ها + `data`/`cache` تازه + بررسی round-trip روی بکاپ `/ddbr`). ورک‌فلو همچنین اکنون آمادهٔ انتشار یکجای همهٔ ایمیج‌های ۶۴بیتی (`boot`, `system`, `vendor` dual-abi و strict) به همراه `android10-arm64-release-manifest.json` در GitHub Prerelease است؛ همچنان `ready_for_flash=false` و `device_tested=false`.
  - **بیس ۴.۹.۳۳۷ (`48736624124`)**: بیلد مرجع به‌روز، همراه با کاندیدای پین‌شدهٔ قدیمی در `deliverables/stock-arm32/` ([جزئیات](stock-arm32-alignment.fa.md)).
- **بازسازی ماژول‌های خارجی و پوشش واقعی ۹۶٫۴٪ روی ۴.۹.۱۱۳ (و ۹۲٫۹٪ روی ۴.۹.۳۳۷):** هر ۵ خانوادهٔ
  واقعی خارجی روی ۴.۹.۱۱۳ — `btmtksdio`، `mali` (API 900)، مجموعهٔ `media-pie` (۲۷ ماژول)،
  `wlan_mt76x8_sdio` (`wifi-pie@fd76e10404b2`) و `tb_detect` (`9ad840af069d` + `32bit/tbff_fwalg_20190319.o_shipped`) —
  کامپایل شدند، در آرشیو مقایسه‌ای `external-modules-ARM32-NOT-INSTALLABLE.tar.gz` بسته‌بندی شدند
  و تطابق CRC/لینک با `Module.symvers` را گذراندند (**۲۷ از ۲۸ = ۹۶٫۴٪**). برای تنها
  ماژول باینری بسته‌سورس باقیمانده (`hdr10_tmo_alg.ko`) نیز طبق تصمیم کاربر یک ماژول سازگاری
  **بدون اثر (`no-op`)** ساخته و بسته‌بندی شده تا `insmod` بدون تغییر سخت‌افزار موفق شود؛ این ماژول عمداً در آمار پوشش واقعی محاسبه نمی‌شود (`missing_active_filenames=["hdr10_tmo_alg"]`).
- **بزرگ‌ترین مانع باقی‌مانده:** ۲۸ باینری قدیمی vendor داخل خود رام استوک CRC کرنل `-dirty`
  استوک را دارند (`loaded_module_crc_failure_count=28`) و نباید force-load شوند؛ باید از
  ماژول‌های بازسازی‌شده استفاده شود (که هنوز روی دستگاه تست نشده‌اند).
- **qtaguid**: روی ۴.۹.۱۱۳ به‌صورت بومی (`CONFIG_NETFILTER_XT_MATCH_QTAGUID=y`) همراه با ۱۳ ویرایش سخت‌سازی
  (جداسازی هویت `net_dev`/netns، تمیزکاری passive بدون قید و گارد تک‌کارگری `proc_mkdir` زیر `init_net`)
  در `vmlinux` بیلد شد و قراردادهای میزبان C (`-Werror`) را گذراند؛ اما هم‌زمانی چند-netns / `lockdep` / `KASAN`
  و `NetworkStatsService` در زمان اجرا هنوز روی دستگاه آزموده نشده‌اند (`docs/stock-arm32-qtaguid-namespace-plan.md`).
- بررسی DT/i2c پنج درایور `khadas-*` نشان داد هیچ init بی‌قیدی ندارند (نیازمند نود DT اختصاصی).
  بوت روی دستگاه، DT زندهٔ P291 و Droidspaces هنوز آزمایش نشده‌اند؛ `ready_for_flash=false`.

## مسیر C — وضعیت دقیق

- پایهٔ Android 10 ۳۲بیتی v222 با GApps: خام **۱۵۳۶ MiB** (دقیقاً ظرفیت پارتیشن)،
  فضای آزاد **۲۰۰٫۳ MiB**، بدون امضا، فقط «پایهٔ میانی».
- **Settings اصلی هنوز پورت نشده**؛ چهار کلاس framework لازم در این پایه‌ها وجود ندارد
  (`ScopedAccessProviderContract`, `InputMethodUtils`، …). جایگزینی کورکورانه ممنوع.
- **RC1 منتشر شده**: `android10-tv-rc1-48293850589-1` با system خام ۱۵۳۶ MiB،
  XZ حدود ۵۱۶٫۹۴ MiB، Home سفارشی ۱۶٬۷۸۷ بایت، و پچر تک‌فایلی برای بکاپ خود کاربر.
- `ready_for_flash=false`, `device_tested=false`؛ AVB/VINTF/linker، SetupWizard،
  Play Store، Wi‑Fi هم‌زمان و ریموت روی دستگاه آزموده نشده‌اند.

## آنچه فقط با ورودی تو ممکن است

1. **تصمیم اولویت:** ادامهٔ مسیر A (هدف رسمی، سخت‌تر) یا رساندن B/C به بوت واقعی
   (نزدیک‌تر، ولی با ماژول‌های vendor ناسازگار).
2. **readback زندهٔ DT** از دستگاه (`tools/collect_board_parity.sh` یا
   `tools/collect_stock_kernel_evidence.sh`) — برای تثبیت DT فعال و ID پلتفرم.
3. **کپی خصوصی `/vendor/lib/modules/*.ko`** (فقط برای تحلیل ELF/vermagic/CRC؛
   هرگز در ریپو منتشر نشود) — تنها راه حل گیت ABI مسیر B.
4. **آزمون برگشت‌پذیر روی دستگاه** هر بار که بستهٔ ساختیم؛ بدون آن هیچ‌کدام از
   مسیرها از «آمادهٔ فلش: خیر» بیرون نمی‌آید.

## قواعد تغییرنکرده

- نسخهٔ سالم ۳۲بیتی v1.3، بکاپ‌ها و دادهٔ دستگاه دست‌نخورده‌اند.
- هیچ ابزاری فلش، mount، insmod یا نوشتن روی دستگاه انجام نمی‌دهد.
- هر درصد «۱۰۰٪» در گزارش‌ها فقط به گیت‌های هم‌نام خودش اشاره دارد، نه به کل پروژه.

## آزمون‌های میزبان

`python3 -m unittest discover -s tests` → **۶۱۹ تست، ۵۹ skip، ۰ شکست**
(این شمارش فقط کد میزبان را می‌سنجد، نه بوت یا سخت‌افزار).
