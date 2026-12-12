# دانگرید سورس کرنل به ۴.۹.۱۱۳ و پورت پیکربندی استوک

**دامنهٔ این صفحه:** بیلد استاتیک ARM32 از نزدیک‌ترین درخت عمومی ۴.۹.۱۱۳ به
استوک، با config استخراج‌شده از خودِ استوک و بازسازی ماژول‌های خارجی. هیچ ادعایی
دربارهٔ بوت شدن، سخت‌افزار، بارگذاری مستقیم باینری‌های قدیمی vendor یا اجرای
Droidspaces روی دستگاه مطرح نمی‌شود (`ready_for_flash=false`, `device_tested=false`).

اجرای مرجع فعلی (بر پایهٔ Android Pie `4.9.113`):
[48736622102](https://github.com/amirmasoud15/3/actions/runs/48736622102) (و انتشار مستقیم گیت و Release در [48760711466](https://github.com/amirmasoud15/3/actions/runs/48760711466)) — کل
گام‌های بیلد، هم‌ترازی (`99.668%` در `4,516` نماد مشترک، `0` نماد غایب)، fit، بک‌پورت‌های Q/Pie (`backports-4.9.113.json`: `76` فایل، `38` ویرایش از جمله `tunnel_sync` و `92B av_info_t`)، **پورت کامل SoC/برد GXLX2 (`CPU 0x2A`, `ic_type=16` با ۱۲۰ ویرایش در `source-edits-gxlx2-4.9.113.json`)**، **هر ۶ probe خارجی سبز (`bluetooth`, `media` با `vdec_sync`, `mali`, `wifi` روی `wifi-pie@fd76e10404b2`, `tb_detect@9ad840af069d` و ماژول واقعی GPL `hdr10_tmo_alg.ko`)** با **پوشش ۱۰۰٪ (۲۸/۲۸) نام ماژول‌های فعال استوک**، سخت‌سازی بومی `xt_qtaguid.c`،
**و هماهنگ‌سازی کامل ramdisk / `init.rc` / `cmdline` استوک Android 9 + بسته‌بندی ۳۸ ماژول strip‌شده (`5,693,056` B) در `boot-ARM32-EXPERIMENTAL-NOT-FOR-FLASH.img` (`d50e4929…110631`, `13,025,280 / 16,777,216` بایت)** سبز شدند.
کاربر بوت و عملکرد این نسخه را روی باکس مثبت گزارش کرده (`user_reported_hardware_boot_ok=true`)؛ پرچم ابزارها همچنان `ready_for_flash=false` باقی می‌ماند.

### دریافت با دستور خالص `git` (بدون `gh`) و سورس کامل ویرایش‌شده

- خروجی‌های عمومی `4.9.113`: `deliverables/stock-arm32-4.9.113/` (`zImage` + ۳۸ ماژول استریپ‌شده در `modules-ARM32-stripped.tar.gz` + متادیتا).
- کل فایل‌های ویرایش‌شده و بک‌پورت‌شدهٔ سورس (`129` فایل کرنل + ۲۵ فایل درایور خارجی + کانفیگ‌های redacted): `source/stock-arm32-4.9.113/`.
- آرشیو کامل کل درخت سورس پچ‌شده (~۵۸٬۰۰۰ فایل کرنل و ۶ درایور خارجی) در Release عمومی `stock-arm32-4.9.113-48760711466-1`.
- بازسازی محلی `boot.img` و پچ `/ddbr/BACKUP-arm-64-emmc.img.gz` روی آرمبیان (فقط `git` و `python3` استاندارد):

```bash
git clone --depth 1 https://github.com/amirmasoud15/3.git /ddbr/3-repo
cd /ddbr/3-repo
python3 tools/build_ddbr_boot_from_git.py \
  --backup /ddbr/BACKUP-arm-64-emmc.img.gz \
  --boot-output /ddbr/boot-ARM32-4.9.113.img \
  --output /ddbr/BACKUP-arm-64-emmc-4.9.113-EXPERIMENTAL.img.gz
```

### مخزن مستقل و تمیز ۰ تا ۱۰۰ به سبک LineageOS (`build_gxlx2_49113.sh`)

- ابزار `tools/build_clean_lineage_kernel_repo.py` کل درخت پچ‌شدهٔ `4.9.113` را روی کامیت پایهٔ `LineageOS/android_kernel_amlogic_linux-4.9-pie@01f2925df36b` در ۶ کامیت تمیز (پایه + پچ‌های ARM32/Droidspaces + پورت کامل GXLX2/P291 + بک‌پورت‌های Pie/Q + `arch/arm/configs/gxlx2_p291_droidspaces_defconfig` / `./build_gxlx2_49113.sh` + ۶ درایور خارجی در `external-modules/`) بسته‌بندی می‌کند.
- در اجرای CI [`48771076821`](https://github.com/amirmasoud15/3/actions/runs/48771076821) باندل تولیدشده در محیط کاملاً مجزا کلون شد، `git push --receive-pack` سخت‌گیرانه را گذراند، با `./build_gxlx2_49113.sh` (`LOCALVERSION=""`) مستقیم `4.9.113` (`zImage` `9,278,144` بایت + ۳۸ `.ko` منطبق با `deliverables/stock-arm32-4.9.113/` و گیت کاملاً تمیز) بیلد گرفت و در `lineage-4.9.113-gxlx2-48771076821-1` منتشر شد (`config/clean-lineage-repo-build.json`):

```bash
curl -fL -o android_kernel_amlogic_linux-4.9-gxlx2-lineage.bundle \
  "https://github.com/amirmasoud15/3/releases/download/lineage-4.9.113-gxlx2-48771076821-1/android_kernel_amlogic_linux-4.9-gxlx2-lineage.bundle"
git clone android_kernel_amlogic_linux-4.9-gxlx2-lineage.bundle android_kernel_amlogic_4.9_gxlx2
cd android_kernel_amlogic_4.9_gxlx2
git remote set-url origin https://github.com/amirmasoud15/<NEW_EMPTY_REPO>.git
git push -u origin lineage-4.9-gxlx2
```
اجراهای قبلی همین بیس:
[48636464090](https://github.com/amirmasoud15/3/actions/runs/48636464090) (پیش از بک‌پورت‌های نهایی `Q/Pie` و ماژول واقعی `hdr10_tmo_alg`),
[48596351941](https://github.com/amirmasoud15/3/actions/runs/48596351941) (پیش از پورت GXLX2 `0x2A` / `ic_type=16` — به‌صورت fail-fast در `tools/patch_emmc_boot_dump.py` بلاک شده به علت bootloop پیش از `/init` روی `gxlx2_p291_2g`)،
[48581268399](https://github.com/amirmasoud15/3/actions/runs/48581268399) (پیش از هم‌ترازی ramdisk و بسته‌بندی آرتیفکت `boot.img`)،
[48563580957](https://github.com/amirmasoud15/3/actions/runs/48563580957) (پیش از ماژول سازگاری `hdr10_tmo_alg.ko`)،
[48535364342](https://github.com/amirmasoud15/3/actions/runs/48535364342) (پیش از افزودن `tb_detect`، سخت‌سازی `xt_qtaguid` و ارتقای `wifi-pie`)؛
و بیس قدیمی‌تر (`khadas/linux@76de9b2a`): [48505617397](https://github.com/amirmasoud15/3/actions/runs/48505617397)
(همه جایگزین شده‌اند).

---

## ۱. بررسی امکان یافتن «دقیقاً سورس کرنل استوک»

بنر کرنل داخل `boot.img` استوک (تأییدشده با SHA-256 `90e23cfff387...13a47` و
فایل غیرفشردهٔ ۲۴٬۴۰۳٬۹۶۸ بایتی `Image`):

- نسخه و commit: `4.9.113-g209e59b9-dirty`
- میزبان و کاربر بیلد: `s02@server01-PowerEdge-R730XD` (`Thu Sep 25 10:08:53 CST 2025`)
- کامپایلر: `Linaro GCC 6.3-2017.02`
- مسیر بیلد: `/home/s02/work/lb/amlogic/s905l2/code/common/...`

نتیجهٔ بررسی Drive و مخازن عمومی GitHub:
- در Google Drive فقط ۱۷ فایل پارتیشن و `p291-modules.zip` وجود دارد و هیچ آرشیو
  سورس کرنلی نیست.
- commit `209e59b9` با پسوند `-dirty` یک درخت خصوصی OEM است و در هیچ مخزن
  عمومی GitHub منتشر نشده است.

بنابراین بهترین و نزدیک‌ترین درخت عمومی ۴.۹.۱۱۳ به این استوک انتخاب و پین شد.

## ۲. چرا دانگرید از ۴.۹.۳۳۷ به ۴.۹.۱۱۳؟

در درخت ۴.۹.۳۳۷ (`LineageOS/android_kernel_amlogic_linux-4.9`) تفاوت نسخه سه
هزینهٔ ساختاری داشت:
1. نبود `CONFIG_NETFILTER_XT_MATCH_QTAGUID`، `CONFIG_AMLOGIC_RESET`، `CONFIG_ANON_INODES`، `CONFIG_FIQ_*` و چند نماد دیگر؛
2. اجباری بودن `choice` برای آنتایندر ARM (`ARM_UNWIND` همراه `FRAME_POINTER`)؛
3. تفاوت `vermagic` با `4.9.113` ماژول‌های دستگاه.

در درخت **۴.۹.۱۱۳ Android Pie** هر سه مورد به‌طور طبیعی مثل استوک هستند: نمادها
وجود دارند، آنتایندر دو `bool` مستقل است، `CONFIG_RESET_MESON=y` بومی است، و
رشتهٔ نسخه دقیقاً `4.9.113` است (`LOCALVERSION=""`, `LOCALVERSION_AUTO=n`).

## ۳. بیس سورس پین‌شده (`config/stock-arm32-source-bases.json`)

| مورد | مقدار |
|---|---|
| مخزن | `LineageOS/android_kernel_amlogic_linux-4.9-pie` |
| برنچ | `lineage-22.1` |
| commit | `01f2925df36b70f0c250f9636ad811ee2d1e8bac` |
| نسخهٔ کرنل | ۴.۹.۱۱۳ |
| آرشیو | `codeload.github.com/LineageOS/android_kernel_amlogic_linux-4.9-pie/tar.gz/01f2925df36b...` |
| SHA-256 آرشیو | `54dda035600a207081803ad0f6a20aee61e7999939292e62aa55366d2f03da05` |
| defconfig ARM32 | `meson64_a32_defconfig` |
| `pinctrl-meson-gxl.c` | بایت‌به‌بایت برابر با `ports/android10-arm64/board/port.json` |
| QTAGUID | بومی (`net/netfilter/xt_qtaguid.c` موجود است) |
| probeهای خارجی | `ports/stock-arm32-droidspaces/external-probes-4.9.113.json` |

### مقایسه با کاندیدهای قبلی ۴.۹.۱۱۳

- `hardkernel/linux@odroidg12-4.9.y-android` (`2ab6e98e`): رد شد — مسیر `ARCH=arm`
  کامپایل نمی‌شود (`setup.c`، `mpt.c`، `LCD_CHIP_TM2`، `board_is_odroidn2`).
- `khadas/linux@amlogic` (`76de9b2a`): جایگزین شد — بیلد هسته در اجرای `48505617397`
  گذشت اما ۲۱ نماد استوک را کم داشت (`4,495` مشترک)، `wakelock.h` و APIهای
  مدیای Pie را نداشت و در نتیجه probeهای `media` و `wifi` با شکست مواجه شدند
  (پوشش ۲/۲۸).
- `khadas/linux@khadas-vims-pie` (`6f1085f1`): انتخاب نشد — افزوده‌های اختصاصی
  `tee_protect_tvp_mem` و `dos_pwrc` دارد که در `Image` استوک و `media-pie` نیست.

## ۴. پورت ویرایش‌ها و پروفایل خارجی ۴.۹.۱۱۳

`tools/port_kernel_edits.py` ویرایش‌های مشترک (`source-edits.json`)، ویرایش‌های بیلد/شبکهٔ این بیس (`source-edits-4.9.113.json`) و ویرایش‌های کامل SoC/برد **GXLX2** (`source-edits-gxlx2-4.9.113.json`) را با استثناهای `port-overrides-4.9.113.json` اعمال می‌کند:

- ۶ ویرایش مشترک اعمال (`workqueue.h`, `proc-v7.S`, `cgroup.c`, `head.S`, `piggy.S`)
  و ۲ ویرایش choice آنتایندر `obsolete_on_base`؛
- `drivers/net/usb/Makefile`: قرار دادن `GobiNet.o` زیر `obj-$(CONFIG_USB_USBNET)`
  (در درخت Lineage به‌صورت `obj-y` بدون شرط بود و وقتی `CONFIG_USB_USBNET=n` است
  — مثل استوک — لینک نهایی `vmlinux` را می‌شکست)؛
- `Makefile`: بک‌پورت ۶ `cc-disable-warning` از بالادست `4.9.337` (`stringop-truncation`,
  `zero-length-bounds`, `array-bounds`, `stringop-overflow`, `restrict`, `maybe-uninitialized`)
  برای سازگاری کامپایلر GCC 13/14 در CI با کدهای عصر GCC 6.3 استوک، **بدون** خاموش کردن `-Werror` یا بررسی نوع اشاره‌گرها؛
- `net/netfilter/xt_qtaguid.c` (**۱۳ ویرایش بومی مستقیم روی کرنل ۴.۹.۱۱۳**):
  - جداسازی کلید دستگاه بر اساس هویت واقعی `const struct net_device *` (`dev_net(el_dev)`) و پشتیبانی از تغییر نام دستگاه (`rename`) در `get_iface_entry`, `iface_stat_create`, `iface_stat_create_ipv6`, `iface_stat_update`, `iface_stat_update_from_skb`, `if_tag_stat_update` و `account_for_uid`؛
  - حذف پیش‌شرط `if (unlikely(module_passive)) return` در `NETDEV_UNREGISTER` و آزادسازی تمیز بدون شمارش مضاعف هنگام unregister/rename؛
  - محافظت اتمیکِ ساخت دایرکتوری proc (`iface_stat_fmt_proc_show` فقط برای `init_net` و با گارد تک‌کارگری `cmpxchg`/`WARN` در برابر `fs/proc/generic.c:344` هنگام تداخل هم‌نام بین کانتینر و میزبان)، همراه با حفظ کامل مجوزهای `init_user_ns` (بدون هرگونه سست کردن دسترسی UID/proc).
  - اعتبارسنجی قرارداد میزبان روی توابع استخراج‌شدهٔ C واقعی (`-Wall -Wextra -Werror`) در `tests/test_qtaguid_49113_edits.py` (تست هم‌نامی میزبان/کانتینر، rename، passive unregister و تک‌اجرایی `proc_mkdir`)؛ با این حال تست هم‌زمانی واقعی چند-netns / `lockdep` / `KASAN` / `NetworkStatsService` روی دستگاه هنوز انجام نشده است (`docs/stock-arm32-qtaguid-namespace-plan.md`).
- **پورت کامل GXLX2 (`CPU 0x2A`, `ic_type=16`) مطابق باینری `stock Image` (`ports/stock-arm32-droidspaces/source-edits-gxlx2-4.9.113.json` — ۷۲ ویرایش، تست‌شده در `tests/test_gxlx2_49113_edits.py`):**
  - `include/linux/amlogic/cpu_version.h`: افزودن `MESON_CPU_MAJOR_ID_GXLX2 (0x2A)`، `is_meson_gxlx2_cpu()` و اصلاح `cpu_after_eq(id)` تا برای `0x2A` مقدار `MESON_CPU_MAJOR_ID_GXLX >= id` را برگرداند (رفع خطای مقایسهٔ عددی `0x2A >= G12A/TXHD` در همهٔ زیرسیستم‌ها)؛
  - `drivers/amlogic/media/common/arch/registers/register_ops{_m8,}.c`: افزودن `GXLX/GXLX2` به `REGISTER_FOR_{CPU,GXCPU}` و حفظ افست‌های رجیستر پیش از `TXLX` در `vdec_reg_ops_init` و `codec_reg_{read,write}`؛
  - `hdmi_tx` (`hdmi_tx_module.h`, `reg_ops.c`, `hdmi_tx_hw.c`, `hw_clk.c`): افزودن `MESON_CPU_ID_GXLX2 (16)`، جدول `reg_maps_gxlx2` (`TOP 0xda808000/0x4000`, `DWC 0xda800000/0x8000`, `PERIPHS 0x100`) در `init_reg_map(16)` (رفع کرش/نگاشت اشتباه MMIO در `amhdmitx_probe`)، مسیریابی `HPD`/`DDC`/`HPLL`/`SSPLL` به توابع GXL، پالس ندادن بیت ۱۷ PHY، کلاک FE (`HHI_VID_CLK_CNTL2[9]=1` و `HHI_HDMI_CLK_CNTL[23:20]=0`) و بازگردانی ۱۸ ردیف فرکانس کامل VCO برای VESA در `setting_enc_clk_val_24` (تطبیق ۲۸/۲۸ با `hw_gxl.c`)؛
  - `clk_measure.c`, `vdac_config.c`, `cvbs_out.c`, `smartcard.c`, `ddr_tool`: افزودن بایندینگ `"amlogic,gxlx-measure"` و جدول ۹۲تایی `gxlx_table` استخراج‌شده از استوک، اصلاح قطبیت `meson_gxlx_vdac_data.ctrl_table = vdac_ctrl_enable_gxl`، افزودن بایندینگ `"amlogic, cvbsout-gxlx"`، اصلاح `smc_get_reg_base()` (`0x2110`)، نگاشت `ddr_port_desc_gxlx` / `gxl_ddr_bw_ops` و حذف `0x2A` از `g12_dmc_mon_ops`؛
  - `deinterlace` (`deinterlace.c`, `deinterlace_hw.c`, `nr_drv.c`), `video_sink/vpp.c` و `amvecm` (`amve.c`, `amcm.c`, `amvecm.c`, `amcsc.c`, `amcsc_pip.c`, `local_contrast.c`, `vlock.c`, `set_hdr2_v0.c`): همراهی `0x2A` با مسیرهای GXLX/10bit (`di_probe` با `HHI_VPU_CLKB_CNTL=0x1000101` و حذف `clk_*_vpu_clkb` در نبود DT، `vpp_set_10bit_datapath1()` در `aml_vecm_probe` و `bit_depth=10` در `hdr_func`) و جلوگیری از اجرای کدهای رجیستر G12A/TL1/TM2 روی `0x2A`.
- `ports/stock-arm32-droidspaces/external-probes-4.9.113.json`: پروفایل ۴.۹.۱۱۳ برای
  پک مدیای هم‌دوره (`LineageOS/android_hardware_amlogic_kernel-modules_media-pie@87c3bf3e7f9f` — ۲۷ ماژول)،
  درایور وای‌فای Pie (`khadas/android_hardware_wifi_mtk_drivers_mt7668@fd76e10404b2` با رفع باگ‌های `vmap`/hostapd/reboot و ۸ ویرایش مینیمال GCC 13)،
  و probe جدید `tb_detect` (`khadas/android_hardware_amlogic_tb_modules@9ad840af069d` همراه با `32bit/tbff_fwalg_20190319.o_shipped`)،
  به علاوه ماژول سازگاری ساختگی/بدون اثر (`no-op compatibility stub`) **`hdr10_tmo_alg.ko`**
  در `ports/stock-arm32-droidspaces/noop-modules/hdr10_tmo_alg/` (با گواهی `GPL`،
  پارامترهای `alpha` و `hdr10_tmo_debug` در سطح `0644`، بدون هیچ تغییر سخت‌افزاری،
  ثبت کالبک یا دستکاری رجیستر، فقط پاسخ موفق به `insmod` طبق درخواست صریح کاربر)؛
  به همراه بسته‌بندی خودکار کلیهٔ ۳۲ ماژول `.ko` خارجی کامپایل‌شده در CI (`reports/stock-arm32/external-modules-ARM32-NOT-INSTALLABLE.tar.gz`).

## ۵. نتیجهٔ اندازه‌گیری‌شده (اجرای `48636464090`)

| مورد | مقدار |
|---|---|
| هم‌ترازی config با استوک | **۹۹٫۶۴۵٪** در **۴٬۵۱۰** نماد مشترک (از ۴٬۵۱۶ کل) |
| تفاوت‌های تغییرکرده | ۱۶ — `container_required=13`, `build_identity=1` (`LOCALVERSION_AUTO`), `security_tradeoff=1`, `kconfig_default=1` (`INIT_ENV_ARG_LIMIT` بدون prompt `32→64`) |
| فقط در استوک (`unavailable_in_source`) | **۶** — فقط پشتهٔ Android Q/10 (`ION_DELAY_ALLOC`, `UVM_ALLOCATOR`, `UVM_CORE`, `V4L_VIDEO3`, `VIDEO_COMPOSER`, `VIDEO_TUNNEL`) |
| تفاوت بی‌دلیل / `driver_variant` / `off_in_target` | **۰** |
| ویرایش‌های سورس اعمال‌شده روی ۴.۹.۱۱۳ | **۹۳ اعمال** (`6` مشترک + `15` بیلد/`xt_qtaguid.c` + `72` پورت GXLX2 `0x2A`/`ic_type=16`)، `2` منسوخ روی بیس |
| zImage | ۹٬۲۰۲٬۶۶۴ بایت، ELF32 / EM_ARM (`25e06c2a...2999deff`) |
| fit پایه (بدون ماژول داخل ramdisk) | ۱۰٬۸۷۲٬۸۳۲ از ۱۶٬۷۷۷٬۲۱۶ (۵٬۹۰۴٬۳۸۴ بایت آزاد، `d7f02aef...25f31f1`) |
| probeهای واقعی خارجی (BT / Mali / Media-Pie ۲۷ ماژول / Wi‑Fi Pie / tb_detect) | **۵ از ۵ سبز** (`exit=0`, `link=True`, تطابق کامل CRC با `Module.symvers` برای کل **۳۱ ماژول واقعی `.ko`**) |
| ماژول سازگاری بدون اثر (`hdr10_tmo_alg.ko`) | **ساخته‌شده و بسته‌بندی‌شده (`۴۲٬۰۰۸` بایت، `4/4` CRC، `link=True`)**؛ در پوشش واقعی **محاسبه نمی‌شود** (`excluded_probe_families=["hdr10_tmo_alg"]`) |
| پوشش واقعی نام ماژول‌های فعال استوک | **۲۷ از ۲۸ (۹۶٫۴٪)** — تنها ماژول واقعیِ بدون سورس عمومی همچنان `hdr10_tmo_alg` است |
| هم‌ترازی ramdisk + `/init` + overlay ماژول‌ها + `cmdline` (`tools/align_arm32_ramdisk_boot.py`) | **`init` استاتیک ARM32 (`32e4498b...`) و multi-DTB (`180,224` B) حفظ شدند**؛ `mount overlay overlay /vendor/lib/modules ro lowerdir=/lib/modules:/vendor/lib/modules` پس از `restorecon /postinstall` در `on early-init` درج شد؛ **۳۸ ماژول `.ko` (`6` داخلی + `32` خارجی) از `60,897,152` B به `6,178,652` B strip (`--strip-unneeded`, `vermagic=4.9.y ...`)** و داخل `/lib/modules` ramdisk قرار گرفتند؛ `swapaccount=1` به `cmdline` افزوده شد؛ مصرف کل **۱۳٬۰۸۸٬۷۶۸ از ۱۶٬۷۷۷٬۲۱۶ بایت (`3,688,448` B آزاد)**؛ `readback_verified=true` (`249a5084...26b0b64`) |
| آرتیفکت `boot.img` آزمایشی | `Aligned-ARM32-boot-image-EXPERIMENTAL-NOT-FOR-FLASH` (شامل `boot-ARM32-EXPERIMENTAL-NOT-FOR-FLASH.img`, `aligned-boot-report.json`, `NOT-FOR-FLASH.txt`) |

## ۶. آنچه هنوز حل نشده است

1. **CRC باینری‌های قدیمی vendor:** حتی با تطابق نسخهٔ `4.9.113` و `LOCALVERSION=""`،
   جدول `CONFIG_MODVERSIONS=y` از *همان* سورس خصوصی `-dirty` استوک ساخته شده است.
   بنابراین ۲۸ فایل `.ko` داخل فریمور قدیمی همچنان روی این کرنل بار نمی‌شوند و باید از
   نسخه‌های بازسازی‌شدهٔ خودشان استفاده شود (نه force-load).
2. **۶ نماد غایب Android Q/10 و ماژول بسته‌سورس `hdr10_tmo_alg`:** `uvm` / `video_composer` / `videotunnel` / `ion_delay_alloc` / `v4l_video3` در درخت Pie نیستند (و از `Image` استوک پیوندهای عمیق به پشتهٔ Android Q دارند). برای `hdr10_tmo_alg.ko` (که سورس آن در استوک بسته است)، مطابق تصمیم کاربر یک ماژول **بدون اثر (`no-op`)** برای پاسخ موفق به `insmod` سیستم‌عامل ساخته شد تا خطای بارگذاری ندهد، اما از نظر الگوریتم واقعی معادل استوک نیست و عمداً در `missing_active_filenames` باقی مانده است.
3. **گیت‌های زمان اجرا:** بوت، DT فعال `p291` (شامل بررسی نبود نود `khadas-*`)، HDMI، وای‌فای/BT،
   رفتار چند-netns / `lockdep` / `NetworkStatsService` برای `xt_qtaguid`،
   و اجرای Droidspaces روی دستگاه واقعی آزمایش نشده‌اند.

## ۷. چگونه اجرا شود

```bash
gh workflow run stock-arm32-droidspaces-kernel.yml \
  --ref <branch> -f source_base=amlogic-4.9.113
```

پیش‌فرض ورودی همان `lineage-4.9.337` مانده تا مسیر قبلی هم مستقل و سبز بماند (`48596353950`).
شواهد ماشین‌خوان ۴.۹.۱۱۳: `config/stock-arm32-kernel-build-4.9.113.json` و
`config/stock-arm32-driver-coverage-4.9.113.json`.
تست‌های آفلاین ابزارها (از جمله `test_align_arm32_ramdisk_boot.py`, `test_patch_emmc_boot_dump.py` و `test_gxlx2_49113_edits.py`): **۵۹۲** تست پاس (**۵۷** skip وابسته به ابزار cross/فایل خصوصی).
