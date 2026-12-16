# گزارش ممیزی ایستای سورس کرنل P291 / GXLX2

وضعیت: ۱۴ دسامبر ۲۰۲۶ — فقط ممیزی سورس و پیکربندی؛ **ساخت کامل، بوت و آزمون سخت‌افزاری انجام نشده‌اند**.

## دامنه و بازتولید

سورس مبنا همان LineageOS `android_kernel_amlogic_linux-4.9-pie` در commit
`01f2925df36b70f0c250f9636ad811ee2d1e8bac` (نسخهٔ 4.9.113) است. روی کپی
ممیزی‌شدهٔ آن در `.cache/p291-kernel-audit/src` این مراحل اجرا شدند:

1. اعمال ۱۳۸ ویرایش پایه و GXLX2؛ گزارش خام: `.cache/p291-kernel-audit/source-edit-audit.json`.
2. اعمال manifest پین‌شدهٔ `ports/stock-arm32-droidspaces/backports-4.9.113.json` با
   `tools/port_kernel_backports.py`: موفق، ۷۶ فایل کپی و ۳۸ ویرایش سورس؛ گزارش خام:
   `.cache/p291-kernel-audit/backport-audit.json`.
3. انتقال pinctrl مرجع GXLX از
   `source/stock-arm32-4.9.113/kernel/drivers/amlogic/pinctrl/pinctrl-meson-gxlx.c`
   به کپی ممیزی‌شده و اعمال دو ویرایش Kconfig/Makefile طبق
   `ports/android10-arm64/board/port-4.9.113.json`؛ هر دو ویرایش با موفقیت اعمال شدند.
4. مقایسهٔ compatibleهای DTB پیش‌نویس با رشته‌های literal سورس، پس از اعمال backportها.

## نتایج

- در DTB پیش‌نویس ۱۱۳ گرهٔ فعال دارای `compatible`، برابر با ۱۱۹ occurrence و ۹۷
  مقدار یکتا شمرده شد.
- پس از اعمال backportها، ۸۱ مقدار از ۹۷ مقدار در سورس به‌صورت literal یافت شد؛ ۱۶ مقدار
  literal match نداشتند. این صرفاً جست‌وجوی رشته‌ای است، نه آزمون اتصال driver یا اثبات
  پشتیبانی/عدم پشتیبانی.
- موارد بدون literal match در **درخت کرنل in-tree** شامل metadataهای Android (`android,fstab`،
  `android,system` و مانند آن)، شناسگرهای CPU/GPU، `amlogic, Gxl` و compatibleهای رسانه‌ای
  هستند. پیگیری بعدی external media جداگانه نشان داد `amlogic, amvenc_avc`،
  `amlogic, codec, streambuf`، `amlogic, vdec` و `cnm, HevcEnc` در source پین‌شدهٔ
  `LineageOS/android_hardware_amlogic_kernel-modules_media-pie@87c3bf3e` match table مستقیم
  دارند؛ پس نبود رشته در درخت in-tree به معنی نبود آن driver در build نیست. مقایسهٔ ARM32
  `vpu.ko` ارائه‌شده از سوی کاربر با source build نشان داد stock `vpu_init`، GXLX2=`0x2A`
  را می‌پذیرد ولی source پین‌شده آن را رد می‌کند؛ این regression نسبت به binary ارائه‌شده
  است (تطبیق آن binary با vendor image کارخانه مستقل انجام نشده). در `decoder_common` نیز
  stock برای `hevc_wait_ddr` استثنای GXLX2 دارد که source build ندارد؛ در عوض encoder
  `select_ucode` در binary و source هر دو `0x2A` را به مسیر G12A می‌فرستند. پس CPU thresholdها
  function-by-function سنجیده شوند، نه با قاعدهٔ کلی. تحلیل دقیق‌تر `decoder_common.ko::hevc_wait_ddr`
  نشان می‌دهد stock پس از آزمون IDهای بالاتر از `0x27` برای `0x2A` به mask قدیمی DMC
  برمی‌گردد؛ source candidate bit 8 را برای `>= G12A` اضافه می‌کند و این استثنا را ندارد.
  در مقابل، `encoder.ko::select_ucode` هر دو در stock و source شناسهٔ `0x2A` را به
  microcode مسیر G12A می‌فرستند. تطبیق تازهٔ hashها با شواهد زندهٔ کاربر برای
  `wlan_mt76x8_sdio.ko`، `btmtksdio.ko` و `mali.ko` دقیقاً برابر بود؛ اما hash زنده برای
  `vpu.ko`/decoderها در دسترس نیست، پس attribution همان media binaries به moduleهای live
  مستقل نشده است. برای `amlogic, amlvideo` کد V4L2 موجود است ولی اتصال DT مستقل هنوز اثبات
  نشده؛ bind و runtime روی دستگاه آزموده نشده‌اند.
- مواردی که قبلاً به‌عنوان فاقد literal گزارش شده بودند و backportها اکنون تطبیق مستقیم
  دارند: `amlogic, meson_uvm`، `amlogic, meson_videotunnel`، `amlogic, tunnel_sync` و
  `amlogic, video_composer`.
- پیکربندی هدف با `make ARCH=arm64 O=.cache/p291-kernel-audit/build olddefconfig` حل شد.
  همهٔ گزینه‌های `y`/`m` موجود در config ورودی مقدار خود را حفظ کردند؛ از جمله
  `CONFIG_AMLOGIC_PINCTRL_MESON_GXLX=y`، گزینه‌های `AMLOGIC_V4L_VIDEO*`،
  `CONFIG_AMLOGIC_VIDEO_COMPOSER=y` و `CONFIG_AMLOGIC_VIDEOSYNC=y`. این فقط تأیید
  حل‌شدن Kconfig است، نه کامپایل‌شدن objectها.
- کامپایل شروع نشد: در مسیرهای بررسی‌شدهٔ `/usr/bin`، `/usr/local/bin` و `/opt`،
  toolchain هدف AArch64 (`aarch64*-gcc` یا clang) یافت نشد؛ ابزارهای میزبان `flex`،
  `bison` و `bc` نیز در دسترس نبودند.

## گام بعدی و محدودیت‌ها

toolchain و وابستگی‌های ساخت مناسب باید آماده شوند و سپس ساخت واقعی با config هدف انجام
شود؛ اولین خطاهای compile/link باید رفع و ممیزی compatible/Kconfig تکرار شود. تا پیش از آن
نمی‌توان یکپارچگی build یا پشتیبانی کامل DT را اعلام کرد. این گزارش تغییری در DTB یا
verification/AVB/verity اعمال نمی‌کند و مجوز فلش یا آزمون روی دستگاه نیست.
