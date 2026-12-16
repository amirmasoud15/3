# ادامهٔ ممیزی DTB کارخانه‌مبنا در برابر کرنل ARM64

تاریخ: ۱۴ دسامبر ۲۰۲۶. این گزارش مرحلهٔ بعدیِ بررسی Release و DTB است؛ هیچ image یا دستگاهی تغییر نکرده است.

## بازتولید و نتیجهٔ DTB ایستا

سورس پین‌شدهٔ LineageOS `android_kernel_amlogic_linux-4.9-pie` در commit
`01f2925df36b70f0c250f9636ad811ee2d1e8bac` دوباره دریافت شد. DTC با استفاده از
generated lexer/parser موجود در همان سورس و GCC میزبان ساخته شد؛ نیاز به حدس یا تغییر
داده‌های DT نبود.

- DTS کارخانهٔ استخراج‌شده به FDT با اندازهٔ 59,164 بایت و SHA-256 دقیقاً
  `48efaa246e2b4d38c7954eff5ab34c4328dfd01ebb07a4cf82ec1f0ffce79c0a` تبدیل شد؛ این
  همان fingerprint ثبت‌شده برای FDT کارخانه است.
- پیش‌نویس ARM64 فعلی، 60,332 بایت با SHA-256
  `ae0d1b0a0d3fa42b95aa310f36d30323db90b0bbabb8ff8f41155ac47393dcbd` است.
- verifier ایستا موفق شد: 64 tuple مشترک `reg` حفظ شده، 11 نگاشت `ranges`، سه
  `alloc-ranges` و 55 مقدار size/alignment حفظ شده‌اند؛ بازهٔ RAM کارخانه و resource
  مربوط به SARADC نیز حفظ/درست تفسیر شده‌اند. نتیجه با
  `ports/android10-arm64/dts/arm64-draft-static-verification.json` سازگار است.
- DTC برای DTS کارخانه 46 و برای draft 45 هشدار legacy داد؛ خطای DTC صفر بود. این‌ها
  نتیجهٔ کامپایل/مقایسهٔ ایستای فایل‌اند، نه تأیید بوت.

## بازبینی مجدد سورس/Kconfig هدف

روی کپی ممیزی سورس 4.9.113، ۱۳۸ ویرایش تعریف‌شدهٔ پایه و GXLX2 اعمال شدند؛ manifest
پین‌شدهٔ backportها ۷۶ فایل و ۳۸ ویرایش سورس اعمال کرد؛ دو ویرایش pinctrl GXLX هم
اعمال شدند. `olddefconfig` با config هدف موفق شد و **۱٬۶۱۲ گزینهٔ فعال `y/m` ورودی
بدون تغییر ماندند**. گزینه‌هایی مانند `CONFIG_AMLOGIC_PINCTRL_MESON_GXLX=y`،
`CONFIG_AMLOGIC_VPU=y`، `CONFIG_AMLOGIC_HDMITX=y`، گزینه‌های V4L، UVM، video composer
و videotunnel فعال‌اند.

تطبیق رشته‌ای DTB draft با سورس، ۱۱۳ node فعال، ۹۷ compatible یکتا و ۸۱ compatible با
رشتهٔ literal در درخت گستردهٔ سورس پیدا کرد. اسکن سادهٔ `of_device_id` نیز match tableهای
صریحی را برای ۷۰ مقدار یکتا پیدا کرد. این دو عدد پوشش driver نیستند: بعضی compatibleها
شناسهٔ CPU، metadata یا binding عمومی‌اند؛ بعضی driverها از macro/روش دیگری ثبت می‌شوند؛
و literal در source لزوماً به معنای bind موفق نیست.

## مواردی که مانع ادعای «کاملاً مچ» هستند

1. **ویدئو/کُدک:** بازبینی asset ماژول‌ها و منبع external دقیق‌تر شد. driverهای
   `amlogic, amvenc_avc`، `cnm, HevcEnc`، `amlogic, codec, streambuf` و `amlogic, vdec`
   در مخزن LineageOS media-pie پین‌شده به `87c3bf3e7f9fc152d023c4b555874dd38a816c89`
   وجود دارند و match table هر چهار compatible با nodeهای فعال factory DTB یکسان است؛
   بنابراین ادعای قبلیِ «driver متناظر پیدا نشد» اصلاح می‌شود. آرشیو ARM64 قدیمی‌تر موجود
   در workspace شامل `encoder.ko`، `vpu.ko`، `stream_input.ko`، `decoder_common.ko` و
   decoderهای H.264/H.265/VP9 است و metadata آن زنجیرهٔ dependency را نشان می‌دهد؛ این آرشیو
   بایت‌های ماژول‌های asset فعلی Release را تأیید نمی‌کند و وجود module نیز اثبات bind یا
   کارکرد روی برد نیست.

   binary `vpu.ko` در ZIP ماژول‌هایی که کاربر داده (ARM32) نیز بررسی شد: disassembly تابع
   `vpu_init` مقایسهٔ صریح با CPU-ID برابر `0x2A` دارد و آن را به شاخهٔ پذیرش می‌فرستد. در
   تطبیق تازه با گزارش زندهٔ کاربر، hashهای `wlan_mt76x8_sdio.ko`، `btmtksdio.ko` و `mali.ko`
   از همین ZIP دقیقاً با hashهای moduleهای نصب‌شده یکی‌اند؛ این، دست‌کم برای این سه فایل،
   تطبیق دقیق ZIP با سه فایل از vendor زنده را تأیید می‌کند، اما hash زندهٔ `vpu.ko` یا decoderها
   در شواهد موجود نیست. در مقابل، source پین‌شدهٔ
   build فقط GXM/G12A/GXLX/G12B/SM1 را allow می‌کند و برای GXLX2=`0x2A` `-1` برمی‌گرداند؛
   ویرایش‌های external این build این شرط را تغییر نمی‌دهند. پس این یک **regression نسبت به
   binary module ارائه‌شده** است: مسیر HEVC encoding candidate برای GXLX2 ثبت نمی‌شود، با
   وجود اینکه `/hevc_enc` در DT کارخانه `okay` و IRQ `wave420l_irq` دارد. این، اثبات اشکال
   در خود Silicon یا binary asset فعلی Release نیست؛ آن binaryها از Release قابل دریافت نبودند.

   در همان ZIP، `decoder_common.ko::hevc_wait_ddr` پس از مسیر CPUهای `>0x27` برای `0x2A`
   استثنای مشخصی می‌زند و mask قدیمی DMC را برمی‌گزیند. سورس candidate صرفاً bit 8 را با
   شرط `>= G12A` می‌افزاید و این استثنا را ندارد؛ این **اختلاف source-vs-supplied-binary در
   انتخاب DMC wait mask** است و runtime effect هنوز آزموده نشده. در مقابل، `encoder.ko` استوک
   برای `select_ucode`، `0x2A` را عمداً به index G12A می‌فرستد و با source فعلی هم‌خوان است.
   پس compareهای عددی را نباید یک‌جا bug دانست: جست‌وجو ۵۳ مورد در ۱۱ فایل C پیدا کرد، اما
   هر مورد باید جداگانه با binary stock و silicon evidence سنجیده شود. هیچ patch حدسی اعمال
   نشده؛ bind، build مجدد و runtime این مسیرها همچنان تأیید نشده‌اند.

   در مسیر clock نیز DT کارخانه برای
   `/mesonstream` هفت clock-name می‌دهد، اما external `amports_gate.c` ده gate درخواست
   می‌کند؛ `clk_hevcb_mux`، `ahbarb0` و `asyncfifo` در node حاضر نیستند. missing clockها فقط
   log و سپس skip می‌شوند، پس شکست probe ثابت نیست؛ اما کامل‌بودن clock path تأیید نشده،
   به‌ویژه `clk_hevcb_mux` که شرط عددی external برای `>= G12A` در شناسهٔ `0x2A` آن را درخواست می‌کند؛ parity این gate-control با binary استوک هنوز تطبیق نشده است. برای
   `/amlvideo` کد V4L2 موجود و گزینه‌اش فعال است، اما اتصال DT مستقل همچنان حل‌نشده است.
2. **VPU:** در FDT استوک `/vpu`، compatible برابر `amlogic, vpu-gxl` و
   `clk_level=7` است؛ match کرنل استوک هم `vpu_data_gxl` را انتخاب می‌کند. پس صرف نام
   برد دلیل تغییر به GXLX2 نیست. ممیزی جداگانهٔ کرنل استوک نشان می‌دهد descriptorهای
   GXL/GXLX2 پس از فیلدهای identity یکسان‌اند؛ بااین‌حال جدول‌های power/ISO با ترتیب
   مصرف‌کنندهٔ مرجع سازگار نبودند و در trace محدود، خواندن بیرون محدودهٔ جدول دیده شد.
   patchهای clock-config، AO hardening و power-tail موجود، روی مرجع `f90a0048` بررسی و
   لینک شده‌اند، نه روی درخت دقیق کرنل ARM64 این build (`01f2925d`). در درخت build-target،
   `git apply --check` برای clock-config و AO clean بود، اما power-tail در
   `vpu_power_init.c:232` اعمال نشد. این patchها خودکار منتقل یا فعال نشده‌اند؛ parity کامل
   توان/ISO همچنان حل‌نشده است.
3. **HDMI TX:** `/amhdmitx` با driver موجود match می‌شود و `CONFIG_AMLOGIC_HDMITX=y` است؛
   map عددی GXLX2 از سورس استوک بازیابی شده، اما فایل آن صریحاً «map کامل پورت نیست» و
   `ic_type=16` branch/dispatch هنوز به target kernel منتقل و تأیید نشده است. compatible
   عمومی به‌تنهایی معادل بودن register map نیست؛ map بازیابی‌شده نیز در kernel source اعمال
   نشده است.
4. **وابستگی به سیم‌بندی برد:** timer، PMU و GPIO IRQ در draft از reference عمومی ARM64
   GXL آمده‌اند. آن‌ها با الگوی source سازگارند، اما route فیزیکی GXLX2/P291 را ثابت
   نمی‌کنند. clocks/resets، regulators، firmware و عملکرد IRQ نیز هنوز runtime-test نشده‌اند.

این موارد با یافتهٔ قبلی دربارهٔ Release هم‌راستا هستند: Release boot از `dtb_a10.img`
با hash `666e29…` استفاده می‌کند، نه draft factory-derived بالا؛ candidate Release تغییرهای
حافظه/reserved-memory حل‌نشده دارد. بنابراین draft جدید را هم هنوز نباید به‌عنوان drop-in
replacement نهایی جا زد.

## مرز و گام بعد

یکپارچگی round-trip کارخانه و invariants ایستای draft دوباره تأیید شد؛ اما build کامل
کرنل محلی اجرا نشد، و هیچ بوت/آزمون روی برد انجام نشده است. گام بعدی باید consumerهای
ویدئو/کُدک، VPU و HDMI را در driver واقعی و config/objects هدف موردبه‌مورد ردیابی کند و
هم‌زمان mapهای بردمحور را مستند کند. تا تعیین تکلیف این موارد، تغییر DTB Release یا انتشار
candidate جدید به‌عنوان «مچ» توجیه ندارد. `device_tested=false` و `ready_for_flash=false`
باقی می‌مانند.

گزارش‌های خام این اجرای محلی در cache موقت `.cache/p291-kernel-review/` هستند و ممکن است
در snapshotهای بعدی باقی نمانند؛ فایل‌های DTS و verifierهای پایدار در
`ports/android10-arm64/dts/` هستند.
