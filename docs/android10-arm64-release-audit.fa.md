# ممیزی بستهٔ prerelease کرنل/boot، vendor و LineageOS

تاریخ بررسی: ۱۴ دسامبر ۲۰۲۶. هدف: ممیزی release زیر، بدون دست‌کاری فایل‌ها یا دستگاه:

`android10-arm64-boot-vendor-p291-30m-from-49338197758`

## جمع‌بندی

**این بسته را نمی‌توان سالم، کاملاً منطبق یا آمادهٔ فلش دانست.** سه مانع مهم فعلاً حل‌نشده‌اند: (۱) DTB جاسازی‌شده همان `dtb_a10.img` با SHA-256 برابر
`666e29f537f1f22d94dd5852284ab3028328f726653717e173cd7acdd2029af3` است؛ نه پیش‌نویس ARM64 مبتنی بر FDT کارخانه که در این ریپو ممیزی شده است. audit آن، تغییرهای حافظه و reserved-memory را حل‌نشده می‌داند. (۲) source ماژول‌های candidate نسبت به binaryهای ویدئویی‌ای که کاربر جداگانه ارائه کرده، دست‌کم در HEVC encoder و یک مسیر DMC-wait اختلاف مشخص دارد؛ (۳) مرحلهٔ ساخت vendor، dependency و aliasهای ماژول‌ها را در sidecarها خالی/حذف می‌کند؛ اثر runtime این مورد به ترتیب init و مسیر load واقعی بستگی دارد و هنوز روشن نیست. این شواهد بوت قطعی‌ناممکن را ثابت نمی‌کنند، اما برای ادعای «کاملاً مچ» یا آمادهٔ فلش مانع‌اند.

وضعیت پیشنهادی فعلی: **صرفاً بستهٔ آزمایشی برای بررسی آفلاین؛ `ready_for_flash=false` را رعایت کنید.** هیچ تصویر یا MPT روی دستگاه نوشته نشده و بوت سخت‌افزاری انجام نشده است.

## آنچه از GitHub بررسی شد

GitHub Release API وضعیت release و metadata سیزده asset را برگرداند: prerelease منتشرشده، نه draft؛ عنوان آن `[UNTESTED]` است. برای چهار image اصلی، اندازه و `digest` رسمی SHA-256 ثبت‌شده در API با hashهای خروجی‌های build که در evidence همین ریپو آمده‌اند، **دقیقاً یکسان است**:

| فایل | اندازهٔ asset | SHA-256 در GitHub API | تطبیق با evidence موجود |
|---|---:|---|---|
| `boot-ARM64-android10-P291-2G-MPT30MiB-CANDIDATE.img` | 31,457,280 بایت (30 MiB) | `0a463b6c4a6be62c6c053f4321ab6a8c4af239544a22f3fd249ded1d32123319` | یکسان |
| `vendor-ARM64-EXPERIMENTAL.img.xz` (dual-ABI) | 112,202,068 بایت فشرده | `58d32570838e50e2d2c1064252dc9cb5a273869966a97fa7c5f612f0b8a433e6` | یکسان؛ image بازشده طبق build برابر 320 MiB است |
| `vendor-ARM64-STRICT-EXPERIMENTAL.img.xz` | 111,352,216 بایت فشرده | `59da495362430320d5c16d2ba40957a34693b146b97dcef0e1bf48143673dbeb` | یکسان؛ image بازشده طبق build برابر 320 MiB است |
| `system-lineage17.1-arm64-avS-aonly-UNTESTED.img.xz` | 658,479,180 بایت فشرده | `e56bd765069603ff317ce3f9e6ef9ae1ca6939b5ac136290bfc635f11336fca8` | یکسان؛ گزارش build، raw image را 2,003,943,424 بایت می‌داند |

Run سازندهٔ boot و دو vendor، `49338197758`، در GitHub با نتیجهٔ success ثبت شده و workflow آن را در یک اجرای Actions بسته‌بندی کرده است. system بعداً با workflow جداگانهٔ `49356004754` ساخته و به همان prerelease افزوده شد؛ manifest/checksumهای release نیز در run جداگانهٔ `49357679640` به‌روز شدند. **موفقیت workflow و برابر بودن hashها فقط منشأ/یکپارچگی فایل‌ها را در برابر evidence موجود پشتیبانی می‌کند؛ تست boot یا تطبیق runtime نیست.**

محدودیت این ممیزی: sandbox به میزبان انتقال فایل‌های Release دسترسی ندارد و دریافت assetها با خطای EOF از `release-assets.githubusercontent.com` متوقف شد. در نتیجه بایت‌های imageها را دوباره دانلود، mount یا decompress نکردم؛ اندازه و GitHub API digest را با build evidence محلی تطبیق دادم. digest پلتفرم نیز امضای ناشر یا تأیید امنیتی نیست.

## موانع و ریسک‌های مشخص

### 1. مانع اصلی: DTB داخل boot، DTB کارخانه‌مبنا/پیش‌نویس فعلی نیست

شواهد محلی مرتبط:

- `config/android10-arm64-boot-mpt30-evidence.json` و `config/android10-arm64-vendor-stage4-status.json` مشخص می‌کنند boot جدید با DTB selector `gxlx2_p291_2g` و ورودی hashشده ساخته شده است.
- `ports/android10-arm64/dts/factory-dtb-a10-semantic-audit.json`، `factory-vs-dtb-a10.diff.json` و `README.fa.md` همان DTB با hash `666e29…` را با FDT استخراج‌شده از boot کارخانه مقایسه می‌کنند.
- پیش‌نویس factory-derived جداگانه در `ports/android10-arm64/dts/gxlx2_p291_2g.arm64-draft.dts` hash خروجی `ae0d1b0a0d3fa42b95aa310f36d30323db90b0bbabb8ff8f41155ac47393dcbd` دارد و verification ایستای خودش در `arm64-draft-static-verification.json` ثبت است. آن نیز **آزمون‌نشده و نهایی نیست**، اما DTB بستهٔ Release نیست.

تفاوت‌های مادی ثبت‌شده در ممیزی `dtb_a10.img`:

- بازهٔ حافظهٔ usable کارخانه: base=`0x00100000`، size=`0x7ff00000`، انتها=`0x80000000` (2,146,435,072 بایت).
- بازهٔ candidate داخل Release: base=`0`، size=`0x78000000` (2,013,265,920 بایت). یعنی بازه از 1 MiB پایین‌تر شروع و 128 MiB زودتر تمام می‌شود؛ توجیهی از DT کارخانه یا parser کرنل ممیزی‌شده ثبت نشده است.
- candidate وضعیت secure-OS node را از `disabled` به `okay` می‌برد؛ سه رزرو ثابت `no-map` می‌افزاید؛ پنجرهٔ secmon/ION را تغییر می‌دهد و تخصیص framebuffer را از pool پویا به رزرو ثابت و جابه‌جا‌شده تبدیل می‌کند. audit می‌گوید قرارداد loader/TEE و مالکیت/هم‌پوشانی این بازه‌ها اثبات نشده‌اند.
- گزارش اختلاف خام، 124 property متفاوت، 6 node افزوده و 1 node حذف‌شده را ثبت می‌کند. برخی تغییرهای معماری (مانند root cells، CPU/timer/PMU و SARADC) منبع‌پشتوانه دارند، اما این امر تغییرهای حافظه/TEE را تأیید نمی‌کند.

**نتیجه:** boot image به شکل فعلی اثبات‌کنندهٔ حفظ DT کارخانه نیست. پیش از هر تصمیم نصب باید منشأ و map هر تغییر DTB حل شود و image مجدداً با DTB منتخب بسته‌بندی/هش‌گذاری شود؛ این ممیزی هیچ DTBی را به‌عنوان جایگزین نهایی تأیید نمی‌کند.

### 2. ظرفیت MPT فقط بر پایهٔ جدول ارسالی کاربر محاسبه شده است

boot=30 MiB، vendor=320 MiB و system=3 GiB با جدول MPT ارسالی کاربر از نظر حسابی سازگارند. ولی evidence صریحاً می‌گوید `raw_mpt_readback_verified=false` و `physical_device_identity_confirmed=false`. پس اندازهٔ واقعی پارتیشن‌های دستگاه یا دستگاه هدف از read-back مستقل تأیید نشده؛ «فیت بودن» boot/vendor/system نسبت به همان جدول، تأیید ظرفیت فیزیکی نیست.

### 3. سه image با هم integration-test نشده‌اند

- vendor audit به system مرجع slim AOSP 10 وابسته بوده، نه همین system مبتنی بر LineageOS 17.1.
- در گزارش system، linker64 و RC مربوط به zygote64 تأیید نشده‌اند؛ framework compatibility matrix پیدا نشده؛ formal `checkvintf` و closure کامل وابستگی‌های linker انجام نشده‌اند.
- buildهای boot/vendor/system در دو workflow مختلف تولید شده‌اند. موفقیت build و hash برابر، جایگزین اجرای kernel+modules+vendor+system در یک بوت واقعی نیست.

### 4. AVB/verity و partitionهای خارج از بسته حل نشده‌اند

system image با AVB footer upstream حفظ شده است. این Release، image تازهٔ `vbmeta` یا `dtbo` همراه ندارد؛ `odm` و `product` نیز image خروجی این بسته نیستند. موجود بودن partitionهای هم‌نام در دستگاه یا وضعیت verification chain از این Release ثابت نمی‌شود. فایل `vbmeta` صفرشده‌ای که در ممیزی قبلی دیده شده، به‌تنهایی نبودن سیاست دیگری در bootloader را اثبات نمی‌کند. بنابراین زنجیرهٔ boot/AVB، DTBO و ترکیب با پارتیشن‌های باقی‌مانده هنوز نیازمند بررسی مستقل است؛ من هیچ flag یا تغییر AVB/verity پیشنهاد یا اعمال نکردم.

### 5. هر دو vendor asset، جایگزین هم‌اند

هر دو فایل 320 MiB برای **یک** پارتیشن vendor و دو ABI mode متفاوت‌اند؛ هر دو را روی یک پارتیشن ننویسید. حالت strict-ARM64 می‌تواند HALهای 32بیتی را حذف کند؛ dual-ABI آن‌ها را حفظ می‌کند. از این ممیزی، هیچ‌کدام به‌عنوان variant کارکردی دستگاه انتخاب نمی‌شود.

### 6. منشأ system و محدودیت اعتماد

system candidate یک GSI غیررسمی LineageOS 17.1/Android 10 از 2021، حالت A-only و variant `avS` دارای superuser است؛ این build رسمی P291 نیست و fresh source build هم نیست. checksumهای upstream در Action تطبیق داده شده‌اند، اما publisher signature تأیید نشده و پیاده‌سازی/سیاست superuser runtime جداگانه ممیزی نشده است.

### 7. نکتهٔ جدید در ممیزی ایستای درایورهای ویدئو

منبع external media در build روی commit پین‌شدهٔ
`87c3bf3e7f9fc152d023c4b555874dd38a816c89` است. تطبیق source/DT factory و آرشیو ARM64
موجود در workspace (`deliverables/stock-arm64-4.9.113/modules-ARM64-stripped.tar.gz`, manifest
آن از run `48806519647`) نشان می‌دهد در آن آرشیو درایورهای `encoder.ko` و `vpu.ko`، زنجیرهٔ
decode و `stream_input.ko` وجود دارند؛ dependencyهای ثبت‌شده نیز `decoder_common`، `firmware`,
`stream_input` و `media_clock` را نام می‌برند. این آرشیو از run قدیمی‌تر است و **بایت‌های
ماژول‌های asset فعلی Release را نمایندگی یا تأیید نمی‌کند**؛ کل آرشیو system/vendor Release
را نتوانستم در این محیط دوباره دانلود و بازرسی کنم. نتیجهٔ CPU gate در ادامه از سورس pinned
است، نه reverse engineering باینری‌های Release.

مقایسهٔ مستقیم با `p291-modules.zip` کاربر، که در Drive به‌صورت read-only دریافت و فقط
در حافظه تحلیل شد، این مورد را از یک ابهام به **regression نسبت به binary استوک** ارتقا
می‌دهد. در stock `vpu.ko`، تابع ARM32 `vpu_init` شش شناسهٔ CPU را جداگانه می‌سنجد و
مقایسهٔ `0x2A` را به شاخهٔ پذیرش می‌فرستد؛ در source پین‌شدهٔ build، allow-list همان تابع
GXM/G12A/GXLX/G12B/SM1 است و `0x2A` را ندارد. source edits external هم این شرط را اصلاح
نمی‌کنند. بنابراین candidate source، برخلاف driver استوک، مسیر HEVC **encoding** را برای
GXLX2 از ثبت driver منع می‌کند. این اختلاف واقعی source-vs-stock است؛ هنوز build دوباره یا
آزمون runtime نشده و از آن دربارهٔ خرابی HEVC decode نتیجه نمی‌گیرم.

binary استوک همچنین نشان داد نباید همهٔ compareهای عددی G12A را یک‌جا «اشتباه» شمرد:
در `encoder.ko::select_ucode`، CPUهای بالاتر از `0x27` به index شمارهٔ ۲ (G12A microcode)
می‌روند؛ GXLX2=`0x2A` در stock و source فعلی هر دو همین شاخه را می‌گیرند. اما نمونهٔ
مقابلِ تأییدشده در `decoder_common.ko::hevc_wait_ddr` است: stock پس از تشخیص ID بالاتر از
`0x27`، برای `0x2A` استثنای صریح می‌زند و به mask قدیمی می‌رود؛ source candidate فقط شرط
`>= G12A` و افزودن bit 8 را دارد و این استثنا را ندارد. این **اختلاف قابل‌اندازه‌گیری در
انتخاب DMC wait mask** است؛ اثر runtime آن روی P291 بدون boot/test اثبات نشده. در نتیجه،
۵۳ compare پیدا‌شده یک فهرست برای بررسی function-by-function است، نه ۵۳ باگ قطعی.

شناسه‌های profile external media شامل G12A=`0x28`، G12B=`0x29`، GXLX2=`0x2A` و
SM1=`0x2B` هستند؛ source edits این build GXLX2 را به match/name tableها می‌افزایند، اما
یک normalization عمومی برای تمام مقایسه‌ها اضافه نمی‌کنند. جست‌وجوی ایستا ۵۳ مقایسهٔ آستانهٔ
G12A در ۱۱ فایل C یافت؛ این تعداد فقط محل‌های نیازمند بازبینی function-by-function است.
helper کرنل `cpu_after_eq()` در چند مسیر GXLX2 را معادل GXLX می‌سنجد، ولی binary استوک
نشان می‌دهد سیاست‌ها به‌ازای تابع فرق می‌کنند: `encoder.c::select_ucode()` برای `0x2A`
به شاخهٔ G12A می‌رود و با stock هم‌خوان است؛ `hevc_wait_ddr()` در `decoder_common.ko`
برای همان ID استثنای GXLX2 دارد که در source candidate دیده نمی‌شود. پس نمی‌توان همهٔ
compareهای `>= G12A` را bug دانست یا سلامت همهٔ مسیرهای decoder را صرفاً از شمارش ۵۳ محل
نتیجه گرفت. مسیرهای باقیمانده باید با binary استوک/شواهد source موردبه‌مورد سنجیده شوند؛
اثر نهایی runtime همچنان آزموده نشده است.

همچنین `/mesonstream` در DT کارخانه هفت clock-name می‌دهد؛ driver `amports_gate.c` ده نام
را درخواست می‌کند. سه نام `clk_hevcb_mux`، `ahbarb0` و `asyncfifo` در DT node موجود نیستند.
init کلاک missing را فقط log می‌کند و موفق برمی‌گردد؛ مسیر switch نیز در صورت null بودن
clock آن را بی‌صدا skip می‌کند. این به‌تنهایی ثابت نمی‌کند probe شکست می‌خورد، ولی نشان
می‌دهد dependencyهای clock در build/DT به‌طور کامل برقرار نیستند. `clk_hevcb_mux` هم در
مسیرهایی قابل استفاده است که همان مقایسهٔ عددی G12A را دارند؛ پس این خلأ با dispatch
ناهمخوان CPU-ID باید پیش از ادعای سازگاری runtime بررسی شود.

یک ایراد مشخص‌تر در بسته‌بندی metadata ماژول‌ها دیده شد. ZIP ماژول‌های ARM32 ارائه‌شده از
سوی کاربر، `modules.dep` با dependency واقعی دارد: برای نمونه `amvdec_h264` به
`stream_input`، `decoder_common`، `firmware` و `media_clock` وابسته است؛ `encoder` نیز
`decoder_common`، `firmware` و `media_clock` را نیاز دارد. `modules.alias` استوک ۲۰۸ خط دارد
و aliasهای SDIO برای `wlan_mt76x8_sdio` و `btmtksdio` را ثبت کرده است. در مقابل، تابع
`install_arm64_kernel_modules()` در build فعلی، برای هر module خط `modules.dep` با فهرست
خالی dependency می‌نویسد و `modules.alias` را فقط با یک comment می‌سازد. حتی ماژول
`wlan_mt76x8_sdio.ko` در آرشیو ARM64 محلیِ قدیمی‌تر دو SDIO alias در `.modinfo` دارد که
این مرحله در sidecar از دست می‌دهد.

inventory استوک وجود `/vendor/etc/init/hw/init.amlogic.media.rc` با ورودی‌های مسیر ماژول را
نشان می‌دهد و builder هم commandهای صریح `insmod` را فقط برای فایل‌های غایب comment می‌کند؛
پس بارگذاری صریح از init محتمل است و می‌تواند بدون `modules.dep` کار کند. بااین‌حال inventory
فقط نام فایل‌ها و مسیرها را ثبت کرده، نه متن و ترتیب commandها، و رفتار init در image
candidate فعلی از این شواهد معلوم نیست. بنابراین حذف metadata یک **regression قطعی در خروجی
builder** است، اما تأثیر runtime روی auto-load/ترتیب dependency هنوز حل‌نشده است، نه اثبات
اینکه Wi-Fi یا کُدک حتماً در بوت fail می‌کند.

یک ناهماهنگی metadata در deliverable کرنل ARM64 محلی نیز دیده شد: `utsrelease.h` می‌گوید
`UTS_RELEASE="4.9.113"` ولی `UTS_RELEASEY="4.9.y"`; ماژول‌های `*.ko` بررسی‌شده
در آرشیو `vermagic=4.9.y ... aarch64` دارند و `aligned-boot-report.json` نیز انتظار
`4.9.y` را ثبت می‌کند، اما `manifest.json` و generator workflow مقدار `vermagic_prefix` را
به‌اشتباه `4.9.113` نوشته‌اند. سازندهٔ boot از header/report واقعی استفاده می‌کند، پس فعلاً
شاهدی از mismatch در خود boot ایجاد نمی‌شود؛ بااین‌حال فیلد manifest گمراه‌کننده است و باید
در metadata/test بعدی از header استخراج شود، نه hard-code. این مورد مربوط به manifest
deliverable کرنل محلی است و به‌تنهایی ثابت نمی‌کند assetهای Release تگ شده خراب‌اند.

## آیا release «مشکل دارد»؟

- **یکپارچگی assetها:** چهار digest فایل اصلی در GitHub API با fingerprintهای ثبت‌شدهٔ build یکی است؛ اندازه‌ها با metadata خروجی سازگارند.
- **ساختار/مشخصات اسمی:** boot دقیقاً 30 MiB، دو vendor در اندازهٔ اسمی 320 MiB پس از decompress، system کم‌تر از بودجهٔ گزارشی 3 GiB است.
- **مچ بودن DTB با مبنای کارخانه:** **تأیید نشده و یک مانع جدی دارد**؛ boot از candidateی استفاده می‌کند که تغییرهای حافظه و secure-reservation آن در audit حل‌نشده‌اند، نه از پیش‌نویس factory-derived فعلی.
- **Parity مسیر رسانه با binaryهای ارائه‌شده:** یک regression source-level در HEVC encoder و یک اختلاف DMC wait-mask مشخص شده؛ باینری‌های ARM64 خود Release مستقیماً بازرسی نشدند.
- **بارگذاری ماژول در vendor:** builder، `modules.dep` را بدون dependency و `modules.alias` را comment-only می‌سازد؛ اثر به مسیر load واقعی وابسته است و تأیید نشده.
- **سازگاری کامل سه image، پارتیشن واقعی و boot سخت‌افزاری:** **تأیید نشده**.
- **فلش‌پذیری:** **خیر؛ `ready_for_flash=false`**.

پس از دانلود کاربر، فایل‌ها باید با `SHA256SUMS` داخل همان Release بررسی شوند؛ فایل‌های قدیمیِ دانلودشده قبل از افزوده‌شدن system یا refresh metadata را بدون تطبیق hash با نسخهٔ فعلی استفاده نکنید. این گزارش هیچ فایلی را در Release، Drive یا دستگاه تغییر نمی‌دهد.
