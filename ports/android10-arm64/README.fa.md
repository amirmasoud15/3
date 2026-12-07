# مسیر پیاده‌سازی ARM64 برای Android 10 — MBH-M302A

این مسیر از نسخهٔ سالم ۳۲‌بیتی v1.3 جدا است. هیچ فرمان فلش، نصب ماژول، تغییر dump،
تعویض کالیبراسیون یا دست‌کاری بوت‌لودر در ابزار این مسیر وجود ندارد.

## تعریف پایان هر مرحله

برای هر درایور این وضعیت‌ها جدا گزارش می‌شوند:

1. سورس و منشأ مشخص، پورت/اصلاحات آماده؛
2. کامپایل شیء ELF64 برای AArch64؛
3. لینک `.ko` با خروجی کامل **همان کرنل مقصد** و بررسی symbols/vermagic؛
4. بوت برگشت‌پذیر کرنل و DT مناسب و تست سخت‌افزار؛
5. تست Android 10، HAL، suspend/resume و عدم پسرفت قابلیت‌ها.

عبور از ۲ به معنی پایان ۳ تا ۵ نیست. بدون دسترسی عملی به دستگاه نمی‌توان ۴ و ۵ را
موفق اعلام کرد. Android 10 نیز صرفاً با ساخته‌شدن یک ماژول اثبات نمی‌شود.

## مراحل

| شناسه | بخش | وضعیت |
|---|---|---|
| P01 | MT7668RSN SDIO Wi-Fi | کامپایل اولیهٔ ELF64/AArch64 موفق؛ لینک نهایی و تست دستگاه باقی است |
| P02 | Bluetooth SDIO و کنترل برق برد | دو دروازهٔ کامپایل ARM64 موفق؛ firmware/HAL/WoBLE و تست برد باقی است |
| P03 | Ethernet MAC و PHY داخلی | دو دروازهٔ کامپایل ARM64 موفق؛ DT، clocks/reset و شبکهٔ واقعی تأیید نشده |
| P04 | eMMC/SD/SDIO و USB PHY/OTG | سه دروازهٔ کامپایل ARM64 موفق؛ DT و بوت P00 باقی است |
| P05 | IR و remote | کامپایل گیرندهٔ IR موفق؛ keymap، wake، LED و کلیدها روی برد تأیید نشده |
| P06 | GPU/display/HDMI | کامپایل framebuffer و HDMI موفق؛ GPU و EGL/gralloc 64 همچنان گیت باز است |
| P07 | صدا و codec/HDMI audio | کامپایل خانوادهٔ Meson ASoC موفق؛ codec، routing و Audio HAL تأیید نشده |
| P08 | ویدئو/codec/thermal/power | کامپایل VPU پایه و thermal موفق؛ decoderها و power/suspend کامل باقی است |
| P00 | کرنل ARM64، DT، boot packaging، COMPAT و Binder | پایهٔ مشترک؛ تطبیق دقیق برد و بوت هنوز تأیید نشده |

این ترتیب فهرست بخش‌هاست، نه ادعای مستقل بودن آن‌ها؛ P00 و DT پیش‌نیاز بارگذاری
ماژول‌های کامپایل‌شده‌اند. فهرست دقیق زیرماژول‌ها هنگام بررسی هر بخش تکمیل می‌شود.
گرافیک/media کاربران‌فضا نیز کار جداگانه دارند و نباید «درایور کامل» تلقی شوند.

## P01 — Wi-Fi

- مرجع اصلی: ماژول سالم ARM32، فقط به‌عنوان شاهد ABI/شناسه/رفتار؛ نه تبدیل باینری.
- سورس کاندید: `veltlion/MT7668` در commit دقیق ثبت‌شده در `mt7668/port.json`.
  این نسخهٔ قدیمی‌تر Khadas-derived انتخاب شد، چون HEAD دارای تغییر API جدیدتر از 4.9 است.
- IDهای مرجع stock: SDIO vendor `037a`، devices `7608` و `6602`.
- بستهٔ سورس SHA256 پیش از استخراج کنترل می‌شود. فقط فایل‌های C/header و Makefile
  آماده می‌شوند؛ firmware/EEPROM/calibration از این سورس کپی نمی‌شود.
- Makefile آزمایشی از فهرست اشیاء و featureهای سورس اصلی ساخته می‌شود، ولی wrapperهای
  نصب حذف می‌شوند؛ مسیر `src` به Kbuild سپرده می‌شود و HIF صریحاً SDIO است.
- خاموش‌کردن خطای incompatible pointer یا implicit declaration مجاز نیست؛ این خطاها
  برای پورت ۶۴‌بیتی باید واقعاً اصلاح شوند.
- نام داخلی خانوادهٔ سورس `MT6632` است؛ این نام **اثبات تطبیق دقیق سیلیکون/firmware نیست**.
- کرنل مرجع اولیه Lineage 4.9.337 است؛ نه همان کرنل stock 4.9.113، نه DT نهایی دستگاه.
  `g12a_defconfig` فقط برای دروازهٔ کامپایل است و مجوز بوت روی S905L3b نیست.
- native64/compat32 در private ioctlهای نسخهٔ انتخابی تفکیک runtime دارد؛ این مشاهده
  بررسی کامل امنیت، تمام ABIها یا تست HAL32/64 نیست. مسیر firmware، ساختارهای DMA،
  private ioctl و تنظیم نام‌های `wlan0`/`ap0` هنوز نیاز به اعتبارسنجی دارند.

### آماده‌سازی محلی

```sh
curl --fail --location \
  https://codeload.github.com/veltlion/MT7668/tar.gz/f43a2914328c9504a9913bc549e073a14aa8d5c7 \
  -o /path/to/mt7668-source.tar.gz
python3 tools/prepare_mt7668_arm64.py \
  --archive /path/to/mt7668-source.tar.gz --output /path/to/NEW-driver-directory
python3 -m unittest discover -s tests -p test_mt7668_arm64_port.py -v
```

خروجی باید پوشهٔ جدید باشد؛ مسیرهای قبلی پاک یا بازنویسی نمی‌شوند. آرشیو اصلی، build
بزرگ و باینری stock نباید وارد Git شوند. فایل‌های license موجود در سرآیند سورس حفظ می‌شوند.

Workflow: `.github/workflows/arm64-mt7668-compile.yml`. این workflow فقط شواهد ساخت
منتشر می‌کند و object را «ماژول قابل‌نصب» نمی‌نامد. ابتدا `modules_prepare`، سپس ساخت
`wlan_mt76x8_sdio.o` و بررسی ELF64/AArch64 انجام می‌شود. `modules_prepare` کرنل کامل و
`Module.symvers` معتبر تولید نمی‌کند؛ مرحلهٔ لینک ماژول جدا و هنوز انجام نشده است.

نسخهٔ ابزارهای Ubuntu در CI کاملاً hermetic نیست؛ commit سورس‌ها ثابت است ولی تطابق
بیت‌به‌بیت cross-toolchain هنوز هدف این مرحله نیست. نسخه/پیکربندی نهایی Android و
مقصد باید جداگانه تثبیت شوند.

### نتیجهٔ ثبت‌شدهٔ P01

[اجرای موفق CI شمارهٔ 47788604286](https://github.com/amirmasoud15/3/actions/runs/47788604286)
شیء ترکیبی `wlan_mt76x8_sdio.o` را ساخت و ELF64، AArch64 و relocatable بودن آن را
کنترل کرد. فایل‌های شواهد شامل گزارش آماده‌سازی، تنظیمات کرنل، نسخهٔ toolchain، لاگ
ساخت و `compile-result.json` هستند. خود object یا `.ko` به‌عنوان بستهٔ نصب منتشر نشده است.
[شواهد پایدار این مرحله](mt7668/evidence.json) و [مشخصات کنترل‌شدهٔ stock](mt7668/stock-reference.json).

اصلاحات سورس در `mt7668/source-edits.json` با تعداد وقوع دقیق و پیش‌شرط کنترل می‌شوند:

- حذف قطع آدرس در دو محاسبهٔ pointer بخش SWCR و استفاده از pointer بایتی؛ یکی از
  این دو در شاخهٔ IPv6 غیرفعال سورس است؛ این اصلاح به معنی تست آن شاخه نیست.
- محدودکردن callback اختصاصی USB برای DC-WoW به USB؛ مسیر SDIO PM موجود حفظ شده،
  ولی suspend/resume/WoW هنوز روی دستگاه تست نشده‌اند.
- تطبیق `auth_data` با backport واقعی `CONFIG_AMLOGIC_MODIFY` در header کرنل مرجع،
  بدون جعل شمارهٔ نسخه یا خاموش‌کردن WPA3 برای عبور از کامپایل.

کرنل vendor هشدارها را به‌صورت سراسری خطا می‌کند. در Kbuild آزمایشی هشدارهای عادی
همچنان در لاگ دیده می‌شوند، اما خطاهای implicit declaration، incompatible pointer،
pointer-to-int، int-to-pointer و int conversion صریحاً fatal باقی مانده‌اند.
کامپایل موفق **بدون هشدار نیست** و بررسی هشدارها/امنیت legacy source هنوز یک gate است.

آزمون‌های میزبان کل مخزن: ۱۱۱ آزمون، صفر شکست و ۵ skip؛ شش آزمون جدید مخصوص آماده‌سازی
این پورت هستند. آزمون میزبان، تست روی چیپ یا تأیید Android نیست.

**گام بعدی:** تثبیت کرنل/DT مقصد و ساخت کامل کرنل/Module.symvers، سپس لینک `.ko` و
بررسی ABI و firmware/HAL. برای این کار همچنان اثبات تطبیق دقیق برد لازم است؛ config
آزمایشی g12a نباید به boot image دستگاه تبدیل و فلش شود.

## آیا درایور الان هم ۳۲ است و هم ۶۴؟

**خیر؛ یک فایل باینری کرنل نمی‌تواند هر دو معماری باشد.**

| مورد | معماری | وضعیت |
|---|---|---|
| ماژول سالم Wi-Fi قبلی | ELF32 / ARM | مرجع جداگانه برای نسخهٔ سالم؛ تبدیل یا جایگزین نشده |
| خروجی جدید Wi-Fi و دروازه‌های P02 تا P08 | ELF64 / AArch64 | فایل میانی `.o`؛ قابل insmod نیست |
| ساخت تازهٔ ARM32 از سورس پورت‌شده | هنوز اجرا نشده | وجود سورس مشترک به معنی تأیید هر دو خروجی نیست |
| برنامه/HAL ۳۲‌بیتی روی کرنل ۶۴‌بیتی | مسیر COMPAT لازم است | با ماژول ۳۲‌بیتی تفاوت دارد؛ HAL هم باید جدا آزموده شود |

برای داشتن دو نسخه باید دو build جدا (ARM و ARM64) انجام داد. کرنل ARM64 نمی‌تواند
`.ko` ARM32 را بارگذاری کند؛ `CONFIG_COMPAT` این محدودیت را برنمی‌دارد.

## P02 — بلوتوث MT7668 SDIO

سورس کاندید GPLv2 از `feryw/mt7668-bluetooth-mod` با commit/SHA256 دقیق در
[`bluetooth/port.json`](bluetooth/port.json) تثبیت شده است. انتخاب این نسخه به‌خاطر
مسیر vendor `/dev/stpbt` و ID بلوتوث SDIO `7668` است؛ وجود نام `btmtksdio.ko` در
init و موجودی stock فقط شاهد انتخاب کاندید است، نه اثبات یکی‌بودن سورس یا HAL.
BT upstream با رابط HCI را جایگزین مستقیم این character-device فرض نمی‌کنیم.

پیاده‌سازی جدید:

- آماده‌سازی source-only با کنترل هش، محدودیت استخراج و نگه‌داشتن COPYING/LICENSE؛
- حذف wrapperهای install/clean؛ ساخت فقط در workspace؛
- افزودن callbackهای `compat_ioctl` با `compat_ptr` برای جداکردن ABI کاربران‌فضای ARM32
  از native64؛ برای stereo اختیاری، شماره‌های ioctl که اندازهٔ pointer در آن‌ها
  کد شده به شمارهٔ native نگاشت می‌شوند و layout ثابت payload کنترل می‌شود؛
- هیچ firmware، reset GPIO، calibration یا policy امنیتی دستگاه جایگزین نشده است.

**محدودیت مهم:** پیش‌فرض سورس `SUPPORT_ANDROID=0` و WoBLE/EINT غیرفعال است. این‌ها برای
ادعای feature parity فعال فرض نشده‌اند؛ wake ریموت بلوتوث، wakelock، همزیستی با Wi-Fi و
مسیر HAL اندروید هنوز گیت بازند. stereo اختیاری هم در این build فعال نبوده است؛ وجود
کد ترجمه و assert، جای ساخت با feature فعال و تست واقعی آن را نمی‌گیرد. مقادیر GPIO
پیش‌فرض کاندید تأیید برد نیستند و استفادهٔ runtime از آن‌ها مجاز اعلام نشده است.

فرمان آماده‌سازی، پس از دانلود همان آرشیو پین‌شده:

```sh
python3 tools/prepare_btmtk_arm64.py --archive /path/to/bt.tar.gz \
  --output /path/to/NEW-bt-source-directory
```

## P03 تا P08 — درایورهای موجود در کرنل مرجع

برای این بخش‌ها سورس درخت پین‌شدهٔ Lineage 4.9.337 استفاده شد؛ ادعای نوشتن از صفر یا
مهندسی معکوس کامل نشده است. هر درایور یک دروازهٔ جدا با فایل object مشخص دارد:

- `P02-power`: کنترل برق بلوتوث برد؛
- `P03-mac`: STMMAC و glue اختصاصی Meson؛ `P03-phy`: PHY داخلی Amlogic؛
- `P04-mmc`: eMMC/SD/SDIO host؛ `P04-usb-phy`: خانوادهٔ PHY USB؛
  `P04-usb-host`: کنترلر DWC OTG؛
- `P05`: IR گیرنده و remote character-device؛
- `P06-display`: framebuffer/OSD و کد logo؛ `P06-hdmi`: فرستندهٔ HDMI؛
- `P07`: خانوادهٔ Meson ASoC شامل PCM/I2S/SPDIF/machine؛
- `P08-thermal`: سنسور و cooling؛ `P08-vpu`: کنترل رجیستر/برق VPU، نه decoderهای ویدئو.

Manifest در [`driver-stages.json`](driver-stages.json) هدف و object مورد انتظار هر
دروازه را ثبت می‌کند. ابزار `tools/build_arm64_driver_stages.py` کد خروج make، config،
ELF64/AArch64/relocatable و وجود تابع واقعی را می‌سنجد؛ object خالی یا صرف وجود directory
قبول نیست. شکست یک درایور مانع جمع‌آوری نتیجهٔ درایورهای مستقل نمی‌شود. موفقیت
بدون فایل مورد انتظار یا با exit غیرصفر قابل ثبت نیست.

Workflow: `.github/workflows/arm64-driver-stages.yml`. شواهد source-only و لاگ منتشر
می‌شود، نه binary قابل‌نصب. دو گروه board و media جدا گزارش می‌شوند تا سقف annotation
سرویس GitHub باعث حذف گزارش آخرین درایورها نشود. هشدارهای عادی پنهان نمی‌شوند و
خطاهای مرتبط با pointer و prototype همچنان fatal هستند.

### آنچه هنوز ساخته/تأیید نشده

- کرنل کامل و لینک نهایی، `Module.symvers` معتبر و `.ko` قابل‌استفاده با کرنل مقصد؛
- DT و پیکربندی دقیق M302A/S905L3b، بستهٔ boot و حفظ لوگوی اولیه روی دستگاه؛
- GPU acceleration و EGL/gralloc/mapper سازگار ARM64؛ framebuffer جای این‌ها نیست؛
- decoderهای جداگانهٔ H.264/H.265/VP9 و media HAL، DRM/HDCP؛ VPU پایه جای این‌ها نیست؛
- HAL صوت/بلوتوث/وای‌فای، SELinux/VINTF، تست native64/compat32 و suspend/wake؛
- تست واقعی LAN→AP، pairing/HID/audio، تمام کلیدهای ریموت، storage و کنترل حرارت.

هیچ تصویری برای فلش تولید نشده و هیچ تغییری در dump سالم یا بکاپ stock رخ نداده است.

### شواهد نهایی این دور

[اجرای موفق 47791304678](https://github.com/amirmasoud15/3/actions/runs/47791304678)
تمام ۱۳ زیرمرحلهٔ P02 تا P08 را گذراند؛ در مجموع ۳۱ فایل object مشخص، ELF64/AArch64 و
دارای تابع واقعی تأیید شدند. این عدد، تعداد ماژول قابل‌نصب نیست. بسیاری از بخش‌ها
در config آزمایشی built-in هستند و هنوز به کرنل کامل لینک نشده‌اند.

[شواهد پایدار همراه هش هر object، config و هشدارها](p02-p08-evidence.json).
[ثبت اولیهٔ هشت دروازهٔ P02 تا P05](p02-p05-evidence.json) نیز برای تاریخچه حفظ شده است.
نام و هش objectها از annotationهای واقعی CI دریافت شده‌اند؛ صرفاً خروجی مورد انتظار
در یک فایل دستی نوشته نشده است. artifact لاگ ممکن است پس از دورهٔ نگهداری منقضی شود؛
شواهد JSON و recipe پین‌شده در Git باقی می‌مانند.

در این build شش خط هشدار گزارش شده است: چهار مورد unused در BT و دو مورد indentation
در USB و OSD. این‌ها در شواهد نگه داشته شده‌اند؛ موفقیت کامپایل ادعای بررسی کامل امنیت
یا صحت منطقی سورس قدیمی نیست. هیچ خطای pointer/type با فلگ خاموش‌کننده پنهان نشده است.

آزمون‌های میزبان پس از این دور: **۱۲۰ آزمون، صفر شکست، ۵ skip**؛ ۹ آزمون جدید مخصوص
آماده‌سازی BT، گزارش مرحله‌ای و تطبیق شواهد هستند. آزمون‌های P01 قبلی نیز باقی‌اند.
