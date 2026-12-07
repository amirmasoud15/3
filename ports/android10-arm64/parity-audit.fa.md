# بررسی و اصلاح مسیر ARM64 — نتیجهٔ واقعی، نه تأیید کامل باکس

**همهٔ قسمت‌ها هنوز درست و روی دستگاه تأیید نشده‌اند.** این دور چند مانع مشخص را
رفع و آزمون کرد، ولی خروجی همچنان مرجع آزمایشگاهی است، نه رام/کرنل قابل‌فلش M302A.
نسخهٔ سالم v1.3، بکاپ‌ها، کالیبراسیون، بوت‌لودر و پارتیشن‌های دستگاه تغییر نکرده‌اند.

**به‌روزرسانی بعدی:** شکاف pinctrl نوع GXLX اکنون در سطح سورس، object و لینک کامل
مرجع رفع شده و سه ماژول نیز برای آن دوباره لینک شده‌اند؛ [گزارش جدید](board/README.fa.md).
گزارش زیر تاریخچهٔ دور قبلی است؛ گیت‌های DT فعال، media و runtime همچنان بازند.

## ۱. GPU واقعی: Mali-450 / Utgard، نه فقط framebuffer

از boot استوک پین‌شده، هر سه DTB دوباره استخراج و هش آن‌ها با پروفایل قبلی تطبیق
داده شد. هر سه، گرهٔ `arm,mali-450` با `num_of_pp=2` دارند. این شاهد **پیکربندی
استوک** است؛ انتخاب DT فعال و probe واقعی GPU همچنان شاهد زنده لازم دارد.

سورس GPL کاندید `khadas/android_hardware_arm_gpu` در commit
`be29f1f274e3798d3ab2d7c489e47f8de20e8cf3`، نسخهٔ `r8p0-01rel0` تثبیت شد.
ابزار `tools/prepare_mali_arm64.py` پیش از هر تغییری هش Git blob تمام فایل‌های
انتخاب‌شده را کنترل می‌کند؛ خروجی باید پوشه‌ای جدید باشد. platform جداگانهٔ Amlogic
به ماژول اضافه و wrapper نصب حذف می‌شود. source pin و اصلاحات دقیق:

- [`gpu/source.json`](gpu/source.json)
- [`gpu/source-edits.json`](gpu/source-edits.json)

### اصلاحات انجام‌شده و دوباره ساخته‌شده

1. DTهای استوک `def_clock=3` دارند، اما درایور فقط `def_clk` را می‌خواند. اکنون
   `def_clock` به‌عنوان نام قدیمی پشتیبانی می‌شود؛ اولویت `def_clk` موجود حفظ شده و
   فرکانس/ولتاژ تازه‌ای اختراع یا وارد DT نشده است.
2. جدول DVFS خالی، تک‌ورودی یا با طول غیرمضرب چهار پیش از تخصیص و استفاده رد می‌شود.
   این بررسی محدود، اعتبارسنجی کامل محتوای DVFS و منابع سخت‌افزاری نیست.
3. خطاهای بازگشتی DT/clock در `mali_meson_init_start` دیگر نادیده گرفته نمی‌شوند؛ خطای
   init پلتفرم نیز در `mali_platform_device_init` با موفقیت عملیات بعدی پوشانده نمی‌شود.
4. هشدار واقعی کپی نام task در گزارش مصرف حافظه رفع شد: `get_task_comm` و کپی
   محدود و پایان‌یافته با NUL، همراه محافظت RCU از lookup و عمر task.

### نتیجهٔ ساخت نهایی

[اجرای موفق 47801703035](https://github.com/amirmasoud15/3/actions/runs/47801703035)
همهٔ اصلاحات بالا را ساخت، لینک کرد و بررسی مستقل ELF/CRC را گذراند:

| کنترل | نتیجه |
|---|---|
| خروجی | `mali.ko`، ELF64 / `EM_AARCH64` |
| اندازه | ۶۴۹٬۳۴۴ بایت |
| نسخه | `4.9.337-arena-arm64-ref SMP preempt mod_unload modversions aarch64` |
| شناسهٔ دستگاه | alias مربوط به `arm,mali-450` الزامی و موجود |
| وابستگی‌های کرنل | ۱۸۷ import با export و CRC کرنل مرجع تطبیق داده شد |
| رکوردهای نسخه | ۱۸۸، شامل `module_layout` |
| هشدار GPU در لاگ این ساخت | صفر؛ بررسی کامل امنیت هنوز انجام نشده |
| اجرا/رندر روی دستگاه | انجام نشده |

SHA256 ماژول:

```text
df648f79cf515e5cb4fe9c8fa9aa4de8d9b03b5dad09a9860876ba21de490288
```

[شواهد پایدار](gpu/evidence.json) از annotation واقعی اجرای موفق دریافت شده‌اند.
[بستهٔ آزمایشی](https://github.com/amirmasoud15/3/actions/runs/47801703035/artifacts/16052340851)
با نگهداری ۱۴ روز، ماژول با نام `mali.ko-NOT-FOR-INSTALL`، لاگ، اصلاحات و probe حجمی
دارد؛ این نام مجوز تغییر نام و نصب نیست. Image خام، DTB یا boot.img نهایی داخلش نیست.
ساخت GPU از config و `Module.symvers` کنترل‌هش‌شدهٔ ساخت کامل قبلی استفاده کرد؛
`modules_prepare` به‌تنهایی به‌عنوان جدول symbol معتبر استفاده نشده است. بعد از انقضای
artifact مرجع، workflow باید ابتدا خروجی مرجع معتبر تازه دریافت کند؛ دانلود ناموفق نباید
با فایل حدسی یا دورزدن modpost جایگزین شود.

## ۲. EGL/GLES ۶۴‌بیتی: کاندید موجود است، سازگاری Android 10 اثبات نشده

یک باینری واقعی Mali-450 برای Android O / r8p0 / gralloc1 شناسایی و فقط به‌صورت
استاتیک بررسی شد: ELF64/AArch64، ۳۹۱ symbol صادرشدهٔ GL/EGL و وابستگی به
`libc`, `libdl`, `libcutils`, `liblog`, `libc++`, `libm`.
[هش، مسیر سورس و محدودیت‌ها](gpu/userspace-candidate.json) ثبت شده است.

وجود SONAME به معنی حل‌شدن تمام symbolهای import یا مجازبودن دسترسی linker namespace
در Android 10 نیست. نسخه/ساختار ioctl کرنل و کاربران‌فضا، ION، gralloc/mapper، HWC،
VNDK و SELinux باید **با هم** بررسی و اجرا شوند. سورس gralloc کاندید نیز پیدا شده، ولی
در این دور ساخته نشده است. EULA اختصاصی کاربران‌فضا بررسی اولیه شد؛ تأیید مجوز
بازنشر داده نشده و این باینری در Git یا artifact منتشر/نصب نشده است.

بنابراین «GPU ماژول ARM64 ساخته شد» درست است؛ «گرافیک Android 10 روی باکس کامل شد»
یا «بازی‌ها شتاب سخت‌افزاری دارند» هنوز درست نیست.

## ۳. DT و پایه‌های برد: مانع مشخص GXLX باقی است

ابزار read-only `tools/audit_stock_arm64_board.py` boot را با SHA256 دقیق کنترل می‌کند
و فقط گزارش محدود سخت‌افزاری می‌دهد؛ DT خام، MAC، serial، bootargs و config کامل را
منتشر نمی‌کند. [گزارش سه DT استوک](stock-board-evidence.json).

- گونه‌ها: `gxlx/p271/2g` و `gxlx2/p291/{1g,2g}`؛ انتخاب فعال مشخص نیست.
- هر سه به `amlogic,meson-gxlx-aobus-pinctrl` و
  `amlogic,meson-gxlx-periphs-pinctrl` اشاره می‌کنند؛ در سورس مرجع فعلی registration
  صریح مطابق پیدا نشد. **نام آن‌ها به GXL تغییر داده نشده است.** بدون جدول صحیح
  پایه/رجیستر، چنین تغییری می‌تواند storage، Wi-Fi/BT، IR و wake را خراب کند.
- clock اصلی `amlogic,gxl-clkc` در سورس مرجع registration از نوع `CLK_OF_DECLARE`
  دارد؛ ابزار این نوع registration را هم بررسی می‌کند. نبود `.compatible` به‌تنهایی
  به معنی نبود driver نیست. enable/link و درست‌بودن clock روی برد هنوز جداست.
- شناسهٔ MMC استوک در خانوادهٔ درایور مرجع دیده می‌شود؛ این تطابق رشته به معنی
  تأیید pinmux، clocks، timing، ولتاژ یا سلامت خواندن/نوشتن eMMC نیست.
- GPU استوک شش اشارهٔ DVFS قابل‌حل و نام‌های `gpu_mux` و `gp0_pll` دارد؛ وجود
  property و phandle فقط تطابق شکل اولیه است، نه probe موفق یا mapping صحیح IRQ/MMIO.

کرنل مرجع **4.9.337** است؛ کرنل استوک **4.9.113**. یکسان‌بودن عملکرد هدف است، نه ادعای
یکی‌بودن سورس یا کافی‌بودن `g12a_defconfig` برای این برد.

## ۴. حجم boot: مانع اندازهٔ خام روشن شد، پروتکل بوت هنوز باز است

`tools/prepare_arm64_reference_context.py` فقط اجزای کنترل‌هش‌شدهٔ artifact قبلی را
می‌خواند و فشرده‌سازی برگشت‌پذیر را می‌سنجد. نتیجهٔ CI:

| جزء | بایت |
|---|---:|
| Image خام ARM64 | ۲۵٬۲۱۲٬۹۳۶ |
| gzip سطح ۹، round-trip تأییدشده | ۹٬۴۰۵٬۴۰۰ |
| مدل حجمی با wrapper فرضی ۶۴‌بایتی و اندازه‌های ramdisk/second استوک و page alignment | ۱۱٬۰۷۵٬۵۸۴ |
| ظرفیت boot استوک | ۱۶٬۷۷۷٬۲۱۶ |

**مدل حجمی جا می‌شود، ولی این boot.img نیست.** wrapper واقعی ARM64، نوع Image، load/entry
address، ramdisk مناسب، DT مقصد، رفتار U-Boot و هر امضا/قالب لازم هنوز تأیید نشده‌اند.
مدل بالا فقط اندازهٔ فرض را اندازه می‌گیرد؛ header استوک ARM32 را به‌عنوان header معتبر
ARM64 کپی نکرده است. فایل gzip در artifact هم `NOT-FOR-FLASH` است.

## ۵. پوشش همهٔ خانواده‌ها و آنچه باز مانده

| بخش | آنچه واقعاً بررسی/ساخته شده | آنچه برای پایان کار لازم است |
|---|---|---|
| کرنل/Binder/COMPAT | لینک کامل مرجع و کنترل پیکربندی native64/compat | config/DT دقیق، بوت برگشت‌پذیر، آزمون ioctl و Binder کاربران‌فضا |
| Wi-Fi | `.ko` ARM64 لینک/CRC‌شدهٔ مرجع | firmware و NVRAM خود باکس، HAL، STA/AP و LAN→AP، suspend |
| Bluetooth | `.ko` ARM64 لینک/CRC‌شدهٔ مرجع، خانوادهٔ کنترل برق کامپایل شده | GPIO/firmware/HAL، pairing/HID/audio، wake/WoBLE؛ featureهای خاموش تست نشده‌اند |
| LAN | objectهای MAC و PHY کامپایل شده | pinmux/clock/reset، link/DHCP/ترافیک و تست پایدار |
| eMMC/SD/SDIO/USB | objectهای host/PHY/OTG کامپایل شده | DT درست، enumerate، خطاهای I/O، recovery و تست روی رسانهٔ آزمایشی |
| IR/کلید/LED | objectهای IR کامپایل شده | حفظ keymap و تمام کلیدها، wake/power و LED روی برد |
| GPU | ماژول Utgard ساخته و CRC تأیید شده | probe، EGL64/gralloc/mapper/HWC، native64/compat32 و تست رندر |
| نمایش/HDMI | objectهای framebuffer/OSD/HDMI کامپایل شده | EDID، mode، hotplug، لوگو و نمایش Android |
| صدا | objectهای خانوادهٔ Meson ASoC کامپایل شده | codec/routing، HAL، HDMI/PCM/SPDIF، passthrough |
| ویدئو | VPU پایه کامپایل شده؛ نه decoder کامل | H.264/H.265/VP9، media HAL، firmware، timestamp/seek و AV sync |
| thermal/power | objectهای thermal پایه کامپایل شده | جدول صحیح برد، throttling، آزمون طولانی، suspend/resume و wake |
| TEE/DRM/HDCP | تأیید اجرای مقصد نداریم | سازگاری secure world/TEE client/TA/HAL؛ هیچ کلید اختصاصی جایگزین نمی‌شود |
| بستهٔ نهایی | probe حجم موفق | loader و DT صحیح، بسته‌بندی، مسیر برگشت و آزمون واقعی بدون پسرفت |

جدول بالا فهرست موفقیت کامل نیست؛ compile/link با سلامت سخت‌افزار و HAL تفاوت دارد.

## ۶. تنها شاهد زندهٔ بعدی، بدون دست‌زدن به نسخهٔ سالم

برای مشخص‌شدن محیط و DT فعال و مشاهدهٔ وضعیت موجود، ابزار محدود و بدون درخواست root
اضافه شده است. از رایانه‌ای که ADB مجاز با باکس دارد:

```sh
adb shell sh < tools/collect_board_parity.sh > board-parity-PRIVATE.txt
```

گزارش را قبل از اشتراک‌گذاری بررسی کنید. اسکریپت فقط stdout دارد؛ هیچ فایل، پارتیشن،
ماژول، شبکه، SELinux یا وضعیت power را تغییر نمی‌دهد و `insmod`/فلش انجام نمی‌دهد.
خروجی Armbian را هم صریحاً از شاهد Android جدا می‌کند. دسترسی‌نداشتن به یک node را
خرابی سخت‌افزار تلقی نمی‌کند. این جمع‌آوری **تست رندر، صدا، ترافیک یا suspend نیست**.

بدون خروجی زنده و رفع تطبیق GXLX، ادامهٔ ساخت boot قابل‌فلش با نام نهایی ایمن نیست؛
این محدودیت را با تنظیم `hardware_tested=true` یا خاموش‌کردن gateها پنهان نکرده‌ایم.

## ۷. آزمون‌های میزبان

مجموعهٔ کامل: **۱۴۱ آزمون؛ ۱۳۹ موفق، صفر شکست، ۲ skip**. موارد skip مربوط به
ARM emulator اختیاری و fixture خصوصی exact-vendor هستند؛ موفق فرض نشده‌اند.
آزمون‌های filesystem با e2fsprogs و آزمون‌های boot/ramdisk با کپی کنترل‌هش‌شدهٔ
boot استوک اجرا شدند؛ تصاویر کوچک ساخته‌شده در آزمون‌ها synthetic و موقت‌اند، نه
تصویر دستگاه. در این دور ۱۱ آزمون جدید برای گیت‌های GPU/DT/فشرده‌سازی و گزارش اضافه شد.

```sh
PATH=/usr/sbin:/sbin:$PATH PYTHONPATH=.cache/probe-python \
  python3 -m unittest discover -s tests -q
```

این نتیجهٔ آزمون کد میزبان است و جای تست روی برد را نمی‌گیرد.
