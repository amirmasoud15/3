# P00 — لینک کامل کرنل مرجع ARM64 و ماژول‌های Wi-Fi/BT

این مرحله بعد از موفقیت objectهای P01 تا P08 اجرا می‌شود. هدف آن عبور از
`modules_prepare` و فایل‌های `.o` به `vmlinux`، `Image`، جدول معتبر export/CRC و
`.ko`های لینک‌شده است. **کرنل مرجع با کرنل آمادهٔ M302A یکی نیست.**

## آیا می‌توان کرنل را هم ۳۲ و هم ۶۴ کامپایل کرد؟

بله، اگر معماری و درایورها پشتیبانی شوند، یک درخت سورس می‌تواند دو build مستقل داشته
باشد. این درخت مرجع حتی `arch/arm/configs/meson64_a32_defconfig` و
`arch/arm64/configs/g12a_defconfig` را دارد؛ نام اول به معنی خروجی ARM32 روی CPU با
قابلیت ARMv8 است، نه یک کرنل دو‌معماری. وجود defconfig جای تست ساخت را نمی‌گیرد.

- **ARM32:** `ARCH=arm` و cross-compiler مربوط به ARM؛ برنامه و ماژول ARM64 اجرا نمی‌کند.
- **ARM64:** `ARCH=arm64` و cross-compiler مربوط به AArch64؛ با `CONFIG_COMPAT` و
  پشتیبانی CPU/کتابخانه/ABI می‌تواند کاربران‌فضای ARM32 را هم اجرا کند.
- فایل kernel یا `.ko` واحد «هم ۳۲ و هم ۶۴» نداریم؛ باید پوشهٔ خروجی، تنظیمات و
  ماژول‌های دو build جدا باشند. `COMPAT` مخصوص userspace است، نه ماژول ARM32.
- در این مسیر **ساخت تازهٔ ARM32 هنوز اجرا نشده**؛ کرنل stock ARM32 مرجع جدا است.
- cross-compiler ARM32 در ساخت ARM64 برای **compat vDSO** استفاده می‌شود؛ حضور آن
  به معنی ساخته‌شدن یک کرنل ARM32 مستقل نیست.

## مبنای ساخت

[`reference.json`](kernel/reference.json) commit و SHA256 آرشیو کرنل را مشخص می‌کند. مبنا
همان Lineage Linux 4.9.337 است. `g12a_defconfig` فقط مبنای کامپایل مرجع است؛ برای
S905L3b/M302A یا تمام bindingهای DT آن تأیید نشده است.

تنظیمات مهم:

- ARM64، `CONFIG_COMPAT=y`، modules و modversions؛
- CFG80211/WEXT برای پورت Wi-Fi و BT برای پورت بلوتوث؛
- Binder IPC فعال، دستگاه‌های binder/hwbinder/vndbinder و ABI بایندر ۶۴‌بیتی؛
- پسوند release مستقل `-arena-arm64-ref` برای جلوگیری از اشتباه‌گرفتن با stock؛
- حفظ تنظیمات امنیتی پایه؛ بدون خاموش‌کردن SELinux یا دستور نصب/فلش؛
- هشدارهای عادی در لاگ می‌مانند؛ خطاهای prototype و pointer/type پنهان نمی‌شوند.

تغییرات لازم سورس کرنل، در صورت نیاز ساخت، با علت و پیش‌شرط دقیق در
[`source-edits.json`](kernel/source-edits.json) ثبت می‌شوند. ابزار اعمال تغییرات ابتدا همهٔ
پیش‌شرط‌ها را کنترل می‌کند و سپس فایل‌ها را می‌نویسد؛ ورودی اصلی/بکاپ دستگاه هدف آن نیست.

## دروازه‌های مستقل

1. ساخت واقعی `make ... Image modules`؛ موفقیت `modules_prepare` به‌تنهایی قبول نیست.
2. لینک جداگانهٔ `wlan_mt76x8_sdio.ko` و `btmtksdio.ko` با همان output کرنل.
3. بررسی `vmlinux` به‌عنوان ELF64/AArch64 لینک‌شده و entry اجرایی، و magic خام ARM64 Image.
   برای `CONFIG_RELOCATABLE=y`، نوع ET_DYN معتبر است؛ در غیر این صورت ET_EXEC لازم است.
4. الزام `CONFIG_MODVERSIONS=y` و exportهای واقعی در `Module.symvers`.
5. تطبیق vermagic، IDهای SDIO و تک‌تک CRCهای `__versions` در ماژول با جدول export کرنل؛
   importهای global بدون export/CRC معتبر پذیرفته نمی‌شوند.
6. فقط پس از تأیید، بسته‌بندی مرجع همراه config، provenance و licenseها؛ بدون DTB،
   boot.img، firmware، HAL یا دستور نصب روی باکس.

ابزار بررسی: `tools/verify_arm64_kernel_link.py`. Workflow:
`.github/workflows/arm64-kernel-link.yml`.

اگر ساخت/لینک شکست بخورد، صرفاً گزارش شکست نگه داشته می‌شود و خروجی ناقص به‌عنوان
ماژول آماده منتشر نمی‌شود. بستهٔ موفق هم برچسب `NOT-FOR-FLASH` دارد: صحت لینک و CRC
به معنی سازگاری برد، firmware، HAL یا تست عملی Wi-Fi/BT نیست.

## تطبیق برد هنوز گیت جدا است

stock boot دارای DTBهای gxlx/p271 و gxlx2/p291 است؛ DT فعال دستگاه از روی نام فایل
اثبات نشده است. در سورس مرجع `meson64_a32_defconfig`، تعریف CPU نوع GXLX و enum نوع
MMC_CHIP_GXLX2 دیده می‌شود، اما enum به معنی تکمیل درایور/DT برای GXLX2 نیست.
از این شواهد، P281 یا G12A را به‌عنوان DT درست دستگاه انتخاب نمی‌کنیم. بازسازی bindingها،
reserved-memory، clocks/reset، GPIO برق/wake، رجیسترهای storage/PHY و مسیر loader
باید با شواهد برد بررسی شوند؛ ساخت مرجع این گیت را دور نمی‌زند.

نسخهٔ سالم v1.3 و backupهای دستگاه در این مرحله خوانده/بازنویسی یا نصب نمی‌شوند.

## نکتهٔ بررسی ELF و KASLR

مبنای g12a، `CONFIG_RANDOMIZE_BASE=y` دارد که `RELOCATABLE` را انتخاب می‌کند. در
`arch/arm64/Makefile` این حالت با `-shared -Bsymbolic` لینک می‌شود؛ بنابراین انتظار
ET_EXEC برای همهٔ کرنل‌ها درست نیست. verifier، ET_DYN را فقط با config متناظر می‌پذیرد
و entry واقع در segment اجرایی و نبود PT_INTERP را هم کنترل می‌کند. برای عبور از
بررسی، KASLR خاموش نشده است. ماژول‌ها همچنان باید ET_REL با modinfo و CRC معتبر باشند.

## اصلاح نسخهٔ واقعی ماژول در سورس vendor

این درخت، `kernel.release` را بدون `LOCALVERSION` می‌ساخت و پسوند را فقط در
`kernel.release_full` می‌گذاشت. در نتیجه صرفاً تنظیم `.config` برای جداکردن vermagic
مرجع کافی نبود. تغییر محدود Makefile در `kernel/source-edits.json` تولید
`kernel.release` را هم به `scripts/setlocalversion` متصل می‌کند. نام نسخهٔ واقعی پیش
از شروع build طولانی کنترل می‌شود. نه بارگذار ماژول و نه بررسی symbol CRC برای
پذیرفتن خروجی تغییر نکرده‌اند.

## نتیجهٔ این مرحله — موفق برای مرجع، نه برای فلش

[اجرای موفق 47795644077](https://github.com/amirmasoud15/3/actions/runs/47795644077)
با commit ثبت‌شده در [شواهد پایدار](kernel-link-evidence.json):

| خروجی | نتیجه |
|---|---|
| `vmlinux` و `Image` | ساخت کامل ARM64؛ entry و header تأیید شد |
| نسخهٔ واقعی کرنل و vermagic | `4.9.337-arena-arm64-ref` |
| `Module.symvers` | ۱۰٬۰۲۶ export ثبت‌شده |
| `wlan_mt76x8_sdio.ko` | ELF64/AArch64؛ ۲۰۰ رکورد نسخه و ۱۹۹ import بررسی‌شده |
| `btmtksdio.ko` | ELF64/AArch64؛ ۹۱ رکورد نسخه و ۹۰ import بررسی‌شده |
| تطابق CRC | تمام رکوردهای نسخه و importهای global هر دو ماژول با جدول کرنل تطبیق داده شد |
| تست روی باکس/Android10 | انجام نشده؛ تأیید نصب ندارد |
| ساخت تازهٔ کرنل ARM32 | انجام نشده |

این بار فایل‌های `.ko` واقعاً لینک شده‌اند، برخلاف خروجی‌های `.o` مرحله‌های قبلی.
اما فقط برای **همین کرنل مرجع** بررسی شده‌اند، نه برای stock یا کرنل دیگری.
وجود `COMPAT` به معنی بارگذاری ماژول ARM32 یا تأیید HAL32 نیست.

### دریافت خروجی آزمایشی

[artifact ساخت مرجع — NOT FOR FLASH](https://github.com/amirmasoud15/3/actions/runs/47795644077/artifacts/16049980853)
با نام `ARM64-reference-kernel-modules-NOT-FOR-FLASH` در بخش Artifacts اجرای بالا است.
دریافت artifact ممکن است نیاز به ورود عادی به GitHub داشته باشد. نگهداری آن ۱۴ روزه است؛
recipe، patch و شواهد در مخزن می‌مانند. بستهٔ داخلی:
`arm64-reference-NOT-FOR-FLASH.tar.gz`، همراه `reference-package.sha256`.

بسته شامل Image خام، دو `.ko`، System.map، Module.symvers، config، گزارش بررسی و
provenance/license است. `vmlinux` دیباگ بزرگ داخل بستهٔ دانلود نیست؛ هش آن در گزارش
ثبت شده است. این بسته **DTB نهایی، boot.img، firmware/calibration، HAL یا userdata ندارد**.

### محدودیت اندازه و گام بعد

اندازهٔ `Image` خام **۲۵٬۲۱۲٬۹۳۶ بایت** است، در برابر boot فعلی **۱۶٬۷۷۷٬۲۱۶ بایت**.
پس جایگزینی مستقیم آن در پارتیشن boot هم از نظر اندازه غلط است و هم از نظر قالب:
stock دارای header/قالب vendor، ramdisk و DT چندگانه است. فشرده‌سازی کرنل و اندازهٔ
نهایی بستهٔ boot هنوز بررسی نشده‌اند؛ از اندازهٔ خام نتیجه نمی‌گیریم که بستهٔ
فشرده حتماً جا می‌شود یا حتماً جا نمی‌شود.

گام بعد، تطبیق دقیق DT/config و مسیر boot، بررسی اندازه/فشرده‌سازی و سپس آزمون
برگشت‌پذیر است. نصب ماژول روی کرنل stock ARM32، فلش Image خام یا تغییر بوت‌لودر
در این مرحله مجاز اعلام نشده و انجام نشده است. GPU/EGL 64، HALها و decoderهای
جداگانه همچنان گیت مستقل هستند.

هشدارهای compiler/linker در artifact حفظ شده‌اند؛ صحت لینک، معادل بازبینی امنیت
سورس legacy نیست. آزمون‌های میزبان پس از این دور: **۱۳۰ آزمون، صفر شکست، ۵ skip**؛
آزمون‌های جدید بررسی CRC، source-edit و ELF هستند، نه آزمون سخت‌افزار.

## تکمیل بررسی اندازه و GPU در دور بعد

[گزارش جدید](parity-audit.fa.md): gzip این Image اکنون واقعاً اندازه‌گیری و round-trip
شد: ۹٬۴۰۵٬۴۰۰ بایت. مدل حجمی با اندازه‌های ramdisk/second استوک زیر ظرفیت boot است؛
پروتکل loader و بستهٔ نهایی هنوز تأیید نشده‌اند. ماژول Mali-450 نیز اکنون ARM64
ساخته و با همین مرجع CRC شده است. ادعاهای این صفحه دربارهٔ GPU و فشرده‌سازی مربوط به
زمان اجرای قبلی‌اند؛ EGL64/HAL/DT و نصب روی دستگاه همچنان تأیید نشده‌اند.

## مرجع جدید با پورت دادهٔ استوک GXLX

[گزارش جدیدتر](board/README.fa.md): pinctrl/GPIO مستقل GXLX از دادهٔ خود استوک
به کرنل کامل ARM64 لینک شد. Wi-Fi/BT/Mali نیز با release جداگانهٔ
`4.9.337-arena-gxlx-ref` دوباره لینک و CRC شدند. این مرجع جدید جای شاهد بوت،
DT دقیق برد و تست Android را نمی‌گیرد؛ خروجی‌های دو release را نباید مخلوط کرد.
