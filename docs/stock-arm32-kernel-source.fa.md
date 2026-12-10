# سورس کرنل ۳۲بیتی Linux 4.9 — محل، هش و روش تأیید

**وضعیت: سورس مرجع دریافت و تأیید شد؛ نه سورس دقیق استوک، نه کرنل تأییدشده برای بوت.**

این سند فقط محل و هویت سورس را ثبت می‌کند. هیچ ادعایی دربارهٔ ساخت موفق، هم‌ارزی با
فریمور استوک، سازگاری ABI ماژول‌های vendor یا سالم بودن بوت روی دستگاه نیست.

## کدام سورس؟

تنها سورس ۴.۹ی که این مخزن آن را pin کرده و همهٔ شواهد ARM32/ARM64 به آن ارجاع
می‌دهند یکی است:

| مورد | مقدار |
|---|---|
| مخزن | `https://github.com/LineageOS/android_kernel_amlogic_linux-4.9` |
| commit پین‌شده | `f90a00481e81b9ac4ebeabb8e706a87e25249890` |
| جایگاه commit | نوک برنچ `lineage-22.2` (برنچ پیش‌فرض) |
| نسخهٔ کرنل | `4.9.337` — `NAME = Roaring Lionus` |
| SHA-256 آرشیو | `eb2e344d533892434a0f6571d494856083d11a6f0da83bdd4294699dde7cf3c0` |
| حجم آرشیو | ۱۵۲٫۱۵ MB |
| حجم درخت بازشده | ۸۰۱ MB، ۵۸٬۹۷۰ فایل |
| مجوز | GPL-2.0 (`COPYING` در ریشهٔ درخت) |

این همان revisionی است که `.gitmodules` (زیر `kernel/stock-arm32-source`)،
`ports/android10-arm64/driver-stages.json`، `ports/android10-arm64/board/port.json`،
`config/stock-arm32-driver-sources.json` و
`.github/workflows/stock-arm32-droidspaces-kernel.yml` به آن اشاره می‌کنند — با همان
SHA-256 آرشیو.

## چرا ۴.۹.۳۳۷ و نه ۴.۹.۱۱۳ استوک؟

استوک این باکس (S905L3 / GXLX2 / P291) با کرنل **4.9.113** ساخته شده است. آن درخت
به‌صورت عمومی منتشر نشده و در این مخزن هم موجود نیست؛ جست‌وجوی مخازن عمومی هم سورس
دقیق آن را برنگرداند. بنابراین نزدیک‌ترین مبنای در دسترس و قابل بازتولید، شاخهٔ
نگه‌داری‌شدهٔ LineageOS است:

| برنچ | نسخهٔ کرنل |
|---|---|
| `lineage-18.1` | 4.9.180 |
| `lineage-19.1` | 4.9.269 |
| `lineage-20` / `lineage-21` / `lineage-22.2` | 4.9.337 |

نسخهٔ بالاتر به‌تنهایی اثبات رفع همهٔ آسیب‌پذیری‌ها یا هم‌ارزی رفتاری با استوک نیست؛
مقایسهٔ عددی تنظیمات استوک با این درخت در
`docs/reports/stock-arm32-comparison/comparison-fa.md` ثبت شده است.

## دریافت، تأیید و باز کردن

```
./tools/fetch_arm32_kernel_source.sh
```

پیش‌فرض‌ها: آرشیو در `.cache/arm32-kernel/source.tar.gz` و درخت در
`.cache/arm32-kernel/src` باز می‌شود. هر دو مسیر در `.gitignore` هستند و **نباید**
کامیت شوند.

گزینه‌ها:

- `--output DIR` — مقصد دیگر (هنوز هم باید بیرون از مخزن یا داخل مسیر ignore باشد).
- `--archive FILE` — استفاده از آرشیو دانلودشده؛ SHA-256 باز هم بررسی می‌شود.
- `--help` — راهنما، بدون هیچ درخواست شبکه‌ای.

همان کار به‌صورت دستی:

```sh
curl -fL --retry 3 -o source.tar.gz \
  "https://codeload.github.com/LineageOS/android_kernel_amlogic_linux-4.9/tar.gz/f90a00481e81b9ac4ebeabb8e706a87e25249890"
echo 'eb2e344d533892434a0f6571d494856083d11a6f0da83bdd4294699dde7cf3c0  source.tar.gz' | sha256sum -c -
mkdir -p src && tar -xzf source.tar.gz --strip-components=1 -C src
head -4 src/Makefile     # VERSION 4 / PATCHLEVEL 9 / SUBLEVEL 337
```

## چهار تأییدی که ابزار انجام می‌دهد

1. **SHA-256 آرشیو** با مقدار ثبت‌شده در `driver-stages.json` برابر است
   (`eb2e344d…`). بنابراین محتوا همان چیزی است که CI هم پیش از بیلد کنترل می‌کند.
2. **نسخهٔ درخت** از `Makefile` خوانده و با `4.9.337` مقایسه می‌شود.
3. **هش یک فایل سورس بازبینی‌شده**: `drivers/amlogic/pinctrl/pinctrl-meson-gxl.c`
   باید `194562c7325f4a57500de5f3e4e14dfa166acfaca48cd69f710d830e64212cea` باشد —
   همان مقدار `reference_gxl_source_sha256` در `ports/android10-arm64/board/port.json`.
   این تأیید می‌کند درخت بازشده همان revision بازبینی‌شده است، نه فقط تاربالي با نام درست.
4. **وجود مسیرهای ۳۲بیتی**: `arch/arm/Kconfig` و
   `arch/arm/configs/meson64_a32_defconfig`.

## کدام بخش‌ها ARM32 هستند؟

- بیلد ۳۲بیتی با `ARCH=arm` و `CROSS_COMPILE=arm-linux-gnueabi-` انجام می‌شود؛
  `make ARCH=arm meson64_a32_defconfig` یک درخت AArch32 با `CONFIG_ARM64_A32=y`
  و `CONFIG_ARCH_MESON=y` می‌سازد.
- پیکربندی‌های آمادهٔ Amlogic برای ۳۲بیت: `meson32_defconfig`،
  `meson64_a32_defconfig`، `meson64_a32_smarthome_defconfig`.
- DTSهای خانوادهٔ GXL (مثل `gxl_p281_2g.dts`) در
  `arch/arm64/boot/dts/amlogic/` قرار دارند و با همان `ARCH=arm` کامپایل می‌شوند.

## چه چیزی در این درخت نیست

این درخت سورس عمومی LineageOS است؛ سه دستهٔ مهم برای این برد همچنان از جای دیگری
باید بیاید و در همین مخزن جداگانه pin شده‌اند:

- **DTهای GXLX/GXLX2 (`p291`, `p271`)** — در این درخت وجود ندارند
  (`grep -r gxlx arch/*/boot/dts` خالی است). DT فعال دستگاه هنوز تعیین نشده و
  درایور pinctrl مخصوص GXLX از دادهٔ استوک بازسازی شده است
  (`ports/android10-arm64/board/`).
- **درایور وای‌فای/بلوتوث MT7668** — کاندیدهای بیرونی در
  `config/stock-arm32-driver-sources.json` با وضعیت هر probe ثبت شده‌اند.
- **Mali-450 / Utgard و ماژول‌های media** — از مخازن دیگر؛ جزئیات در
  `ports/android10-arm64/parity-audit.fa.md`.

همچنین ساخت واقعی در این محیط انجام نشده است: `bison`، `flex`، `bc`، هدرهای
`libssl` و کراس‌کامپایلر ARM در دسترس نیستند. تأیید بیلد فقط در CI با همان
workflow انجام می‌شود، و حتی آن هم تأیید بوت روی دستگاه نیست.

## قواعد نگهداری

- این درخت هرگز داخل گیت نمی‌رود (`deliverables/` و `.cache/` در `.gitignore`).
- درخت را دستی ویرایش نکنید؛ تغییرات محدود و بازبینی‌شده در
  `ports/stock-arm32-droidspaces/source-edits.json` و با
  `tools/apply_arm64_kernel_edits.py` اعمال می‌شوند.
- پیکربندی را با `g12a_defconfig` یا پیش‌فرض upstream جایگزین نکنید؛ ورودی درست
  تنظیمات استخراج‌شده از استوک است.
