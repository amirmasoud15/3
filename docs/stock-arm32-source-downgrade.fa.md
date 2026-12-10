# دانگرید سورس کرنل به ۴.۹.۱۱۳ و پورت پیکربندی استوک

**دامنهٔ این صفحه:** بیلد استاتیک ARM32 از یک درخت ۴.۹.۱۱۳ واقعی، با config
استخراج‌شده از خودِ استوک. هیچ ادعایی دربارهٔ بوت شدن، سخت‌افزار، بارگذاری
ماژول‌های vendor یا اجرای Droidspaces روی دستگاه مطرح نمی‌شود
(`ready_for_flash=false`, `device_tested=false`).

اجرای مرجع: [48505617397](https://github.com/amirmasoud15/3/actions/runs/48505617397)
— هر ۱۴ گام موفق. نخستین اجرای کامل روی این بیس `48504105671` بود که همان
اعداد کرنل را داد و تنها گام قرمزش probeهای منبعِ شخص ثالث بود؛ آن‌ها حالا
به شواهد ثبت‌شده تبدیل شده‌اند (بخش ۶).

---

## ۱. چرا دانگرید؟

بیلد قبلی روی درخت ۴.۹.۳۳۷ (`LineageOS/android_kernel_amlogic_linux-4.9`)
انجام می‌شد، در حالی که کرنل استوک دستگاه **۴.۹.۱۱۳** است. این اختلاف نسخه سه
هزینهٔ واقعی داشت:

1. **نمادهایی که در ۴.۹.۳۳۷ وجود ندارند:** `CONFIG_NETFILTER_XT_MATCH_QTAGUID`،
   `CONFIG_ANON_INODES`، `CONFIG_AMLOGIC_RESET`، `CONFIG_FIQ_DEBUGGER`،
   `CONFIG_FIQ_WATCHDOG`، `CONFIG_INPUT_KEYCHORD`، `CONFIG_NVM`، `CONFIG_R3964`،
   `CONFIG_USB_RIO500`، `CONFIG_CRYPTO_SPECK*`، `CONFIG_DM_VERITY_HASH_PREFETCH_*`.
   هیچ‌کدام با تغییر config قابل بازگردانی نبودند، چون در آن درخت اصلاً تعریف نشده‌اند.
2. **آنتایندر به‌صورت choice:** در ۴.۹.۳۳۷ انتخاب آنتایندر یک `choice` است، پس
   `ARM_UNWIND=y` و `FRAME_POINTER=y` هم‌زمان (آن‌چه استوک داشت) ممکن نبود و لازم
   شد یک ویرایش Kconfig نوشته شود.
3. **vermagic ناسازگار:** نسخهٔ ماژول‌های استوک `4.9.113` است؛ کرنل ۴.۹.۳۳۷ هرگز
   نمی‌توانست همان رشته را تولید کند.

در درخت ۴.۹.۱۱۳ هر سه مورد به‌طور طبیعی حل می‌شوند: نمادها وجود دارند، آنتایندر
مثل استوک دو `bool` مستقل است و رشتهٔ نسخه یکسان است.

## ۲. کدام سورس، و چرا

پین فعال (`config/stock-arm32-source-bases.json`):

| مورد | مقدار |
|---|---|
| مخزن | `khadas/linux` |
| برنچ | `amlogic` |
| commit | `76de9b2a7a4124a9fc4ff9f1a23bf0e712c5b3a0` |
| نسخهٔ کرنل | ۴.۹.۱۱۳ |
| آرشیو | `codeload.github.com/khadas/linux/tar.gz/76de9b2a…` |
| SHA-256 آرشیو | `aad19136cc4fdab9d5c406c9f117554741026611f2a7d81600ef6fbfe8589f6b` |
| defconfig ARM32 | `meson64_a32_defconfig` |
| QTAGUID | بومی (`net/netfilter/xt_qtaguid.c` موجود است) |

این درخت **سورس خودِ Amlogic** است (نه فورک یک فروشندهٔ برد) و مسیر
`ARCH=arm` را با `meson64_a32_defconfig` رسماً نگه می‌دارد.

### کاندید ردشده: `hardkernel/linux@odroidg12-4.9.y-android`

همان نسخهٔ ۴.۹.۱۱۳ و از نظر تعداد نمادهای استوک نزدیک‌تر (۷ نماد گمشده در برابر
۱۶)، اما برای `ARCH=arm` کامپایل نمی‌شود. پنج اجرا
(`48500102355`، `48500528286`، `48501013948`، `48501379871`، `48502108563`)
آن را تا مرحلهٔ کامپایل بردند و این‌ها ثبت شد:

- `scripts/dtc` با GCC 10+ به `HOSTCFLAGS=-fcommon` نیاز دارد (`yylloc` دو بار
  تعریف می‌شود) — این راه‌حل برای هر بیس ۴.۹.۱۱۳ نگه داشته شد.
- `arch/arm/kernel/setup.c` متغیر `machine_name` را `static` اعلام می‌کند، در حالی
  که `include/linux/amlogic/cpu_version.h` آن را global اعلام کرده و فایل ARM64 آن
  را global تعریف می‌کند؛ فقط مسیر ARM32 می‌شکند.
- `block/partitions/mpt.c` متغیر `boot_device` را فقط زیر
  `CONFIG_ARCH_MESON64_ODROID_COMMON` (نمادی مخصوص arm64) تعریف می‌کند ولی
  بی‌قید استفاده می‌کند، و `CONFIG_MPT_PARTITION` پشت یک prompt نامرئی `default y`
  است، پس از config خاموش‌شدنی نیست.
- پشتهٔ `drivers/amlogic/media/vout/lcd` و `sound/soc/amlogic/auge` به
  `LCD_CHIP_TM2` (که در کل درخت تعریف نشده) و `board_is_odroidn2()` ارجاع می‌دهند.

نتیجه: افزوده‌های hardkernel فرض کرده‌اند بیلد arm64 روی برد ODROID است. نگه‌داشتن
آن بیس یعنی چندین وصلهٔ اختصاصی فروشنده؛ در نتیجه به درخت Amlogic سوئیچ شد و
شواهد بالا در همان فایل پین به‌عنوان `rejected_candidates` ثبت است.

## ۳. پورت ویرایش‌ها (نه کپی کورکورانه)

`tools/port_kernel_edits.py` هر ویرایش را با یک حکم صریح می‌سنجد:

| حکم | معنی |
|---|---|
| `applied` | متن قدیمی دقیقاً یک بار پیدا و جایگزین شد |
| `already_applied` | متن جدید از قبل هست؛ کاری لازم نیست (اجرای دوباره idempotent است) |
| `obsolete_on_base` | یک استثنای ثبت‌شده می‌گوید این بیس خودش رفتار استوک را دارد، پس ویرایش **نباید** اعمال شود |
| `absent` / `unmatched` / `ambiguous` | درخت دست‌نخورده می‌ماند و ابزار با کد ۱ خارج می‌شود |

نتیجهٔ پورت روی این بیس: **۶ اعمال‌شده، ۲ منسوخ**، بدون مورد مسدودکننده
(`ARM32-source-edits.json` → `counts: {applied: 6, obsolete_on_base: 2}`, `ok: true`).

دو ویرایش منسوخ همان دو ویرایش Kconfig آنتایندر هستند: این بیس
`AMLOGIC_USER_FAULT` را از قبل بیرون از هر choice و کنار `FRAME_POINTER` /
`ARM_UNWIND` دارد. اگر کورکورانه اعمال می‌شدند، یک گزینهٔ استوک حذف می‌شد.
دلیل هر کدام در `ports/stock-arm32-droidspaces/port-overrides-4.9.113.json` و
کلید آن SHA-256 متن قدیمی است، پس اگر روزی متن ویرایش تغییر کند، استثنا خودبه‌خود
بی‌اثر می‌شود و پورت مسدود می‌شود.

## ۴. تغییرات دیگر نسبت به مسیر ۴.۹.۳۳۷

| موضوع | ۴.۹.۳۳۷ | ۴.۹.۱۱۳ |
|---|---|---|
| رشتهٔ نسخه (vermagic) | `4.9.337-arena-a32-ds-exp` | `4.9.113` (مثل استوک: `LOCALVERSION=""`, `LOCALVERSION_AUTO=n`) |
| `AMLOGIC_RESET_MESON` | با `scripts/config -e` روشن می‌شد | لازم نیست؛ `RESET_MESON` و `AMLOGIC_RESET` خودِ استوک فعال‌اند |
| QTAGUID | درایور وجود نداشت؛ دو probe جداگانه روی وصله | درایور بومی است؛ probeهای وصله رد می‌شوند و `qtaguid_native_in_base=true` ثبت می‌شود |
| قطعهٔ config درخواستی | `container.config` + `stock-adaptations.config` | فقط `container.config` |
| ابزار host برای `scripts/dtc` | لازم نبود | `HOSTCFLAGS=-fcommon` (فقط برای ۴.۹.۱۱۳) |
| پروفایل پین‌کنترل GXLX | `board/port.json` | `board/port-4.9.113.json` (تفاوت ۷ خطی، فقط گروه‌های AO i2s؛ جدول‌ها همان جداول استخراج‌شده از بوت استوک است) |
| فایل شواهد | `config/stock-arm32-kernel-build.json` | `config/stock-arm32-kernel-build-4.9.113.json` |

دو بیس فایل شواهد جدا دارند تا هیچ اجرا شاهد دیگری را بازنویسی نکند.

## ۵. نتیجهٔ اندازه‌گیری‌شده (اجرای `48505617397`)

| مورد | مقدار |
|---|---|
| هم‌ترازی config با استوک | **۹۹٫۶۶۶٪** در ۴٬۴۹۵ نماد مشترک |
| تفاوت‌های تغییرکرده | ۱۵ — `container_required=13`, `build_identity=1`, `security_tradeoff=1` |
| فقط در استوک | ۲۱ — همه `unavailable_in_source` |
| تفاوت بی‌دلیل | **۰** |
| zImage | ۹٬۴۵۹٬۳۲۸ بایت، ELF32 / EM_ARM |
| مصرف boot | ۱۱٬۱۲۸٬۸۳۲ از ۱۶٬۷۷۷٬۲۱۶ (۵٬۶۴۸٬۳۸۴ بایت آزاد) |
| ماژول درون‌درختی | ۶ (استوک ۶۲) |
| ویرایش‌های پورت‌شده | ۶ `applied`, ۲ `obsolete_on_base` |

مقایسه با مسیر قبلی: ۴٬۵۰۶ نماد مشترک و ۱۵ تفاوت روی ۴.۹.۱۱۳ (با QTAGUID بومی)
در برابر ۴٬۴۷۶ مشترک/۱۷ تفاوت روی ۴.۹.۳۳۷.

## ۶. آنچه هنوز حل نشده است

1. **CRC ماژول‌های vendor:** نسخهٔ یکسان لازم است ولی کافی نیست.
   `CONFIG_MODVERSIONS=y` جدول CRC را از *همان* سورس و config فروشنده می‌سازد، پس
   ماژول‌های استوک (`MODVERSIONS` + vermagic `4.9.113`) هنوز روی این کرنل بار
   نمی‌شوند؛ فقط رشتهٔ vermagic حالا یکسان است. راه واقعی، بازسازی آن ماژول‌ها از
   سورس خودشان است — نه force-load.
2. **۲۱ نماد غایب:** پشتهٔ IR blaster، فریمور DSP، UVM، V4L video3 و
   video composer/tunnel در این درخت نیست (`stock_symbol_gaps` در فایل پین).
3. **probeهای خارجی:** روی این بیس، سورس Wi-Fi MT6632 به `linux/wakelock.h` و
   سورس‌های media به API جدیدتر (`struct vframe_s.fence`، `fcc_mode`) نیاز دارند؛
   هر دو fail می‌شوند و همین در `external_probe_failures` ثبت است. Bluetooth گذشت.
   این‌ها شواهد مربوط به آن سورس‌ها هستند، نه نقص کرنل؛ به همین دلیل گام probe دیگر
   کل پایپ‌لاین را قرمز نمی‌کند.
4. **بدون تست سخت‌افزار:** بوت، تصویر HDMI، Wi-Fi، صدا و Droidspaces روی دستگاه
   آزمایش نشده‌اند.

## ۷. چگونه اجرا شود

```bash
gh workflow run stock-arm32-droidspaces-kernel.yml \
  --ref <branch> -f source_base=amlogic-4.9.113
```

پیش‌فرض ورودی همان `lineage-4.9.337` است، تا مسیر قبلی دست‌نخورده بماند.
شواهد ماشین‌خوان: `config/stock-arm32-kernel-build-4.9.113.json`
(کلیدهای `source-pin`, `source-alignment` → `stock-alignment`,
`ARM32-source-edits`, `boot-fit`, `external-probes`).
