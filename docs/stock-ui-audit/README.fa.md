# ممیزی رابط کاربری `system.img` استوک

بررسی **ایستا و فقط‌خواندنی** در GitHub Actions. چیزی mount، اجرا، تغییر یا فلش نشده و روی باکس تستی انجام نشده است.
ورک‌فلو: `.github/workflows/stock-ui-audit.yml` · ابزار: `tools/audit_stock_ui.py` · اجرای نهایی: `51380758171`

`system.img` از درایو دانلود و اندازه و MD5 آن تأیید شد (SHA-256 با `b35290109fc5…` شروع می‌شود). `vendor`، `product` و `odm` هم
خوانده شدند، چون density، رزولوشن و بخشی از تنظیمات UI در `vendor` است.

## ۱. مشخصات کلی

| مورد | مقدار |
|---|---|
| اندروید واقعی | **9 / SDK 28** (`PPR1.180610.011`) |
| نسخهٔ نمایشی | `ro.build.version.release=14` و مدل `AndroidTV_14`؛ فقط برچسب است |
| بیلد | `p291-userdebug`، `test-keys`، ۲۵ سپتامبر ۲۰۲۵، `AZX.V04.20250925.1006` |
| معماری | فقط ۳۲بیتی (`armeabi-v7a`) |
| فایل‌سیستم | ext، بلوک 4K، حجم 1.5GiB، حدود **193MB آزاد** |
| بیشترین مصرف | `preinstall` ‏357MB، `app` ‏310MB (Chrome به‌تنهایی 221MB)، `lib` ‏216MB، `priv-app` ‏176MB، `framework` ‏152MB |
| حافظه | `low_ram=true`، ‏heap حداکثر 512MB و growth limit برابر 256MB |

## ۲. نمایشگر

| پارامتر | مقدار | منبع |
|---|---|---|
| رزولوشن UI | **1280×720**، ‏32bpp، بافر سه‌گانه | `mesondisplay.cfg` و `/meson-fb` در هر سه DTB استوک |
| density | **213 (tvdpi)** | `vendor/build.prop` |
| فضای چیدمان | **961×540dp**، کلاس `large`، ‏sw540 | محاسبه‌شده |
| چرخش | `force_land` | `vendor/build.prop` |
| OpenGL ES | 2.0 | `ro.opengles.version=131072` |
| HDR | Dolby Vision و SDR→HDR فعال | `vendor/build.prop` |
| رنگ پیش‌فرض | `rgb,8bit` | `vendor/build.prop` |
| SurfaceFlinger | `disable_backpressure=1`، `latch_unsignaled=1`، `disable_triple_buffer=1` | `vendor/build.prop` |

یعنی UI با 720p رندر می‌شود و در خروجی 1080p یا 4K بزرگ‌نمایی می‌شود (استنباط؛ با `wm size` روی باکس قابل تأیید است).
منابع `sw600dp` و بالاتر روی این باکس اعمال **نمی‌شوند**.

## ۳. لانچر

- تنها لانچر واقعی: **Android TV Home** ‏(`com.google.android.tvlauncher` ‏3.4.6) با اولویت HOME برابر 2.
- `LeanbackLauncher` فقط 617KB است و activity از نوع HOME **ندارد**. `More Apps` (‏`com.luancher.apps`) هم لانچر نیست، فقط یک گرید برنامه است.

| بخش | اندازه | بزرگ‌نمایی فوکوس |
|---|---|---|
| بنر برنامه در خانه | 93×52.5dp | 138% |
| بنر در صفحهٔ برنامه‌ها | 104×58.5dp | 115% |
| کارت محتوا | 272×153dp | 117% |
| دکمه‌های ردیف بالا | 52dp | 120% |

انیمیشن فوکوس 150ms، گوشهٔ کارت 4dp، ساعت 20sp، فاصلهٔ ردیف از بالا 200dp.
رنگ‌ها: صفحهٔ برنامه‌ها `#202124`، بنر `#2F3F4F`، دکمهٔ فوکوس‌شده `#3E82F7`، accent تنظیمات لانچر `#51AAFF`.

سفارشی‌سازی سازنده (`LeanbackCustomizerGYS`): ترتیب ردیف‌ها partner، games، apps، settings؛ عنوان «Amlogic Apps»؛
فونت `sans-serif-bold`؛ پس‌زمینهٔ 1920×1080.

## ۴. فریم‌ورک و SystemUI

در مقایسه با اندروید 9 خام، **۶۶ منبع متفاوت و ۲ منبع جدید** هست و هیچ drawable یا layout تازه‌ای اضافه نشده. هیچ overlay (RRO) در چهار ایمیج نیست.

| پارامتر | استوک | AOSP 9 |
|---|---|---|
| نوار ناوبری | خاموش (`config_showNavigationBar=false`) | – |
| قفل صفحه | `StubKeyguardService` (عملاً حذف) | SystemUI |
| سرویس والپیپر | خاموش | روشن |
| شروع در حالت لمسی | خیر | بله |
| چندکاربره | ۱ کاربر | ۴ |
| نگه‌داشتن Power | هیچ کاری | منوی خاموش/ریست |
| حداقل عرض دیالوگ | 65% / 95% | 55% / 80% |
| پایهٔ تم‌های `DialogWhenLarge` | تمام‌صفحه | دیالوگ |

مقدارهای پیش‌فرض (`SettingsProvider`): انیمیشن پنجره و انتقال 100%، صفحه هرگز خاموش نمی‌شود، ساعت 24 ساعته،
کیبورد `LatinIME`، ‏HDMI-CEC خاموش، نصب از منابع ناشناس روشن.

## ۵. بوت، فونت و زبان

- **بوت‌انیمیشن:** لوگوی androidtv، ‏512×416، ‏60fps، شش بخش و 372 فریم (`previews/bootanimation.jpg`).
- **`vendor/etc/bootvideo.zip`:** ‏103 ورودی؛ نمونه‌ها فریم‌های نوار صدا هستند، نه ویدئوی بوت.
- **فونت:** ‏232 فایل (71MB)؛ برای فارسی فقط **Noto Naskh Arabic** هست.
- **زبان پیش‌فرض:** `en-US`.

| بخش | رشته‌های فارسی |
|---|---|
| SystemUI | 1387 از 1506 |
| فریم‌ورک | 1572 از 1792 |
| لانچر | 478 از 550 |
| تنظیمات | 1135 از 1536 |
| Droid Settings (تصویر، صدا، HDMI) | **72 از 449** |
| File Browser، Movie Player، UPDATE | **صفر** |

## ۶. تنظیمات

منوی اصلی: شبکه، حساب‌ها، برنامه‌ها، تنظیمات دستگاه، **Droid Settings**، ریموت. درخت کامل ۶۴ صفحه در `data/settings-tree.json` است.
رزولوشن، موقعیت تصویر، HDR/SDR، ‏Dolby Vision، ‏CEC و خروجی صدا همه در Droid Settings هستند.

## ۷. ایرادهای دیده‌شده

1. **دکمهٔ Netflix ریموت (F8)** به `com.netflix.ninja` اشاره می‌کند، ولی نسخهٔ موجود `com.netflix.mediaclient` (موبایلی) است.
2. **دکمهٔ Prime Video ‏(F9)** به `com.amazon.amazonvideo.livingroom` اشاره می‌کند، ولی نسخهٔ موجود `com.amazon.avod.thirdpartyclient` است.
   این دو دکمه احتمالاً کار نمی‌کنند؛ باید روی باکس امتحان شوند.
3. **محافظ صفحهٔ پیش‌فرض** `com.android.deskclock` است که در ایمیج وجود ندارد.
4. **برنامه‌های تکراری:** Chrome ‏102 در system و 69 در vendor؛ YouTube ‏2.15 در system و 2.12 در vendor؛ CleanUp در هر دو.
5. **متن‌های خراب در تنظیمات:** «Device Momery» و عنوان چینی «管理键盘» در صفحهٔ کیبورد مجازی.
6. **`vendor/bin/preinstall.sh`** دستورهایی برای خاموش‌کردن بررسی امنیتی برنامه‌ها، CEC و تشخیص captive portal دارد.
7. **نام گمراه‌کننده:** `GoogleMail.apk` در واقع `com.hcy.remoteAceess` است؛ با UID سیستم، سرویس دسترس‌پذیری و مجوز تزریق ورودی.
   این به‌تنهایی بدافزار بودن را ثابت نمی‌کند.

## ۸. محدودیت‌ها

- `build.prop` می‌تواند هنگام بوت تغییر کند؛ مقدار زنده فقط از خود باکس معلوم می‌شود.
- ابعاد منفی اعشاری کوچک (مثل ‎-0.5dp) در خروجی aapt2 با مقدار مثبت اشتباه می‌شوند و در JSON همان‌طور مانده‌اند.
- مقدار کلیدهای حساس منتشر نشده و فقط نامشان آمده است.

## فایل‌های داده (`data/`)

`summary.json` خلاصه و propertyها · `ui-parameters.json` فریم‌ورک و تفاوت با AOSP · `ui-packages.json` لانچر، SystemUI و تنظیمات ·
`apps.json` همهٔ برنامه‌ها · `settings-tree.json` درخت منوها · `previews/` تصویرها
