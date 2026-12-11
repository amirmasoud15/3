# پچ آزمایشی wificond روی دامپ قبلاً ساخته‌شده

## دامنه و شواهد

این ابزار جدا از ابزار stock-reset است و فقط خروجی مشخص کاربر را می‌پذیرد:
`/ddbr/stock-network-build1/stock-network-reset-UNTESTED.img.gz`.
هش gzip ورودی باید `84da0edfa8a95a8bb82a6798b2afff6fd4e5f6359b5526a4f2ac75ca11863ceb`
و هش raw آن `070653eea825db94f2acc52f087cb32d95fa0f3d1f9464446e8527c1f16197f8` باشد.
این ابزار برای بکاپ اولیه، Lineage، دامپ دیگر یا دیسک زنده نیست. ورودی تغییر نمی‌کند.

در شواهد زمان اجرا، ap0 روی phy29 و wlan0 روی phy27 بودند، در حالی که dumpsys wificond
تنها phy27 و wlan0 را نشان داد. لاگ تلاش AP پیام `No usable interface found` داشت.
باینری ارسالی کاربر 319884 بایت، ELF32 ARM با SHA256
`ebd62722f86d8098a95c275b547e5a014d0eca385c5c9851ac4d0b05e53e76c8` است.
نمادهای داخل gnu_debugdata و بررسی Thumb نشان دادند SetupInterface در 0x21ed0
RefreshWiphyIndex را صدا می‌زند؛ GetWiphyIndex مقدار آخرین wiphy پاسخ‌داده‌شده را
نگه می‌دارد و SetupInterface فقط همان phy را جستجو می‌کند.

## تغییر دقیق

فقط callsite بالا در همان باینری hash-locked به helper کوتاه داخل padding صفر
RX هدایت می‌شود. helper رشتهٔ اینترفیس درخواستی را از ABI واقعی libc++ ARM32 می‌خواند،
`readlink("/sys/class/net/<iface>/phy80211")` را از PLT موجود فراخوانی می‌کند و شمارهٔ
پایان `/phyN` را با کنترل طول/سرریز استخراج می‌کند. در شکست به جای انتخاب phy اشتباه،
false برمی‌گرداند. هیچ شمارهٔ phy ثابت، تغییر درایور یا فریب موفقیت وجود ندارد.
پشتیبانی هم‌زمانی STA+AP اضافه نشده و رفتارهای دیگر با wiphy سراسری همچنان نیازمند تست‌اند.

کد helper در `experimental/wificond/iface-phy-thumb.s` ثبت شده؛ CI با Keystone دوباره
آن را assemble و با بایت‌های داخل ابزار مقایسه می‌کند. helper از readlink فقط‌خواندنی
استفاده می‌کند، اما مجوز واقعی آن تحت domain SELinux سرویس wificond هنوز تأیید نشده است.
در صورت نداشتن دسترسی، AP همچنان شکست می‌خورد؛ ابزار SELinux را خاموش نمی‌کند.

**این نسخه برخلاف قبلی، system را تغییر می‌دهد، تنها دادهٔ فایل wificond.**
اندازهٔ باینری ثابت است و inode، uid/gid، mode و xattr/label آن مقایسه و حفظ می‌شوند.
فایل‌سیستم system قبل/بعد با e2fsck فقط‌خواندنی بررسی می‌شود. footer شناخته‌شدهٔ AVB
باعث توقف می‌شود؛ این بررسی تأیید همهٔ سیاست‌های بوت امن نیست و چیزی دور زده نمی‌شود.
کرنل/boot/DTB/vendor/data/cache و همهٔ بایت‌های خارج از محدوده‌های حسابرسی‌شده حفظ می‌شوند.

## اجرا روی آرمبیان

Python 3.9 یا جدیدتر و e2fsprogs لازم‌اند؛ روت یا Android SDK و pip لازم نیست.
۴ GiB فضای آزاد کنار خروجی لازم است. فقط system موقت 1.5 GiB استخراج می‌شود، نه دامپ
خام کامل. gzip ورودی چند بار خوانده می‌شود و روی باکس زمان می‌برد. دامپ همچنان خصوصی است.

دانلود نسخهٔ ثابت:

```sh
wget -O patch-built-wificond.py \
  https://raw.githubusercontent.com/amirmasoud15/3/8c0ce91/tools/patch_built_dump_wificond.py
```

بررسی و سپس ساخت در یک اجرا (همهٔ بررسی‌ها قبل از ساخت خروجی انجام می‌شوند):

```sh
python3 patch-built-wificond.py \
  --input /ddbr/stock-network-build1/stock-network-reset-UNTESTED.img.gz \
  --output /ddbr/stock-network-wificond1 \
  --build-untested
```

پوشهٔ خروجی نباید موجود باشد. برای فقط پیش‌بررسی، `--build-untested` را حذف و پوشهٔ
جدید دیگری انتخاب کنید. خروجی‌ها `stock-network-wificond-UNTESTED.img.gz`، `REPORT.json`
و `SHA256SUMS` هستند. فایل ناقص با پسوند partial نهایی نمی‌شود؛ در خطای عادی حذف می‌شود.
قطع برق/kill شدید ممکن است فایل کاری ناقص باقی بگذارد؛ از آن برای بازیابی استفاده نکنید.

فرایند، gzip و raw ورودی را با هش‌های مشخص‌شده کنترل می‌کند، system خصوصی را بررسی/پچ
می‌کند، سپس ورودی را ترتیبی می‌خواند و فقط قطعات فیزیکی فایل wificond را در stream عوض
می‌کند. خواندن دوم هم با raw SHA اصلی کنترل می‌شود. gzip خروجی کامل بازخوانی و با هش
raw تولیدشده مقایسه می‌شود؛ هیچ فایل خام کاملِ میانی ایجاد نمی‌شود.

## مرز تست

۷ تست اختصاصی: اصل باینری hash-locked، اجرای Thumb با Unicorn و ASLR، حفظ رجیسترها و
تراز پشته، نام کوتاه/بلند libc++، شمارهٔ phy پویا، خطای readlink/نام نامعتبر/سرریز،
ساخت واقعی ext4 شامل باینری واقعی، round-trip gzip و مقایسهٔ تمام بایت‌های مصنوعی،
خطاهای ورودی، نبود dump در preflight و حذف partial در شکست صحت‌سنجی.
این تست‌ها بررسی SELinux واقعی، بوت یا کارکرد hostapd/اینترنت کلاینت نیستند.
دامپ کامل کاربر در این محیط وجود ندارد و اینجا پچ نشده است؛ ابزار برای اجرای محلی اوست.

**ابتدا REPORT.json خروجی را برای بررسی بفرستید. دستور بازیابی در این ابزار وجود ندارد؛
ready_for_flash و device_tested همچنان false هستند.**

ساخت و اجرای تست‌های CI موفق: https://github.com/amirmasoud15/3/actions/runs/48144768653

SHA256 اسکریپت تک‌فایلی: `1fdfee9259c52efd79942f82ab2609e7c0b294a06db6d8a8106ffc4557a1dd8d`
