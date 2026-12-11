# نتیجهٔ واقعی انتشار Android 10 TV RC1

بستهٔ مهندسی واقعاً در GitHub Release آپلود شده است؛ **هنوز نسخهٔ بوت‌تأییدشده و آمادهٔ restore نیست**.

Release عمومی (نه draft، با برچسب آزمایشی/pre-release):

https://github.com/amirmasoud15/3/releases/tag/android10-tv-rc1-48293850589-1

ساخت موفق:

https://github.com/amirmasoud15/3/actions/runs/48293850589

## چه چیزی آماده و منتشر شده؟

- پایهٔ متفاوت Android 10، ARM32/binder64، A-only/non-SAR، همراه GApps نگه‌داری‌شده از پایهٔ سبک‌شده؛ این صرفاً launcher روی اندروید stock نیست.
- Settings اصلیِ سازگارشده، با همان `com.android.tv.settings/.MainSettings`؛ جزئیات محدودیت مهاجرت API و scoped-directory-access در گزارش قبلی همچنان معتبر است.
- Home جدید native، بدون permission در manifest، بدون UI library، تبلیغ یا feed؛ دکمه‌های بزرگ، focus مشخص، جهت‌ها/OK/Back، پشتیبانی فارسی و RTL، مسیر مستقیم Settings و Play Store.
- APK جدید تنها **16,787 بایت** است. این عدد، اندازهٔ APK است نه مصرف RAM؛ سرعت/روانی و مصرف حافظه روی دستگاه هنوز اندازه‌گیری نشده‌اند.
- سیاست پیش‌فرض HOME از مکانیزم Android 10 نصب شده؛ fallback launcher و Settings حذف نشده‌اند. اعمال واقعی آن و SetupWizard هنوز آزمون بوت لازم دارند.
- اسکریپت مستقل Python برای پچ محلیِ بکاپ اصلی gzip/raw؛ پیش‌فرض فقط بررسی، بدون flash و بدون آپلود بکاپ.

## ابعاد و صحت تصویر منتشرشده

| مورد | مقدار واقعی |
|---|---|
| system خام | 1,610,612,736 بایت = دقیقاً 1536 MiB |
| فضای آزاد ext4 پس از افزودن Home | 196,030,464 بایت، حدود 186.95 MiB |
| فایل XZ عمومی | 542,054,512 بایت، حدود 516.94 MiB |
| SHA256 تصویر خام | `4d7022b2099428a4924a8bf568486571c72bc9e3d3dff77ded3943c94970d6f9` |
| SHA256 فایل XZ | `70101ce44db9644253bbf107a7ed94c6218d8d845d422580294fcf72de9d3f35` |
| SHA256 اسکریپت تک‌فایلی Release | `a31700564294be2c5720fb0deaf1e2babbb9723b7e7740a58ab6292cc1a769ad` |

فهرست فایل‌ها، محتوای قبلی و xattrها حفظ و اضافه‌شدن فایل‌های Home/XML با مالکیت، mode و SELinux label بررسی شد. e2fsck و بازخوانی کامل XZ موفق بودند. GitHub API وضعیت هر ۷ asset را `uploaded` نشان داد و digest خود GitHub برای XZ/APK با گزارش ساخت تطبیق کرد. نسخهٔ تک‌فایلی Python در sandbox از manifest دوباره ساخته شد؛ SHA256 آن **بایت‌به‌بایت با asset منتشرشده یکی بود** و `--help` آن بیرون checkout اجرا شد.

آزمون‌های Python میزبان: **409 مورد، 353 موفق و 56 skip، بدون شکست**. skipهای SDK/Java در sandbox به معنی آزمون دستگاه نیستند؛ در Actions، build واقعی APK و مدل Java شامل **111456 حالت حرکت/مرز/RTL** مستقل موفق شدند. 11 تست متمرکز پچر/بسته‌بندی نیز موفق بودند. آزمون‌های fixture جای پچ و restore بکاپ واقعی را نمی‌گیرند.

## دانلود مستقیم

تصویر system؛ **دامپ کامل دستگاه نیست**:

https://github.com/amirmasoud15/3/releases/download/android10-tv-rc1-48293850589-1/system-android10-tv-rc1-UNTESTED.img.xz

اسکریپت Python مستقل:

https://github.com/amirmasoud15/3/releases/download/android10-tv-rc1-48293850589-1/patch-android10-tv-dump.py

گزارش ساخت:

https://github.com/amirmasoud15/3/releases/download/android10-tv-rc1-48293850589-1/BUILD-REPORT.json

hashها:

https://github.com/amirmasoud15/3/releases/download/android10-tv-rc1-48293850589-1/SHA256SUMS

## پچ بکاپ خصوصی روی Linux خودتان

راهنمای کامل:

https://raw.githubusercontent.com/amirmasoud15/3/2bb83cd/docs/android10-tv-release-usage.fa.md

پس از دانلود اسکریپت، فقط بررسی اولیه؛ دایرکتوری خروجی باید جدید باشد:

```bash
python3 patch-android10-tv-dump.py \
  --input /ddbr/BACKUP-arm-64-emmc.img.gz \
  --output /ddbr/android10-tv-check1
```

اسکریپت به Linux با Python 3.9+ و e2fsprogs نیاز دارد. حداقل ۸ GiB فضای آزاد خروجی روی فایل‌سیستم مناسب Linux/sparse در نظر بگیرید. اگر `/ddbr` جا ندارد، خروجی را به یک دیسک خارجی مناسب ببرید؛ هیچ بکاپی را برای جا بازکردن حذف نکنید. system دقیق همین Release خودکار دانلود و hash می‌شود؛ اگر قبلاً دانلود شده، `--system /path/to/system-android10-tv-rc1-UNTESTED.img.xz` اضافه کنید.

فقط پس از موفقیت بررسی‌ها، برای **ساخت فایل آزمایشی، نه نوشتن روی دستگاه**:

```bash
python3 patch-android10-tv-dump.py \
  --input /ddbr/BACKUP-arm-64-emmc.img.gz \
  --output /ddbr/android10-tv-build1 \
  --build-untested --reset-data-and-cache
```

ورودی باید همان بکاپ اولیهٔ stock باشد؛ دامپ قبلاً پچ‌شده، تصویر Armbian، دستگاه `/dev/...` و hashهای متفاوت پذیرفته نمی‌شوند. data و cache داخل خروجی با هم از نو ساخته و خالی می‌شوند؛ اگر این خروجی بعداً restore شود، داده‌های قبلی دستگاه را حفظ نخواهد کرد. از انتقال بی‌بررسی userdata اندروید قبلی به پایهٔ جدید جلوگیری شده است.

ورودی gzip باقی می‌ماند؛ دامپ raw کاملِ ۱۵٫۶GB واسطه ساخته نمی‌شود. جریان ورودی برای CRC/hash خوانده می‌شود، vendor کپی کاری دارد و data/cache تازه به‌صورت sparse ساخته می‌شوند. نتیجهٔ محلی `android10-tv-UNTESTED.img.gz` با بازخوانی gzip و hash بازه‌های دست‌نخورده بررسی می‌شود. boot/kernel/recovery/جدول پارتیشن حفظ می‌شوند؛ system، defaultهای عددی TCP ADB در vendor، data/cache، metadata و ابتدای misc طبق manifest تغییر می‌کنند.

**بکاپ شخصی شما در این محیط موجود نبود و روی آن اجرا نشده است؛ در Release نیز هیچ دامپ شخصی منتشر نشده.** دامپ خروجی مخصوص دستگاه و خصوصی است؛ آن را عمومی نکنید.

## آنچه هنوز ثابت نشده

`ready_for_flash: false` و `device_tested: false` عمداً در گزارش باقی مانده‌اند. بوت با boot اصلی، پذیرش AVB/VINTF/linker، مسیر بازیابی واقعی، تصویر/صدا/ریموت، همهٔ منوهای Settings، Wi-Fi/هات‌اسپات هم‌زمان، Google sign-in و Play Store/DRM هنوز روی دستگاه تأیید نشده‌اند. بعضی برنامه‌های موبایلی و SetupWizard ممکن است ریموت‌پسند نباشند. کلیدهای توسعهٔ عمومی AOSP و Android 10 قدیمی امنیت تولیدی یا ارتقای امنیت را تضمین نمی‌کنند. هیچ bypass برای Wizard، SELinux یا اعتبارسنجی boot اضافه نشده است.

**انتشار فایل انجام شد؛ ادعای «رام نهاییِ صددرصد کارا» بدون تست واقعی نمی‌شود. قبل از هر restore باید گزارش و مسیر recovery بررسی شوند.**
