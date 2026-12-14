# خط پایهٔ تمیز کرنل LineageOS 4.9 برای پورت دستگاه

## آنچه در این شاخه اضافه شد

برای حفظ فایل‌های قبلی و شروع مستقل از پچ‌های دستگاه، سورس upstream به‌صورت submodule جداگانه در این مسیر قرار گرفت:

`kernel/lineageos-4.9-android10/`

| فیلد | مقدار |
|---|---|
| upstream | `https://github.com/LineageOS/android_kernel_amlogic_linux-4.9-pie.git` |
| commit pin‌شده | `01f2925df36b70f0c250f9636ad811ee2d1e8bac` |
| نسخهٔ سورس در `Makefile` | Linux `4.9.113` |
| وضعیت | checkout تمیز upstream؛ بدون پچ دستگاه در این submodule |

از آنجا که gitlink در ریپازیتوری commit را pin می‌کند، برای کلون‌های بعدی:

```sh
git submodule update --init kernel/lineageos-4.9-android10
```

این کار یک GitHub fork تازه یا branch جدید نمی‌سازد؛ submodule به upstream عمومی اشاره می‌کند و در همین شاخه نگه داشته شده است.

## سازگاری و محدودیت‌ها

- در این بررسی، branch عمومی `lineage-17.1` برای همین kernel repository در دسترس نبود. بنابراین این commit را به‌عنوان **خط پایهٔ تاریخی 4.9.113 که پیش‌تر برای buildهای آزمایشی این ریپو pin شده بود** انتخاب کردیم؛ نه به‌عنوان ادعای وجود branch رسمی LineageOS 17.1.
- سورس پایه به‌تنهایی device port نیست: تنظیمات P291/GXLX2، DTB، HALهای vendor، Android 10 backportها و تطبیق ABI ماژول‌ها در آن اعمال/تأیید نشده‌اند.
- راه‌اندازی submodule و تشخیص نسخه انجام شد؛ در این نوبت کرنل از این checkout کامپایل نشده و device boot/flash انجام نشده است.
- submodule shallow است و فقط revision pin‌شده را دارد. برای بررسی تاریخچهٔ کامل، روی همان submodule می‌توان بعداً `git fetch --unshallow` اجرا کرد.

شاخهٔ کاری Arena این جلسه ثابت است (`arena/fdde1362-3`) و تغییر نام یا ایجاد شاخهٔ دیگری انجام نشده است. فایل‌های قبلی این ریپو حفظ شده‌اند؛ این submodule مسیر کاری جداگانه و تمیز فراهم می‌کند.
