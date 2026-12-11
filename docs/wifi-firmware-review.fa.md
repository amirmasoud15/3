# بررسی واقعی firmware وای‌فای و هات‌اسپات

## ورودی و روش

بررسی روی همان vendor استوک 335,544,320 بایتیِ قبلاً تأییدشده انجام شد؛ MD5 برابر `42a5ef9a81c1882be3e71fa7eff12d72` و SHA-256 برابر `fb80ba461bf2a2b114187a5d6f149964f9c6efa0621d9138dc5516f283b07cbc` است. [اجرای 47677835415](https://github.com/amirmasoud15/3/actions/runs/47677835415) موفق شد و پاک‌سازی فایل خام نیز موفق بود. گزارش ساختاری با checksum framing در `config/wifi-firmware-evidence.json` بازیابی شد؛ هیچ فایل خام firmware یا پارتیشن منتشر نشده است.

ابزار `tools/audit_wifi_firmware.py` فقط debugfs خواندنی و تحلیل ELF انجام می‌دهد. هش ورودی پیش و پس از تحلیل برابر بود. ماژولی بارگذاری یا باینری‌ای اجرا نشده و چیزی روی دستگاه کاربر نوشته نشده است. گزارش مربوط به vendor استوک است، نه خواندن مستقیم پارتیشن فعلی دستگاه. سازندهٔ 1.2 در کپی vendor فقط دو مقدار پورت ADB را عوض کرده بود، نه فایل‌های Wi-Fi.

مسیرهای داخل JSON نسبت به ریشهٔ فایل‌سیستم vendor هستند: مثلاً `/etc/wifi` در آن گزارش، در اندروید **`/vendor/etc/wifi`** است.

## فایل‌ها واقعاً کجا هستند؟

| نقش | مسیر واقعی اندروید | نتیجهٔ مشاهده |
|---|---|---|
| firmware و تنظیمات خانواده‌های Wi-Fi | `/vendor/etc/wifi/` | ۱۰۴ فایل معمولی، در چندین زیرپوشهٔ تراشه |
| firmwareهای تکمیلی چند سخت‌افزار | `/vendor/firmware/` | ۵۷ فایل معمولی؛ همهٔ آن‌ها Wi-Fi نیستند، فایل‌های Bluetooth هم وجود دارند |
| درایورهای کرنل Wi-Fi | `/vendor/lib/modules/*.ko` | ۲۹ ماژول مرتبط تحلیل شد، همگی ELF ARM32؛ vermagic مشاهده‌شده `4.9.y SMP preempt mod_unload modversions ARMv7` است. این به‌تنهایی آزمون بارگذاری/تطبیق نمادها نیست |
| تشخیص/بارگذاری اولیه | `/vendor/bin/wifi_preload` و `/vendor/etc/init/wifi_preload.rc` | باینری و سرویس oneshot حاضرند |
| Wi-Fi HAL | `/vendor/bin/hw/android.hardware.wifi@1.0-service` | سرویس `vendor.wifi_hal_legacy` تعریف شده است |
| انتخاب درایور/مسیرهای firmware | `/vendor/lib/libwifi-hal.so` و `/vendor/lib/libwifi-hal-common-ext.so` | ارجاع‌های ثابت به چندین مدل ماژول و firmware دیده شد |
| اتصال به مودم | `/vendor/bin/hw/wpa_supplicant` | باینری حاضر است؛ تعریف سرویس در `init.amlogic.wifi.rc` دیده شد |
| هات‌اسپات | `/vendor/bin/hw/hostapd` | باینری حاضر است، نه صرفاً یک گزینهٔ UI |
| تعریف سرویس AP | `/vendor/etc/init/hostapd.android.rc` | رابط HIDL نسخهٔ `android.hardware.wifi.hostapd@1.0::IHostapd default` تعریف شده است |
| تنظیمات AP هنگام اجرا | `/data/vendor/wifi/hostapd/` | مسیر در RC و باینری ارجاع شده؛ وجود فایل‌های تولیدشده/مجوزهای فعلی روی دستگاه از این بررسی معلوم نیست |

`/vendor/lib/firmware/video/` هم وجود دارد ولی فایل‌های آن مربوط به ویدئو هستند، نه درمان مشکل Wi-Fi.

## آیا firmware هات‌اسپات حذف شده؟

چنین مدرکی پیدا نشد. در vendor فایل‌های AP/STA متعددی وجود دارند؛ نمونه‌های واقعی، **نه پیشنهاد نصب برای برد فعلی**:

```text
/vendor/etc/wifi/6212/fw_bcm43438a0.bin
/vendor/etc/wifi/6212/fw_bcm43438a0_apsta.bin
/vendor/etc/wifi/6255/fw_bcm43455c0_ag.bin
/vendor/etc/wifi/6255/fw_bcm43455c0_ag_apsta.bin
/vendor/etc/wifi/ssv6051/ssv6051-sw.bin
/vendor/etc/wifi/ssv6x5x/ssv6x5x-sw.bin
/vendor/etc/wifi/qca9377/qwlan30.bin
```

در ۱۳ جفت فایل Broadcom که SHA-256 هر دو حالت در گزارش ثبت شده بود، ۱۲ جفت STA/APSTA بایت‌های یکسان داشتند؛ جفت `6212/fw_bcm43438a0` متفاوت بود. یکسان‌بودن فایل‌ها به‌تنهایی خرابی نیست؛ می‌تواند یک تصویر چندحالته باشد، اما قابلیت عملی آن هم از روی نام/هش ثابت نمی‌شود. در بعضی درایورها نیز همهٔ firmwareها فایل بیرونی جدا نیستند. پس نبودن فایل با نام `hotspot.bin` یا وجود `_apsta` به‌ترتیب دلیل خرابی یا تضمین سلامت نیست.

این بسته vendor برای چند خانوادهٔ Realtek، Broadcom، Qualcomm، SSV، MediaTek و Unisoc فایل دارد. فهرست بلند، مدل تراشهٔ لحیم‌شده روی برد کاربر را مشخص نمی‌کند. برای تراشهٔ Realtek نباید firmware Broadcom را صرفاً به دلیل داشتن پسوند APSTA کپی کرد.

## نکته‌های مهم و قابل پیگیری

1. **سرویس hostapd حذف نشده است.** RC آن `disabled` و `oneshot` دارد؛ disabled به معنی خراب یا ممنوع‌بودن هات‌اسپات نیست. سرویس می‌تواند هنگام نیاز توسط مسیر HAL/init راه بیفتد. نباید برای «حل مشکل» آن را دائماً و بدون تقاضای framework اجرا کرد.
2. **مسیر تعویض firmware برای Broadcom در طراحی وجود دارد.** `init.amlogic.wifi.rc` پس از `wlan.driver.status=ok` مالکیت/مجوز `/sys/module/dhd/parameters/firmware_path` و مسیر متناظر `bcmdhd` را تنظیم می‌کند. `libwifi-hal.so` هم به همین مسیر dhd ارجاع دارد. وجود sysfs فعلی و اجازهٔ واقعی SELinux را باید روی دستگاه دید.
3. **انتخاب تراشه قابل گزارش‌گیری است.** در `init.amlogic.board.rc`، propertyِ `persist.vendor.wifi_name` به `ro.product.wifichiptype` منتقل می‌شود. کتابخانهٔ کمکی هم به `/data/vendor/wifi/wifi_module` ارجاع دارد. محتوای فعلی این موارد هنوز خوانده نشده است؛ فایل خصوصی data را در این ممیزی دریافت نکردیم.
4. **چند مسیرِ ثابتِ ناموجود وجود دارد، ولی لزوماً فعال نیستند.** مثلاً جدول چندتراشه‌ای به `/vendor/etc/wifi/6255/nvram.txt` اشاره دارد، در حالی که در زیرپوشهٔ 6255 فایل‌های `nvram_ap6255.txt` و `nvram_ap6256.txt` موجودند. برای چند مدل دیگر هم ارجاع‌های غایب وجود دارد. بعضی literalها prefix برای افزودن پسوندند، برخی debug/output path هستند، و برخی متعلق به تراشه‌های نصب‌نشده‌اند. فقط پس از مشاهدهٔ مسیر واقعاً انتخاب‌شده در لاگ می‌توان این را نقص مؤثر دانست؛ symlink/copy عمومی اضافه نشده است.
5. **`p2p_disabled=1` دیده شد.** در `/vendor/etc/wifi/wpa_supplicant_overlay.conf` این مقدار حاضر است. این تنظیم مربوط به Wi-Fi Direct/P2P است؛ به‌تنهایی دلیل خاموش‌بودن SoftAP یا ممنوعیت LAN+Wi-Fi نیست. حذف کورکورانهٔ آن توصیه نمی‌شود.
6. **هیچ‌کدام از این مشاهده‌ها ثابت نمی‌کند LAN، firmware وای‌فای را خراب می‌کند.** تغییر شبکهٔ پیش‌فرض، سیاست framework/vendor و هم‌پوشانی رنج شبکه هنوز احتمال‌های جدا هستند.

## برای تعیین فایل فعال، نه حدس‌زدن از روی بسته

در شل **اندرویدِ در حال اجرا** (از مسیر ADB مجاز/ترمینال موجود)، فرمان‌های زیر فقط می‌خوانند؛ روی آرمبیان اجرا نشوند:

```sh
getprop ro.product.wifichiptype
getprop persist.vendor.wifi_name
readlink -f /sys/class/net/wlan0/device/driver/module
cat /proc/modules
```

ممکن است نام رابط غیر از wlan0 باشد یا درایور built-in باشد؛ خروجی خالی readlink به معنی نبود سخت‌افزار نیست. اگر dhd/bcmdhd فعال باشد، مسیر firmware و nvram فعلی از sysfs مربوط به همان ماژول خوانده می‌شود؛ فایل NVRAM را بازنویسی نمی‌کنیم. collector موجود در `tools/collect_box_network.sh` اکنون این propertyها، پیوند ماژول رابط‌ها و مسیرهای firmware/NVRAM قابل‌خواندنِ dhd/bcmdhd را نیز ثبت می‌کند، نه محتوای NVRAM.

برای اثبات علت شکست AP، بلافاصله پس از تلاش ناموفق هات‌اسپات باید لاگ hostapd/HAL/کرنل و وضعیت framework ثبت شود. اگر خطا «فایل پیدا نشد» با مسیر مشخص باشد، همان شاخه را با firmware اصلی و rollback اصلاح می‌کنیم؛ اگر خطای channel/interface/permission/DHCP باشد، تعویض firmware راه‌حل آن نیست.

**نتیجه:** جای فایل‌ها و زنجیرهٔ راه‌اندازی شناسایی و بررسی شد؛ هنوز تراشهٔ فعال، فایل بارگذاری‌شده و علت خرابی هات‌اسپات روی دستگاه اثبات نشده‌اند. در این مرحله هیچ firmware، ماژول یا فایل init تغییر داده نشده است.

## مدل اعلام‌شدهٔ کاربر: MT7668RSN

کاربر مدل تراشه را **MediaTek MT7668RSN** اعلام کرد. این شناسه از گزارش کاربر است؛ bus و ماژول فعال هنوز از خود اندروید خوانده نشده‌اند. در همان گزارش واقعی vendor، `wlan_mt76x8_sdio.ko` و `wlan_mt76x8_usb.ko` و firmwareهای `WIFI_RAM_CODE_MT7668.bin`، `WIFI_RAM_CODE2_SDIO_MT7668.bin`، `WIFI_RAM_CODE2_USB_MT7668.bin`، `mt7668_patch_e1_hdr.bin`، `mt7668_patch_e2_hdr.bin` و `EEPROM_MT7668.bin` زیر `/vendor/firmware/` موجودند. وجود دو نوع فایل، فعال‌بودن هم‌زمان یا قابل‌تعویض‌بودن آن‌ها را ثابت نمی‌کند.

بنابراین مثال‌های Broadcom و `nvram.txt` در بخش قبلی را نباید علت خرابی این تراشه یا پیشنهاد patch آن دانست. همچنین انتظار فایل با پسوند `_apsta.bin` برای این خانواده، صرفاً بر اساس نام‌گذاری Broadcom، درست نیست.

هر دو ماژول MediaTek فوق به `/data/misc/wifi/wifi.cfg` و `/data/misc/wifi/TxPwrLimit_MT76x8.dat` ارجاع دارند؛ فایل‌های پایهٔ `wifi.cfg` و `TxPwrLimit_MT76x8.dat` در `/vendor/firmware/` نیز حاضرند. با توجه به ساخت data تازه در سازنده، provisionشدن فایل‌های data باید بررسی شود؛ این فقط یک فرضیهٔ قابل آزمون است، نه اثبات نبود فایل یا علت خرابی AP. فایل calibration/EEPROM یا محدودیت توان/کشور نباید حدسی تغییر کند. قدم بعدی تشخیص ماژول فعال، بررسی فقط‌خواندنی وجود/مالکیت config زمان اجرا و خطای hostapd/HAL هنگام فعال‌کردن AP است.
