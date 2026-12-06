# بررسی گزارش‌های واقعی ADB ـ MT7668RSN

ورودی: هفت گزارش خصوصی driver-info، module-status، config-paths، hotspot-log، wifi-after، connectivity-after و ethernet-after. متن خام، نام شبکه‌ها و آدرس‌های دستگاه در مخزن عمومی ذخیره نشده‌اند. خلاصهٔ محدود و قابل بازتولید در `config/box-network-runtime-evidence.json` است؛ ابزار `tools/analyze_box_network.py` فقط مشاهدات از پیش تعیین‌شده را استخراج می‌کند، نه خطوط دلخواه لاگ.

## نتیجهٔ قابل اتکا

- ماژول فعال `wlan_mt76x8_sdio` است؛ مسیر بررسی، MediaTek SDIO است نه Broadcom یا MediaTek USB. شماره دقیق RSN از شناسایی کاربر می‌آید، نه اثبات مستقل شماره‌قطعه از sysfs.
- در snapshot، eth0 بدون carrier و Ethernet قطع است. شبکهٔ پیش‌فرض WIFI روی wlan0 بوده؛ بنابراین قطع ADB هنگام تبدیل STA به AP به‌تنهایی نشانهٔ ریبوت یا کرش نیست.
- HAL دو حالت اعلام می‌کند: STA+P2P یا AP تنها. هم‌زمانی STA+AP در این HAL اعلام نشده؛ این مشاهده، حکم ناممکن‌بودن سخت‌افزاری آن نیست. نیاز LAN→AP به STA+AP وابسته نیست.
- آمار Wi-Fi شش خطای عمومی SoftAP و شش خطای setup منتسب به hostapd دارد؛ شمارندهٔ شکست setup در HAL/wificond و کرش hostapd صفر است. آمار تجمعی محل بررسی را محدود می‌کند، اما علت دقیق شکست آخرین تلاش را ثابت نمی‌کند.
- پیام `mtk7668 need change the module arg to support softap` دو بار ثبت شده است. بعد از آن HAL بارگذاری درایور و تنظیم mode 1 را گزارش می‌کند؛ این پیام به‌تنهایی اثبات نمی‌کند تغییر آرگومان انجام نشده است.
- hostapd با رابط HIDL 1.0 مقداردهی اولیه شده است. نبود ورودی manifest نسخهٔ 1.1 با وجود این fallback، دلیل کافی خرابی نیست.
- انتهای stream زنده در زمان حذف wlan0 قطع می‌شود؛ خط واقعی شکست add/setup در hostapd در این بخش موجود نیست.
- tethering رابط ap0 را نادیده می‌گیرد و regexهای مشاهده‌شده ap0 را شامل نمی‌شوند. تا نام رابطی که واقعاً به hostapd داده می‌شود معلوم نشود، تغییر overlay توجیه ندارد.
- config-paths نبود wifi.cfg و TxPwrLimit_MT76x8.dat در `/data/vendor/wifi` و وجود نسخه‌های `/vendor/firmware` را نشان می‌دهد. این به‌خودی‌خود اثبات نیاز به کپی، مشکل کالیبراسیون یا خرابی firmware نیست.

## قدم بعدی، بدون تغییر دستگاه

در Windows CMD و همان پوشهٔ گزارش‌ها، بلافاصله بعد از وصل‌شدن مجدد ADB اجرا شود. ابتدا بافر موجود را ذخیره کنید؛ نیازی به تکرار فوری تست یا پاک‌کردن logcat نیست:

```bat
adb logcat -b all -d -v threadtime > hotspot-buffered.txt 2>&1
adb shell dmesg > kernel-after.txt 2>&1
adb shell "for f in /sys/module/wlan_mt76x8_sdio/parameters/*; do echo ==== $f; cat $f; done" > mt7668-params.txt 2>&1
adb shell "getprop init.svc.hostapd; ls -ldZ /data/vendor/wifi/hostapd; ls -lZ /data/vendor/wifi/hostapd" > hostapd-state.txt 2>&1
```

اگر dmesg یا پارامترها Permission denied دادند، همان خروجی حفظ شود؛ این مرحله مجوز پیشنهاد su، روت جدید یا غیرفعال‌کردن SELinux نیست. فایل‌های config خود hostapd را فعلاً cat نکنید؛ ممکن است گذرواژه داشته باشند. خروجی logcat/dmesg هم خصوصی است و نباید عمومی منتشر شود.

اگر بافر چرخیده و خط خطا دیگر موجود نبود، ابتدا لینک فیزیکی Ethernet را با کابل/پورت سالم برقرار کنید و با این فرمان‌ها وضعیت را بررسی کنید:

```bat
adb shell "cat /sys/class/net/eth0/carrier; ip -4 addr show dev eth0"
adb shell dumpsys ethernet
```

انتظار: carrier برابر 1، آدرس IPv4 روی eth0 و شبکهٔ Ethernet متصل. تنها بعد از تأیید دسترسی ADB روی آدرس eth0، capture زنده و تست hotspot تکرار شود. IP قبلی Wi-Fi را به‌عنوان IP LAN فرض نکنید. اگر LAN هنوز carrier ندارد، این خود مسئلهٔ جداگانه‌ای است؛ نبود DHCP را با نبود carrier یکی نگیرید.

## مرز تغییرات

در این مرحله هیچ firmware، EEPROM، فایل توان رادیویی، آرگومان بارگذاری ماژول، نام رابط، کرنل یا پارتیشنی تغییر نکرده است. از rmmod/insmod روی تنها مسیر ADB، کپی کورکورانهٔ فایل توان، تغییر SELinux و دستکاری صرف اعلان concurrency خودداری شود. وصله باید بعد از خط دقیق hostapd/kernel مشخص شود؛ هنوز وصلهٔ تأییدشده یا تست موفق LAN→AP نداریم.
