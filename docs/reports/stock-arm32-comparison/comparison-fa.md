# مقایسهٔ کرنل استوک و ARM32 جدید

**نتیجه: برابری کامل با استوک تأیید نشده؛ این خروجی هنوز آمادهٔ فلش نیست.**

این گزارش با استخراج مجدد کانفیگ از هر دو باینری و بازسازی درون‌حافظه‌ای بوت تهیه شده است. هیچ دسترسی به دستگاه، فلش، تغییر dump یا انتشار ramdisk/DT انجام نشده است.

## محدوده و محدودیت

- مقایسهٔ کامل نمادهای کانفیگ هر دو باینری انجام شده؛ CSV کنار گزارش تمام نمادهای اجتماع را، حتی موارد برابر، دارد.
- سورس دقیق ساخت استوک، فایل vmlinux استوک و مجموعهٔ ماژول‌های جفت‌شدهٔ هر دو نسخه برای diff کامل کد/ABI موجود نیست. پس این گزارش «diff کامل تمام کدها و رفتارها» نیست.
- برابر بودن CONFIG اثبات برابری درایور، ABI، کارایی، امنیت یا کارکرد سخت‌افزار نیست.

## هویت و اندازه

| مورد | استوک | جدید |
|---|---|---|
| نسخهٔ داخل باینری | `4.9.113-g209e59b9-dirty` | `4.9.337-arena-a32-ds-exp` |
| معماری | ARM32 | ARM32؛ ELF32 EM_ARM در ساخت تأیید شده |
| اندازهٔ zImage بدون پوشش ۶۴ بایتی uImage | 9,880,904 | 9,967,232 |
| اندازهٔ kernel بازشده از gzip؛ نه مصرف RAM زمان اجرا | 24,403,968 | 25,526,272 |
| فضای کل بوت با padding | 11,550,720 | 11,636,736 |

رشد zImage: **86,328 بایت (0.8737٪)**. فضای آزاد بوت جدید: **5,140,480 بایت** در پارتیشن 16,777,216 بایتی.

در بازسازی آزمایشی، محتوای ramdisk و multi-DTB و آدرس‌های بارگذاری ثابت مانده‌اند؛ محل فایل‌های بعد از کرنل با اندازهٔ جدید تنظیم می‌شود. خود zImage شامل ramdisk یا DTB استوک نیست.

## نتیجهٔ کانفیگ

- استوک: 4516 نماد؛ جدید: 4597؛ اجتماع: 4613.
- مشترک: 4500؛ برابر: 4482؛ تغییرکرده: 18.
- فقط در استوک: 16؛ فقط در جدید: 97.
- برابری ۹۹٫۶٪ فقط در میان نمادهای مشترک است؛ معیار سازگاری دستگاه نیست.

معنی مقادیر: `y` داخلی، `m` ماژول جدا، `n` خاموش، «غایب» یعنی آن نماد در کانفیگ استخراج‌شده وجود ندارد؛ غایب لزوماً معادل n یا حذف پیاده‌سازی نیست.

### تمام ۱۸ تغییر مشترک

| نماد CONFIG_ | استوک | جدید | تفسیر |
|---|---|---|---|
| `AMLOGIC_USER_FAULT` | y | n | عیب‌یابی خطاهای userspace غیرفعال شده؛ در این سورس داخل انتخاب unwinder است. کاهش قابلیت تشخیصی، نه اثبات خرابی سخت‌افزار. |
| `ANDROID_PARANOID_NETWORK` | y | n | محدودیت قدیمی دسترسی شبکه مبتنی بر گروه‌های اندروید برداشته شده؛ تغییر مدل دسترسی، نه خاموش‌شدن SELinux. |
| `BRIDGE_NETFILTER` | m | y | از ماژول به داخلی تبدیل شده؛ قابلیت حذف نشده، وابستگی به بارگذاری این ماژول کم می‌شود. |
| `CFS_BANDWIDTH` | n | y | کنترل سهم زمان CPU برای گروه‌ها اضافه شده. |
| `CGROUP_DEVICE` | n | y | کنترل دسترسی دستگاه‌ها برای گروه‌ها اضافه شده. |
| `CGROUP_NET_PRIO` | n | y | کنترل اولویت شبکه برای گروه‌ها اضافه شده. |
| `CGROUP_PIDS` | n | y | کنترل تعداد پردازه‌های گروه اضافه شده. |
| `FW_LOADER_USER_HELPER_FALLBACK` | n | y | مسیر fallback بارگذاری firmware توسط userspace فعال شده؛ نیازمند بررسی helper/timeout در زمان اجرا. |
| `LOCALVERSION` | "" | "-arena-a32-ds-exp" | پسوند انتشار جدید؛ یکی از دلایل نپذیرفتن فرض سازگاری ماژول‌های استوک. |
| `LOCALVERSION_AUTO` | y | n | پسوند خودکار Git غیرفعال شده؛ پسوند صریح استفاده می‌شود. |
| `MEMCG` | n | y | حسابداری و محدودسازی حافظه برای گروه‌ها اضافه شده؛ سربار حافظه/CPU باید اندازه‌گیری شود. |
| `NAMESPACES` | n | y | زیرساخت جداسازی کانتینر فعال شده؛ namespaceهای فرزند در جدول source-only هستند. |
| `NETFILTER_XT_MATCH_ADDRTYPE` | n | y | تطبیق نوع آدرس برای قوانین iptables اضافه شده. |
| `NF_TABLES` | n | y | فقط هسته nftables فعال است؛ خانواده‌های IPv4/IPv6/inet و امکانات NFT در این خروجی خاموش‌اند. پشتیبانی کامل nftables اثبات نشده. |
| `OVERLAY_FS` | n | y | فایل‌سیستم لایه‌ای اضافه شده. |
| `RESET_MESON` | y | n | درایور این نماد خاموش است؛ AMLOGIC_RESET_MESON فعال شده. معادل‌بودن رفتار reset روی برد هنوز تأیید نشده. |
| `SYSVIPC` | n | y | پیام/حافظه اشتراکی/سمافور System V فعال شده. |
| `VETH` | n | y | رابط شبکه مجازی جفت‌شده برای کانتینرها اضافه شده. |

### تمام ۱۶ نماد فقط در استوک

| نماد CONFIG_ | استوک | تفسیر |
|---|---|---|
| `AMLOGIC_LCD_SPI` | n | در استوک هم خاموش بود؛ نبودن این نماد به‌تنهایی حذف قابلیت فعال استوک را نشان نمی‌دهد. |
| `AMLOGIC_RESET` | y | در استوک فعال بود؛ در سورس جدید provider با نماد AMLOGIC_RESET_MESON انتخاب شده. برابری رفتاری نامعلوم. |
| `ANON_INODES` | y | حذف نام کانفیگ، نه حذف پیاده‌سازی: fs/Makefile سورس pinned، anon_inodes.o را با obj-y می‌سازد؛ anon_inode_getfile و anon_inode_getfd در Module.symvers ساخت جدید هم وجود دارند. |
| `ARM_UNWIND` | y | روش EABI استوک انتخاب نشده؛ FRAME_POINTER و UNWINDER_FRAME_POINTER فعال‌اند. stack unwinding حذف کامل نشده، روش آن متفاوت است. |
| `CRYPTO_SPECK` | n | در استوک هم خاموش بود؛ نبودن این نماد به‌تنهایی حذف قابلیت فعال استوک را نشان نمی‌دهد. |
| `CRYPTO_SPECK_NEON` | n | در استوک هم خاموش بود؛ نبودن این نماد به‌تنهایی حذف قابلیت فعال استوک را نشان نمی‌دهد. |
| `DM_VERITY_HASH_PREFETCH_MIN_SIZE` | 1 | پارامتر تنظیم prefetch استوک ناپدید شده؛ DM_VERITY و DM_VERITY_FEC همچنان فعال‌اند. یکسان‌بودن الگوریتم/کارایی ثابت نشده. |
| `DM_VERITY_HASH_PREFETCH_MIN_SIZE_128` | n | در استوک هم خاموش بود؛ نبودن این نماد به‌تنهایی حذف قابلیت فعال استوک را نشان نمی‌دهد. |
| `FIQ_DEBUGGER` | n | در استوک هم خاموش بود؛ نبودن این نماد به‌تنهایی حذف قابلیت فعال استوک را نشان نمی‌دهد. |
| `FIQ_WATCHDOG` | n | در استوک هم خاموش بود؛ نبودن این نماد به‌تنهایی حذف قابلیت فعال استوک را نشان نمی‌دهد. |
| `INPUT_KEYCHORD` | n | در استوک هم خاموش بود؛ نبودن این نماد به‌تنهایی حذف قابلیت فعال استوک را نشان نمی‌دهد. |
| `KS8851_MLL` | n | در استوک هم خاموش بود؛ نبودن این نماد به‌تنهایی حذف قابلیت فعال استوک را نشان نمی‌دهد. |
| `NETFILTER_XT_MATCH_QTAGUID` | y | درایور qtaguid در سورس pinned وجود ندارد؛ ریسک مشخص سازگاری حسابداری مصرف شبکه اندروید. |
| `NVM` | n | در استوک هم خاموش بود؛ نبودن این نماد به‌تنهایی حذف قابلیت فعال استوک را نشان نمی‌دهد. |
| `R3964` | n | در استوک هم خاموش بود؛ نبودن این نماد به‌تنهایی حذف قابلیت فعال استوک را نشان نمی‌دهد. |
| `USB_RIO500` | n | در استوک هم خاموش بود؛ نبودن این نماد به‌تنهایی حذف قابلیت فعال استوک را نشان نمی‌دهد. |

### تمام ۹۷ نماد فقط در جدید

وجود نماد جدید الزاماً به معنی قابلیت فعال جدید نیست؛ بسیاری n هستند و بعضی جزئیات وابستگی/پیاده‌سازی‌اند.

| نماد CONFIG_ | جدید |
|---|---|
| `AMLOGIC_AUCPU` | m |
| `AMLOGIC_DEBUG_SCRAMBLER_RAMOOPS` | n |
| `AMLOGIC_DVB_DMX` | n |
| `AMLOGIC_DVB_EXTERN` | n |
| `AMLOGIC_LEDS_STATE` | n |
| `AMLOGIC_LEDS_TLC59116` | n |
| `AMLOGIC_MEDIA_LUT_DMA` | n |
| `AMLOGIC_MEDIA_MSYNC` | n |
| `AMLOGIC_MEDIA_RESMANAGE` | n |
| `AMLOGIC_MEDIA_SECURITY` | n |
| `AMLOGIC_PINCTRL_MESON_SC2` | n |
| `AMLOGIC_PWM_V2` | n |
| `AMLOGIC_RESET_MESON` | y |
| `AMLOGIC_SND_SOC_ES8316` | n |
| `AMLOGIC_SOC_INFO` | n |
| `AMLOGIC_SPICC_SLAVE` | n |
| `AMLOGIC_SYNC_20210524` | n |
| `AMLOGIC_USB3PHY_RECONFIGURE_QUIRK` | n |
| `AMLOGIC_VOUT_CLK_SERVE` | y |
| `ARCH_WANT_FRAME_POINTERS` | y |
| `AUGMENT_ARG_LIMIT` | n |
| `BATTERY_RT5033` | n |
| `BPF_UNPRIV_DEFAULT_OFF` | n |
| `BUG_ON_DATA_CORRUPTION` | n |
| `CPU_SPECTRE` | y |
| `CRYPTO_ADIANTUM` | n |
| `CRYPTO_CHACHA20_NEON` | n |
| `CRYPTO_NHPOLY1305_NEON` | n |
| `CRYPTO_ZSTD` | n |
| `DM_BOW` | n |
| `ENA_ETHERNET` | n |
| `FW_LOADER_USER_HELPER` | y |
| `GENERIC_CPU_VULNERABILITIES` | y |
| `GENERIC_IRQ_MIGRATION` | y |
| `GOOGLE_DRIVER` | n |
| `HARDEN_BRANCH_HISTORY` | y |
| `HARDEN_BRANCH_PREDICTOR` | y |
| `HAVE_FUTEX_CMPXCHG` | y |
| `HID_NINTENDO` | n |
| `HID_STEAM` | n |
| `INET_TABLE_PERTURB_ORDER` | 16 |
| `INITRAMFS_IGNORE_SKIP_FLAG` | n |
| `IPC_NS` | y |
| `KHADAS_HWVER` | y |
| `KHADAS_MCU` | y |
| `KHADAS_RED_LED` | y |
| `KHADAS_RTC` | n |
| `KHADAS_TCA6408` | y |
| `LDISC_AUTOLOAD` | y |
| `MEMCG_SWAP` | y |
| `MEMCG_SWAP_ENABLED` | y |
| `NET_NS` | y |
| `NFT_COMPAT` | n |
| `NFT_COUNTER` | n |
| `NFT_CT` | n |
| `NFT_EXTHDR` | n |
| `NFT_HASH` | n |
| `NFT_LIMIT` | n |
| `NFT_LOG` | n |
| `NFT_MASQ` | n |
| `NFT_META` | n |
| `NFT_NAT` | n |
| `NFT_NUMGEN` | n |
| `NFT_QUEUE` | n |
| `NFT_QUOTA` | n |
| `NFT_REDIR` | n |
| `NFT_REJECT` | n |
| `NFT_SET_HASH` | n |
| `NFT_SET_RBTREE` | n |
| `NF_TABLES_ARP` | n |
| `NF_TABLES_BRIDGE` | n |
| `NF_TABLES_INET` | n |
| `NF_TABLES_IPV4` | n |
| `NF_TABLES_IPV6` | n |
| `NF_TABLES_NETDEV` | n |
| `PAGE_COUNTER` | y |
| `PID_NS` | y |
| `PSI` | n |
| `RANDOM_TRUST_BOOTLOADER` | y |
| `SEI_RESET_KEY` | n |
| `SENSOR_DEVICE` | n |
| `SLUB_MEMCG_SYSFS_ON` | n |
| `SPI_DYNAMIC` | n |
| `SQUASHFS_FILE_CACHE` | y |
| `SQUASHFS_FILE_DIRECT` | n |
| `SYSVIPC_SYSCTL` | y |
| `TYPEC` | n |
| `UNIX_SCM` | y |
| `UNWINDER_FRAME_POINTER` | y |
| `USB_ROLE_SWITCH` | n |
| `USER_NS` | y |
| `UTS_NS` | y |
| `VIRT_WIFI` | n |
| `WARN_ALL_UNSEEDED_RANDOM` | n |
| `XFRM_INTERFACE` | n |
| `ZRAM_MEMORY_TRACKING` | n |
| `ZRAM_WRITEBACK` | n |

## ماتریس قابلیت‌ها و سخت‌افزار

این جدول فقط مقادیر کانفیگ را مقایسه می‌کند؛ تست عملکرد نیست.

### CPU / معماری

| نماد CONFIG_ | استوک | جدید |
|---|---|---|
| `ARM` | y | y |
| `ARM64` | — (نماد غایب) | — (نماد غایب) |
| `ARM64_A32` | y | y |
| `AEABI` | y | y |
| `SMP` | y | y |
| `NR_CPUS` | 8 | 8 |
| `PREEMPT` | y | y |
| `HIGHMEM` | y | y |
| `VFP` | y | y |
| `VFPv3` | y | y |
| `NEON` | y | y |
| `KERNEL_MODE_NEON` | y | y |
| `ARM_THUMB` | y | y |
| `THUMB2_KERNEL` | n | n |
| `CPU_FREQ` | y | y |
| `AMLOGIC_MESON_CPUFREQ` | y | y |
| `CPU_IDLE` | y | y |

### حافظه و ذخیره‌سازی

| نماد CONFIG_ | استوک | جدید |
|---|---|---|
| `AMLOGIC_MMC` | y | y |
| `MMC` | y | y |
| `MMC_BLOCK` | y | y |
| `PWRSEQ_EMMC` | y | y |
| `EXT4_FS` | y | y |
| `F2FS_FS` | n | n |
| `VFAT_FS` | y | y |
| `EXFAT_FS` | y | y |
| `SQUASHFS` | y | y |
| `TMPFS` | y | y |
| `SWAP` | y | y |
| `ZRAM` | y | y |
| `BLK_DEV_LOOP` | y | y |

### پین، reset و مدیریت توان

| نماد CONFIG_ | استوک | جدید |
|---|---|---|
| `AMLOGIC_PINCTRL_MESON_GXLX` | y | y |
| `AMLOGIC_PINCTRL_MESON_GXL` | y | y |
| `RESET_MESON` | y | n |
| `AMLOGIC_RESET` | y | — (نماد غایب) |
| `AMLOGIC_RESET_MESON` | — (نماد غایب) | y |
| `SUSPEND` | y | y |
| `HIBERNATION` | n | n |
| `PM_RUNTIME` | — (نماد غایب) | — (نماد غایب) |
| `AMLOGIC_WDT_MESON` | y | y |

### تصویر و رسانه

| نماد CONFIG_ | استوک | جدید |
|---|---|---|
| `AMLOGIC_HDMITX` | y | y |
| `AMLOGIC_VDAC` | y | y |
| `AMLOGIC_VOUT_SERVE` | y | y |
| `AMLOGIC_VOUT_CLK_SERVE` | — (نماد غایب) | y |
| `AMLOGIC_MEDIA_ENABLE` | y | y |
| `AMLOGIC_MEDIA_VIDEO` | y | y |
| `AMLOGIC_MEDIA_FB` | y | y |
| `AMLOGIC_MEDIA_MULTI_DEC` | y | y |
| `AMLOGIC_MEDIA_ENHANCEMENT_DOLBYVISION` | y | y |
| `AMLOGIC_SND_SOC_MESON` | y | y |

### ریموت و USB

| نماد CONFIG_ | استوک | جدید |
|---|---|---|
| `AMLOGIC_REMOTE` | y | y |
| `AMLOGIC_MESON_REMOTE` | y | y |
| `INPUT_EVDEV` | y | y |
| `USB` | y | y |
| `USB_STORAGE` | y | y |
| `USB_XHCI_HCD` | y | y |
| `USB_DWC3` | y | y |
| `AMLOGIC_USB_DWC_OTG_HCD` | y | y |

### شبکه و بلوتوث

| نماد CONFIG_ | استوک | جدید |
|---|---|---|
| `INET` | y | y |
| `IPV6` | y | y |
| `DWMAC_MESON` | y | y |
| `CFG80211` | y | y |
| `MAC80211` | y | y |
| `WLAN` | y | y |
| `BT` | y | y |
| `BT_HCIUART` | y | y |
| `AMLOGIC_BT_DEVICE` | y | y |
| `BRIDGE` | y | y |
| `BRIDGE_NETFILTER` | m | y |
| `VETH` | n | y |
| `TUN` | y | y |
| `MACVLAN` | y | y |
| `IP_NF_IPTABLES` | y | y |
| `IP_NF_NAT` | y | y |
| `IP_NF_TARGET_MASQUERADE` | y | y |
| `IP6_NF_NAT` | y | y |
| `NF_TABLES` | n | y |
| `NF_TABLES_IPV4` | — (نماد غایب) | n |
| `NF_TABLES_IPV6` | — (نماد غایب) | n |
| `NF_TABLES_INET` | — (نماد غایب) | n |
| `NETFILTER_XT_MATCH_QTAGUID` | y | — (نماد غایب) |

### Android / امنیت / ماژول

| نماد CONFIG_ | استوک | جدید |
|---|---|---|
| `ANDROID_BINDER_IPC` | y | y |
| `ANDROID_BINDER_IPC_32BIT` | — (نماد غایب) | — (نماد غایب) |
| `ANDROID_BINDER_DEVICES` | "binder,hwbinder,vndbinder" | "binder,hwbinder,vndbinder" |
| `SECURITY_SELINUX` | y | y |
| `SECURITY_SELINUX_DEVELOP` | y | y |
| `DEFAULT_SECURITY` | رشته؛ SHA256: 4ef82a87d496bd44efaf8f910946fd6298cb1d85bf4e1c602e5971c207403174 | رشته؛ SHA256: 4ef82a87d496bd44efaf8f910946fd6298cb1d85bf4e1c602e5971c207403174 |
| `SECCOMP` | y | y |
| `SECCOMP_FILTER` | y | y |
| `DM_VERITY` | y | y |
| `DM_VERITY_AVB` | n | n |
| `DM_VERITY_FEC` | y | y |
| `MODULES` | y | y |
| `MODULE_UNLOAD` | y | y |
| `MODVERSIONS` | y | y |
| `MODULE_SIG` | n | n |
| `MODULE_SIG_FORCE` | — (نماد غایب) | — (نماد غایب) |
| `ANDROID_PARANOID_NETWORK` | y | n |

### کانتینرها

| نماد CONFIG_ | استوک | جدید |
|---|---|---|
| `NAMESPACES` | n | y |
| `USER_NS` | — (نماد غایب) | y |
| `PID_NS` | — (نماد غایب) | y |
| `IPC_NS` | — (نماد غایب) | y |
| `UTS_NS` | — (نماد غایب) | y |
| `NET_NS` | — (نماد غایب) | y |
| `SYSVIPC` | n | y |
| `POSIX_MQUEUE` | y | y |
| `CGROUPS` | y | y |
| `CGROUP_DEVICE` | n | y |
| `CGROUP_PIDS` | n | y |
| `CGROUP_SCHED` | y | y |
| `CGROUP_CPUACCT` | y | y |
| `CGROUP_FREEZER` | y | y |
| `CPUSETS` | y | y |
| `MEMCG` | n | y |
| `MEMCG_SWAP` | — (نماد غایب) | y |
| `MEMCG_SWAP_ENABLED` | — (نماد غایب) | y |
| `CFS_BANDWIDTH` | n | y |
| `DEVTMPFS` | y | y |
| `OVERLAY_FS` | n | y |
| `TMPFS_XATTR` | y | y |
| `TMPFS_POSIX_ACL` | y | y |

## ریسک مهم: ماژول‌ها فقط Wi-Fi نیستند

در موجودی استوک vendor، 62 فایل `.ko` ثبت شده است. این موجودی ثابت است و ثابت نمی‌کند کدام ماژول واقعاً روی دستگاه بارگذاری می‌شود.

- GPU: `mali.ko`؛ تصویر دسکتاپ یا شتاب GPU ممکن است به ABI اختصاصی وابسته باشد.
- رسانه: `amvdec_*.ko`، `decoder_common.ko`، `stream_input.ko`، `vpu.ko` و غیره؛ ویدئوی سخت‌افزاری نیز یک ریسک است.
- شبکه/بلوتوث: چندین Realtek، Broadcom، MediaTek و سایر خانواده‌ها در vendor هستند؛ چیپ فعال فعلی معلوم نیست.
- هر دو کرنل MODULES و MODVERSIONS دارند؛ release عوض شده است. تطبیق vermagic/CRC نمادها و ABI درایورهای اختصاصی انجام نشده. اجبار به بارگذاری یا صرفاً تغییر vermagic راه‌حل ایمن نیست.
- هفت نماد m در هر دو کانفیگ به معنی هفت فایل واقعی .ko در vendor نیست. BRIDGE_NETFILTER داخلی شده و AMLOGIC_AUCPU ماژول جدید است؛ شش نماد m دیگر مشترک‌اند.
- ساخت in-tree modules موفق بود، اما خروجی تحویل‌شدهٔ فعلی شامل ماژول‌های باینری نیست؛ Module.symvers خودِ ماژول نیست.

### موجودی کامل ماژول‌های vendor استوک

```text
8188eu.ko
8189es.ko
8189fs.ko
8723bs.ko
8723bu.ko
8723ds.ko
8723du.ko
8821au.ko
8821cs.ko
8821cu.ko
8822bs.ko
8822bu.ko
8822cs.ko
aml_hardware_dmx.ko
amvdec_avs.ko
amvdec_avs2.ko
amvdec_h264.ko
amvdec_h264mvc.ko
amvdec_h265.ko
amvdec_mavs.ko
amvdec_mh264.ko
amvdec_mjpeg.ko
amvdec_mmjpeg.ko
amvdec_mmpeg12.ko
amvdec_mmpeg4.ko
amvdec_mpeg12.ko
amvdec_mpeg4.ko
amvdec_real.ko
amvdec_vc1.ko
amvdec_vp9.ko
bcmdhd.ko
btmtk_usb.ko
btmtksdio.ko
btusb.ko
ci.ko
cimax-usb.ko
decoder_common.ko
dhd.ko
encoder.ko
firmware.ko
hdr10_tmo_alg.ko
mali.ko
media_clock.ko
mt7601usta.ko
mt7603usta.ko
mtprealloc.ko
rtk_btusb.ko
sprdbt_tty.ko
sprdwl_ng.ko
ssv6051.ko
ssv6x5x.ko
ssv_hwif_ctrl.ko
stream_input.ko
tb_detect.ko
uwe5621_bsp_sdio.ko
vpu.ko
wlan_6174.ko
wlan_9377.ko
wlan_9379.ko
wlan_mt7663_sdio.ko
wlan_mt76x8_sdio.ko
wlan_mt76x8_usb.ko
```

## تغییرات سورس و نکات ظریف

- سورس جدید LineageOS در commit `f90a00481e81b9ac4ebeabb8e706a87e25249890` است، نه سورس دقیق استوک. جدیدتر بودن شماره نسخه اثبات رفع همهٔ آسیب‌پذیری‌ها نیست؛ هر دو شاخهٔ قدیمی 4.9 هستند.
- جدول‌های پین GXLX از استوک بازیابی و درایور C بازسازی شده است. گزارش اولیهٔ ابزار هنوز state قدیمی «not-yet-compiled» دارد؛ موفقیت ساخت نهایی از آن جدیدتر است، اما هیچ‌کدام تست پین روی برد نیست.
- reset جدید نام compatibleهایی مانند amlogic,reset و amlogic,meson-gxbb-reset را دارد؛ این تطبیق اسمی، برابری رجیسترها و رفتار واقعی برد را ثابت نمی‌کند.
- اصلاح workqueue برای عرض صحیح unsigned long و اصلاح نگارش sectionهای اسمبلی برای assembler جدید اعمال شده است.
- وصلهٔ cgroup برای نام‌های prefixed در mountهای noprefix همراه rollback و حذف alias تطبیق داده شده؛ وصلهٔ qtaguid به علت نبود درایور قابل‌اعمال نیست.
- گزینه‌های برد دیگر با مقدار y: `KHADAS_HWVER`، `KHADAS_MCU`، `KHADAS_RED_LED`، `KHADAS_TCA6408`. برای P291 نیازمند بررسی probe/DT هستند؛ فعلاً نه تداخل و نه بی‌خطر بودنشان اثبات شده است.
- گزینه‌های CPU_SPECTRE، HARDEN_BRANCH_PREDICTOR و HARDEN_BRANCH_HISTORY در جدید y هستند؛ اثربخشی روی CPU فعال اندازه‌گیری نشده. RANDOM_TRUST_BOOTLOADER=y نیز فرض اعتماد به entropy بوت‌لودر را تغییر می‌دهد. جدیدتر بودن به‌تنهایی رتبه‌بندی قطعی امنیت نیست.
- SELinux و seccomp در هر دو فعال‌اند؛ وضعیت enforcing، policy، دسترسی روت و پیکربندی واقعی cgroup از کانفیگ قابل استنتاج نیست.
- USER_NS و کنترل‌های حافظه/CPU/PID برای کانتینر اضافه شده‌اند. این تغییرها سطح دسترسی/حمله و سربار بالقوه را نیز تغییر می‌دهند؛ اندازه‌گیری نشده‌اند.
- IPv4/IPv6 iptables NAT/MASQUERADE قابل‌اعمال فعال‌اند؛ NF_TABLES=y به‌تنهایی full nftables نیست. Wi-Fi+hotspot هم‌زمان یا اشتراک اینترنت صرفاً با این گزینه‌ها تضمین نمی‌شود.
- Droidspaces/runtime، systemd جدید، کارایی، دما، مصرف RAM، پایداری و DRM/Widevine آزمایش نشده‌اند.

## جمع‌بندی عملی

کرنل جدید ساخت موفق ARM32 و جاگیری معتبر دارد و کانفیگ کانتینر از استوک کامل‌تر است. اما از نظر سازگاری Android/vendor، qtaguid، reset، GPU، ویدئو و ماژول‌های وایرلس هنوز جایگزین تأییدشدهٔ استوک نیست. قبل از نصب باید مسیر بازیابی و تست کنترل‌شده، تطبیق ماژول‌ها و تست واقعی دستگاه آماده شود. این مقایسه مجوز فلش نیست.

## شواهد و بازتولید

- اجرای موفق: https://github.com/amirmasoud15/3/actions/runs/48349364813
- دستور بازتولید در ریشهٔ repository با Python 3 (فقط خواندن؛ خروجی فقط گزارش):

```sh
python3 tools/compare_stock_arm32_candidate.py --stock-boot /path/to/original/boot.img --output-dir /path/to/report-directory
```

- مرجع stock: `config/stock-boot-profile.json`؛ مرجع موجودی vendor: `config/stock-hardware-profile.json`.
- شواهد ساخت/تغییرات سورس: `deliverables/stock-arm32/` و `ports/stock-arm32-droidspaces/`.
- JSON همراه گزارش هش‌ها و مقادیر دقیق دارد؛ CSV تمام نمادها را دارد. رشته‌های دلخواه پیش از انتشار به SHA256 تبدیل می‌شوند.
