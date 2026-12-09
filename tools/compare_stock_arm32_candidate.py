#!/usr/bin/env python3
"""Read-only binary/config comparison. Never writes a boot or touches a device."""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import zlib

from stock_arm32_kernel import ROOT, assemble, compare, safe, values
from stock_boot_audit import inflate


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unpack_config(zimage):
    offset = 0
    while True:
        offset = zimage.find(b'\x1f\x8b\x08', offset)
        if offset < 0:
            raise ValueError('No gzip-compressed Linux kernel found')
        try:
            raw = inflate(zimage[offset:], 128 * 1024**2)
        except (ValueError, zlib.error):
            # zImage can contain unrelated magic bytes before its real payload.
            offset += 1
            continue
        banner = re.search(rb'Linux version ([^ \x00\n]+)', raw)
        marker = raw.find(b'IKCFG_ST')
        if banner is not None and marker >= 0:
            config = inflate(raw[marker + 8:], 4 * 1024**2)
            return banner[1].decode('ascii'), raw, config
        offset += 1


CHANGED = {
    'AMLOGIC_USER_FAULT': 'عیب‌یابی خطاهای userspace غیرفعال شده؛ در این سورس داخل انتخاب unwinder است. کاهش قابلیت تشخیصی، نه اثبات خرابی سخت‌افزار.',
    'ANDROID_PARANOID_NETWORK': 'محدودیت قدیمی دسترسی شبکه مبتنی بر گروه‌های اندروید برداشته شده؛ تغییر مدل دسترسی، نه خاموش‌شدن SELinux.',
    'BRIDGE_NETFILTER': 'از ماژول به داخلی تبدیل شده؛ قابلیت حذف نشده، وابستگی به بارگذاری این ماژول کم می‌شود.',
    'CFS_BANDWIDTH': 'کنترل سهم زمان CPU برای گروه‌ها اضافه شده.',
    'CGROUP_DEVICE': 'کنترل دسترسی دستگاه‌ها برای گروه‌ها اضافه شده.',
    'CGROUP_NET_PRIO': 'کنترل اولویت شبکه برای گروه‌ها اضافه شده.',
    'CGROUP_PIDS': 'کنترل تعداد پردازه‌های گروه اضافه شده.',
    'FW_LOADER_USER_HELPER_FALLBACK': 'مسیر fallback بارگذاری firmware توسط userspace فعال شده؛ نیازمند بررسی helper/timeout در زمان اجرا.',
    'LOCALVERSION': 'پسوند انتشار جدید؛ یکی از دلایل نپذیرفتن فرض سازگاری ماژول‌های استوک.',
    'LOCALVERSION_AUTO': 'پسوند خودکار Git غیرفعال شده؛ پسوند صریح استفاده می‌شود.',
    'MEMCG': 'حسابداری و محدودسازی حافظه برای گروه‌ها اضافه شده؛ سربار حافظه/CPU باید اندازه‌گیری شود.',
    'NAMESPACES': 'زیرساخت جداسازی کانتینر فعال شده؛ namespaceهای فرزند در جدول source-only هستند.',
    'NETFILTER_XT_MATCH_ADDRTYPE': 'تطبیق نوع آدرس برای قوانین iptables اضافه شده.',
    'NF_TABLES': 'فقط هسته nftables فعال است؛ خانواده‌های IPv4/IPv6/inet و امکانات NFT در این خروجی خاموش‌اند. پشتیبانی کامل nftables اثبات نشده.',
    'OVERLAY_FS': 'فایل‌سیستم لایه‌ای اضافه شده.',
    'RESET_MESON': 'درایور این نماد خاموش است؛ AMLOGIC_RESET_MESON فعال شده. معادل‌بودن رفتار reset روی برد هنوز تأیید نشده.',
    'SYSVIPC': 'پیام/حافظه اشتراکی/سمافور System V فعال شده.',
    'VETH': 'رابط شبکه مجازی جفت‌شده برای کانتینرها اضافه شده.',
}
MISSING = {
    'AMLOGIC_RESET': 'در استوک فعال بود؛ در سورس جدید provider با نماد AMLOGIC_RESET_MESON انتخاب شده. برابری رفتاری نامعلوم.',
    'ANON_INODES': 'حذف نام کانفیگ، نه حذف پیاده‌سازی: fs/Makefile سورس pinned، anon_inodes.o را با obj-y می‌سازد؛ anon_inode_getfile و anon_inode_getfd در Module.symvers ساخت جدید هم وجود دارند.',
    'ARM_UNWIND': 'روش EABI استوک انتخاب نشده؛ FRAME_POINTER و UNWINDER_FRAME_POINTER فعال‌اند. stack unwinding حذف کامل نشده، روش آن متفاوت است.',
    'DM_VERITY_HASH_PREFETCH_MIN_SIZE': 'پارامتر تنظیم prefetch استوک ناپدید شده؛ DM_VERITY و DM_VERITY_FEC همچنان فعال‌اند. یکسان‌بودن الگوریتم/کارایی ثابت نشده.',
    'NETFILTER_XT_MATCH_QTAGUID': 'درایور qtaguid در سورس pinned وجود ندارد؛ ریسک مشخص سازگاری حسابداری مصرف شبکه اندروید.',
}


def note(key, value=None):
    short = key.removeprefix('CONFIG_')
    if short in CHANGED:
        return CHANGED[short]
    if short in MISSING:
        return MISSING[short]
    if value == 'n':
        return 'در استوک هم خاموش بود؛ نبودن این نماد به‌تنهایی حذف قابلیت فعال استوک را نشان نمی‌دهد.'
    return 'فقط در کانفیگ سورس جدید وجود دارد؛ نام/مقدار به‌تنهایی اثبات استفاده روی برد یا معادل‌بودن پیاده‌سازی نیست.'


GROUPS = {
    'CPU / معماری': 'ARM ARM64 ARM64_A32 AEABI SMP NR_CPUS PREEMPT HIGHMEM VFP VFPv3 NEON KERNEL_MODE_NEON ARM_THUMB THUMB2_KERNEL CPU_FREQ AMLOGIC_MESON_CPUFREQ CPU_IDLE',
    'حافظه و ذخیره‌سازی': 'AMLOGIC_MMC MMC MMC_BLOCK PWRSEQ_EMMC EXT4_FS F2FS_FS VFAT_FS EXFAT_FS SQUASHFS TMPFS SWAP ZRAM BLK_DEV_LOOP',
    'پین، reset و مدیریت توان': 'AMLOGIC_PINCTRL_MESON_GXLX AMLOGIC_PINCTRL_MESON_GXL RESET_MESON AMLOGIC_RESET AMLOGIC_RESET_MESON SUSPEND HIBERNATION PM_RUNTIME AMLOGIC_WDT_MESON',
    'تصویر و رسانه': 'AMLOGIC_HDMITX AMLOGIC_VDAC AMLOGIC_VOUT_SERVE AMLOGIC_VOUT_CLK_SERVE AMLOGIC_MEDIA_ENABLE AMLOGIC_MEDIA_VIDEO AMLOGIC_MEDIA_FB AMLOGIC_MEDIA_MULTI_DEC AMLOGIC_MEDIA_ENHANCEMENT_DOLBYVISION AMLOGIC_SND_SOC_MESON',
    'ریموت و USB': 'AMLOGIC_REMOTE AMLOGIC_MESON_REMOTE INPUT_EVDEV USB USB_STORAGE USB_XHCI_HCD USB_DWC3 AMLOGIC_USB_DWC_OTG_HCD',
    'شبکه و بلوتوث': 'INET IPV6 DWMAC_MESON CFG80211 MAC80211 WLAN BT BT_HCIUART AMLOGIC_BT_DEVICE BRIDGE BRIDGE_NETFILTER VETH TUN MACVLAN IP_NF_IPTABLES IP_NF_NAT IP_NF_TARGET_MASQUERADE IP6_NF_NAT NF_TABLES NF_TABLES_IPV4 NF_TABLES_IPV6 NF_TABLES_INET NETFILTER_XT_MATCH_QTAGUID',
    'Android / امنیت / ماژول': 'ANDROID_BINDER_IPC ANDROID_BINDER_IPC_32BIT ANDROID_BINDER_DEVICES SECURITY_SELINUX SECURITY_SELINUX_DEVELOP DEFAULT_SECURITY SECCOMP SECCOMP_FILTER DM_VERITY DM_VERITY_AVB DM_VERITY_FEC MODULES MODULE_UNLOAD MODVERSIONS MODULE_SIG MODULE_SIG_FORCE ANDROID_PARANOID_NETWORK',
    'کانتینرها': 'NAMESPACES USER_NS PID_NS IPC_NS UTS_NS NET_NS SYSVIPC POSIX_MQUEUE CGROUPS CGROUP_DEVICE CGROUP_PIDS CGROUP_SCHED CGROUP_CPUACCT CGROUP_FREEZER CPUSETS MEMCG MEMCG_SWAP MEMCG_SWAP_ENABLED CFS_BANDWIDTH DEVTMPFS OVERLAY_FS TMPFS_XATTR TMPFS_POSIX_ACL',
}


def public_value(key, value):
    return safe(key, value) if value is not None else None


def display(value):
    if value is None:
        return '— (نماد غایب)'
    if isinstance(value, dict):
        return 'رشته؛ SHA256: ' + value['redacted_string_sha256']
    return str(value).replace('|', '\\|')


def analyze(stock_boot, kernel, candidate_dir):
    authority = json.loads((ROOT / 'config/stock-boot-profile.json').read_text())
    manifest = json.loads((candidate_dir / 'manifest.json').read_text())
    if digest(stock_boot) != authority['boot_sha256']:
        raise ValueError('Stock boot authority mismatch')
    if digest(kernel) != manifest['kernel_sha256']:
        raise ValueError('Candidate binary authority mismatch')
    page = struct.unpack_from('<I', stock_boot, 36)[0]
    ks = struct.unpack_from('<I', stock_boot, 8)[0]
    old_z = stock_boot[page + 64:page + ks]
    old_release, old_raw, old_config = unpack_config(old_z)
    new_release, new_raw, new_config = unpack_config(kernel)
    if digest(old_config) != authority['kernel']['embedded_config_sha256']:
        raise ValueError('Embedded stock config mismatch')
    old, new = values(old_config.decode()), values(new_config.decode())
    diff = compare(old, new)
    if diff != json.loads((candidate_dir / 'stock-vs-container-target.json').read_text()):
        raise ValueError('Binary-derived comparison disagrees with published build report')
    _, fit = assemble(stock_boot, kernel)  # In memory only; no boot written.
    expected_fit = json.loads((candidate_dir / 'boot-fit.json').read_text())
    if any(expected_fit[k] != v for k, v in fit.items()):
        raise ValueError('Independently reconstructed boot differs from CI report')
    evidence = json.loads((ROOT / 'config/stock-hardware-profile.json').read_text())
    modules = evidence['images']['vendor.img']['evidence']['inventory']['/lib/modules']
    rows = []
    for key in sorted(set(old) | set(new)):
        status = 'same' if key in old and key in new and old[key] == new[key] else 'changed' if key in old and key in new else 'stock_only' if key in old else 'new_only'
        rows.append({'symbol': key, 'stock': public_value(key, old.get(key)), 'new': public_value(key, new.get(key)), 'status': status})
    report = {
        'build_run_url': manifest['run_url'],
        'source_recipe_commit': manifest['source_recipe_commit'],
        'scope': 'Binary/config/static packaging audit; no exact stock source, module binaries or physical device testing available in this comparison.',
        'stock_release': old_release, 'new_release': new_release,
        'stock_boot_sha256': digest(stock_boot), 'new_zimage_sha256': digest(kernel),
        'stock_embedded_config_sha256': digest(old_config), 'new_embedded_config_sha256': digest(new_config),
        'stock_zimage_bytes': len(old_z), 'new_zimage_bytes': len(kernel),
        'kernel_growth_bytes': len(kernel) - len(old_z), 'kernel_growth_percent': round(100 * (len(kernel) - len(old_z)) / len(old_z), 4),
        'stock_uncompressed_kernel_bytes': len(old_raw), 'new_uncompressed_kernel_bytes': len(new_raw),
        'stock_boot_used_padded_bytes': page + sum((n + page - 1) // page * page for n in (ks, fit['ramdisk_bytes'], fit['multidtb_bytes'])),
        'fit_recomputed_matches_build_report': True, 'config_extracted_from_both_binaries_matches_build_report': True,
        'fit': fit, 'comparison': diff,
        'config_value_counts': {label: {v: sum(x == v for x in c.values()) for v in ('y', 'm', 'n')} for label, c in (('stock', old), ('new', new))},
        'modular_config_symbols': {label: sorted(k for k, v in c.items() if v == 'm') for label, c in (('stock', old), ('new', new))},
        'stock_vendor_module_inventory_reference': 'config/stock-hardware-profile.json; static inventory, not currently loaded module evidence',
        'stock_vendor_module_files': [x for x in modules if x.endswith('.ko')],
        'candidate_contains_module_binaries': False,
        'module_abi_verification': 'NOT VERIFIED. Release differs and both kernels enable CONFIG_MODVERSIONS. No stock Module.symvers/paired module binary comparison was performed. Do not force-load stock modules.',
        'hardware_tested': False, 'ready_for_flash': False,
    }
    matrix = {}
    for group, names in GROUPS.items():
        matrix[group] = [{'symbol': 'CONFIG_' + name, 'stock': public_value('CONFIG_' + name, old.get('CONFIG_' + name)), 'new': public_value('CONFIG_' + name, new.get('CONFIG_' + name))} for name in names.split()]
    report['feature_matrix'] = matrix
    return report, rows


def render(report):
    d = report['comparison']; f = report['fit']
    lines = ['# مقایسهٔ کرنل استوک و ARM32 جدید', '',
        '**نتیجه: برابری کامل با استوک تأیید نشده؛ این خروجی هنوز آمادهٔ فلش نیست.**', '',
        'این گزارش با استخراج مجدد کانفیگ از هر دو باینری و بازسازی درون‌حافظه‌ای بوت تهیه شده است. هیچ دسترسی به دستگاه، فلش، تغییر dump یا انتشار ramdisk/DT انجام نشده است.', '',
        '## محدوده و محدودیت', '',
        '- مقایسهٔ کامل نمادهای کانفیگ هر دو باینری انجام شده؛ CSV کنار گزارش تمام نمادهای اجتماع را، حتی موارد برابر، دارد.',
        '- سورس دقیق ساخت استوک، فایل vmlinux استوک و مجموعهٔ ماژول‌های جفت‌شدهٔ هر دو نسخه برای diff کامل کد/ABI موجود نیست. پس این گزارش «diff کامل تمام کدها و رفتارها» نیست.',
        '- برابر بودن CONFIG اثبات برابری درایور، ABI، کارایی، امنیت یا کارکرد سخت‌افزار نیست.', '',
        '## هویت و اندازه', '', '| مورد | استوک | جدید |', '|---|---|---|',
        f"| نسخهٔ داخل باینری | `{report['stock_release']}` | `{report['new_release']}` |",
        '| معماری | ARM32 | ARM32؛ ELF32 EM_ARM در ساخت تأیید شده |',
        f"| اندازهٔ zImage بدون پوشش ۶۴ بایتی uImage | {report['stock_zimage_bytes']:,} | {report['new_zimage_bytes']:,} |",
        f"| اندازهٔ kernel بازشده از gzip؛ نه مصرف RAM زمان اجرا | {report['stock_uncompressed_kernel_bytes']:,} | {report['new_uncompressed_kernel_bytes']:,} |",
        f"| فضای کل بوت با padding | {report['stock_boot_used_padded_bytes']:,} | {f['boot_used_padded_bytes']:,} |", '',
        f"رشد zImage: **{report['kernel_growth_bytes']:,} بایت ({report['kernel_growth_percent']}٪)**. فضای آزاد بوت جدید: **{f['boot_spare_bytes']:,} بایت** در پارتیشن {f['boot_partition_bytes']:,} بایتی.", '',
        'در بازسازی آزمایشی، محتوای ramdisk و multi-DTB و آدرس‌های بارگذاری ثابت مانده‌اند؛ محل فایل‌های بعد از کرنل با اندازهٔ جدید تنظیم می‌شود. خود zImage شامل ramdisk یا DTB استوک نیست.', '',
        '## نتیجهٔ کانفیگ', '',
        f"- استوک: {d['stock_symbols']} نماد؛ جدید: {d['source_symbols']}؛ اجتماع: {d['stock_symbols'] + d['source_symbols'] - d['shared_symbols']}.",
        f"- مشترک: {d['shared_symbols']}؛ برابر: {d['equal_shared_symbols']}؛ تغییرکرده: {d['changed_shared_symbols']}.",
        f"- فقط در استوک: {d['stock_symbols_absent_from_source']}؛ فقط در جدید: {d['source_symbols_absent_from_stock']}.",
        f"- برابری ۹۹٫۶٪ فقط در میان نمادهای مشترک است؛ معیار سازگاری دستگاه نیست.", '',
        'معنی مقادیر: `y` داخلی، `m` ماژول جدا، `n` خاموش، «غایب» یعنی آن نماد در کانفیگ استخراج‌شده وجود ندارد؛ غایب لزوماً معادل n یا حذف پیاده‌سازی نیست.', '',
        '### تمام ۱۸ تغییر مشترک', '', '| نماد CONFIG_ | استوک | جدید | تفسیر |', '|---|---|---|---|']
    for row in d['changes']:
        lines.append(f"| `{row['symbol'][7:]}` | {display(row['stock'])} | {display(row['source'])} | {note(row['symbol'])} |")
    lines += ['', '### تمام ۱۶ نماد فقط در استوک', '', '| نماد CONFIG_ | استوک | تفسیر |', '|---|---|---|']
    for row in d['stock_only']:
        lines.append(f"| `{row['symbol'][7:]}` | {display(row['value'])} | {note(row['symbol'], row['value'])} |")
    lines += ['', '### تمام ۹۷ نماد فقط در جدید', '',
        'وجود نماد جدید الزاماً به معنی قابلیت فعال جدید نیست؛ بسیاری n هستند و بعضی جزئیات وابستگی/پیاده‌سازی‌اند.', '', '| نماد CONFIG_ | جدید |', '|---|---|']
    for row in d['source_only']:
        lines.append(f"| `{row['symbol'][7:]}` | {display(row['value'])} |")
    lines += ['', '## ماتریس قابلیت‌ها و سخت‌افزار', '', 'این جدول فقط مقادیر کانفیگ را مقایسه می‌کند؛ تست عملکرد نیست.']
    for group, rows in report['feature_matrix'].items():
        lines += ['', '### ' + group, '', '| نماد CONFIG_ | استوک | جدید |', '|---|---|---|']
        for row in rows:
            lines.append(f"| `{row['symbol'][7:]}` | {display(row['stock'])} | {display(row['new'])} |")
    lines += ['', '## ریسک مهم: ماژول‌ها فقط Wi-Fi نیستند', '',
        f"در موجودی استوک vendor، {len(report['stock_vendor_module_files'])} فایل `.ko` ثبت شده است. این موجودی ثابت است و ثابت نمی‌کند کدام ماژول واقعاً روی دستگاه بارگذاری می‌شود.", '',
        '- GPU: `mali.ko`؛ تصویر دسکتاپ یا شتاب GPU ممکن است به ABI اختصاصی وابسته باشد.',
        '- رسانه: `amvdec_*.ko`، `decoder_common.ko`، `stream_input.ko`، `vpu.ko` و غیره؛ ویدئوی سخت‌افزاری نیز یک ریسک است.',
        '- شبکه/بلوتوث: چندین Realtek، Broadcom، MediaTek و سایر خانواده‌ها در vendor هستند؛ چیپ فعال فعلی معلوم نیست.',
        '- هر دو کرنل MODULES و MODVERSIONS دارند؛ release عوض شده است. تطبیق vermagic/CRC نمادها و ABI درایورهای اختصاصی انجام نشده. اجبار به بارگذاری یا صرفاً تغییر vermagic راه‌حل ایمن نیست.',
        '- هفت نماد m در هر دو کانفیگ به معنی هفت فایل واقعی .ko در vendor نیست. BRIDGE_NETFILTER داخلی شده و AMLOGIC_AUCPU ماژول جدید است؛ شش نماد m دیگر مشترک‌اند.',
        '- ساخت in-tree modules موفق بود، اما خروجی تحویل‌شدهٔ فعلی شامل ماژول‌های باینری نیست؛ Module.symvers خودِ ماژول نیست.', '',
        '### موجودی کامل ماژول‌های vendor استوک', '', '```text', *report['stock_vendor_module_files'], '```', '',
        '## تغییرات سورس و نکات ظریف', '',
        '- سورس جدید LineageOS در commit `f90a00481e81b9ac4ebeabb8e706a87e25249890` است، نه سورس دقیق استوک. جدیدتر بودن شماره نسخه اثبات رفع همهٔ آسیب‌پذیری‌ها نیست؛ هر دو شاخهٔ قدیمی 4.9 هستند.',
        '- جدول‌های پین GXLX از استوک بازیابی و درایور C بازسازی شده است. گزارش اولیهٔ ابزار هنوز state قدیمی «not-yet-compiled» دارد؛ موفقیت ساخت نهایی از آن جدیدتر است، اما هیچ‌کدام تست پین روی برد نیست.',
        '- reset جدید نام compatibleهایی مانند amlogic,reset و amlogic,meson-gxbb-reset را دارد؛ این تطبیق اسمی، برابری رجیسترها و رفتار واقعی برد را ثابت نمی‌کند.',
        '- اصلاح workqueue برای عرض صحیح unsigned long و اصلاح نگارش sectionهای اسمبلی برای assembler جدید اعمال شده است.',
        '- وصلهٔ cgroup برای نام‌های prefixed در mountهای noprefix همراه rollback و حذف alias تطبیق داده شده؛ وصلهٔ qtaguid به علت نبود درایور قابل‌اعمال نیست.',
        'KHADAS_PLACEHOLDER',
        '- گزینه‌های CPU_SPECTRE، HARDEN_BRANCH_PREDICTOR و HARDEN_BRANCH_HISTORY در جدید y هستند؛ اثربخشی روی CPU فعال اندازه‌گیری نشده. RANDOM_TRUST_BOOTLOADER=y نیز فرض اعتماد به entropy بوت‌لودر را تغییر می‌دهد. جدیدتر بودن به‌تنهایی رتبه‌بندی قطعی امنیت نیست.',
        '- SELinux و seccomp در هر دو فعال‌اند؛ وضعیت enforcing، policy، دسترسی روت و پیکربندی واقعی cgroup از کانفیگ قابل استنتاج نیست.',
        '- USER_NS و کنترل‌های حافظه/CPU/PID برای کانتینر اضافه شده‌اند. این تغییرها سطح دسترسی/حمله و سربار بالقوه را نیز تغییر می‌دهند؛ اندازه‌گیری نشده‌اند.',
        '- IPv4/IPv6 iptables NAT/MASQUERADE قابل‌اعمال فعال‌اند؛ NF_TABLES=y به‌تنهایی full nftables نیست. Wi-Fi+hotspot هم‌زمان یا اشتراک اینترنت صرفاً با این گزینه‌ها تضمین نمی‌شود.',
        '- Droidspaces/runtime، systemd جدید، کارایی، دما، مصرف RAM، پایداری و DRM/Widevine آزمایش نشده‌اند.', '',
        '## جمع‌بندی عملی', '',
        'کرنل جدید ساخت موفق ARM32 و جاگیری معتبر دارد و کانفیگ کانتینر از استوک کامل‌تر است. اما از نظر سازگاری Android/vendor، qtaguid، reset، GPU، ویدئو و ماژول‌های وایرلس هنوز جایگزین تأییدشدهٔ استوک نیست. قبل از نصب باید مسیر بازیابی و تست کنترل‌شده، تطبیق ماژول‌ها و تست واقعی دستگاه آماده شود. این مقایسه مجوز فلش نیست.', '',
        '## شواهد و بازتولید', '',
        '- اجرای موفق: https://github.com/amirmasoud15/3/actions/runs/48349364813',
        '- دستور بازتولید در ریشهٔ repository با Python 3 (فقط خواندن؛ خروجی فقط گزارش):', '',
        '```sh', 'python3 tools/compare_stock_arm32_candidate.py --stock-boot /path/to/original/boot.img --output-dir /path/to/report-directory', '```', '',
        '- مرجع stock: `config/stock-boot-profile.json`؛ مرجع موجودی vendor: `config/stock-hardware-profile.json`.',
        '- شواهد ساخت/تغییرات سورس: `deliverables/stock-arm32/` و `ports/stock-arm32-droidspaces/`.',
        '- JSON همراه گزارش هش‌ها و مقادیر دقیق دارد؛ CSV تمام نمادها را دارد. رشته‌های دلخواه پیش از انتشار به SHA256 تبدیل می‌شوند.', '']
    khadas = [x['symbol'][7:] for x in d['source_only'] if x['symbol'].startswith('CONFIG_KHADAS_') and x['value'] == 'y']
    khadas_note = '- گزینه‌های برد دیگر با مقدار y: ' + '، '.join('`'+x+'`' for x in khadas) + '. برای P291 نیازمند بررسی probe/DT هستند؛ فعلاً نه تداخل و نه بی‌خطر بودنشان اثبات شده است.'
    lines = [khadas_note if line == 'KHADAS_PLACEHOLDER' else line for line in lines]
    return '\n'.join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock-boot', required=True, type=Path)
    parser.add_argument('--candidate-dir', type=Path, default=ROOT / 'deliverables/stock-arm32')
    parser.add_argument('--output-dir', required=True, type=Path)
    args = parser.parse_args()
    report, rows = analyze(args.stock_boot.read_bytes(), (args.candidate_dir / 'kernel-ARM32-EXPERIMENTAL.zImage').read_bytes(), args.candidate_dir)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / 'comparison.json').write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n')
    (args.output_dir / 'comparison-fa.md').write_text(render(report))
    stream = io.StringIO(newline='');writer = csv.writer(stream, lineterminator='\n')
    writer.writerow(['symbol', 'stock', 'new', 'status'])
    for row in rows:
        writer.writerow([row['symbol'], '' if row['stock'] is None else json.dumps(row['stock'], ensure_ascii=False), '' if row['new'] is None else json.dumps(row['new'], ensure_ascii=False), row['status']])
    (args.output_dir / 'all-symbols.csv').write_text(stream.getvalue())
    print('Verified both binary configs, all symbol differences and reconstructed whole-boot fit; wrote reports only.')


if __name__ == '__main__':
    main()
