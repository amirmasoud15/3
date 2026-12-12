import gzip
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

import build_android10_arm64_ramdisk_boot as rboot  # noqa: E402
import build_vendor_arm64 as vbuild  # noqa: E402
import patch_android10_arm64_dump as dpatch  # noqa: E402


def make_minimal_elf(bits=64, e_type=2, e_machine=183, pt_types=(1,), needed=()):
    """Synthesize a structurally valid ELF32/ELF64 binary with optional PT_INTERP/PT_DYNAMIC/.dynamic."""
    if bits == 64:
        ehsize = 64
        phentsize = 56
        shentsize = 64
        phoff = ehsize
        dyn_entries = []
        strtab = bytearray(b'\x00')
        for lib in needed:
            off = len(strtab)
            strtab.extend(lib.encode('ascii') + b'\x00')
            dyn_entries.append((1, off))  # DT_NEEDED
        if dyn_entries:
            dyn_entries.append((0, 0))

        phs = bytearray()
        for pt in pt_types:
            phs.extend(struct.pack('<IIQQQQQQ', pt, 5, 0, 0, 0, 0, 0, 8))

        dyn_off = phoff + len(phs)
        dyn_bytes = b''.join(struct.pack('<qQ', t, v) for t, v in dyn_entries)
        str_off = dyn_off + len(dyn_bytes)
        shoff = str_off + len(strtab)

        shs = bytearray()
        if dyn_entries:
            # Section 0: NULL
            shs.extend(b'\x00' * shentsize)
            # Section 1: .dynstr (SHT_STRTAB=3)
            shs.extend(struct.pack('<IIQQQQIIQQ', 0, 3, 0, 0, str_off, len(strtab), 0, 0, 1, 0))
            # Section 2: .dynamic (SHT_DYNAMIC=6, link=1)
            shs.extend(struct.pack('<IIQQQQIIQQ', 0, 6, 0, 0, dyn_off, len(dyn_bytes), 1, 0, 8, 16))
            shnum = 3
        else:
            shoff = 0
            shnum = 0

        ehdr = struct.pack(
            '<16sHHIQQQIHHHHHH',
            b'\x7fELF\x02\x01\x01' + b'\x00' * 9,
            e_type, e_machine, 1, 0, phoff, shoff, 0,
            ehsize, phentsize, len(pt_types), shentsize, shnum, 0,
        )
        return ehdr + bytes(phs) + dyn_bytes + bytes(strtab) + bytes(shs)

    # ELF32
    ehsize = 52
    phentsize = 32
    phoff = ehsize
    phs = bytearray()
    for pt in pt_types:
        phs.extend(struct.pack('<8I', pt, 5, 0, 0, 0, 0, 0, 4))
    ehdr = struct.pack(
        '<16sHHIIIIIHHHHHH',
        b'\x7fELF\x01\x01\x01' + b'\x00' * 9,
        e_type, e_machine, 1, 0, phoff, 0, 0,
        ehsize, phentsize, len(pt_types), 40, 0, 0,
    )
    return ehdr + bytes(phs)


def make_synthetic_stock_boot():
    """Create a synthetic stock boot.img matching GXLX2 2048-page ANDROID! v1 layout."""
    entries = [
        {'name': 'init', 'mode': 0o100750, 'data': make_minimal_elf(bits=32, e_machine=40)},
        {'name': 'init.rc', 'mode': 0o100750, 'data': b'import /init.environ.rc\nimport /init.${ro.zygote}.rc\n'},
        {
            'name': 'init.environ.rc',
            'mode': 0o100750,
            'data': (
                'on early-init\n'
                '    export ANDROID_ROOT /system\n'
                '    export BOOTCLASSPATH /system/framework/legacy.jar\n'
                '    export SYSTEMSERVERCLASSPATH /system/framework/services.jar\n'
            ).encode('utf-8'),
        },
        {'name': 'ueventd.rc', 'mode': 0o100644, 'data': b'/dev/null 0666 root root\n'},
        {'name': 'init.zygote32.rc', 'mode': 0o100750, 'data': b'service zygote /system/bin/app_process32\n'},
        {'name': 'init.recovery.amlogic.rc', 'mode': 0o100750, 'data': b'on early-init\n    insmod /boot/dwc3.ko\nservice console /sbin/sh\n'},
        {'name': 'sbin', 'mode': 0o040750, 'data': b''},
        {'name': 'sbin/charger', 'mode': 0o100750, 'data': make_minimal_elf(bits=32, e_machine=40)},
        {'name': 'sbin/ueventd', 'mode': 0o120750, 'data': b'../init'},
        {'name': 'sbin/watchdogd', 'mode': 0o120750, 'data': b'../init'},
    ]
    cpio = rboot.build_cpio_newc(entries)
    ramdisk_gz = gzip.compress(cpio, compresslevel=6, mtime=0)
    kernel = b'ARM32SYNTH' + b'\x00' * 4096
    second = b'AML_' + b'\x00' * 4092

    hdr = bytearray(2048)
    hdr[:8] = b'ANDROID!'
    struct.pack_into(
        '<9I', hdr, 8,
        len(kernel), 0x1080000,
        len(ramdisk_gz), 0x1000000,
        len(second), 0x10F0000,
        0x01000100, 2048, 1,
    )
    cmdline = b'selinux=1 androidboot.selinux=permissive buildvariant=userdebug'
    hdr[64:64 + len(cmdline)] = cmdline

    def pad(blob):
        rem = len(blob) % 2048
        return blob + (b'\x00' * (2048 - rem) if rem else b'')

    return bytes(hdr) + pad(kernel) + pad(ramdisk_gz) + pad(second)


class TestFirstStageInitC(unittest.TestCase):
    def test_c11_compiles_cleanly_and_host_harness_passes(self):
        src = ROOT / 'ports' / 'android10-arm64' / 'bootstrap' / 'first_stage_init.c'
        self.assertTrue(src.is_file())
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            # 1. Verify full C11 compilation (including main & Linux mount paths)
            obj = td / 'first_stage_init.o'
            res = subprocess.run(
                ['gcc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-D_GNU_SOURCE', '-c', str(src), '-o', str(obj)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)

            # 2. Build and run unit harness with -DFIRST_STAGE_HOST_TEST
            harness_c = td / 'harness.c'
            harness_c.write_text(
                f'#define FIRST_STAGE_HOST_TEST 1\n#include "{src}"\n'
                r'''
#include <assert.h>
int main(void) {
    char tmp_template[] = "/tmp/fsi_test_XXXXXX";
    char *root = mkdtemp(tmp_template);
    assert(root != NULL);

    char dt_root[PATH_MAX], dt_sys[PATH_MAX], dt_ven[PATH_MAX], dt_dis[PATH_MAX];
    assert(join_path2(dt_root, sizeof(dt_root), root, "dt_fstab"));
    assert(join_path2(dt_sys, sizeof(dt_sys), dt_root, "system"));
    assert(join_path2(dt_ven, sizeof(dt_ven), dt_root, "vendor"));
    assert(join_path2(dt_dis, sizeof(dt_dis), dt_root, "vbmeta"));
    mkdir_p(dt_sys, 0755);
    mkdir_p(dt_ven, 0755);
    mkdir_p(dt_dis, 0755);

    FILE *f;
    char p[PATH_MAX];
    assert(join_path2(p, sizeof(p), dt_ven, "status")); f = fopen(p, "w"); fputs("okay", f); fclose(f);
    assert(join_path2(p, sizeof(p), dt_ven, "dev")); f = fopen(p, "w"); fputs("/dev/block/vendor", f); fclose(f);
    assert(join_path2(p, sizeof(p), dt_ven, "type")); f = fopen(p, "w"); fputs("ext4", f); fclose(f);
    assert(join_path2(p, sizeof(p), dt_ven, "mnt_flags")); f = fopen(p, "w"); fputs("ro,barrier=1", f); fclose(f);
    assert(join_path2(p, sizeof(p), dt_ven, "fsmgr_flags")); f = fopen(p, "w"); fputs("wait", f); fclose(f);

    assert(join_path2(p, sizeof(p), dt_sys, "status")); f = fopen(p, "w"); fputs("okay", f); fclose(f);
    assert(join_path2(p, sizeof(p), dt_sys, "dev")); f = fopen(p, "w"); fputs("/dev/block/system", f); fclose(f);
    assert(join_path2(p, sizeof(p), dt_sys, "type")); f = fopen(p, "w"); fputs("ext4", f); fclose(f);
    assert(join_path2(p, sizeof(p), dt_sys, "mnt_flags")); f = fopen(p, "w"); fputs("ro,noatime", f); fclose(f);
    assert(join_path2(p, sizeof(p), dt_sys, "fsmgr_flags")); f = fopen(p, "w"); fputs("wait,nofail", f); fclose(f);

    assert(join_path2(p, sizeof(p), dt_dis, "status")); f = fopen(p, "w"); fputs("disabled", f); fclose(f);
    assert(join_path2(p, sizeof(p), dt_dis, "dev")); f = fopen(p, "w"); fputs("/dev/block/vbmeta", f); fclose(f);

    struct fstab_entry entries[MAX_FSTAB_ENTRIES];
    size_t n = parse_dt_fstab(dt_root, entries, MAX_FSTAB_ENTRIES);
    assert(n == 2);
    assert(strcmp(entries[0].mount_point, "/system") == 0);
    assert((entries[0].mount_flags & MS_RDONLY) != 0);
    assert((entries[0].mount_flags & MS_NOATIME) != 0);
    assert(entries[0].nofail == true);
    assert(strcmp(entries[1].mount_point, "/vendor") == 0);
    assert(entries[1].wait_flag == true);

    char tfstab[PATH_MAX];
    assert(join_path2(tfstab, sizeof(tfstab), root, "fstab.amlogic"));
    f = fopen(tfstab, "w");
    fputs("/dev/block/system /system ext4 ro,barrier=1 wait\n", f);
    fputs("/dev/block/data /data ext4 noatime wait\n", f);
    fclose(f);
    size_t tn = parse_text_fstab(tfstab, entries, MAX_FSTAB_ENTRIES);
    assert(tn == 1);
    assert(strcmp(entries[0].mount_point, "/system") == 0);

    /* Test sysfs block uevent trigger & device symlink construction */
    char sys_blk[PATH_MAX], sys_dev[PATH_MAX], dev_blk[PATH_MAX], uev[PATH_MAX];
    assert(join_path2(sys_blk, sizeof(sys_blk), root, "sys_dev_block_entry"));
    assert(join_path2(sys_dev, sizeof(sys_dev), root, "sys_dev_block"));
    assert(join_path2(dev_blk, sizeof(dev_blk), root, "dev_block"));
    mkdir_p(sys_blk, 0755);
    assert(join_path2(uev, sizeof(uev), sys_blk, "uevent"));
    f = fopen(uev, "w"); fputs("initial\n", f); fclose(f);
    trigger_block_uevents_in_dir(root); /* exercises write_str_file safely */
    /* Populate empty/non-mknod sysfs dir cleanly without CAP_MKNOD */
    mkdir_p(sys_dev, 0755);
    populate_block_nodes_from_sysfs(sys_dev, dev_blk);
    char check_plat[PATH_MAX];
    assert(join_path2(check_plat, sizeof(check_plat), dev_blk, "platform/d0074000.emmc/by-name"));
    struct stat st;
    assert(stat(check_plat, &st) == 0 && S_ISDIR(st.st_mode));
    return 0;
}
''',
                encoding='utf-8',
            )
            exe = td / 'harness'
            comp = subprocess.run(
                ['gcc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-D_GNU_SOURCE', str(harness_c), '-o', str(exe)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(comp.returncode, 0, comp.stderr)
            run = subprocess.run([str(exe)], capture_output=True, text=True, check=False)
            self.assertEqual(run.returncode, 0, run.stderr)


class TestAndroid10Arm64RamdiskAndBoot(unittest.TestCase):
    def test_verify_static_arm64_init_rejects_bad_elfs(self):
        good = make_minimal_elf(bits=64, e_machine=183, pt_types=(1,))
        self.assertEqual(rboot.verify_static_arm64_init(good)['bits'], 64)

        elf32 = make_minimal_elf(bits=32, e_machine=40, pt_types=(1,))
        with self.assertRaises(ValueError):
            rboot.verify_static_arm64_init(elf32)

        dynamic_elf = make_minimal_elf(bits=64, e_machine=183, pt_types=(1, 2, 3))
        with self.assertRaises(ValueError):
            rboot.verify_static_arm64_init(dynamic_elf)

    def test_build_ramdisk_and_16mib_boot_with_real_arm64_deliverables(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            stock_boot = td / 'stock-boot.img'
            stock_boot.write_bytes(make_synthetic_stock_boot())

            init_bin = td / 'init'
            init_bin.write_bytes(make_minimal_elf(bits=64, e_machine=183, pt_types=(1,)))

            q_init_rc = td / 'q-init.rc'
            q_init_rc.write_text(
                'import /init.environ.rc\n'
                'import /init.${ro.zygote}.rc\n'
                'service ueventd /system/bin/ueventd\n'
                '    class core\n',
                encoding='utf-8',
            )

            sys_dir = td / 'sys_rc'
            (sys_dir / 'etc' / 'init' / 'zygote').mkdir(parents=True)
            (sys_dir / 'bin' / 'bootstrap').mkdir(parents=True)
            (sys_dir / 'etc' / 'init' / 'apex-setup.rc').write_text(
                'import /system/etc/init/zygote/init.${ro.zygote}.rc\n', encoding='utf-8'
            )
            (sys_dir / 'etc' / 'init' / 'init.treble-environ.rc').write_text(
                'on early-init\n    export BOOTCLASSPATH /apex/com.android.runtime/javalib/core-oj.jar\n'
                '    export SYSTEMSERVERCLASSPATH /system/framework/services.jar\n',
                encoding='utf-8',
            )
            (sys_dir / 'etc' / 'init' / 'zygote' / 'init.zygote64_32.rc').write_text(
                'service zygote /system/bin/app_process64 -Xzygote /system/bin --zygote --start-system-server\n'
                'service zygote_secondary /system/bin/app_process32 -Xzygote /system/bin --zygote\n',
                encoding='utf-8',
            )
            (sys_dir / 'bin' / 'init').write_bytes(make_minimal_elf(bits=64, e_machine=183))
            (sys_dir / 'bin' / 'ueventd').symlink_to('init')
            (sys_dir / 'bin' / 'app_process64').write_bytes(make_minimal_elf(bits=64, e_machine=183))
            (sys_dir / 'bin' / 'app_process32').write_bytes(make_minimal_elf(bits=32, e_machine=40))
            (sys_dir / 'bin' / 'bootstrap' / 'linker64').write_bytes(make_minimal_elf(bits=64, e_machine=183))

            manifest = json.loads((ROOT / 'deliverables' / 'stock-arm64-4.9.113' / 'manifest.json').read_text(encoding='utf-8'))
            expected_ko_count = manifest['staged_module_count']
            self.assertGreaterEqual(expected_ko_count, 35)

            out_dir = td / 'out'
            report = rboot.build_arm64_android10_ramdisk_and_boot(
                stock_boot_path=stock_boot,
                first_stage_init_path=init_bin,
                q_init_rc_path=q_init_rc,
                deliverables_dir=ROOT / 'deliverables' / 'stock-arm64-4.9.113',
                output_dir=out_dir,
                system_rc_dir=sys_dir,
                allow_synthetic=True,
            )
            self.assertEqual(report['system_binaries_verified']['/bin/ueventd']['symlink_target'], 'init')

            self.assertEqual(report['ramdisk']['elf32_count'], 0)
            self.assertEqual(report['ramdisk']['staged_ko_count'], 0)
            self.assertFalse(report['ramdisk']['include_ramdisk_modules'])
            self.assertEqual(report['ramdisk']['elf64_count'], 1)
            self.assertEqual(report['boot_image']['total_bytes'], 30 * 1024 * 1024)
            self.assertEqual(report['boot_image']['kernel_format'], 'raw-Image')
            self.assertGreater(report['boot_image']['kernel_bytes'], 20 * 1024 * 1024)
            self.assertLessEqual(report['boot_image']['used_padded_bytes'], 30 * 1024 * 1024)
            self.assertFalse(report['ready_for_flash'])

            # Legacy 16 MiB Image.gz mode continues to work when requested explicitly
            out_16m = td / 'out_16m'
            rep_16m = rboot.build_arm64_android10_ramdisk_and_boot(
                stock_boot_path=stock_boot,
                first_stage_init_path=init_bin,
                q_init_rc_path=q_init_rc,
                deliverables_dir=ROOT / 'deliverables' / 'stock-arm64-4.9.113',
                output_dir=out_16m,
                system_rc_dir=sys_dir,
                allow_synthetic=True,
                boot_size=16777216,
                kernel_format='gzip',
            )
            self.assertEqual(rep_16m['boot_image']['total_bytes'], 16777216)
            self.assertEqual(rep_16m['boot_image']['kernel_format'], 'Image.gz')
            self.assertLessEqual(rep_16m['boot_image']['used_padded_bytes'], 16777216)

            packed_cpio = gzip.decompress((out_dir / 'ramdisk-ARM64-android10.cpio.gz').read_bytes())
            entries = {e['name']: e for e in rboot.parse_cpio_newc(packed_cpio)}
            self.assertNotIn('sbin/charger', entries)
            self.assertNotIn('init.zygote32.rc', entries)
            self.assertNotIn('init.recovery.amlogic.rc', entries)
            self.assertEqual(entries['sbin/ueventd']['data'], b'/system/bin/ueventd')
            self.assertEqual(entries['sbin/watchdogd']['data'], b'../init')
            self.assertNotIn(b'import /init.${ro.zygote}.rc', entries['init.rc']['data'])
            self.assertNotIn(b'BOOTCLASSPATH', entries['init.environ.rc']['data'])
            self.assertIn(b'/dev/mali*', entries['ueventd.rc']['data'])
            self.assertIn('fstab.amlogic', entries)
            for req_dir in ('apex', 'debug_ramdisk', 'config', 'mnt/vendor', 'mnt/product', 'mnt/runtime/full/self'):
                self.assertIn(req_dir, entries)
            self.assertNotIn('lib/modules/mali.ko', entries)

            # Optional --include-ramdisk-modules retains full staged ELF64 .ko embedding
            out_with_ko = td / 'out_with_ko'
            rep_ko = rboot.build_arm64_android10_ramdisk_and_boot(
                stock_boot_path=stock_boot,
                first_stage_init_path=init_bin,
                q_init_rc_path=q_init_rc,
                deliverables_dir=ROOT / 'deliverables' / 'stock-arm64-4.9.113',
                output_dir=out_with_ko,
                system_rc_dir=sys_dir,
                allow_synthetic=True,
                include_ramdisk_modules=True,
            )
            self.assertEqual(rep_ko['ramdisk']['staged_ko_count'], expected_ko_count)
            self.assertTrue(rep_ko['ramdisk']['include_ramdisk_modules'])
            self.assertEqual(rep_ko['ramdisk']['elf64_count'], expected_ko_count + 1)
            packed_ko = gzip.decompress((out_with_ko / 'ramdisk-ARM64-android10.cpio.gz').read_bytes())
            self.assertIn('lib/modules/mali.ko', {e['name'] for e in rboot.parse_cpio_newc(packed_ko)})

    def test_read_system_q_files_ext4_ueventd_symlink(self):
        mke2fs = shutil.which('mke2fs') or '/sbin/mke2fs'
        debugfs = shutil.which('debugfs') or '/sbin/debugfs'
        if not (Path(mke2fs).is_file() and Path(debugfs).is_file()):
            self.skipTest('mke2fs/debugfs unavailable')
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            sys_dir = td / 'sys'
            (sys_dir / 'etc' / 'init' / 'zygote').mkdir(parents=True)
            (sys_dir / 'bin' / 'bootstrap').mkdir(parents=True)
            (sys_dir / 'etc' / 'init' / 'apex-setup.rc').write_text(
                'import /system/etc/init/zygote/init.${ro.zygote}.rc\n', encoding='utf-8'
            )
            (sys_dir / 'etc' / 'init' / 'init.treble-environ.rc').write_text(
                'on early-init\n    export BOOTCLASSPATH /apex/a\n    export SYSTEMSERVERCLASSPATH /b\n',
                encoding='utf-8',
            )
            (sys_dir / 'etc' / 'init' / 'zygote' / 'init.zygote64_32.rc').write_text(
                'service zygote /system/bin/app_process64\nservice zygote_secondary /system/bin/app_process32\n',
                encoding='utf-8',
            )
            (sys_dir / 'bin' / 'init').write_bytes(make_minimal_elf(bits=64, e_machine=183))
            (sys_dir / 'bin' / 'ueventd').symlink_to('init')
            (sys_dir / 'bin' / 'app_process64').write_bytes(make_minimal_elf(bits=64, e_machine=183))
            (sys_dir / 'bin' / 'app_process32').write_bytes(make_minimal_elf(bits=32, e_machine=40))
            (sys_dir / 'bin' / 'bootstrap' / 'linker64').write_bytes(make_minimal_elf(bits=64, e_machine=183))

            img = td / 'sys.img'
            subprocess.run(
                [mke2fs, '-t', 'ext4', '-d', str(sys_dir), str(img), '4M'],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            old_path = os.environ.get('PATH', '')
            os.environ['PATH'] = '/sbin:/usr/sbin:' + old_path
            try:
                rcs, bins = rboot.read_system_q_files(system_image=img)
            finally:
                os.environ['PATH'] = old_path
            self.assertIn('/etc/init/apex-setup.rc', rcs)
            self.assertEqual(bins['/bin/ueventd']['symlink_target'], 'init')
            self.assertEqual(bins['/bin/ueventd']['resolved_elf']['bits'], 64)


class TestVendorArm64AndHalScript(unittest.TestCase):
    def test_hal_script_manifest_json(self):
        script = ROOT / 'tools' / 'compile_arm64_vendor_hals.sh'
        res = subprocess.run([str(script), '--print-manifest'], capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertIn('amlogic_gralloc', data['pinned_sources'])
        self.assertIn('lib64/hw/android.hardware.graphics.mapper@2.0-impl-2.1.so', data['compiled_targets'])
        self.assertIn('lib64/egl/libGLES_mali.so', data['prebuilt_targets'])

    def _create_synthetic_vendor_and_overlay(self, root):
        ven = root / 'stock_vendor'
        (ven / 'lib' / 'modules').mkdir(parents=True)
        (ven / 'lib' / 'hw').mkdir(parents=True)
        (ven / 'bin' / 'hw').mkdir(parents=True)
        (ven / 'etc' / 'init' / 'hw').mkdir(parents=True)
        (ven / 'etc' / 'vintf').mkdir(parents=True)
        (ven / 'build.prop').write_text('ro.zygote=zygote32\nro.vndk.version=28\n', encoding='utf-8')
        (ven / 'default.prop').write_text('ro.zygote=zygote32\n', encoding='utf-8')
        (ven / 'lib' / 'modules' / 'old32.ko').write_bytes(make_minimal_elf(bits=32, e_machine=40))
        (ven / 'lib' / 'hw' / 'audio.primary.amlogic.so').write_bytes(make_minimal_elf(bits=32, e_machine=40))
        (ven / 'bin' / 'hw' / 'android.hardware.audio@2.0-service').write_bytes(make_minimal_elf(bits=32, e_machine=40))
        (ven / 'bin' / 'hw' / 'android.hardware.graphics.allocator@2.0-service').write_bytes(make_minimal_elf(bits=32, e_machine=40))
        (ven / 'etc' / 'init' / 'android.hardware.audio@2.0-service.rc').write_text(
            'service vendor.audio-hal-2-0 /vendor/bin/hw/android.hardware.audio@2.0-service\n', encoding='utf-8'
        )
        (ven / 'etc' / 'init' / 'android.hardware.graphics.allocator@2.0-service.rc').write_text(
            'service vendor.gralloc-2-0 /vendor/bin/hw/android.hardware.graphics.allocator@2.0-service\n', encoding='utf-8'
        )
        (ven / 'etc' / 'init' / 'hw' / 'init.amlogic.board.rc').write_text(
            'insmod /vendor/lib/modules/mali.ko\n'
            'insmod /vendor/lib/sl_hdr.ko\n'
            'insmod /vendor/lib/modules/nonexistent_legacy.ko\n',
            encoding='utf-8',
        )
        (ven / 'etc' / 'vintf' / 'manifest.xml').write_text(
            '<manifest version="1.0" type="device">'
            '<hal format="hidl"><name>android.hardware.audio</name><version>4.0</version></hal>'
            '<hal format="hidl"><name>android.hardware.graphics.mapper</name><version>2.1</version></hal>'
            '<hal format="hidl"><name>android.hardware.graphics.allocator</name><version>2.0</version></hal>'
            '</manifest>',
            encoding='utf-8',
        )

        ovl = root / 'overlay'
        for rel in vbuild.REQUIRED_ARM64_HAL_PATHS:
            p = ovl / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            needed = ('libc.so', 'libdl.so', 'liblog.so', 'libc++.so')
            p.write_bytes(make_minimal_elf(bits=64, e_type=3, e_machine=183, pt_types=(1, 2), needed=needed))
        return ven, ovl

    def test_vendor_dual_abi_and_strict_arm64(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            ven, ovl = self._create_synthetic_vendor_and_overlay(td)
            manifest = json.loads((ROOT / 'deliverables' / 'stock-arm64-4.9.113' / 'manifest.json').read_text(encoding='utf-8'))
            expected_ko_count = manifest['staged_module_count']
            self.assertGreaterEqual(expected_ko_count, 35)

            dual_out = td / 'out_dual'
            dual = vbuild.build_vendor_arm64(
                stock_vendor_path=None,
                deliverables_dir=ROOT / 'deliverables' / 'stock-arm64-4.9.113',
                output_dir=dual_out,
                mode='dual-abi',
                hal_overlay_dir=ovl,
                synthetic_vendor_dir=ven,
            )
            audit_d = dual['details']['audit']
            self.assertEqual(audit_d['ko_elf32_count'], 0)
            self.assertEqual(audit_d['ko_elf64_count'], expected_ko_count)
            self.assertGreater(audit_d['elf32_count'], 0)
            self.assertEqual(audit_d['missing_required_arm64_hals'], [])
            self.assertEqual(audit_d['missing_dt_needed_elf64'], {})
            dual_bp = (dual_out / '_synthetic_vendor_dual-abi' / 'build.prop').read_text()
            self.assertIn('ro.zygote=zygote64_32', dual_bp)
            self.assertIn('ro.vendor.product.cpu.abilist=arm64-v8a,armeabi-v7a,armeabi', dual_bp)
            dual_board_rc = (dual_out / '_synthetic_vendor_dual-abi' / 'etc' / 'init' / 'hw' / 'init.amlogic.board.rc').read_text()
            self.assertIn('# [arm64-4.9.113 absent] insmod /vendor/lib/sl_hdr.ko', dual_board_rc)
            self.assertIn('# [arm64-4.9.113 absent] insmod /vendor/lib/modules/nonexistent_legacy.ko', dual_board_rc)

            strict_out = td / 'out_strict'
            strict = vbuild.build_vendor_arm64(
                stock_vendor_path=None,
                deliverables_dir=ROOT / 'deliverables' / 'stock-arm64-4.9.113',
                output_dir=strict_out,
                mode='strict-arm64',
                hal_overlay_dir=ovl,
                synthetic_vendor_dir=ven,
            )
            audit_s = strict['details']['audit']
            self.assertEqual(audit_s['ko_elf32_count'], 0)
            self.assertEqual(audit_s['ko_elf64_count'], expected_ko_count)
            self.assertEqual(audit_s['elf32_count'], 0)
            self.assertEqual(audit_s['missing_required_arm64_hals'], [])
            strict_root = strict_out / '_synthetic_vendor_strict-arm64'
            self.assertFalse((strict_root / 'etc' / 'init' / 'android.hardware.audio@2.0-service.rc').exists())
            self.assertTrue((strict_root / 'etc' / 'init' / 'android.hardware.graphics.allocator@2.0-service.rc').exists())
            self.assertIn('ro.vendor.product.cpu.abilist=arm64-v8a', (strict_root / 'build.prop').read_text())

    def test_vendor_audit_rejects_unresolved_dt_needed(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            ven, ovl = self._create_synthetic_vendor_and_overlay(td)
            broken = ovl / 'lib64' / 'hw' / 'broken.so'
            broken.write_bytes(make_minimal_elf(bits=64, e_type=3, e_machine=183, pt_types=(1, 2), needed=('libnonexistent_missing.so',)))
            with self.assertRaises(ValueError):
                vbuild.build_vendor_arm64(
                    stock_vendor_path=None,
                    deliverables_dir=ROOT / 'deliverables' / 'stock-arm64-4.9.113',
                    output_dir=td / 'out_bad',
                    mode='dual-abi',
                    hal_overlay_dir=ovl,
                    synthetic_vendor_dir=ven,
                )

    def test_optional_overlay_dt_needed_filtering(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            ven, ovl = self._create_synthetic_vendor_and_overlay(td)
            opt = td / 'opt_ovl'
            (opt / 'lib64').mkdir(parents=True)
            # Valid base optional lib depending only on libc.so
            (opt / 'lib64' / 'libopt_base.so').write_bytes(
                make_minimal_elf(bits=64, e_type=3, e_machine=183, pt_types=(1, 2), needed=('libc.so',))
            )
            # Transitive valid lib depending on libopt_base.so
            (opt / 'lib64' / 'libopt_chain.so').write_bytes(
                make_minimal_elf(bits=64, e_type=3, e_machine=183, pt_types=(1, 2), needed=('libopt_base.so', 'liblog.so'))
            )
            # Pie-only lib missing in Android 10 system_lib64_set
            (opt / 'lib64' / 'libpie_only.so').write_bytes(
                make_minimal_elf(bits=64, e_type=3, e_machine=183, pt_types=(1, 2), needed=('libpie_missing_abi.so',))
            )
            # Transitive child of Pie-only lib must also be filtered out cleanly
            (opt / 'lib64' / 'libpie_child.so').write_bytes(
                make_minimal_elf(bits=64, e_type=3, e_machine=183, pt_types=(1, 2), needed=('libpie_only.so',))
            )

            report = vbuild.build_vendor_arm64(
                stock_vendor_path=None,
                deliverables_dir=ROOT / 'deliverables' / 'stock-arm64-4.9.113',
                output_dir=td / 'out_opt',
                mode='dual-abi',
                hal_overlay_dir=ovl,
                optional_media_overlay=opt,
                synthetic_vendor_dir=ven,
            )
            opt_res = report['details']['optional_media_overlay']
            self.assertEqual(sorted(opt_res['applied']), ['lib64/libopt_base.so', 'lib64/libopt_chain.so'])
            self.assertIn('lib64/libpie_only.so', opt_res['skipped_unresolved_dt_needed'])
            self.assertIn('lib64/libpie_child.so', opt_res['skipped_unresolved_dt_needed'])
            self.assertEqual(report['details']['audit']['missing_dt_needed_elf64'], {})

    def test_audit_overlays_against_real_ext4_system(self):
        mke2fs = shutil.which('mke2fs') or '/sbin/mke2fs'
        debugfs = shutil.which('debugfs') or '/sbin/debugfs'
        if not (Path(mke2fs).is_file() and Path(debugfs).is_file()):
            self.skipTest('mke2fs/debugfs unavailable')
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            _, ovl = self._create_synthetic_vendor_and_overlay(td)
            opt = td / 'opt'
            (opt / 'lib64').mkdir(parents=True)
            (opt / 'lib64' / 'libok.so').write_bytes(
                make_minimal_elf(bits=64, e_type=3, e_machine=183, pt_types=(1, 2), needed=('libc.so', 'libvndk_extra.so'))
            )
            (opt / 'lib64' / 'libbad.so').write_bytes(
                make_minimal_elf(bits=64, e_type=3, e_machine=183, pt_types=(1, 2), needed=('libabsent.so',))
            )

            sys_tree = td / 'sys_tree'
            (sys_tree / 'lib64' / 'vndk-29').mkdir(parents=True)
            (sys_tree / 'apex' / 'com.android.runtime.release' / 'lib64' / 'bionic').mkdir(parents=True)
            for lib in ('libdl.so', 'liblog.so', 'libc++.so'):
                (sys_tree / 'lib64' / lib).write_bytes(b'x')
            (sys_tree / 'apex' / 'com.android.runtime.release' / 'lib64' / 'bionic' / 'libc.so').write_bytes(b'x')
            (sys_tree / 'lib64' / 'vndk-29' / 'libvndk_extra.so').write_bytes(b'x')
            sys_img = td / 'sys.img'
            subprocess.run(
                [mke2fs, '-t', 'ext4', '-d', str(sys_tree), str(sys_img), '4M'],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )

            out_dir = td / 'audit_out'
            rep = vbuild.audit_overlays_against_system(
                hal_overlay_dir=ovl,
                optional_media_overlay=opt,
                system_image_path=sys_img,
                output_dir=out_dir,
            )
            self.assertEqual(rep['core_missing_dt_needed'], {})
            self.assertEqual(rep['optional_media_accepted'], ['lib64/libok.so'])
            self.assertIn('lib64/libbad.so', rep['optional_media_skipped_dt_needed'])
            self.assertTrue((out_dir / 'hal-system-audit.json').is_file())


class TestAndroid10Arm64DumpPatcher(unittest.TestCase):
    def _build_synthetic_arm64_boot_img(self, size_bytes, raw_kernel=False):
        # Construct valid ARM64 Image header (magic 'ARMd' at offset 56, 64-bit LE, Amlogic text_offset=0x1080000)
        raw_img = bytearray(65536)
        struct.pack_into('<IIQQQQQQ', raw_img, 0, 0x14000010, 0, 0x1080000, len(raw_img), 0, 0, 0, 0)
        raw_img[56:60] = b'ARM\x64'
        kernel_payload = bytes(raw_img) if raw_kernel else gzip.compress(bytes(raw_img), compresslevel=6, mtime=0)

        init_elf = make_minimal_elf(bits=64, e_type=2, e_machine=183, pt_types=(1,))
        entries = [
            {'name': 'init', 'mode': 0o100750, 'data': init_elf},
            {'name': 'lib', 'mode': 0o040755, 'data': b''},
            {'name': 'lib/modules', 'mode': 0o040755, 'data': b''},
            {'name': 'lib/modules/mali.ko', 'mode': 0o100644, 'data': make_minimal_elf(bits=64, e_type=1, e_machine=183, pt_types=())},
        ]
        ramdisk_gz = gzip.compress(rboot.build_cpio_newc(entries), compresslevel=6, mtime=0)
        second = b'AML_' + b'\x00' * 4092

        hdr = bytearray(2048)
        hdr[:8] = b'ANDROID!'
        struct.pack_into(
            '<9I', hdr, 8,
            len(kernel_payload), 0x1080000,
            len(ramdisk_gz), 0x1000000,
            len(second), 0x10F0000,
            0x01000100, 2048, 1,
        )

        def pad(blob):
            rem = len(blob) % 2048
            return blob + (b'\x00' * (2048 - rem) if rem else b'')

        blob = bytes(hdr) + pad(kernel_payload) + pad(ramdisk_gz) + pad(second)
        if len(blob) > size_bytes:
            raise AssertionError('synthetic boot exceeds size_bytes')
        return blob + b'\x00' * (size_bytes - len(blob))

    def _build_synthetic_mpt_backup(self, path, layout, marker_map):
        total = layout['backup_bytes']
        with path.open('wb') as fh:
            fh.truncate(total)
            for name, payload in marker_map.items():
                part = next(p for p in layout['partitions'] if p['name'] == name)
                fh.seek(part['offset_bytes'])
                fh.write(payload)

            # Write valid Amlogic MPT v01.00.00 (version-1 checksum = sum(words[:10]) * count)
            raw = bytearray()
            for p in layout['partitions']:
                nm = p['name'].encode('ascii')[:16].ljust(16, b'\x00')
                raw.extend(struct.pack('<16sQQI4x', nm, p['size_bytes'], p['offset_bytes'], p['flags']))
            words = struct.unpack('<' + 'I' * (len(raw) // 4), raw)
            checksum = (sum(words[:10]) * len(layout['partitions'])) & 0xffffffff
            hdr = struct.pack('<4s12sII', b'MPT\0', b'01.00.00'.ljust(12, b'\0'), len(layout['partitions']), checksum)
            fh.seek(layout['mpt_offset'])
            fh.write(hdr + raw)

    def test_preflight_and_full_stream_patch(self):
        import hashlib
        mke2fs = shutil.which('mke2fs') or '/sbin/mke2fs'
        debugfs = shutil.which('debugfs') or '/sbin/debugfs'
        e2fsck = shutil.which('e2fsck') or '/sbin/e2fsck'
        tune2fs = shutil.which('tune2fs') or '/sbin/tune2fs'
        if not all(Path(p).is_file() for p in (mke2fs, debugfs, e2fsck, tune2fs)):
            self.skipTest('e2fsprogs unavailable')

        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            # Compact synthetic 20-partition layout preserving all canonical names
            # (data & cache >= 33 MiB for fresh_ext4 minimum)
            names_sizes = [
                ('bootloader', 65536, 0),
                ('reserved', 131072, 0),
                ('cache', 34 * 1024 * 1024, 2),
                ('env', 65536, 0),
                ('logo', 65536, 1),
                ('recovery', 65536, 1),
                ('misc', 65536, 1),
                ('dtbo', 65536, 1),
                ('cri_data', 65536, 2),
                ('param', 65536, 2),
                ('boot', 512 * 1024, 1),
                ('rsv', 65536, 1),
                ('metadata', 65536, 1),
                ('vbmeta', 65536, 1),
                ('tee', 65536, 1),
                ('vendor', 8 * 1024 * 1024, 1),
                ('odm', 65536, 1),
                ('system', 8 * 1024 * 1024, 1),
                ('product', 65536, 1),
                ('data', 34 * 1024 * 1024, 4),
            ]
            cursor = 0
            parts = []
            mpt_offset = None
            for name, sz, fl in names_sizes:
                if name == 'reserved':
                    mpt_offset = cursor
                parts.append({'name': name, 'offset_bytes': cursor, 'size_bytes': sz, 'flags': fl})
                cursor += sz

            layout = {
                'backup_bytes': cursor,
                'mpt_offset': mpt_offset,
                'mpt_version': '01.00.00',
                'partition_count': len(parts),
                'partitions': parts,
            }
            p_map = {p['name']: p for p in parts}

            markers = {
                'bootloader': b'BOOTLDR!' * 100,
                'logo': b'LOGO_BMP' * 100,
                'recovery': b'RECOVERY' * 100,
                'dtbo': b'DTBO_IMG' * 100,
                'vbmeta': b'AVB0_DAT' * 100,
                'misc': b'boot-recovery\x00' + b'M' * 4096,
                'metadata': b'OLD_META' * 100,
                'odm': b'ODM_KEEP' * 100,
            }
            raw_backup = td / 'stock_backup.raw.img'
            self._build_synthetic_mpt_backup(raw_backup, layout, markers)
            gz_backup = td / 'stock_backup.img.gz'
            with raw_backup.open('rb') as src, gzip.open(gz_backup, 'wb', compresslevel=1) as dst:
                shutil.copyfileobj(src, dst)

            prot_md5s = {}
            with raw_backup.open('rb') as fh:
                for k in ('bootloader', 'logo', 'dtbo', 'recovery', 'vbmeta'):
                    fh.seek(p_map[k]['offset_bytes'])
                    prot_md5s[k] = (p_map[k]['size_bytes'], hashlib.md5(fh.read(p_map[k]['size_bytes'])).hexdigest())

            # Create replacement boot, system, and vendor images
            boot_img = td / 'boot-ARM64.img'
            boot_bytes = self._build_synthetic_arm64_boot_img(p_map['boot']['size_bytes'])
            boot_img.write_bytes(boot_bytes)

            sys_tree = td / 'sys_tree'
            (sys_tree / 'bin').mkdir(parents=True)
            (sys_tree / 'bin' / 'app_process64').write_bytes(make_minimal_elf(bits=64, e_type=3, e_machine=183))
            sys_img = td / 'system.img'
            subprocess.run([mke2fs, '-t', 'ext4', '-d', str(sys_tree), str(sys_img), '8M'],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            ven_tree = td / 'ven_tree'
            (ven_tree / 'lib64' / 'egl').mkdir(parents=True)
            (ven_tree / 'lib64' / 'hw').mkdir(parents=True)
            (ven_tree / 'lib' / 'modules').mkdir(parents=True)
            (ven_tree / 'etc').mkdir(parents=True)
            elf64_so = make_minimal_elf(bits=64, e_type=3, e_machine=183)
            (ven_tree / 'lib64' / 'egl' / 'libGLES_mali.so').write_bytes(elf64_so)
            (ven_tree / 'lib64' / 'hw' / 'gralloc.amlogic.so').write_bytes(elf64_so)
            (ven_tree / 'lib64' / 'libamgralloc_ext.so').write_bytes(elf64_so)
            (ven_tree / 'lib' / 'modules' / 'mali.ko').write_bytes(make_minimal_elf(bits=64, e_type=1, e_machine=183, pt_types=()))
            (ven_tree / 'etc' / 'fstab.amlogic').write_text(
                '/dev/block/data /data ext4 noatime,nosuid,nodev wait,check,encryptable=footer,length=-16384,reservedsize=1M\n'
                '/dev/block/cache /cache ext4 noatime,nosuid,nodev wait,check\n',
                encoding='utf-8',
            )
            ven_img = td / 'vendor.img'
            subprocess.run([mke2fs, '-t', 'ext4', '-d', str(ven_tree), str(ven_img), '8M'],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            # 1. Refusing --build-untested without --reset-data-and-cache
            with self.assertRaises(ValueError):
                dpatch.run_patcher(
                    gz_backup, td / 'out_missing_reset', boot_img, sys_img, ven_img,
                    layout=layout, build_untested=True, reset_data_and_cache=False,
                    allow_custom_system=True, protected_md5s=prot_md5s, skip_fs_space_check=True,
                )

            # 2. Refusing symlink input
            sym_in = td / 'sym.img.gz'
            sym_in.symlink_to(gz_backup)
            with self.assertRaises(OSError):
                dpatch.run_patcher(
                    sym_in, td / 'out_sym', boot_img, sys_img, ven_img,
                    layout=layout, build_untested=False, allow_custom_system=True,
                    protected_md5s=prot_md5s, skip_fs_space_check=True,
                )

            # 3. Preflight-only run succeeds without creating dump
            pre_out = td / 'out_preflight'
            pre = dpatch.run_patcher(
                gz_backup, pre_out, boot_img, sys_img, ven_img,
                layout=layout, build_untested=False,
                allow_custom_system=True, protected_md5s=prot_md5s, skip_fs_space_check=True,
            )
            self.assertEqual(pre['status'], 'preflight-passed-no-dump-created')
            self.assertFalse((pre_out / 'android10-arm64-UNTESTED.img.gz').exists())

            # 4. Full stream build with --build-untested + --reset-data-and-cache
            build_out = td / 'out_full'
            rep = dpatch.run_patcher(
                gz_backup, build_out, boot_img, sys_img, ven_img,
                layout=layout, build_untested=True, reset_data_and_cache=True,
                allow_custom_system=True, protected_md5s=prot_md5s, skip_fs_space_check=True,
            )
            self.assertEqual(rep['status'], 'experimental-android10-arm64-dump-created')
            self.assertTrue(rep['full_gzip_roundtrip_verified'])
            self.assertTrue(rep['unchanged_regions_verified'])
            self.assertFalse(rep['ready_for_flash'])
            self.assertFalse(rep['device_tested'])
            self.assertEqual(rep['fresh_filesystems']['data']['optional_crypto_footer_bytes'], 16384)
            self.assertEqual(rep['fresh_filesystems']['data']['reserved_gid'], 1065)

            out_gz = build_out / 'android10-arm64-UNTESTED.img.gz'
            self.assertTrue(out_gz.is_file())
            self.assertTrue((build_out / 'SHA256SUMS').is_file())
            out_raw = gzip.decompress(out_gz.read_bytes())
            self.assertEqual(len(out_raw), layout['backup_bytes'])

            # Check replaced & zeroed vs preserved regions byte-for-byte
            self.assertEqual(out_raw[p_map['boot']['offset_bytes']:p_map['boot']['offset_bytes'] + len(boot_bytes)], boot_bytes)
            self.assertEqual(out_raw[p_map['system']['offset_bytes']:p_map['system']['offset_bytes'] + p_map['system']['size_bytes']], sys_img.read_bytes())
            self.assertEqual(out_raw[p_map['vendor']['offset_bytes']:p_map['vendor']['offset_bytes'] + p_map['vendor']['size_bytes']], ven_img.read_bytes())
            self.assertEqual(out_raw[p_map['metadata']['offset_bytes']:p_map['metadata']['offset_bytes'] + p_map['metadata']['size_bytes']], b'\x00' * p_map['metadata']['size_bytes'])
            misc_off = p_map['misc']['offset_bytes']
            self.assertEqual(out_raw[misc_off:misc_off + 2048], b'\x00' * 2048)
            self.assertEqual(out_raw[misc_off + 2048:misc_off + 4096], b'M' * 2048)
            self.assertEqual(out_raw[p_map['odm']['offset_bytes']:p_map['odm']['offset_bytes'] + len(markers['odm'])], markers['odm'])

    def test_release_manifest_download_pinning_and_sha_verification(self):
        import hashlib
        import io
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            # Untrusted release URL must fail immediately before network access
            with self.assertRaises(ValueError):
                dpatch.download_verified_asset(
                    'https://evil.example.com/boot.img',
                    td / 'boot.img',
                    expected_bytes=10,
                    expected_sha256='0' * 64,
                )

            payload_boot = b'BOOTDATA' * 8
            payload_sys = b'SYSDATA_' * 16
            payload_ven = b'VENDATA_' * 12

            url_map = {
                'https://github.com/amirmasoud15/3/releases/download/android10-arm64-exp-99/boot.img': payload_boot,
                'https://github.com/amirmasoud15/3/releases/download/android10-arm64-exp-99/system.img.xz': payload_sys,
                'https://github.com/amirmasoud15/3/releases/download/android10-arm64-exp-99/vendor.img.xz': payload_ven,
            }
            manifest = {
                'schema_version': 1,
                'release_tag': 'android10-arm64-exp-99',
                'assets': {
                    'boot': {
                        'filename': 'boot.img',
                        'download_url': 'https://github.com/amirmasoud15/3/releases/download/android10-arm64-exp-99/boot.img',
                        'archive_bytes': len(payload_boot),
                        'archive_sha256': hashlib.sha256(payload_boot).hexdigest(),
                        'raw_bytes': len(payload_boot),
                        'raw_sha256': hashlib.sha256(payload_boot).hexdigest(),
                    },
                    'system': {
                        'filename': 'system.img.xz',
                        'download_url': 'https://github.com/amirmasoud15/3/releases/download/android10-arm64-exp-99/system.img.xz',
                        'archive_bytes': len(payload_sys),
                        'archive_sha256': hashlib.sha256(payload_sys).hexdigest(),
                        'raw_bytes': len(payload_sys),
                        'raw_sha256': hashlib.sha256(payload_sys).hexdigest(),
                    },
                    'vendor_dual_abi': {
                        'filename': 'vendor.img.xz',
                        'download_url': 'https://github.com/amirmasoud15/3/releases/download/android10-arm64-exp-99/vendor.img.xz',
                        'archive_bytes': len(payload_ven),
                        'archive_sha256': hashlib.sha256(payload_ven).hexdigest(),
                        'raw_bytes': len(payload_ven),
                        'raw_sha256': hashlib.sha256(payload_ven).hexdigest(),
                    },
                },
            }
            manifest_path = td / 'manifest.json'
            manifest_path.write_text(json.dumps(manifest), encoding='utf-8')

            class FakeResp(io.BytesIO):
                def __init__(self, content, final_url):
                    super().__init__(content)
                    self._url = final_url

                def geturl(self):
                    return self._url

                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    self.close()

            def fake_urlopen(req, timeout=180):
                url = req.full_url
                return FakeResp(url_map[url], 'https://objects.githubusercontent.com/asset/blob')

            cache = td / 'dl_cache'
            with mock.patch('urllib.request.urlopen', side_effect=fake_urlopen):
                b, s, v, parsed = dpatch.acquire_release_inputs(
                    release_manifest=manifest_path,
                    vendor_variant='dual-abi',
                    cache_dir=cache,
                )
            self.assertEqual(b.read_bytes(), payload_boot)
            self.assertEqual(s.read_bytes(), payload_sys)
            self.assertEqual(v.read_bytes(), payload_ven)
            self.assertEqual(parsed['release_tag'], 'android10-arm64-exp-99')

            # Reject unexpected redirect hostname
            with mock.patch(
                'urllib.request.urlopen',
                return_value=FakeResp(b'bad', 'https://untrusted-cdn.example.org/x'),
            ):
                with self.assertRaises(ValueError):
                    dpatch.download_verified_asset(
                        'https://github.com/amirmasoud15/3/releases/download/android10-arm64-exp-99/other.img',
                        td / 'other.img',
                        expected_bytes=3,
                        expected_sha256=hashlib.sha256(b'bad').hexdigest(),
                    )

    def test_standalone_single_file_execution_without_repo_tree(self):
        import hashlib
        import shutil
        import subprocess
        import sys

        repo_layout = json.loads((ROOT / 'config' / 'stock-emmc-layout.json').read_text(encoding='utf-8'))
        for key in ('backup_bytes', 'mpt_offset', 'mpt_version', 'partition_count', 'partitions'):
            self.assertEqual(dpatch.EMBEDDED_STOCK_EMMC_LAYOUT[key], repo_layout[key])

        exp_layout = json.loads((ROOT / 'config' / 'expanded-emmc-layout-30m-2.5g.json').read_text(encoding='utf-8'))
        for key in ('backup_bytes', 'mpt_offset', 'mpt_version', 'partition_count', 'partitions'):
            self.assertEqual(dpatch.EMBEDDED_EXPANDED_EMMC_LAYOUT_30M_2_5G[key], exp_layout[key])

        # Verify raw uncompressed ARM64 Image boot validation & zero-padding of system.img
        with tempfile.TemporaryDirectory() as td:
            raw_boot_p = Path(td) / 'raw_boot.img'
            raw_boot_p.write_bytes(self._build_synthetic_arm64_boot_img(1024 * 1024, raw_kernel=True))
            boot_meta = dpatch.verify_arm64_boot_image(raw_boot_p, 1024 * 1024)
            self.assertFalse(boot_meta['kernel_compressed'])
            self.assertEqual(boot_meta['kernel_raw_bytes'], 65536)

            unpadded = Path(td) / 'small.img'
            unpadded.write_bytes(b'AB' * 2048)
            padded = Path(td) / 'padded.img'
            unpadded_len = dpatch.unpack_image_maybe_xz(
                unpadded, padded, 16384, allow_xz=False, allowed_unpadded_sizes=(4096,)
            )
            self.assertEqual(unpadded_len, 4096)
            self.assertEqual(padded.stat().st_size, 16384)
            self.assertEqual(padded.read_bytes()[4096:], b'\x00' * 12288)
            self.assertEqual(
                hashlib.sha256(padded.read_bytes()[:unpadded_len]).hexdigest(),
                hashlib.sha256(unpadded.read_bytes()).hexdigest(),
            )

        with tempfile.TemporaryDirectory() as td:
            alone = Path(td) / 'patch_android10_arm64_dump.py'
            shutil.copy2(ROOT / 'tools' / 'patch_android10_arm64_dump.py', alone)
            res = subprocess.run(
                [sys.executable, str(alone), '--help'],
                cwd=td,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            self.assertIn('--release-tag', res.stdout)
            layout_res = subprocess.run(
                [sys.executable, '-c', 'import patch_android10_arm64_dump as p; print(p.load_layout()["backup_bytes"])'],
                cwd=td,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(layout_res.returncode, 0, msg=layout_res.stderr)
            self.assertEqual(layout_res.stdout.strip(), '15634268160')


if __name__ == '__main__':
    unittest.main()
