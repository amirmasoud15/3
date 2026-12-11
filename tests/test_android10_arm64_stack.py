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
            self.assertEqual(report['ramdisk']['staged_ko_count'], 39)
            self.assertEqual(report['ramdisk']['elf64_count'], 40)
            self.assertEqual(report['boot_image']['total_bytes'], 16777216)
            self.assertLessEqual(report['boot_image']['used_padded_bytes'], 16777216)
            self.assertFalse(report['ready_for_flash'])

            packed_cpio = gzip.decompress((out_dir / 'ramdisk-ARM64-android10.cpio.gz').read_bytes())
            entries = {e['name']: e for e in rboot.parse_cpio_newc(packed_cpio)}
            self.assertNotIn('sbin/charger', entries)
            self.assertNotIn('init.zygote32.rc', entries)
            self.assertEqual(entries['sbin/ueventd']['data'], b'/system/bin/ueventd')
            self.assertEqual(entries['sbin/watchdogd']['data'], b'../init')
            self.assertNotIn(b'import /init.${ro.zygote}.rc', entries['init.rc']['data'])
            self.assertNotIn(b'BOOTCLASSPATH', entries['init.environ.rc']['data'])
            self.assertIn(b'/dev/mali*', entries['ueventd.rc']['data'])
            self.assertIn('fstab.amlogic', entries)
            self.assertIn('lib/modules/mali.ko', entries)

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
        (ven / 'etc' / 'init' / 'android.hardware.audio@2.0-service.rc').write_text(
            'service vendor.audio-hal-2-0 /vendor/bin/hw/android.hardware.audio@2.0-service\n', encoding='utf-8'
        )
        (ven / 'etc' / 'init' / 'hw' / 'init.amlogic.board.rc').write_text(
            'insmod /vendor/lib/modules/mali.ko\ninsmod /vendor/lib/modules/nonexistent_legacy.ko\n', encoding='utf-8'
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
            self.assertEqual(audit_d['ko_elf64_count'], 39)
            self.assertGreater(audit_d['elf32_count'], 0)
            self.assertEqual(audit_d['missing_required_arm64_hals'], [])
            self.assertEqual(audit_d['missing_dt_needed_elf64'], {})
            self.assertIn('ro.zygote=zygote64_32', (dual_out / '_synthetic_vendor_dual-abi' / 'build.prop').read_text())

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
            self.assertEqual(audit_s['ko_elf64_count'], 39)
            self.assertEqual(audit_s['elf32_count'], 0)
            self.assertEqual(audit_s['missing_required_arm64_hals'], [])
            self.assertFalse((strict_out / '_synthetic_vendor_strict-arm64' / 'etc' / 'init' / 'android.hardware.audio@2.0-service.rc').exists())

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


if __name__ == '__main__':
    unittest.main()
