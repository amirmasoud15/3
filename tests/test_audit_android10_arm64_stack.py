import gzip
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
sys.path.insert(0, str(ROOT / 'tests'))

import audit_android10_arm64_stack as aaudit  # noqa: E402
import test_android10_arm64_stack as stack_tests  # noqa: E402


class TestAuditAndroid10Arm64Stack(unittest.TestCase):
    def test_parse_fstab_and_rc_helpers(self):
        fstab = (
            "# comment\n"
            "/dev/block/metadata /metadata ext4 noatime,nosuid wait\n"
            "/dev/block/data /data ext4 noatime wait,encryptable=footer\n"
        )
        entries = aaudit.parse_fstab_text(fstab)
        self.assertEqual([e['mount_point'] for e in entries], ['/metadata', '/data'])
        self.assertIn('encryptable=footer', entries[1]['fs_mgr_flags'])

        rc = (
            "import /init.usb.rc\n"
            "on fs\n"
            "    insmod /vendor/lib/modules/mali.ko\n"
            "    mount_all /vendor/etc/fstab.amlogic\n"
            "service apexd /system/bin/apexd\n"
            "    class core\n"
            "    critical\n"
        )
        parsed = aaudit.parse_rc_file('test:/init.rc', rc)
        self.assertEqual(parsed['imports'][0]['target'], '/init.usb.rc')
        self.assertEqual(parsed['insmods'][0]['path'], '/vendor/lib/modules/mali.ko')
        self.assertTrue(parsed['services'][0]['critical'])

    def test_audit_stack_end_to_end_synthetic_ext4(self):
        mke2fs = shutil.which('mke2fs') or '/sbin/mke2fs'
        debugfs = shutil.which('debugfs') or '/sbin/debugfs'
        if not (Path(mke2fs).is_file() and Path(debugfs).is_file()):
            self.skipTest('mke2fs/debugfs unavailable')

        old_path = os.environ.get('PATH', '')
        os.environ['PATH'] = '/sbin:/usr/sbin:' + old_path
        try:
            with tempfile.TemporaryDirectory() as td:
                td = Path(td)
                boot_p = td / 'boot.img'
                # Build synthetic boot with valid ARM64 Image header
                img_hdr = bytearray(64)
                struct.pack_into('<QQQ', img_hdr, 8, 0x1080000, 0x2000000, 0)
                img_hdr[56:60] = b'ARM\x64'
                k_gz = gzip.compress(bytes(img_hdr), mtime=0)
                base_boot = stack_tests.make_synthetic_stock_boot()
                # Replace kernel with gzipped ARM64 Image
                parts = aaudit.rboot.unpack_stock_boot_header_and_sections(base_boot)
                cpio = parts['ramdisk_cpio']
                ramdisk_gz = gzip.compress(cpio, mtime=0)
                boot_bytes, _ = aaudit.rboot.pack_arm64_boot_image(
                    parts['raw_header_template'], k_gz, ramdisk_gz, parts['second']
                )
                boot_p.write_bytes(boot_bytes)

                # System ext4
                sys_dir = td / 'sys'
                (sys_dir / 'etc' / 'selinux' / 'mapping').mkdir(parents=True)
                (sys_dir / 'etc' / 'init').mkdir(parents=True)
                (sys_dir / 'bin').mkdir(parents=True)
                (sys_dir / 'etc' / 'prop.default').write_text('ro.build.version.sdk=29\n', encoding='utf-8')
                (sys_dir / 'build.prop').write_text('ro.treble.enabled=true\n', encoding='utf-8')
                (sys_dir / 'etc' / 'selinux' / 'plat_sepolicy.cil').write_text('(type init)\n', encoding='utf-8')
                (sys_dir / 'etc' / 'selinux' / 'mapping' / '28.0.cil').write_text('', encoding='utf-8')
                (sys_dir / 'etc' / 'init' / 'apex-setup.rc').write_text('on fs\n    symlink /system/product /product\n', encoding='utf-8')
                (sys_dir / 'bin' / 'apexd').write_bytes(stack_tests.make_minimal_elf(bits=64, e_machine=183))
                sys_img = td / 'system.img'
                subprocess.run([mke2fs, '-t', 'ext4', '-d', str(sys_dir), str(sys_img), '8M'], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

                # Vendor ext4
                ven_dir = td / 'ven'
                (ven_dir / 'etc' / 'selinux').mkdir(parents=True)
                (ven_dir / 'etc' / 'init' / 'hw').mkdir(parents=True)
                (ven_dir / 'lib' / 'modules').mkdir(parents=True)
                (ven_dir / 'build.prop').write_text('ro.zygote=zygote64_32\nro.vndk.version=28\n', encoding='utf-8')
                (ven_dir / 'etc' / 'selinux' / 'plat_sepolicy_vers.txt').write_text('28.0\n', encoding='utf-8')
                (ven_dir / 'etc' / 'selinux' / 'vendor_sepolicy.cil').write_text('', encoding='utf-8')
                (ven_dir / 'etc' / 'selinux' / 'plat_pub_versioned.cil').write_text('', encoding='utf-8')
                (ven_dir / 'etc' / 'fstab.amlogic').write_text(
                    '/dev/block/metadata /metadata ext4 noatime wait\n'
                    '/dev/block/data /data ext4 noatime wait,encryptable=footer\n',
                    encoding='utf-8',
                )
                (ven_dir / 'etc' / 'init' / 'hw' / 'init.amlogic.rc').write_text(
                    'on fs\n    mount_all /vendor/etc/fstab.amlogic\n    insmod /vendor/lib/modules/missing.ko\n',
                    encoding='utf-8',
                )
                ven_img = td / 'vendor.img'
                subprocess.run([mke2fs, '-t', 'ext4', '-d', str(ven_dir), str(ven_img), '8M'], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

                # Product ext4 overriding ro.zygote!
                prod_dir = td / 'prod'
                prod_dir.mkdir()
                (prod_dir / 'build.prop').write_text('ro.zygote=zygote32\n', encoding='utf-8')
                prod_img = td / 'product.img'
                subprocess.run([mke2fs, '-t', 'ext4', '-d', str(prod_dir), str(prod_img), '4M'], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

                report = aaudit.audit_stack(boot_p, sys_img, ven_img, product_path=prod_img, run_secilc=False)
                self.assertEqual(report['properties']['final_key_props']['ro.zygote'], 'zygote32')
                summaries = [f['summary'] for f in report['findings']]
                self.assertTrue(any('metadata' in s for s in summaries))
                self.assertTrue(any('ro.zygote' in s for s in summaries))
                self.assertTrue(any('insmod' in s for s in summaries))
                self.assertTrue(any('apex' in s for s in summaries))
                self.assertFalse(any(f['stage'] == 'uboot_bootm_gunzip' for f in report['findings']))

                # Verify uboot_bootm_gunzip size thresholds (28 MiB MEDIUM, 34 MiB FATAL)
                for sz, exp_sev in ((28 * 1024 * 1024, 'MEDIUM'), (34 * 1024 * 1024, 'FATAL')):
                    struct.pack_into('<Q', img_hdr, 16, sz)
                    big_gz = gzip.compress(bytes(img_hdr) + b'\x00' * (sz - len(img_hdr)), mtime=0)
                    big_boot, _ = aaudit.rboot.pack_arm64_boot_image(
                        parts['raw_header_template'], big_gz, ramdisk_gz, parts['second'],
                        boot_size=64 * 1024 * 1024, kernel_format='gz',
                    )
                    big_p = td / f'boot_{sz}.img'
                    big_p.write_bytes(big_boot)
                    big_rep = aaudit.audit_stack(big_p, sys_img, ven_img, product_path=prod_img, run_secilc=False)
                    gunzip_f = [f for f in big_rep['findings'] if f['stage'] == 'uboot_bootm_gunzip']
                    self.assertEqual([f['severity'] for f in gunzip_f], [exp_sev])
        finally:
            os.environ['PATH'] = old_path


if __name__ == '__main__':
    unittest.main()
