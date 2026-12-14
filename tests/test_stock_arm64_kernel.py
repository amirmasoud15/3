import gzip
import hashlib
import io
import json
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

import align_arm32_ramdisk_boot as align_common  # noqa: E402
import build_clean_lineage_kernel_repo as bcl  # noqa: E402
import build_ddbr_arm64_boot_from_git as ddbr64  # noqa: E402
import patch_emmc_boot_dump as emmc_patch  # noqa: E402
import stock_arm64_kernel as arm64_k  # noqa: E402


def _make_synthetic_arm64_image_gz(text_offset=0x01080000, size=65536):
    raw = bytearray(size)
    struct.pack_into('<QQQ', raw, 8, text_offset, size, 0)
    raw[56:60] = b'ARM\x64'
    return align_common.gzip_deterministic(bytes(raw))


def _make_synthetic_elf64_vmlinux():
    hdr = bytearray(64)
    hdr[0:6] = b'\x7fELF\x02\x01'
    hdr[6] = 1
    struct.pack_into('<HH', hdr, 16, 3, 183)  # ET_DYN (KASLR), EM_AARCH64
    return bytes(hdr)


def _make_synthetic_elf64_ko(name='test_mod.ko', release='4.9.113', symbol='printk', crc=0x12345678,
                             include_symtab=True, include_versions=True):
    modinfo = (
        f'name={name[:-3]}\0'
        f'vermagic={release} SMP preempt mod_unload modversions aarch64\0'
        'license=GPL\0'
        'depends=\0'
    ).encode('utf-8')
    versions = struct.pack('<Q56s', crc, symbol.encode('ascii')) if include_versions else b''
    strtab = b'\0' + symbol.encode('ascii') + b'\0'
    symtab = struct.pack('<IBBHQQ', 1, 0x10, 0, 0, 0, 0) if include_symtab else b''

    sec_specs = [('', 0, 0, 0, 0, b''), ('.modinfo', 1, 0, 0, 0, modinfo)]
    if include_versions:
        sec_specs.append(('__versions', 1, 0, 0, 0, versions))
    strtab_idx = len(sec_specs)
    sec_specs.append(('.strtab', 3, 0, 0, 0, strtab))
    if include_symtab:
        sec_specs.append(('.symtab', 2, strtab_idx, 24, 0, symtab))
    shstr_idx = len(sec_specs)

    shstr_buf = bytearray(b'\0')
    name_offsets = []
    for sname, *_ in sec_specs:
        name_offsets.append(len(shstr_buf) if sname else 0)
        if sname:
            shstr_buf.extend(sname.encode('ascii') + b'\0')
    shstr_name_off = len(shstr_buf)
    shstr_buf.extend(b'.shstrtab\0')
    name_offsets.append(shstr_name_off)
    sec_specs.append(('.shstrtab', 3, 0, 0, 0, bytes(shstr_buf)))

    out = bytearray(64)
    sec_headers = []
    for idx, (_sname, stype, slink, sentsize, sinfo, payload) in enumerate(sec_specs):
        off = len(out) if payload else 0
        out.extend(payload)
        while len(out) % 8:
            out.append(0)
        sec_headers.append(struct.pack('<IIQQQQIIQQ', name_offsets[idx], stype, 0, 0, off, len(payload), slink, sinfo, 8, sentsize))

    e_shoff = len(out)
    for sh in sec_headers:
        out.extend(sh)

    out[0:6] = b'\x7fELF\x02\x01'
    out[6] = 1
    struct.pack_into('<HHIQQQIHHHHHH', out, 16, 1, 183, 1, 0, 0, e_shoff, 0, 64, 0, 0, 64, len(sec_specs), shstr_idx)
    return bytes(out)


def _make_synthetic_stock_boot():
    page = 2048
    init_elf = bytearray(128)
    init_elf[0:6] = b'\x7fELF\x01\x01'
    struct.pack_into('<HHIIIIIHHHHHH', init_elf, 16, 2, 40, 1, 0x10000, 0, 0, 0, 52, 32, 0, 40, 0, 0)
    init_rc = (
        '\n'.join(align_common.REQUIRED_INIT_RC_LINES[:6])
        + '\non early-init\n    restorecon /postinstall\n'
        + '\n'.join(align_common.REQUIRED_INIT_RC_LINES[6:])
        + '\n'
    ).encode('utf-8')
    entries = [
        {'name': n, 'mode': 0o100755 if n == 'init' else 0o100644, 'uid': 0, 'gid': 0, 'nlink': 1, 'mtime': 0,
         'devmajor': 0, 'devminor': 0, 'rdevmajor': 0, 'rdevminor': 0,
         'data': bytes(init_elf) if n == 'init' else init_rc if n == 'init.rc' else b'ok\n'}
        for n in ('init', 'init.rc', 'init.environ.rc', 'init.zygote32.rc', 'init.usb.rc', 'init.usb.configfs.rc', 'ueventd.rc', 'vendor')
    ]
    ramdisk_gz = align_common.gzip_deterministic(align_common.build_cpio_newc(entries))
    zimage = b'\x00' * 36 + bytes.fromhex('18286f01') + b'\x00' * 1024
    uhdr = bytearray(struct.pack('>7I4B32s', 0x27051956, 0, 0, len(zimage), 0x01080000, 0x01080000, zlib.crc32(zimage), 5, 2, 2, 0, b'stock-arm32'))
    struct.pack_into('>I', uhdr, 4, zlib.crc32(uhdr))
    kernel = bytes(uhdr) + zimage
    second = b'\xd0\x0d\xfe\xed' + b'\x00' * 124
    cmdline = b'androidboot.selinux=permissive console=ttyS0,115200'.ljust(512, b'\0')

    hdr = bytearray(page)
    hdr[0:8] = b'ANDROID!'
    struct.pack_into('<10I', hdr, 8, len(kernel), 0x01080000, len(ramdisk_gz), 0x01000000, len(second), 0x00F00000, 0x00000100, page, 1, 0)
    hdr[64:576] = cmdline
    struct.pack_into('<IQI', hdr, 1632, 0, 0, 1648)
    d = hashlib.sha1()
    for part in (kernel, ramdisk_gz, second):
        d.update(part)
        d.update(struct.pack('<I', len(part)))
    d.update(struct.pack('<I', 0))
    hdr[576:608] = d.digest() + bytes(12)

    align = lambda n: (n + page - 1) // page * page
    buf = bytearray(hdr)
    for part in (kernel, ramdisk_gz, second):
        buf.extend(part)
        buf.extend(bytes(align(len(part)) - len(part)))
    buf.extend(bytes(16777216 - len(buf)))
    return bytes(buf)


class StockArm64KernelTests(unittest.TestCase):
    def test_merge_stock_onto_arm64_base_preserves_64bit_and_excludes_arm32_only(self):
        base = {
            'CONFIG_64BIT': 'y',
            'CONFIG_ARM64': 'y',
            'CONFIG_COMPAT': 'y',
            'CONFIG_PHYS_ADDR_T_64BIT': 'y',
            'CONFIG_ARM64_CRYPTO': 'y',
            'CONFIG_CRYPTO_SHA1_ARM64_CE': 'y',
            'CONFIG_UEVENT_HELPER_PATH': '"/sbin/hotplug"',
        }
        stock = {
            'CONFIG_ARM': 'y',
            'CONFIG_ARM64_A32': 'y',
            'CONFIG_HIGHMEM': 'y',
            'CONFIG_PHYS_ADDR_T_64BIT': 'n',
            'CONFIG_ARM_UNWIND': 'y',
            'CONFIG_AMLOGIC_VPU': 'y',
            'CONFIG_USB_VIDEO_CLASS': 'y',
            'CONFIG_DEBUG_INFO': 'n',
        }
        additions = {
            'CONFIG_OVERLAY_FS': 'y',
            'CONFIG_NAMESPACES': 'y',
            'CONFIG_USER_NS': 'y',
            'CONFIG_AMLOGIC_PINCTRL_MESON_GXLX': 'y',
            'CONFIG_UEVENT_HELPER_PATH': '""',
        }
        merged = arm64_k.merge_stock_onto_arm64_base(base, stock, additions)
        self.assertEqual(merged['CONFIG_64BIT'], 'y')
        self.assertEqual(merged['CONFIG_ARM64'], 'y')
        self.assertEqual(merged['CONFIG_PHYS_ADDR_T_64BIT'], 'y')
        self.assertEqual(merged['CONFIG_COMPAT'], 'y')
        self.assertEqual(merged['CONFIG_CRYPTO_SHA1_ARM64_CE'], 'y')
        self.assertNotIn('CONFIG_ARM', merged)
        self.assertNotIn('CONFIG_ARM64_A32', merged)
        self.assertNotIn('CONFIG_HIGHMEM', merged)
        self.assertNotIn('CONFIG_ARM_UNWIND', merged)
        self.assertEqual(merged['CONFIG_AMLOGIC_VPU'], 'y')
        self.assertEqual(merged['CONFIG_USB_VIDEO_CLASS'], 'y')
        self.assertEqual(merged['CONFIG_DEBUG_INFO'], 'n')
        self.assertEqual(merged['CONFIG_OVERLAY_FS'], 'y')
        self.assertEqual(merged['CONFIG_ANDROID_BINDER_IPC_32BIT'], 'n')
        self.assertEqual(merged['CONFIG_LOCALVERSION'], '""')
        self.assertEqual(merged['CONFIG_UEVENT_HELPER_PATH'], '""')

    def test_verify_arm64_module_and_reject_broken_variants(self):
        ko = _make_synthetic_elf64_ko()
        meta = arm64_k.verify_arm64_module(ko, 'test_mod.ko', expected_release='4.9.113')
        self.assertIn('aarch64', meta['vermagic'])
        self.assertEqual(meta['versioned_symbol_count'], 1)

        parsed = arm64_k.module_metadata_arm64(ko)
        self.assertEqual(parsed['versioned_symbols'], {'printk': '0x12345678'})
        self.assertEqual(parsed['undefined_global_or_weak_symbols'], ['printk'])

        with self.assertRaisesRegex(ValueError, 'symtab'):
            arm64_k.verify_arm64_module(_make_synthetic_elf64_ko(include_symtab=False), 'bad.ko')
        with self.assertRaisesRegex(ValueError, '__versions'):
            arm64_k.verify_arm64_module(_make_synthetic_elf64_ko(include_versions=False), 'bad.ko')
        with self.assertRaisesRegex(ValueError, 'does not start with release'):
            arm64_k.verify_arm64_module(ko, 'test_mod.ko', expected_release='4.9.337')

    def test_verify_arm64_image_gz_and_reject_uimage_wrapper(self):
        img_gz = _make_synthetic_arm64_image_gz()
        meta = arm64_k.verify_arm64_image_gz(img_gz)
        self.assertEqual(meta['text_offset'], 0x01080000)

        raw_img = gzip.decompress(img_gz)
        raw_meta = arm64_k.verify_arm64_raw_image(raw_img)
        self.assertEqual(raw_meta['text_offset'], 0x01080000)

        unpacked_raw, info_raw = arm64_k.unpack_arm64_kernel_payload(raw_img)
        self.assertFalse(info_raw['compressed'])
        self.assertEqual(unpacked_raw, raw_img)

        unpacked_gz, info_gz = arm64_k.unpack_arm64_kernel_payload(img_gz)
        self.assertTrue(info_gz['compressed'])
        self.assertEqual(unpacked_gz, raw_img)

        uimage_wrapped = b'\x27\x05\x19\x56' + b'\x00' * 60 + img_gz
        with self.assertRaisesRegex(ValueError, 'no uImage wrapper'):
            arm64_k.verify_arm64_image_gz(uimage_wrapped)
        with self.assertRaisesRegex(ValueError, 'missing ARMd magic'):
            arm64_k.unpack_arm64_kernel_payload(uimage_wrapped)

    def test_align_and_pack_arm64_and_ddbr_git_roundtrip(self):
        stock_boot = _make_synthetic_stock_boot()
        img_gz = _make_synthetic_arm64_image_gz()
        vmlinux_hdr = _make_synthetic_elf64_vmlinux()
        ko_bytes = _make_synthetic_elf64_ko(name='wlan_mt76x8_sdio.ko')

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mod_dir = tmp_path / 'mods'
            mod_dir.mkdir()
            (mod_dir / 'wlan_mt76x8_sdio.ko').write_bytes(ko_bytes)

            assembled, report = arm64_k.align_and_pack_arm64(
                stock_boot_bytes=stock_boot,
                image_gz_bytes=img_gz,
                vmlinux_elf_bytes=vmlinux_hdr,
                module_dirs=[mod_dir],
                strip_tool='none',
                expected_release='4.9.113',
            )
            self.assertTrue(report['readback_verified'])
            self.assertEqual(report['staged_module_count'], 1)
            self.assertEqual(report['architecture'], 'arm64')

            # Confirm patch_emmc_boot_dump validates raw-Image.gz ARM64 boot cleanly
            parsed = emmc_patch.parse_and_validate_boot_image(assembled, arch='arm64')
            self.assertEqual(parsed['kernel_arch'], 'arm64')

            # Confirm raw uncompressed ARM64 Image + 30 MiB boot_limit packs & validates cleanly
            boot_30m = 30 * 1024 * 1024
            raw_assembled, raw_report = arm64_k.align_and_pack_arm64(
                stock_boot_bytes=stock_boot,
                image_gz_bytes=img_gz,
                vmlinux_elf_bytes=vmlinux_hdr,
                module_dirs=[mod_dir],
                strip_tool='none',
                expected_release='4.9.113',
                pack_raw_image=True,
                boot_limit=boot_30m,
            )
            self.assertEqual(len(raw_assembled), boot_30m)
            self.assertEqual(raw_report['boot_partition_bytes'], boot_30m)
            self.assertIn('raw uncompressed Image', raw_report['kernel_format'])
            parsed_raw = emmc_patch.parse_and_validate_boot_image(raw_assembled, arch='arm64', boot_limit=boot_30m)
            self.assertEqual(parsed_raw['kernel_arch'], 'arm64')

            # Confirm build_ddbr_arm64_boot_from_git reproduces byte-for-byte identical boot.img
            deliv = tmp_path / 'deliverables'
            deliv.mkdir()
            (deliv / 'kernel-ARM64-EXPERIMENTAL.Image.gz').write_bytes(img_gz)
            (deliv / 'vmlinux-elf64-header.bin').write_bytes(vmlinux_hdr)
            (deliv / 'utsrelease.h').write_text('#define UTS_RELEASE "4.9.113"\n', encoding='utf-8')
            mod_tar = deliv / 'modules-ARM64-stripped.tar.gz'
            with tarfile.open(mod_tar, 'w:gz') as tf:
                info = tarfile.TarInfo('lib/modules/wlan_mt76x8_sdio.ko')
                info.size = len(ko_bytes)
                tf.addfile(info, io.BytesIO(ko_bytes))
            (deliv / 'aligned-boot-report.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
            manifest = {
                'architecture': 'arm64',
                'kernel_version': '4.9.113',
                'vermagic_prefix': '4.9.113',
                'kernel_file': 'kernel-ARM64-EXPERIMENTAL.Image.gz',
                'kernel_sha256': arm64_k.sha256_bytes(img_gz),
                'modules_archive': 'modules-ARM64-stripped.tar.gz',
                'modules_archive_sha256': ddbr64.ddbr_a32.sha256_file(mod_tar),
                'utsrelease_header': 'utsrelease.h',
                'utsrelease_header_sha256': ddbr64.ddbr_a32.sha256_file(deliv / 'utsrelease.h'),
                'vmlinux_header': 'vmlinux-elf64-header.bin',
                'vmlinux_header_sha256': arm64_k.sha256_bytes(vmlinux_hdr),
                'boot_report': 'aligned-boot-report.json',
                'boot_report_sha256': ddbr64.ddbr_a32.sha256_file(deliv / 'aligned-boot-report.json'),
                'expected_aligned_boot_sha256': report['boot_sha256'],
            }
            (deliv / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')
            stock_boot_path = tmp_path / 'stock.img'
            stock_boot_path.write_bytes(stock_boot)
            out_boot = tmp_path / 'rebuilt-arm64.img'

            res = ddbr64.build_arm64_from_git(
                deliverables_dir=deliv,
                boot_input_path=stock_boot_path,
                boot_output_path=out_boot,
                allow_fixture=True,
            )
            self.assertEqual(res['reconstructed_boot_sha256'], report['boot_sha256'])
            self.assertEqual(out_boot.read_bytes(), assembled)

    def test_clean_lineage_arm64_repo_pipeline_mock(self):
        snapshot_dir = ROOT / 'source/stock-arm32-4.9.113'
        manifest = json.loads((snapshot_dir / 'SOURCE-MANIFEST.json').read_text(encoding='utf-8'))

        # Verify ARM64 repo generation builds 6 commits without arch/arm/ edits and tracks 64-bit external tree
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            upstream = tmp_path / 'upstream'
            upstream.mkdir()
            (upstream / '.gitignore').write_text('.*\n*.o\n*.bin\n!.gitignore\n', encoding='utf-8')
            (upstream / 'arch/arm64/configs').mkdir(parents=True)
            (upstream / 'arch/arm64/configs/meson64_defconfig').write_text('CONFIG_ARM64=y\n', encoding='utf-8')
            for row in manifest['kernel_files']:
                if row['change'] == 'modified' and not row['path'].startswith('arch/arm/'):
                    t = upstream / row['path']
                    t.parent.mkdir(parents=True, exist_ok=True)
                    t.write_text('VERSION = 4\nPATCHLEVEL = 9\nSUBLEVEL = 113\n' if row['path'] == 'Makefile' else '/* up */\n', encoding='utf-8')
            subprocess.run(['git', '-C', str(upstream), 'init', '-q'], check=True)
            subprocess.run(['git', '-C', str(upstream), 'add', '-A', '-f'], check=True)
            env = bcl._git_env('Upstream', 'upstream@example.org', '2024-01-01T00:00:00Z')
            subprocess.run(['git', '-C', str(upstream), 'commit', '-q', '-m', 'upstream base'], env=env, check=True)

            ext_cache = tmp_path / 'ext-cache'
            for pid in ('bluetooth', 'media', 'mali', 'wifi', 'tb_detect', 'hdr10_tmo_alg'):
                (ext_cache / pid).mkdir(parents=True)
                (ext_cache / pid / 'Makefile').write_text('all:\n', encoding='utf-8')
            (ext_cache / 'tb_detect/64bit').mkdir(parents=True)
            (ext_cache / 'tb_detect/64bit/tbff_fwalg_20190322.o_shipped').write_bytes(b'\x7fELF')

            defcfg = tmp_path / 'gxlx2_p291_droidspaces_arm64_defconfig'
            defcfg.write_text('CONFIG_ARM64=y\nCONFIG_COMPAT=y\n', encoding='utf-8')

            repo_dir = tmp_path / 'repo-arm64'
            bundle = tmp_path / 'arm64.bundle'
            res = bcl.build_clean_lineage_repo(
                repo_dir=repo_dir,
                arch='arm64',
                source_mode='snapshot',
                upstream_kernel_dir=upstream,
                snapshot_dir=snapshot_dir,
                external_cache=ext_cache,
                defconfig_path=defcfg,
                bundle_output=bundle,
                verify_bare_push=True,
            )
            self.assertTrue(res['ok'])
            self.assertEqual(res['branch'], 'lineage-4.9-gxlx2-arm64')
            self.assertEqual(len(res['commits']), 5)
            self.assertTrue((repo_dir / 'arch/arm64/configs/gxlx2_p291_droidspaces_arm64_defconfig').is_file())
            self.assertTrue((repo_dir / 'build_gxlx2_arm64_49113.sh').is_file())
            tracked = subprocess.check_output(['git', '-C', str(repo_dir), 'ls-files', '--', 'external-modules'], text=True).splitlines()
            self.assertIn('external-modules/tb_detect/64bit/tbff_fwalg_20190322.o_shipped', tracked)
            c1_files = subprocess.check_output(['git', '-C', str(repo_dir), 'diff-tree', '--no-commit-id', '--name-only', '-r', res['commits'][0]['sha']], text=True).splitlines()
            self.assertFalse(any(f.startswith('arch/arm/') for f in c1_files))
