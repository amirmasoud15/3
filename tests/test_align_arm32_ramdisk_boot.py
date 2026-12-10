import hashlib
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

import align_arm32_ramdisk_boot as aligner  # noqa: E402
import stock_boot_audit as sba  # noqa: E402


def _make_elf32_exec(e_machine=40, e_type=2, with_interp=False, dt_needed_count=0):
    """Build a minimal valid ELF32 little-endian executable/PIE for tests."""
    ehdr_size = 52
    phdr_size = 32
    phdrs = []
    extra = bytearray()
    ph_count = (1 if with_interp else 0) + (1 if dt_needed_count else 0)
    data_off = ehdr_size + ph_count * phdr_size

    if with_interp:
        interp_bytes = b'/system/bin/linker\x00'
        off = data_off + len(extra)
        extra.extend(interp_bytes)
        phdrs.append(struct.pack('<8I', 3, off, 0, 0, len(interp_bytes), len(interp_bytes), 4, 1))

    if dt_needed_count:
        off = data_off + len(extra)
        dyn = bytearray()
        for i in range(dt_needed_count):
            dyn.extend(struct.pack('<iI', 1, 16 + i * 8))
        dyn.extend(struct.pack('<iI', 0, 0))
        extra.extend(dyn)
        phdrs.append(struct.pack('<8I', 2, off, 0, 0, len(dyn), len(dyn), 6, 4))

    ehdr = (
        b'\x7fELF\x01\x01\x01' + bytes(9)
        + struct.pack(
            '<HHIIIIIHHHHHH',
            e_type, e_machine, 1, 0x10000,
            ehdr_size if ph_count else 0, 0, 0, ehdr_size,
            phdr_size, ph_count, 40, 0, 0,
        )
    )
    return ehdr + b''.join(phdrs) + bytes(extra)


def _make_elf32_ko(vermagic='4.9.y SMP preempt mod_unload modversions ARMv7 ',
                   include_symtab=True, include_versions=True,
                   debug_padding=0, e_machine=40, e_type=1):
    """Build a minimal valid ELF32 ET_REL .ko with .modinfo, .symtab, __versions."""
    modinfo = (
        f'license=GPL\x00depends=\x00vermagic={vermagic}\x00'.encode('utf-8')
    )
    sections = []
    if include_symtab:
        sections.append(('.symtab', 2, bytes(32)))
    if include_versions:
        sections.append(('__versions', 1, bytes(64)))
    sections.append(('.modinfo', 1, modinfo))
    if debug_padding:
        sections.append(('.debug_info', 1, b'\xaa' * debug_padding))

    shstrtab = bytearray(b'\x00')
    name_offsets = {}
    for name, _, _ in sections + [('.shstrtab', 3, b'')]:
        name_offsets[name] = len(shstrtab)
        shstrtab.extend(name.encode('ascii') + b'\x00')

    sections.append(('.shstrtab', 3, bytes(shstrtab)))
    shnum = 1 + len(sections)
    ehdr_size = 52
    shoff_start = ehdr_size
    blob = bytearray(ehdr_size)
    shdrs = [struct.pack('<10I', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)]
    for name, sh_type, content in sections:
        off = len(blob)
        blob.extend(content)
        shdrs.append(struct.pack('<10I', name_offsets[name], sh_type, 0, 0, off, len(content), 0, 0, 4, 0))
    shoff = len(blob)
    for shdr in shdrs:
        blob.extend(shdr)

    struct.pack_into(
        '<16sHHIIIIIHHHHHH',
        blob,
        0,
        b'\x7fELF\x01\x01\x01' + bytes(9),
        e_type, e_machine, 1, 0,
        0, shoff, 0, ehdr_size,
        32, 0, 40, shnum, shnum - 1,
    )
    return bytes(blob)


def _sample_init_rc():
    return (
        'on early-init\n'
        '    start ueventd\n'
        '    restorecon /postinstall\n'
        '\n'
        'on init\n'
        '    mount cgroup none /acct nodev noexec nosuid cpuacct\n'
        '    mount cgroup none /dev/memcg nodev noexec nosuid memory\n'
        '    mount cgroup none /dev/stune nodev noexec nosuid schedtune\n'
        '    mount cgroup none /dev/cpuctl nodev noexec nosuid cpu\n'
        '    mount cpuset none /dev/cpuset nodev noexec nosuid\n'
        '    mount cgroup2 cg2_bpf /dev/cg2_bpf nodev noexec nosuid\n'
        '    mount bpf bpf /sys/fs/bpf nodev noexec nosuid\n'
        '    chown root net_bw_acct /proc/net/xt_qtaguid/ctrl\n'
        '    chown root net_bw_stats /proc/net/xt_qtaguid/stats\n'
        '    chmod 0644 /dev/xt_qtaguid\n'
        '\n'
        'on post-fs\n'
        '    mount rootfs rootfs / remount bind ro\n'
    ).encode('utf-8')


def _build_synthetic_stock_boot(cmdline='selinux=1 androidboot.selinux=permissive androidboot.dtbo_idx=0 buildvariant=userdebug',
                                zimage_size=4096):
    page = 2048
    align = lambda n: (n + page - 1) // page * page

    # Minimal uImage wrapping ARM32 zImage + gzipped kernel_raw with IKCFG for stock_boot_audit compatibility
    import gzip as _gz
    inner_raw = b'Linux version 4.9.y (test)\n\x00IKCFG_ST' + _gz.compress(b'CONFIG_ARM=y\n') + b'IKCFG_ED'
    gz_payload = _gz.compress(inner_raw)
    zimage = bytearray(max(zimage_size, 128 + len(gz_payload)))
    zimage[36:40] = aligner.ZIMAGE_ARM32_MAGIC
    zimage[128:128 + len(gz_payload)] = gz_payload
    fields = [aligner.UIMAGE_MAGIC, 0, 0, len(zimage), 0x1080000, 0x1080000, zlib.crc32(zimage), 5, 2, 2, 0, b'Linux-4.9.113'.ljust(32, b'\0')]
    hdr = bytearray(struct.pack('>7I4B32s', *fields))
    struct.pack_into('>I', hdr, 4, zlib.crc32(hdr))
    kernel = bytes(hdr) + bytes(zimage)

    init_elf = _make_elf32_exec()
    entries = [
        {'name': 'init', 'mode': 0o100755, 'uid': 0, 'gid': 0, 'nlink': 1, 'mtime': 0, 'devmajor': 0, 'devminor': 0, 'rdevmajor': 0, 'rdevminor': 0, 'data': init_elf},
        {'name': 'init.rc', 'mode': 0o100750, 'uid': 0, 'gid': 0, 'nlink': 1, 'mtime': 0, 'devmajor': 0, 'devminor': 0, 'rdevmajor': 0, 'rdevminor': 0, 'data': _sample_init_rc()},
        {'name': 'init.environ.rc', 'mode': 0o100750, 'uid': 0, 'gid': 0, 'nlink': 1, 'mtime': 0, 'devmajor': 0, 'devminor': 0, 'rdevmajor': 0, 'rdevminor': 0, 'data': b''},
        {'name': 'init.zygote32.rc', 'mode': 0o100750, 'uid': 0, 'gid': 0, 'nlink': 1, 'mtime': 0, 'devmajor': 0, 'devminor': 0, 'rdevmajor': 0, 'rdevminor': 0, 'data': b''},
        {'name': 'init.usb.rc', 'mode': 0o100750, 'uid': 0, 'gid': 0, 'nlink': 1, 'mtime': 0, 'devmajor': 0, 'devminor': 0, 'rdevmajor': 0, 'rdevminor': 0, 'data': b''},
        {'name': 'init.usb.configfs.rc', 'mode': 0o100750, 'uid': 0, 'gid': 0, 'nlink': 1, 'mtime': 0, 'devmajor': 0, 'devminor': 0, 'rdevmajor': 0, 'rdevminor': 0, 'data': b''},
        {'name': 'ueventd.rc', 'mode': 0o100644, 'uid': 0, 'gid': 0, 'nlink': 1, 'mtime': 0, 'devmajor': 0, 'devminor': 0, 'rdevmajor': 0, 'rdevminor': 0, 'data': b''},
        {'name': 'vendor', 'mode': 0o040755, 'uid': 0, 'gid': 0, 'nlink': 2, 'mtime': 0, 'devmajor': 0, 'devminor': 0, 'rdevmajor': 0, 'rdevminor': 0, 'data': b''},
        {'name': 'bin', 'mode': 0o120644, 'uid': 0, 'gid': 0, 'nlink': 1, 'mtime': 0, 'devmajor': 0, 'devminor': 0, 'rdevmajor': 0, 'rdevminor': 0, 'data': b'/system/bin'},
    ]
    ramdisk = aligner.gzip_deterministic(aligner.build_cpio_newc(entries))

    # Minimal valid FDT header so stock_boot_audit parses second area too
    fdt_body = b'\x00' * 128
    second = struct.pack('>10I', 0xD00DFEED, 128, 40, 40, 40, 0, 17, 16, 0, 0) + fdt_body[40:]

    header = bytearray(page)
    header[:8] = b'ANDROID!'
    struct.pack_into('<10I', header, 8, len(kernel), 0x1080000, len(ramdisk), 0x1000000, len(second), 0xF00000, 0x100, page, 1, 0x12000128)
    header[64:576] = cmdline.encode('ascii').ljust(512, b'\0')
    digest = hashlib.sha1()
    for part in (kernel, ramdisk, second):
        digest.update(part)
        digest.update(struct.pack('<I', len(part)))
    digest.update(struct.pack('<I', 0))
    header[576:608] = digest.digest() + bytes(12)
    struct.pack_into('<IQI', header, 1632, 0, 0, 1648)

    img = bytearray(header)
    for part in (kernel, ramdisk, second):
        img.extend(part)
        img.extend(bytes(align(len(part)) - len(part)))
    img.extend(bytes(aligner.LIMIT - len(img)))
    return bytes(img), bytes(zimage), init_elf


class AlignArm32RamdiskBootTest(unittest.TestCase):
    def test_cpio_roundtrip_preserves_entries_and_512_padding(self):
        entries = [
            {'name': 'dir', 'mode': 0o040755, 'uid': 0, 'gid': 0, 'nlink': 2, 'mtime': 0, 'devmajor': 0, 'devminor': 0, 'rdevmajor': 0, 'rdevminor': 0, 'data': b''},
            {'name': 'dir/file', 'mode': 0o100644, 'uid': 0, 'gid': 0, 'nlink': 1, 'mtime': 0, 'devmajor': 0, 'devminor': 0, 'rdevmajor': 0, 'rdevminor': 0, 'data': b'hello-world'},
            {'name': 'sym', 'mode': 0o120644, 'uid': 0, 'gid': 0, 'nlink': 1, 'mtime': 0, 'devmajor': 0, 'devminor': 0, 'rdevmajor': 0, 'rdevminor': 0, 'data': b'/target'},
        ]
        blob = aligner.build_cpio_newc(entries)
        self.assertEqual(len(blob) % 512, 0)
        parsed = aligner.parse_cpio_newc(blob)
        self.assertEqual(
            [(e['name'], e['mode'], e['data']) for e in parsed],
            [(e['name'], e['mode'], e['data']) for e in entries],
        )

    def test_verify_static_arm32_init_checks(self):
        static_exec = _make_elf32_exec(e_machine=40, e_type=2)
        info = aligner.verify_static_arm32_init(static_exec)
        self.assertFalse(info['has_interp'])
        self.assertEqual(info['dynamic_needed_count'], 0)

        with self.assertRaisesRegex(ValueError, 'PT_INTERP'):
            aligner.verify_static_arm32_init(_make_elf32_exec(with_interp=True))
        with self.assertRaisesRegex(ValueError, 'DT_NEEDED'):
            aligner.verify_static_arm32_init(_make_elf32_exec(dt_needed_count=1))
        with self.assertRaisesRegex(ValueError, 'EM_ARM'):
            aligner.verify_static_arm32_init(_make_elf32_exec(e_machine=183))

    def test_verify_kernel_module_requires_symtab_versions_and_vermagic(self):
        good = _make_elf32_ko()
        meta = aligner.verify_kernel_module(good, 'test.ko', expected_release='4.9.y')
        self.assertTrue(meta['vermagic'].startswith('4.9.y '))

        with self.assertRaisesRegex(ValueError, r'\.symtab'):
            aligner.verify_kernel_module(_make_elf32_ko(include_symtab=False), 'nostrip.ko')
        with self.assertRaisesRegex(ValueError, '__versions'):
            aligner.verify_kernel_module(_make_elf32_ko(include_versions=False), 'nocrc.ko')
        with self.assertRaisesRegex(ValueError, 'does not start with release'):
            aligner.verify_kernel_module(good, 'test.ko', expected_release='4.9.337')

    def test_collect_modules_rejects_conflicting_duplicates_and_runs_strip_unneeded(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            dir_a = td_path / 'a'
            dir_b = td_path / 'b'
            out_dir = td_path / 'out'
            dir_a.mkdir()
            dir_b.mkdir()
            ko_a = _make_elf32_ko(debug_padding=1024)
            (dir_a / 'sample.ko').write_bytes(ko_a)
            # Identical copy in dir_b is allowed; conflicting copy fails.
            (dir_b / 'sample.ko').write_bytes(ko_a)

            fake_strip = td_path / 'fake-strip'
            clean_ko = _make_elf32_ko(debug_padding=0)
            fake_strip.write_text(
                '#!/usr/bin/env python3\n'
                'import sys\n'
                'from pathlib import Path\n'
                'assert sys.argv[1] == "--strip-unneeded"\n'
                f'Path(sys.argv[2]).write_bytes({clean_ko!r})\n'
            )
            os.chmod(fake_strip, 0o755)
            old_path = os.environ.get('PATH', '')
            try:
                os.environ['PATH'] = f'{td_path}:{old_path}'
                prepped = aligner.collect_and_prepare_modules([dir_a, dir_b], out_dir, strip_tool='fake-strip', expected_release='4.9.y')
            finally:
                os.environ['PATH'] = old_path

            self.assertEqual(len(prepped), 1)
            self.assertLess(prepped[0]['stripped_bytes'], prepped[0]['unstripped_bytes'])

            (dir_b / 'sample.ko').write_bytes(_make_elf32_ko(debug_padding=16))
            with self.assertRaisesRegex(ValueError, 'Duplicate conflicting module'):
                aligner.collect_and_prepare_modules([dir_a, dir_b], out_dir, strip_tool='none')

    def test_align_init_rc_and_cmdline_rules(self):
        aligned_rc, inserted = aligner.align_init_rc(_sample_init_rc(), add_module_overlay=True)
        self.assertIn('    ' + aligner.MODULE_OVERLAY_MOUNT, aligned_rc.decode('utf-8').splitlines())
        self.assertEqual(len(inserted), 3)

        # Anchor placement check: must appear inside on early-init after restorecon /postinstall
        lines = aligned_rc.decode('utf-8').splitlines()
        self.assertLess(lines.index('    restorecon /postinstall'), lines.index('    ' + aligner.MODULE_OVERLAY_MOUNT))
        self.assertLess(lines.index('    ' + aligner.MODULE_OVERLAY_MOUNT), lines.index('on init'))

        with self.assertRaisesRegex(ValueError, 'already contains'):
            aligner.align_init_rc(aligned_rc, add_module_overlay=True)

        bad_rc = _sample_init_rc().replace(b'mount cgroup2 cg2_bpf /dev/cg2_bpf nodev noexec nosuid\n', b'')
        with self.assertRaisesRegex(ValueError, 'missing expected lines'):
            aligner.align_init_rc(bad_rc)

        s, a, field = aligner.align_cmdline(b'androidboot.selinux=permissive buildvariant=userdebug'.ljust(512, b'\0'))
        self.assertEqual(a, 'androidboot.selinux=permissive buildvariant=userdebug swapaccount=1')
        self.assertEqual(len(field), 512)
        _, a2, _ = aligner.align_cmdline(field)
        self.assertEqual(a2, a)

        with self.assertRaisesRegex(ValueError, 'cgroup_disable='):
            aligner.align_cmdline(b'androidboot.selinux=permissive cgroup_disable=memory'.ljust(512, b'\0'))

    def test_align_and_pack_roundtrip_readback_and_size_guard(self):
        stock_boot, zimage, init_elf = _build_synthetic_stock_boot()
        vmlinux_hdr = _make_elf32_exec(e_machine=40, e_type=2)
        with tempfile.TemporaryDirectory() as td:
            mdir = Path(td) / 'mods'
            mdir.mkdir()
            (mdir / 'mali.ko').write_bytes(_make_elf32_ko())
            (mdir / 'wlan_mt76x8_sdio.ko').write_bytes(_make_elf32_ko())

            packed, report = aligner.align_and_pack(
                stock_boot,
                zimage,
                vmlinux_hdr,
                [mdir],
                strip_tool='none',
                expected_release='4.9.y',
            )
            self.assertEqual(len(packed), aligner.LIMIT)
            self.assertTrue(report['readback_verified'])
            self.assertTrue(report['stock_init_preserved'])
            self.assertTrue(report['stock_multidtb_preserved'])
            self.assertTrue(report['module_overlay_active'])
            self.assertEqual(report['staged_module_count'], 2)
            self.assertIn('swapaccount=1', report['cmdline_aligned'])
            self.assertFalse(report['ready_for_flash'])

            # Corrupt packed SHA-1 ID and ensure readback verification catches it.
            tampered = bytearray(packed)
            tampered[576] ^= 0xFF
            with self.assertRaisesRegex(ValueError, 'SHA-1 boot ID'):
                aligner.verify_aligned_boot(
                    bytes(tampered),
                    stock_boot,
                    zimage,
                    [{'name': 'mali.ko', 'stripped_sha256': report['staged_modules'][0]['stripped_sha256']}],
                    report['ramdisk']['stock_init_sha256'],
                    report['cmdline_aligned'],
                )

            # Confirm stock_boot_audit can parse our packed image cleanly.
            out_img = Path(td) / 'aligned.img'
            out_img.write_bytes(packed)
            audit = sba.audit(out_img)
            self.assertEqual(audit['boot_bytes'], aligner.LIMIT)
            self.assertTrue(audit['kernel']['uimage_header_crc_verified'])
            self.assertTrue(audit['kernel']['uimage_payload_crc_verified'])
            self.assertEqual(audit['ramdisk']['init']['sha256'], report['ramdisk']['stock_init_sha256'])

            # Also verify CLI entrypoint (`main()`) via subprocess with --utsrelease-header and --allow-fixture.
            boot_in = Path(td) / 'stock.img'
            zimg_in = Path(td) / 'zImage'
            vmlinux_in = Path(td) / 'vmlinux'
            uts_in = Path(td) / 'utsrelease.h'
            cli_out = Path(td) / 'cli-aligned.img'
            cli_rep = Path(td) / 'cli-report.json'
            boot_in.write_bytes(stock_boot)
            zimg_in.write_bytes(zimage)
            vmlinux_in.write_bytes(vmlinux_hdr)
            uts_in.write_text('#define UTS_RELEASE "4.9.113"\n#define UTS_RELEASEY "4.9.y"\n')
            self.assertEqual(aligner.parse_utsrelease_header(uts_in), ('4.9.113', '4.9.y'))
            uts_vanilla = Path(td) / 'utsrelease-vanilla.h'
            uts_vanilla.write_text('#define UTS_RELEASE "4.9.337"\n')
            self.assertEqual(aligner.parse_utsrelease_header(uts_vanilla), ('4.9.337', '4.9.337'))
            res = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / 'tools/align_arm32_ramdisk_boot.py'),
                    '--boot', str(boot_in),
                    '--zimage', str(zimg_in),
                    '--vmlinux', str(vmlinux_in),
                    '--module-dir', str(mdir),
                    '--strip-tool', 'none',
                    '--utsrelease-header', str(uts_in),
                    '--output', str(cli_out),
                    '--report', str(cli_rep),
                    '--allow-fixture',
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            self.assertEqual(cli_out.read_bytes(), packed)
            import json as _json
            rep_data = _json.loads(cli_rep.read_text())
            self.assertEqual(rep_data['uts_release'], '4.9.113')
            self.assertEqual(rep_data['expected_kernel_release'], '4.9.y')

            # Oversized kernel must raise without truncation.
            with self.assertRaisesRegex(ValueError, 'exceeds 16 MiB'):
                oversized = bytearray(16 * 1024 * 1024)
                oversized[36:40] = aligner.ZIMAGE_ARM32_MAGIC
                aligner.align_and_pack(stock_boot, bytes(oversized), vmlinux_hdr, [mdir], strip_tool='none')

    def test_workflow_wires_align_boot_and_preserves_existing_artifact(self):
        wf = (ROOT / '.github/workflows/stock-arm32-droidspaces-kernel.yml').read_text()
        self.assertIn('tools/align_arm32_ramdisk_boot.py', wf)
        self.assertIn('arm-linux-gnueabi-strip', wf)
        self.assertIn('Aligned-ARM32-boot-image-EXPERIMENTAL-NOT-FOR-FLASH', wf)
        self.assertIn('Stock-derived-ARM32-kernel-comparison-NOT-FOR-FLASH', wf)
        self.assertIn('boot-ARM32-EXPERIMENTAL-NOT-FOR-FLASH.img', wf)


if __name__ == '__main__':
    unittest.main()
