"""Host verification tests: not an ARM64 kernel build or hardware test."""
import importlib.util
import json
from pathlib import Path
import struct
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT/'tools'/filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


verify = load('kernel_link_verify', 'verify_arm64_kernel_link.py')
edits = load('kernel_edits', 'apply_arm64_kernel_edits.py')


def record(crc, name):
    return struct.pack('<Q', crc)+name.encode().ljust(56, b'\0')


class KernelLinkTests(unittest.TestCase):
    def test_relocatable_kernel_accepts_et_dyn_only_when_configured(self):
        class KernelElf(dict):
            elfclass = 64
            little_endian = True
            def iter_segments(self):
                return iter([{'p_type': 'PT_LOAD', 'p_flags': 5, 'p_vaddr': 0x1000, 'p_memsz': 0x1000}])
        elf = KernelElf(e_machine='EM_AARCH64', e_type='ET_DYN', e_entry=0x1000)
        self.assertTrue(verify.check_vmlinux(elf, True)['executable_entry_checked'])
        with self.assertRaisesRegex(ValueError, 'ELF type'):
            verify.check_vmlinux(elf, False)
        elf['e_type'] = 'ET_EXEC'
        self.assertTrue(verify.check_vmlinux(elf, False)['executable_entry_checked'])

    def test_non_executable_or_wrong_arch_kernel_elf_is_rejected(self):
        class KernelElf(dict):
            elfclass = 64
            little_endian = True
            def iter_segments(self):
                return iter([{'p_type': 'PT_LOAD', 'p_flags': 4, 'p_vaddr': 0x1000, 'p_memsz': 0x1000}])
        elf = KernelElf(e_machine='EM_AARCH64', e_type='ET_EXEC', e_entry=0x1000)
        with self.assertRaisesRegex(ValueError, 'entry'):
            verify.check_vmlinux(elf, True)
        elf['e_machine'] = 'EM_ARM'
        with self.assertRaisesRegex(ValueError, 'AArch64'):
            verify.check_vmlinux(elf, True)

    def test_version_records_must_match_actual_export_crcs(self):
        data = record(0x1234, 'module_layout')+record(0x5678, 'cfg80211_scan_done')
        exported = {'module_layout': 0x1234, 'cfg80211_scan_done': 0x5678}
        self.assertEqual(verify.check_versions(data, exported), set(exported))
        exported['cfg80211_scan_done'] = 0x8765
        with self.assertRaisesRegex(ValueError, 'CRC'):
            verify.check_versions(data, exported)

    def test_empty_truncated_or_duplicate_versions_rejected(self):
        exported = {'module_layout': 1}
        for data in (b'', b'x'*63, record(1, 'module_layout')*2):
            with self.assertRaises(ValueError):
                verify.check_versions(data, exported)

    def test_versioned_layout_and_every_symbol_must_be_exported(self):
        with self.assertRaisesRegex(ValueError, 'layout'):
            verify.check_versions(record(1, 'symbol'), {'symbol': 1})
        with self.assertRaisesRegex(ValueError, 'CRC'):
            verify.check_versions(record(1, 'unknown'), {'module_layout': 1})

    def test_module_symvers_must_include_real_layout_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/'Module.symvers'
            p.write_text('0x1234 module_layout vmlinux EXPORT_SYMBOL\n')
            self.assertEqual(verify.parse_symvers(p), {'module_layout': 0x1234})
            p.write_text('0x1234 module_layout vmlinux\n0x4567 module_layout vmlinux\n')
            with self.assertRaisesRegex(ValueError, 'Conflicting'):
                verify.parse_symvers(p)
            p.write_text('0x1234 other vmlinux\n')
            with self.assertRaisesRegex(ValueError, 'layout'):
                verify.parse_symvers(p)

    def test_kernel_edits_validate_all_preconditions_before_any_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p = root/'driver.c'
            p.write_text('original')
            changes = [{'file': 'driver.c', 'old': 'original', 'new': 'fixed', 'count': 1, 'reason': 'fixture'},
                       {'file': 'driver.c', 'old': 'absent', 'new': 'other', 'count': 1, 'reason': 'fixture'}]
            with self.assertRaisesRegex(ValueError, 'precondition'):
                edits.apply(root, changes)
            self.assertEqual(p.read_text(), 'original')
            report = edits.apply(root, changes[:1])
            self.assertEqual(p.read_text(), 'fixed')
            self.assertEqual(len(report[0]['new_sha256']), 64)

    def test_kernel_edits_reject_escape_and_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'driver.c').write_text('original')
            (root/'alias.c').symlink_to(root/'driver.c')
            for name in ('../escape', '/absolute', 'alias.c'):
                with self.assertRaises(ValueError):
                    edits.apply(root, [{'file': name, 'old': 'original', 'new': 'fixed', 'count': 1, 'reason': 'fixture'}])
            self.assertEqual((root/'driver.c').read_text(), 'original')

    def test_reference_link_evidence_is_crc_verified_but_not_board_approval(self):
        evidence = json.loads((ROOT/'ports/android10-arm64/kernel-link-evidence.json').read_text())
        self.assertEqual(evidence['conclusion'], 'success')
        result = evidence['verification']
        self.assertEqual(result['state'], 'reference-kernel-and-modules-linked-NOT-FOR-FLASH')
        self.assertTrue(result['kernel_release'].endswith('-arena-arm64-ref'))
        self.assertGreater(result['kernel_export_count'], 1000)
        self.assertEqual(set(result['modules']), {'P01', 'P02'})
        for module in result['modules'].values():
            self.assertEqual(module['elf_bits'], 64)
            self.assertEqual(module['machine'], 'EM_AARCH64')
            self.assertTrue(module['vermagic'].startswith(result['kernel_release']+' '))
            self.assertTrue(module['kernel_symbol_crcs_match'])
            self.assertGreater(module['checked_kernel_import_count'], 0)
            self.assertGreaterEqual(module['versioned_symbol_count'], module['checked_kernel_import_count'])
            self.assertFalse(module['board_install_approved'])
            self.assertFalse(module['hardware_tested'])
        for key in ('board_dt_verified', 'android10_runtime_verified', 'hardware_tested',
                    'boot_image_created', 'flash_approved', 'new_arm32_build_performed'):
            self.assertFalse(result[key])
        self.assertEqual(evidence['raw_image_exceeds_stock_boot_partition'],
                         result['Image']['size_bytes'] > evidence['stock_boot_partition_size_bytes'])
        self.assertFalse(evidence['compression_and_boot_packaging_verified'])
        self.assertFalse(evidence['working_dump_modified'])

    def test_reference_profile_never_claims_board_or_arm32_approval(self):
        p = json.loads((ROOT/'ports/android10-arm64/kernel/reference.json').read_text())
        self.assertEqual(p['architecture'], 'arm64')
        self.assertEqual(p['localversion'], '-arena-arm64-ref')
        self.assertIn('CONFIG_MODVERSIONS=y', p['required_config'])
        self.assertIn('CONFIG_ANDROID_BINDER_IPC_32BIT=y', p['forbidden_config'])
        for name in ('exact_board_configuration_verified', 'dtb_built_or_verified',
                     'boot_image_packaged', 'flash_approved', 'arm32_build_verified'):
            self.assertFalse(p[name])


if __name__ == '__main__':
    unittest.main()
