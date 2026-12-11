import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from probe_arm32_external_drivers import git_blob_sha
from probe_arm32_qtaguid import (
    SOURCE_FILES, OBJECTS, BASELINE_FILES, baseline, check_config,
    compile_command, defined_global_symbols, staged_sources,
)

CONFIG = '''CONFIG_ARM=y
# CONFIG_ARM64 is not set
CONFIG_NETFILTER_XT_MATCH_SOCKET=y
# CONFIG_NETFILTER_XT_MATCH_OWNER is not set
# CONFIG_NETFILTER_XT_MATCH_QTAGUID is not set
'''


class QtaguidObjectProbeTests(unittest.TestCase):
    def sources(self, root):
        rows = []
        for name in sorted(SOURCE_FILES):
            data = ('fixture source ' + name).encode()
            file = root / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(data)
            rows.append({'path': name, 'bytes': len(data), 'git_blob': git_blob_sha(data),
                         'sha256': hashlib.sha256(data).hexdigest()})
        return rows

    def test_sources_are_removed_even_if_compilation_raises(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            kernel, prepared = root / 'kernel', root / 'prepared'
            rows = self.sources(prepared)
            kernel.mkdir()
            (kernel / 'Makefile').write_text('unchanged original build graph')
            with self.assertRaisesRegex(RuntimeError, 'compile failure'):
                with staged_sources(kernel, prepared, rows):
                    self.assertTrue(all((kernel / name).is_file() for name in SOURCE_FILES))
                    raise RuntimeError('compile failure')
            self.assertTrue(all(not (kernel / name).exists() for name in SOURCE_FILES))
            self.assertEqual((kernel / 'Makefile').read_text(), 'unchanged original build graph')

    def test_no_existing_source_is_overwritten_and_preflight_is_atomic(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            kernel, prepared = root / 'kernel', root / 'prepared'
            rows = self.sources(prepared)
            target = kernel / rows[-1]['path']
            target.parent.mkdir(parents=True)
            target.write_bytes(b'original')
            with self.assertRaisesRegex(ValueError, 'overwrite'):
                with staged_sources(kernel, prepared, rows): self.fail('must not enter')
            self.assertEqual(target.read_bytes(), b'original')
            self.assertTrue(all(not (kernel / row['path']).exists() for row in rows[:-1]))

    def test_tampering_and_extra_source_paths_rejected_before_copy(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            kernel, prepared = root / 'kernel', root / 'prepared'
            rows = self.sources(prepared)
            (prepared / rows[-1]['path']).write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'identity mismatch'):
                with staged_sources(kernel, prepared, rows): self.fail('must not enter')
            self.assertFalse(kernel.exists())
            with self.assertRaisesRegex(ValueError, 'source file set'):
                with staged_sources(kernel, prepared, rows + [rows[0]]): self.fail('must not enter')

    def test_probe_never_enables_qtaguid_or_builds_kernel_image(self):
        check_config(CONFIG)
        for old, new in [
            ('CONFIG_ARM=y', '# CONFIG_ARM is not set'),
            ('# CONFIG_NETFILTER_XT_MATCH_QTAGUID is not set', 'CONFIG_NETFILTER_XT_MATCH_QTAGUID=y'),
            ('# CONFIG_NETFILTER_XT_MATCH_OWNER is not set', 'CONFIG_NETFILTER_XT_MATCH_OWNER=y'),
            ('CONFIG_NETFILTER_XT_MATCH_SOCKET=y', 'CONFIG_NETFILTER_XT_MATCH_SOCKET=m'),
        ]:
            with self.subTest(new=new), self.assertRaises(ValueError): check_config(CONFIG.replace(old, new))
        command = compile_command(Path('/kernel'), Path('/out'))
        self.assertEqual(command[-2:], list(OBJECTS))
        self.assertNotIn('zImage', command)
        self.assertNotIn('modules', command)
        self.assertFalse(any('CONFIG_NETFILTER_XT_MATCH_QTAGUID=' in value for value in command))

    def test_symbol_preflight_includes_global_definitions_not_undefined_or_locals(self):
        symbols = defined_global_symbols('printk T 80001000 20\nhelper W 80002000 8\nabs A 1\nmissing U\nlocal t 80003000 8\n')
        self.assertEqual(symbols, {'printk', 'helper', 'abs'})

    def test_baseline_detects_changes_in_kernel_config_symbols_and_image(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in BASELINE_FILES:
                file = root / name
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_bytes(name.encode())
            before = baseline(root)
            (root / 'arch/arm/boot/zImage').write_bytes(b'changed image')
            after = baseline(root)
            self.assertNotEqual(before, after)
            self.assertEqual(before['.config'], after['.config'])

    def test_manifest_uses_reviewed_real_files_and_original_bool_only_driver(self):
        report = json.loads((ROOT / 'config/stock-arm32-qtaguid-source-review.json').read_text())
        self.assertEqual({row['path'] for row in report['candidate']['files']}, SOURCE_FILES)
        self.assertIn('bool NETFILTER_XT_MATCH_QTAGUID', report['candidate']['original_kconfig'])
        self.assertFalse(report['candidate']['unloading_supported_by_original_source'])
        self.assertFalse(report['droidspaces_patch_review']['blind_application_accepted'])


if __name__ == '__main__':
    unittest.main()
