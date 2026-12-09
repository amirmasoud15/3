"""Fault injection for isolation/cleanup, with no kernel build or network access."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import probe_arm32_qtaguid as probe
from probe_arm32_external_drivers import git_blob_sha

CONFIG = '''CONFIG_ARM=y
# CONFIG_ARM64 is not set
CONFIG_NETFILTER_XT_MATCH_SOCKET=y
# CONFIG_NETFILTER_XT_MATCH_OWNER is not set
# CONFIG_NETFILTER_XT_MATCH_QTAGUID is not set
'''


class QtaguidCandidateProbeIsolationTests(unittest.TestCase):
    def setup_probe(self, root):
        kernel, out, work = (root / name for name in ('kernel', 'out', 'work'))
        kernel.mkdir()
        (kernel / 'Makefile').write_text('untouched kernel build graph')
        data = {name: b'fixture' for name in probe.SOURCE_FILES}
        edits = json.loads((ROOT / 'ports/stock-arm32-droidspaces/qtaguid-lifetime-edits.json').read_text())
        data['net/netfilter/xt_qtaguid.c'] = edits[0]['old'].encode()
        rows = [{'path': name, 'bytes': len(content), 'git_blob': git_blob_sha(content),
                 'sha256': hashlib.sha256(content).hexdigest()} for name, content in sorted(data.items())]
        for name in probe.BASELINE_FILES:
            target = out / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b'fixture baseline')
        (out / '.config').write_text(CONFIG)
        header = bytearray(52)
        header[:6] = b'\x7fELF\x01\x01'
        struct.pack_into('<HH', header, 16, 2, 40)
        (out / 'vmlinux').write_bytes(header)

        def prepare_fixture(source, destination):
            for name, content in data.items():
                target = destination / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(content)
        review = {'candidate': {'repository': 'fixture/not-fetched', 'commit': 'fixture', 'files': rows}}
        return kernel, out, work, review, edits, prepare_fixture

    def test_candidate_sources_removed_on_compile_failure_and_timeout(self):
        for timeout in (False, True):
            with self.subTest(timeout=timeout), tempfile.TemporaryDirectory() as directory:
                kernel, out, work, review, edits, prepared = self.setup_probe(Path(directory))
                report = {}

                def compile_fixture(*args, **kwargs):
                    self.assertEqual((kernel / edits[0]['file']).read_text(), edits[0]['new'])
                    self.assertNotIn('GH_TOKEN', kwargs['env'])
                    if timeout:
                        raise subprocess.TimeoutExpired(args[0], 600)
                    return subprocess.CompletedProcess(args[0], 2, b'error: injected compile failure\n')

                with patch.object(probe, 'prepare', side_effect=prepared), \
                     patch.object(probe.subprocess, 'run', side_effect=compile_fixture), \
                     patch.dict(probe.os.environ, {'GH_TOKEN': 'fixture-never-forwarded'}):
                    if timeout:
                        with self.assertRaises(subprocess.TimeoutExpired):
                            probe.run_probe(kernel, out, work, review, report, edits)
                    else:
                        probe.run_probe(kernel, out, work, review, report, edits)
                        self.assertEqual(report['compile_exit_code'], 2)
                self.assertTrue(report['candidate_detach_patch_applied_to_isolated_sources'])
                self.assertTrue(report['staged_source_files_removed'])
                self.assertTrue(report['baseline_build_files_unchanged'])
                self.assertFalse(report.get('compiled_ARM32_builtin_objects', False))
                self.assertEqual((kernel / 'Makefile').read_text(), 'untouched kernel build graph')
                self.assertTrue(all(not (kernel / name).exists() for name in probe.SOURCE_FILES))

    def test_candidate_edits_cannot_touch_kernel_build_graph(self):
        with tempfile.TemporaryDirectory() as directory:
            kernel, out, work, review, edits, prepared = self.setup_probe(Path(directory))
            report = {}
            edits[0]['file'] = 'Makefile'
            with patch.object(probe, 'prepare', side_effect=prepared), \
                 patch.object(probe.subprocess, 'run') as compiled:
                with self.assertRaisesRegex(ValueError, 'only touch staged'):
                    probe.run_probe(kernel, out, work, review, report, edits)
                compiled.assert_not_called()
            self.assertTrue(report['staged_source_files_removed'])
            self.assertTrue(report['baseline_build_files_unchanged'])
            self.assertEqual((kernel / 'Makefile').read_text(), 'untouched kernel build graph')

    def test_changed_kernel_image_is_recorded_as_isolation_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            kernel, out, work, review, edits, prepared = self.setup_probe(Path(directory))
            report = {}

            def corrupt_baseline(*args, **kwargs):
                (out / 'arch/arm/boot/zImage').write_bytes(b'injected change')
                return subprocess.CompletedProcess(args[0], 2, b'error: fixture\n')

            with patch.object(probe, 'prepare', side_effect=prepared), \
                 patch.object(probe.subprocess, 'run', side_effect=corrupt_baseline):
                probe.run_probe(kernel, out, work, review, report, edits)
            self.assertFalse(report['baseline_build_files_unchanged'])
            self.assertTrue(report['staged_source_files_removed'])


if __name__ == '__main__':
    unittest.main()
