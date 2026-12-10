"""Offline contract tests for tools/fetch_arm32_kernel_source.sh.

Only local, non-network paths are exercised: syntax, help, argument rejection,
archive hash enforcement and the refusal to unpack into unsafe targets. The
pinned hashes are compared against the repository evidence files so the script
cannot drift from the recorded source identity.
"""
import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'tools/fetch_arm32_kernel_source.sh'


def run(*args, **kwargs):
    return subprocess.run(
        ['bash', str(SCRIPT), *args],
        capture_output=True, text=True, timeout=120, **kwargs)


def script_constants():
    text = SCRIPT.read_text()
    found = {}
    for name in ('COMMIT', 'ARCHIVE_SHA256', 'GXL_SHA256', 'REPOSITORY'):
        match = re.search(rf'^{name}=(\S+)$', text, re.M)
        assert match, f'{name} is not declared as a plain constant'
        found[name] = match.group(1).strip('"')
    return found


class FetchArm32KernelSourceTests(unittest.TestCase):
    def test_shell_syntax_is_valid(self):
        result = subprocess.run(['bash', '-n', str(SCRIPT)],
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_help_exits_without_touching_the_network(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = run('--help', cwd=tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('f90a00481e81b9ac4ebeabb8e706a87e25249890', result.stdout)
            self.assertIn('eb2e344d533892434a0f6571d494856083d11a6f0da83bdd4294699dde7cf3c0',
                          result.stdout)
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_unknown_argument_is_rejected(self):
        result = run('--definitely-not-an-option')
        self.assertEqual(result.returncode, 2)
        self.assertIn('unknown argument', result.stderr)

    def test_pinned_identity_matches_repository_evidence(self):
        consts = script_constants()
        stages = json.loads((ROOT / 'ports/android10-arm64/driver-stages.json').read_text())
        kernel = stages['kernel']
        self.assertEqual(consts['COMMIT'], kernel['commit'])
        self.assertEqual(consts['REPOSITORY'], kernel['repository'])
        self.assertEqual(consts['ARCHIVE_SHA256'], kernel['archive_sha256'])
        board = json.loads((ROOT / 'ports/android10-arm64/board/port.json').read_text())
        self.assertEqual(consts['COMMIT'], board['reference_kernel_commit'])
        self.assertEqual(consts['GXL_SHA256'], board['reference_gxl_source_sha256'])

    def test_wrong_archive_is_rejected_before_unpacking(self):
        with tempfile.TemporaryDirectory() as tmp:
            junk = Path(tmp) / 'not-the-kernel.tar.gz'
            junk.write_bytes(b'not a kernel tarball')
            out = Path(tmp) / 'out'
            result = run('--output', str(out), '--archive', str(junk))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('SHA256 mismatch', result.stderr)
            self.assertFalse((out / 'src').exists())

    def test_missing_archive_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = run('--output', str(Path(tmp) / 'out'),
                         '--archive', str(Path(tmp) / 'absent.tar.gz'))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('archive not found', result.stderr)

    def test_symlinked_output_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            real = Path(tmp) / 'real'
            real.mkdir()
            link = Path(tmp) / 'link'
            link.symlink_to(real)
            result = run('--output', str(link), '--archive', str(Path(tmp) / 'x.tar.gz'))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('symlinked output', result.stderr)

    def test_root_output_is_refused(self):
        result = run('--output', '/')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('refusing to use /', result.stderr)

    def test_script_contains_no_device_or_flash_operations(self):
        text = SCRIPT.read_text()
        for unsafe in ('fastboot', 'adb ', 'of=/dev/', 'mkfs', 'mount ', 'sudo',
                       'insmod', 'rmmod', 'reboot'):
            self.assertNotIn(unsafe, text, f'unsafe operation present: {unsafe}')


if __name__ == '__main__':
    unittest.main()
