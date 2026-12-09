import json
from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from probe_arm32_external_drivers import diagnostics, git_blob_sha, safe_path

ROOT = Path(__file__).resolve().parents[1]


class ExternalProbeTests(unittest.TestCase):
    def test_path_escape_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ('../escape', '/tmp/escape'):
                with self.assertRaises(ValueError):safe_path(root, name)
            self.assertEqual(safe_path(root, 'platform/Kbuild'), root / 'platform/Kbuild')

    def test_git_blob_hash_uses_git_object_framing(self):
        self.assertEqual(git_blob_sha(b''), 'e69de29bb2d1d6434b8b29ae775ad8c2e48c5391')

    def test_source_pins_and_destinations_are_explicit(self):
        profile = json.loads((ROOT / 'ports/stock-arm32-droidspaces/external-probes.json').read_text())
        self.assertEqual({x['id'] for x in profile['sources']}, {'bluetooth', 'media', 'mali', 'wifi'})
        for source in profile['sources']:
            self.assertRegex(source['commit'], r'^[0-9a-f]{40}$')
            if 'files' in source:
                self.assertEqual(len(source['files']), len({x['target'] for x in source['files']}))
                for row in source['files']:self.assertRegex(row['blob'], r'^[0-9a-f]{40}$')
            else:self.assertRegex(source['tar_sha256'], r'^[0-9a-f]{64}$')
        gpu = next(x for x in profile['sources'] if x['id'] == 'mali')
        self.assertIn('platform/Kbuild.amlogic', [x['target'] for x in gpu['files']])

    def test_diagnostics_do_not_publish_normal_output(self):
        self.assertEqual(diagnostics('private normal output\nfoo.c:4: error: bad type\n'), ['foo.c:4: error: bad type'])


if __name__ == '__main__':unittest.main()
