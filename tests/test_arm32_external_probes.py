import json
import hashlib
import io
import tarfile
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from probe_arm32_external_drivers import diagnostics, git_blob_sha, safe_path, prepare, unresolved_links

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

    def test_preserves_safe_dangling_upstream_config_link_and_rejects_escape(self):
        for target, allowed in [('missing-example.config', True), ('../../escape', False)]:
            with self.subTest(target=target), tempfile.TemporaryDirectory() as directory:
                stream = io.BytesIO()
                with tarfile.open(fileobj=stream, mode='w:gz') as archive:
                    info = tarfile.TarInfo('upstream/config/example.config')
                    info.type = tarfile.SYMTYPE;info.linkname = target
                    archive.addfile(info)
                data = stream.getvalue()
                source = {'id': 'wifi', 'repository': 'chewitt/MT7668',
                          'commit': '45794d38d1eb69fb5c120287c8fcf41c91731dbd',
                          'tar_sha256': hashlib.sha256(data).hexdigest()}
                root = Path(directory) / 'source'
                with patch('probe_arm32_external_drivers.urllib.request.urlopen', return_value=io.BytesIO(data)):
                    if allowed:
                        prepare(source, root)
                        self.assertTrue((root / 'config/example.config').is_symlink())
                    else:
                        with self.assertRaisesRegex(ValueError, 'Unsafe source symlink'):
                            prepare(source, root)

    def test_undefined_export_cannot_be_hidden_by_diagnostic_tail(self):
        missing = 'WARNING: "missing_export" [mali.ko] undefined!'
        log = missing + '\n' + '\n'.join('x.c: error: trailing error' for _ in range(40))
        self.assertNotIn(missing, diagnostics(log))
        self.assertEqual(unresolved_links(log), [missing])
        self.assertEqual(unresolved_links('compiled module normally'), [])

    def test_wifi_indentation_fix_preserves_all_nonwhitespace_bytes(self):
        profile = json.loads((ROOT / 'ports/stock-arm32-droidspaces/external-probes.json').read_text())
        wifi = next(source for source in profile['sources'] if source['id'] == 'wifi')
        self.assertEqual(len(wifi['source_edits']), 2)
        for edit in wifi['source_edits']:
            self.assertEqual(''.join(edit['old'].split()), ''.join(edit['new'].split()))
            self.assertEqual(edit['count'], 1)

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
