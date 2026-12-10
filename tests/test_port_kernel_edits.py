import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import port_kernel_edits as port  # noqa: E402


def tree(root, version='4.9.113', files=None):
    root = Path(root)
    major, minor, patch = version.split('.')
    (root/'Makefile').write_text(
        'VERSION = %s\nPATCHLEVEL = %s\nSUBLEVEL = %s\nEXTRAVERSION =\nNAME = x\n'
        % (major, minor, patch))
    for name, text in (files or {}).items():
        target = root/name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
    return root


def digest(text):
    import hashlib
    return hashlib.sha256(text.encode()).hexdigest()


class VersionTests(unittest.TestCase):
    def test_reads_version_from_makefile(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(port.kernel_version(tree(tmp)), '4.9.113')

    def test_missing_version_is_an_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, 'Makefile').write_text('NAME = nothing\n')
            with self.assertRaises(ValueError):
                port.kernel_version(Path(tmp))

    def test_version_guard_rejects_the_wrong_base(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = tree(tmp, '4.9.337')
            self.assertEqual(port.kernel_version(root), '4.9.337')


class PortTests(unittest.TestCase):
    edits = [{'file': 'a.c', 'old': 'OLD\n', 'new': 'NEW\n', 'count': 1, 'reason': 'r'},
             {'file': 'b.c', 'old': 'x = 1;\n', 'new': 'INTRO\nx = 1;\n', 'count': 1, 'reason': 'p'}]

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = tree(self.tmp.name, files={'a.c': 'int a;\nOLD\n', 'b.c': 'x = 1;\n'})

    def tearDown(self):
        self.tmp.cleanup()

    def test_applies_every_edit(self):
        result = port.port(self.root, self.edits)
        self.assertTrue(result['written'])
        self.assertEqual((self.root/'a.c').read_text(), 'int a;\nNEW\n')
        self.assertEqual((self.root/'b.c').read_text(), 'INTRO\nx = 1;\n')
        self.assertEqual(result['counts'], {'applied': 2})

    def test_second_port_is_idempotent(self):
        port.port(self.root, self.edits)
        before = (self.root/'b.c').read_text()
        result = port.port(self.root, self.edits)
        self.assertEqual(result['counts'], {'already_applied': 2})
        self.assertEqual(result['written'], [])
        self.assertEqual((self.root/'b.c').read_text(), before)

    def test_unmatched_blocks_and_leaves_the_tree_untouched(self):
        before = (self.root/'b.c').read_text()
        edits = self.edits + [{'file': 'a.c', 'old': 'NOT THERE\n', 'new': 'Z\n',
                              'count': 1, 'reason': 'r'}]
        result = port.port(self.root, edits)
        self.assertEqual(result['blocking'][0]['status'], 'unmatched')
        self.assertEqual(result['written'], [])
        self.assertEqual((self.root/'b.c').read_text(), before)
        self.assertIn('OLD\n', (self.root/'a.c').read_text())

    def test_ambiguous_blocks(self):
        (self.root/'c.c').write_text('OLD\nOLD\n')
        result = port.port(self.root, [{'file': 'c.c', 'old': 'OLD\n', 'new': 'NEW\n',
                                       'count': 1, 'reason': 'r'}])
        self.assertEqual(result['blocking'][0]['status'], 'ambiguous')
        self.assertEqual(result['blocking'][0]['found_count'], 2)

    def test_absent_file_blocks(self):
        result = port.port(self.root, [{'file': 'missing.c', 'old': 'a', 'new': 'b',
                                       'count': 1, 'reason': 'r'}])
        self.assertEqual(result['blocking'][0]['status'], 'absent')

    def test_unsafe_paths_are_rejected(self):
        with self.assertRaises(ValueError):
            port.port(self.root, [{'file': '../escape.c', 'old': 'a', 'new': 'b',
                                   'count': 1, 'reason': 'r'}])
        with self.assertRaises(ValueError):
            port.port(self.root, [{'file': '/etc/passwd', 'old': 'a', 'new': 'b',
                                   'count': 1, 'reason': 'r'}])


class OverrideTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.edit = {'file': 'Kconfig.debug', 'old': 'config X\n\tbool\n',
                     'new': '', 'count': 1, 'reason': 'r'}
        self.root = tree(self.tmp.name, files={'Kconfig.debug': 'config X\n\tbool\nconfig Y\n'})
        self.overrides = {'base': '4.9.113', 'edits': [
            {'file': 'Kconfig.debug', 'old_sha256': digest(self.edit['old']),
             'status': 'obsolete_on_base', 'reason': 'base already ships stock layout'}]}

    def tearDown(self):
        self.tmp.cleanup()

    def test_obsolete_override_skips_the_edit(self):
        before = (self.root/'Kconfig.debug').read_text()
        result = port.port(self.root, [self.edit], self.overrides)
        self.assertEqual(result['counts'], {'obsolete_on_base': 1})
        self.assertEqual(result['written'], [])
        self.assertEqual((self.root/'Kconfig.debug').read_text(), before)
        self.assertEqual(result['verdicts'][0]['reason'], 'base already ships stock layout')

    def test_override_keyed_on_the_edit_text_not_the_filename(self):
        stale = {'base': '4.9.113', 'edits': [
            {'file': 'Kconfig.debug', 'old_sha256': digest('different text'),
             'status': 'obsolete_on_base', 'reason': 'stale'}]}
        result = port.port(self.root, [self.edit], stale)
        self.assertEqual(result['counts'], {'applied': 1})
        self.assertEqual((self.root/'Kconfig.debug').read_text(), 'config Y\n')

    def test_overrides_must_be_obsolete_and_reasoned(self):
        for record in ({'file': 'a', 'old_sha256': 'x', 'status': 'applied', 'reason': 'r'},
                       {'file': 'a', 'old_sha256': 'x', 'status': 'obsolete_on_base'}):
            with self.assertRaises(ValueError):
                port.overrides_by_digest({'edits': [record]})


class ReportTests(unittest.TestCase):
    def test_report_records_verdicts_and_keeps_strings_out_of_the_way(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = tree(tmp, files={'a.c': 'OLD\n'})
            out = Path(tmp)/'out'/'port.json'
            edits = Path(tmp)/'edits.json'
            edits.write_text(json.dumps([{'file': 'a.c', 'old': 'OLD\n', 'new': 'NEW\n',
                                          'count': 1, 'reason': 'because'}]))
            argv = sys.argv
            sys.argv = ['port_kernel_edits.py', '--source', tmp, '--edits', str(edits),
                        '--expect-version', '4.9.113', '--output', str(out)]
            try:
                port.main()
            finally:
                sys.argv = argv
            report = json.loads(out.read_text())
            self.assertTrue(report['ok'])
            self.assertEqual(report['kernel_version'], '4.9.113')
            self.assertEqual(report['counts'], {'applied': 1})
            self.assertTrue(report['tree_modified'])
            self.assertEqual(report['edits'][0]['file'], 'a.c')


if __name__ == '__main__':
    unittest.main()
