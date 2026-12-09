import csv
import gzip
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import compare_stock_arm32_candidate as audit


class CandidateComparisonTests(unittest.TestCase):
    def test_extracts_embedded_config_from_compressed_binary(self):
        config = b'CONFIG_ARM=y\n# CONFIG_ARM64 is not set\n'
        raw = b'Linux version 4.9.test (builder)\x00' + b'IKCFG_ST' + gzip.compress(config) + b'IKCFG_ED'
        release, unpacked, extracted = audit.unpack_config(bytes(64) + gzip.compress(raw))
        self.assertEqual(release, '4.9.test')
        self.assertEqual(unpacked, raw)
        self.assertEqual(extracted, config)

    def test_skips_false_gzip_magic_and_unrelated_real_gzip(self):
        config = b'CONFIG_NAMESPACES=y\n'
        raw = b'Linux version 4.9.test\x00IKCFG_ST' + gzip.compress(config)
        data = b'\x1f\x8b\x08not-a-valid-gzip' + gzip.compress(b'unrelated data') + gzip.compress(raw)
        self.assertEqual(audit.unpack_config(data)[2], config)

    def test_missing_config_is_not_assumed_supported(self):
        with self.assertRaisesRegex(ValueError, 'No gzip-compressed Linux kernel'):
            audit.unpack_config(gzip.compress(b'Linux version 4.9.test\x00'))

    def test_arbitrary_config_strings_are_redacted(self):
        redacted = audit.public_value('CONFIG_CMDLINE', '"private value"')
        self.assertNotIn('private value', str(redacted))
        self.assertEqual(redacted['redacted_string_sha256'], hashlib.sha256(b'"private value"').hexdigest())
        self.assertIsNone(audit.public_value('CONFIG_MISSING', None))

    def test_all_shared_changes_have_explicit_explanation(self):
        diff = json.loads((ROOT / 'deliverables/stock-arm32/stock-vs-container-target.json').read_text())
        self.assertEqual(set(audit.CHANGED), {row['symbol'][7:] for row in diff['changes']})

    def test_committed_csv_covers_every_symbol_and_difference(self):
        root = ROOT / 'docs/reports/stock-arm32-comparison'
        report = json.loads((root / 'comparison.json').read_text())
        with (root / 'all-symbols.csv').open(newline='') as stream:
            rows = list(csv.DictReader(stream))
        diff = report['comparison']
        self.assertEqual(len(rows), diff['stock_symbols'] + diff['source_symbols'] - diff['shared_symbols'])
        self.assertEqual(len(rows), len({row['symbol'] for row in rows}))
        expected = {'same': diff['equal_shared_symbols'], 'changed': diff['changed_shared_symbols'], 'stock_only': diff['stock_symbols_absent_from_source'], 'new_only': diff['source_symbols_absent_from_stock']}
        self.assertEqual(expected, {status: sum(row['status'] == status for row in rows) for status in expected})
        index = {row['symbol']: row for row in rows}
        for row in diff['changes']:
            self.assertEqual(json.loads(index[row['symbol']]['stock']), row['stock'])
            self.assertEqual(json.loads(index[row['symbol']]['new']), row['source'])
        for group, field in (('stock_only', 'stock'), ('source_only', 'new')):
            for row in diff[group]:
                self.assertEqual(json.loads(index[row['symbol']][field]), row['value'])

    def test_report_matches_candidate_manifest_and_build_comparison(self):
        report = json.loads((ROOT / 'docs/reports/stock-arm32-comparison/comparison.json').read_text())
        manifest = json.loads((ROOT / 'deliverables/stock-arm32/manifest.json').read_text())
        published_diff = json.loads((ROOT / 'deliverables/stock-arm32/stock-vs-container-target.json').read_text())
        self.assertEqual(report['new_zimage_sha256'], manifest['kernel_sha256'])
        self.assertEqual(report['comparison'], published_diff)
        self.assertFalse(report['ready_for_flash'])
        self.assertFalse(report['hardware_tested'])
        self.assertTrue(report['fit_recomputed_matches_build_report'])

    def test_unknown_symbol_is_not_confused_with_disabled(self):
        self.assertNotEqual(audit.display(None), audit.display('n'))


if __name__ == '__main__':
    unittest.main()
