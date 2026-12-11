import copy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from arm32_driver_coverage import coverage, module_name


class DriverCoverageTests(unittest.TestCase):
    def fixture(self):
        live = {'loaded_module_names': ['mali', 'wifi', 'tb_detect'], 'loaded_module_count': 3}
        probe = {'id': 'mali', 'build_exit_code': 0, 'compiled_ARM32_modules': True,
                 'link_checks_pass': True, 'rebuilt_module_version_checks_pass': True,
                 'modules': [{'path': 'gpu/mali.ko'}],
                 'rebuilt_module_version_checks': [{'module': 'gpu/mali.ko', 'static_crc_checks_pass': True}]}
        build = {'run_url': 'https://github.com/amirmasoud15/3/actions/runs/48367160823',
                 'external-probes': {'results': [probe]}}
        return build, live

    def test_counts_only_matching_active_names_not_total_built_files(self):
        build, live = self.fixture()
        probe = build['external-probes']['results'][0]
        probe['modules'].append({'path': 'extra/not_active.ko'})
        probe['rebuilt_module_version_checks'].append({'module': 'extra/not_active.ko', 'static_crc_checks_pass': True})
        result = coverage(build, live)
        self.assertEqual(result['matched_active_filename_count'], 1)
        self.assertEqual(result['active_filename_build_coverage_percent'], 33.3)
        self.assertEqual(result['missing_active_filenames'], ['tb_detect', 'wifi'])
        self.assertIsNone(result['hardware_functionality_percent'])
        self.assertIsNone(result['project_completion_percent'])
        self.assertFalse(result['ready_for_flash'])

    def test_failed_or_incompletely_checked_build_never_counts_partial_module(self):
        original, live = self.fixture()
        for mutation in ('exit', 'link', 'crc', 'missing_check', 'duplicate_check', 'wrong_check'):
            with self.subTest(mutation=mutation):
                build = copy.deepcopy(original)
                probe = build['external-probes']['results'][0]
                if mutation == 'exit': probe['build_exit_code'] = 2
                if mutation == 'link': probe['link_checks_pass'] = False
                if mutation == 'crc': probe['rebuilt_module_version_checks'][0]['static_crc_checks_pass'] = False
                if mutation == 'missing_check': probe['rebuilt_module_version_checks'] = []
                if mutation == 'duplicate_check': probe['rebuilt_module_version_checks'] *= 2
                if mutation == 'wrong_check': probe['rebuilt_module_version_checks'][0]['module'] = 'other.ko'
                result = coverage(build, live)
                self.assertEqual(result['matched_active_filename_count'], 0)
                self.assertEqual(result['excluded_probe_families'], ['mali'])

    def test_skipped_report_cannot_be_misrepresented_as_zero_percent_hardware(self):
        with self.assertRaises(ValueError): coverage({'run_url': 'run'}, {})

    def test_empty_or_duplicate_active_inventory_rejected(self):
        build, live = self.fixture()
        for names in ([], ['mali', 'mali']):
            with self.assertRaises(ValueError):
                coverage(build, {**live, 'loaded_module_names': names, 'loaded_module_count': len(names)})

    def test_module_paths_are_relative_and_normalized(self):
        self.assertEqual(module_name('video/tb-detect.ko'), 'tb_detect')
        for path in ('../mali.ko', '/mali.ko', 'mali.o'):
            with self.assertRaises(ValueError): module_name(path)

    def test_successful_android_wifi_snapshot_has_26_of_28_not_full_hardware_parity(self):
        build = json.loads((ROOT / 'config/arm32-probes/48388566064.json').read_text())
        live = json.loads((ROOT / 'config/stock-arm32-live-device.json').read_text())
        self.assertEqual(build['overall_run_conclusion'], 'success')
        self.assertTrue(build['external-probes']['all_compile_probes_passed'])
        result = coverage(build, live)
        self.assertEqual(result['matched_active_filename_count'], 26)
        self.assertEqual(result['active_filename_build_coverage_percent'], 92.9)
        self.assertEqual(result['missing_active_filenames'], ['hdr10_tmo_alg', 'tb_detect'])
        self.assertEqual(result['excluded_probe_families'], [])
        self.assertIsNone(result['project_completion_percent'])
        self.assertFalse(result['ready_for_flash'])

    def test_preserved_actual_probe_snapshot_has_25_of_28_coverage(self):
        build = json.loads((ROOT / 'config/arm32-probes/48367160823.json').read_text())
        live = json.loads((ROOT / 'config/stock-arm32-live-device.json').read_text())
        result = coverage(build, live)
        self.assertEqual(result['matched_active_filename_count'], 25)
        self.assertEqual(result['active_stock_module_count'], 28)
        self.assertEqual(result['missing_active_filenames'], ['hdr10_tmo_alg', 'tb_detect', 'wlan_mt76x8_sdio'])
        self.assertEqual(result['active_filename_build_coverage_percent'], 89.3)

    def test_noop_compat_stub_never_inflates_active_driver_coverage(self):
        build, live = self.fixture()
        build['external-probes']['results'].append({
            'id': 'wifi_stub', 'build_exit_code': 0, 'compiled_ARM32_modules': True,
            'link_checks_pass': True, 'rebuilt_module_version_checks_pass': True,
            'noop_compat_stub': True,
            'modules': [{'path': 'wifi.ko'}],
            'rebuilt_module_version_checks': [{'module': 'wifi.ko', 'static_crc_checks_pass': True}],
        })
        result = coverage(build, live)
        self.assertEqual(result['matched_active_filename_count'], 1)
        self.assertEqual(result['counted_probe_families'], ['mali'])
        self.assertEqual(result['excluded_probe_families'], ['wifi_stub'])
        self.assertEqual(result['missing_active_filenames'], ['tb_detect', 'wifi'])
        self.assertEqual(result['noop_compat_stub_families'], ['wifi_stub'])
        self.assertEqual(result['noop_compat_stub_filenames'], ['wifi'])


if __name__ == '__main__':
    unittest.main()
