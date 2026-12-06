import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('discover_lineage17', ROOT / 'tools/discover_lineage17.py')
discovery = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(discovery)


class Lineage17SourceTests(unittest.TestCase):
    def test_only_correct_architecture_android_and_layout_are_selected(self):
        good = 'lineage-17.1-20200101-UNOFFICIAL-treble_a64_avS.img.xz'
        prefix = discovery.BASE + discovery.FOLDER + '/'
        self.assertIsNotNone(discovery.valid_candidate(prefix + good + '/download'))
        for bad in (good.replace('_a64_', '_arm64_'), good.replace('_avS', '_bvS'),
                    good.replace('17.1', '18.1'), good.replace('_a64_', '_arm_')):
            self.assertIsNone(discovery.valid_candidate(prefix + bad + '/download'))

    def test_external_hosts_and_nonproject_paths_are_rejected(self):
        name = 'lineage-17.1-20200101-UNOFFICIAL-treble_a64_avN.img.xz'
        self.assertIsNone(discovery.valid_candidate('https://evil.example/' + name))
        self.assertIsNone(discovery.valid_candidate(discovery.BASE + '/other/' + name))
        self.assertIsNone(discovery.valid_candidate(discovery.BASE + discovery.FOLDER + '/../../' + name))

    def test_html_catalog_is_data_not_executable_code(self):
        name = 'lineage-17.1-20200101-UNOFFICIAL-treble_a64_avN.img.xz'
        page = '<script>DO_NOT_EXECUTE()</script><a href="' + discovery.BASE + discovery.FOLDER + '/' + name + '/download">file</a>'
        result = discovery.candidates_from_page(page)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]['variant'], 'N')


if __name__ == '__main__':
    unittest.main()
