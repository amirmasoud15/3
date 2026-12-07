import copy
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
import inspect_aosp_alternatives as audit


class AlternativesTests(unittest.TestCase):
    def setUp(self):self.manifest=json.loads(audit.MANIFEST.read_text())

    def test_observed_asset_all_identity_fields_are_pinned(self):
        for spec in self.manifest['candidates'].values():
            release={'tag_name':spec['release_tag'],'assets':[{'id':spec['asset_id'],'name':spec['filename'],'size':spec['archive_bytes'],'browser_download_url':spec['download_url']}]}
            self.assertEqual(audit.observed_asset(release,spec)['id'],spec['asset_id'])
            for field,value in [('id',0),('name','system-a64.img.xz'),('size',0),('browser_download_url','https://example.org/other')]:
                altered=copy.deepcopy(release);altered['assets'][0][field]=value
                with self.assertRaises(ValueError):audit.observed_asset(altered,spec)

    def test_unknown_minimum_does_not_become_a_fit_or_install_approval(self):
        for size in (1024,2000000000):
            result=audit.fits({'size':size},{'filesystem_bytes':size},{'available':False},1610612736)
            self.assertIsNone(result['estimated_minimum_fits'])
            self.assertEqual(result['raw_image_fits'],size<=1610612736)
            self.assertFalse(result['ready_for_flash']);self.assertFalse(result['dump_created'])
            self.assertTrue(result['minimum_estimate_is_not_proof_of_safe_compaction'])

    def test_actual_release_and_arm64_binary_checked_not_filename(self):
        for spec in self.manifest['candidates'].values():
            props=('ro.build.version.sdk='+spec['expected_api']+'\nro.build.version.release='+spec['expected_release']+'\nro.product.cpu.abilist=arm64-v8a,armeabi-v7a').encode()
            with patch.object(audit,'read_metadata',side_effect=[props,b'ELF']),patch.object(audit,'elf',return_value={'bits':64,'machine':'EM_AARCH64'}):
                self.assertFalse(audit.identity(Path('fixture'),spec)['rom_binaries_executed'])
            with patch.object(audit,'read_metadata',return_value=b'ro.build.version.sdk=27'):
                with self.assertRaises(ValueError):audit.identity(Path('fixture'),spec)
            with patch.object(audit,'read_metadata',side_effect=[props,b'ARM32']),patch.object(audit,'elf',return_value={'bits':32,'machine':'EM_ARM'}):
                with self.assertRaisesRegex(ValueError,'AArch64'):audit.identity(Path('fixture'),spec)


if __name__=='__main__':unittest.main()
