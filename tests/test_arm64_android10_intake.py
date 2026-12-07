"""ARM64 intake must not relabel the working ARM32 base as a 64-bit release."""
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import intake_lineage17_arm64 as intake

PROPS=b'ro.build.version.sdk=29\nro.build.version.release=10\nro.lineage.version=17.1-test\nro.product.cpu.abilist=arm64-v8a,armeabi-v7a\n'


class Arm64IntakeTests(unittest.TestCase):
    def test_catalog_never_falls_back_to_a64_arm32_or_ab_sar(self):
        text='lineage-17.1-20210808-UNOFFICIAL-treble_a64_avS.img.xz lineage-17.1-20210808-UNOFFICIAL-treble_arm64_bvS.img.xz'
        self.assertEqual(intake.candidates(text),[])
        with patch.object(intake,'fetch_catalog',return_value=(200,text)):
            result=intake.discover()
        self.assertIsNone(result['selected'])
        self.assertFalse(result['arm32_a64_fallback_allowed'])

    def test_observed_arm64_name_and_upstream_n_preference(self):
        text='lineage-17.1-20210808-UNOFFICIAL-treble_arm64_avS.img.xz lineage-17.1-20210808-UNOFFICIAL-treble_arm64_avN.img.xz'
        with patch.object(intake,'fetch_catalog',return_value=(200,text)):
            result=intake.discover()
        self.assertEqual(result['selected']['variant'],'N')
        self.assertFalse(result['publisher_signature_verified'])

    def test_network_failure_has_no_invented_candidate(self):
        with patch.object(intake,'fetch_catalog',side_effect=TimeoutError()):
            result=intake.discover()
        self.assertIsNone(result['selected'])
        self.assertEqual(len(result['attempts']),3)

    def fake_read(self,image,path):
        return PROPS if path=='/build.prop' else b'fixture'

    def test_dynamic_second_stage_init_is_not_ramdisk_first_stage(self):
        with patch.object(intake,'read_metadata',side_effect=self.fake_read),patch.object(intake,'elf',return_value={'bits':64,'machine':'EM_AARCH64','interpreter':'/system/bin/linker64','needed':[]}):
            result=intake.inspect(Path('fixture.img'))
        self.assertTrue(result['second_stage_init_is_dynamic'])
        self.assertFalse(result['first_stage_init_provided_by_this_audit'])
        self.assertFalse(result['ramdisk_init_replacement_approved'])
        self.assertFalse(result['android_runtime_tested'])
        self.assertEqual(len(result['binaries']),4)

    def test_false_arm64_properties_cannot_hide_arm32_binary(self):
        with patch.object(intake,'read_metadata',side_effect=self.fake_read),patch.object(intake,'elf',return_value={'bits':32,'machine':'EM_ARM'}):
            with self.assertRaisesRegex(ValueError,'Actual ARM64 binary'):intake.inspect(Path('fixture.img'))

    def test_missing_abi64_or_non_sar_root_is_rejected(self):
        for properties in (b'',PROPS.replace(b'arm64-v8a',b'armeabi')):
            with patch.object(intake,'read_metadata',return_value=properties):
                with self.assertRaises(ValueError):intake.inspect(Path('fixture.img'))

    def test_wrong_android_version_is_not_accepted_as_lineage17(self):
        with patch.object(intake,'read_metadata',return_value=PROPS.replace(b'sdk=29',b'sdk=30')):
            with self.assertRaisesRegex(ValueError,'Android10'):intake.inspect(Path('fixture.img'))

if __name__=='__main__':unittest.main()
