"""Pie is an allowed alternative, not permission to relabel ARM32 as ARM64."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import intake_android9_arm64 as pie

PROPS=b'ro.build.version.sdk=28\nro.build.version.release=9\nro.product.cpu.abilist=arm64-v8a,armeabi-v7a\n'


class PieIntakeTests(unittest.TestCase):
    def test_actual_dual_abi_checked_without_claiming_boot_or_init(self):
        def read(image,path):return PROPS if path=='/build.prop' else path.encode()
        def elf(data):return {'bits':32,'machine':'EM_ARM','needed':[]} if data==b'/bin/app_process32' else {'bits':64,'machine':'EM_AARCH64','needed':[]}
        with patch.object(pie,'read_metadata',side_effect=read),patch.object(pie,'elf',side_effect=elf),patch.object(pie,'fs',return_value=b''):
            report=pie.inspect(Path('fixture'))
        self.assertTrue(report['actual_arm64_verified'])
        self.assertFalse(report['hardware_tested'])
        self.assertFalse(report['static_ramdisk_init_provided'])

    def test_wrong_android_version_is_rejected(self):
        with patch.object(pie,'read_metadata',return_value=PROPS.replace(b'sdk=28',b'sdk=29')):
            with self.assertRaisesRegex(ValueError,'Android9'):pie.inspect(Path('fixture'))

    def test_arm32_binary_hidden_by_arm64_property_is_rejected(self):
        with patch.object(pie,'read_metadata',return_value=PROPS),patch.object(pie,'elf',return_value={'bits':32,'machine':'EM_ARM'}):
            with self.assertRaisesRegex(ValueError,'dual-ABI binary'):pie.inspect(Path('fixture'))


if __name__=='__main__':unittest.main()
