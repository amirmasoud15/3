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


class WorkingCopyCompactionTests(unittest.TestCase):
    def test_avb_source_is_not_stripped_or_repaired(self):
        with patch.object(pie,'file_hashes',return_value={'sha256':'same'}),patch.object(pie,'avb_footer',return_value={'version':[1,0]}),patch.object(pie,'run_tool') as fsck,patch.object(pie,'make_candidate') as make:
            result=pie.compact_working_copy(Path('work'),Path('source'),{'system_partition_budget_bytes':1},{})
        self.assertFalse(result['system_candidate_created'])
        self.assertIn('Will not strip',result['failure'])
        fsck.assert_not_called();make.assert_not_called()

    def test_dirty_source_is_not_automatically_repaired_to_force_a_fit(self):
        with patch.object(pie,'file_hashes',return_value={'sha256':'same'}),patch.object(pie,'avb_footer',return_value=None),patch.object(pie,'run_tool',side_effect=ValueError('source check failed')),patch.object(pie,'make_candidate') as make:
            result=pie.compact_working_copy(Path('work'),Path('source'),{'system_partition_budget_bytes':1},{})
        self.assertFalse(result['system_candidate_created']);make.assert_not_called()

    def test_success_is_only_file_level_and_does_not_approve_flash(self):
        with patch.object(pie,'file_hashes',side_effect=[{'sha256':'same'},{'sha256':'compact','size':10},{'sha256':'same'}]),patch.object(pie,'avb_footer',return_value=None),patch.object(pie,'run_tool') as fsck,patch.object(pie,'make_candidate',return_value={'filesystem_modified':True}),patch.object(pie,'inspect',return_value={'abi':'same'}):
            result=pie.compact_working_copy(Path('work'),Path('source'),{'system_partition_budget_bytes':100},{'abi':'same'})
        self.assertTrue(result['system_candidate_created'])
        self.assertFalse(result['ready_for_flash'])
        self.assertFalse(result['runtime_verification_policy_proven'])
        fsck.assert_called_once_with(['e2fsck','-fn','source'])

    def test_source_modification_fails_closed_even_on_a_refused_attempt(self):
        with patch.object(pie,'file_hashes',side_effect=[{'sha256':'before'},{'sha256':'after'}]),patch.object(pie,'avb_footer',return_value={'version':[1,0]}):
            with self.assertRaisesRegex(ValueError,'modified source'):
                pie.compact_working_copy(Path('work'),Path('source'),{'system_partition_budget_bytes':1},{})


if __name__=='__main__':unittest.main()
