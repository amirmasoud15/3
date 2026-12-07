"""ARM64 intake must not relabel the working ARM32 base as a 64-bit release."""
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
import subprocess
import base64
import json
import hashlib
from types import SimpleNamespace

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

class BootstrapInventoryTests(unittest.TestCase):
    def test_reads_observed_rc_and_environment_without_creating_ramdisk(self):
        listings={'/':['init.environ.rc'],'/etc/init':['apexd.rc'],
                  '/etc/init/hw':['init.zygote64_32.rc'],'/etc/init/zygote':[],'/phh':[]}
        def read(image,path):
            if path=='/init.environ.rc':return b'export BOOTCLASSPATH /apex/com.android.runtime/javalib/core-oj.jar\n'
            if path=='/etc/init/hw/init.zygote64_32.rc':return b'service zygote /system/bin/app_process64\n'
            return b''
        with patch.object(intake,'names',side_effect=lambda image,directory:listings[directory]),patch.object(intake,'fs',side_effect=read),patch.object(intake,'read_metadata',return_value=b''),patch.object(intake,'elf',return_value=None):
            result=intake.bootstrap_files(Path('source.img'))
        self.assertIn('/init.environ.rc',result['rc_files'])
        self.assertEqual(result['rc_files']['/etc/init/hw/init.zygote64_32.rc']['services'][0]['executable'],'/system/bin/app_process64')
        for key in ('ramdisk_created','rc_import_resolution_complete','zygote_property_selection_verified','apex_runtime_verified'):
            self.assertFalse(result[key])

    def test_absent_files_are_not_fabricated_as_present(self):
        with patch.object(intake,'names',return_value=[]),patch.object(intake,'fs',return_value=b''),patch.object(intake,'read_metadata',return_value=b''):
            result=intake.bootstrap_files(Path('source.img'))
        self.assertEqual(result['rc_files'],{})
        self.assertIsNone(result['support_binaries']['/bin/app_process32']['elf'])


class BootstrapNoticeTests(unittest.TestCase):
    def test_complete_reassembly_with_both_github_annotation_limits(self):
        facts={'files':'x'*13000,'label':'محیط بوت'}
        notices=intake.bootstrap_notices(facts)
        self.assertLessEqual(len(notices)+4,10)
        parts=[]
        for index,line in enumerate(notices):
            message=line.split('::',2)[2]
            self.assertLess(len(message.encode()),4096)
            payload=json.loads(message)
            self.assertEqual(payload['index'],index)
            self.assertEqual(payload['count'],len(notices))
            parts.append(base64.b64decode(payload['data'],validate=True))
        raw=b''.join(parts)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),payload['sha256'])
        self.assertEqual(json.loads(raw),facts)

    def test_over_budget_fails_instead_of_silently_dropping_evidence(self):
        with self.assertRaisesRegex(ValueError,'per-step annotation budget'):
            intake.bootstrap_notices({'too_large':'x'*17000})


class MinimumSizeEstimateTests(unittest.TestCase):
    def test_estimate_is_not_exact_or_permission_to_truncate(self):
        with patch.object(intake.subprocess,'run',return_value=SimpleNamespace(returncode=0,stdout=b'Estimated minimum size of the filesystem: 466891\n')) as run,patch.object(intake,'file_hashes',return_value={'sha256':'same'}):
            result=intake.minimum_size_estimate(Path('source.img'),4096,'same')
        self.assertEqual(result['estimated_bytes'],1912385536)
        self.assertFalse(result['exact_minimum_proven'])
        self.assertFalse(result['image_modified'])
        self.assertEqual(run.call_args.args[0],['resize2fs','-P','source.img'])
        self.assertEqual(run.call_args.kwargs['env']['LC_ALL'],'C')

    def test_missing_tool_timeout_and_nonzero_are_not_fit_proof(self):
        for side_effect in (FileNotFoundError(),subprocess.TimeoutExpired('resize2fs',120)):
            with patch.object(intake.subprocess,'run',side_effect=side_effect),patch.object(intake,'file_hashes',return_value={'sha256':'same'}):
                self.assertFalse(intake.minimum_size_estimate(Path('source'),4096,'same')['available'])
        with patch.object(intake.subprocess,'run',return_value=SimpleNamespace(returncode=1,stdout=b'Estimated minimum size of the filesystem: 1')),patch.object(intake,'file_hashes',return_value={'sha256':'same'}):
            self.assertFalse(intake.minimum_size_estimate(Path('source'),4096,'same')['available'])

    def test_unexpected_modification_is_a_hard_failure(self):
        with patch.object(intake.subprocess,'run',return_value=SimpleNamespace(returncode=0,stdout=b'')),patch.object(intake,'file_hashes',return_value={'sha256':'changed'}):
            with self.assertRaisesRegex(ValueError,'unexpectedly changed'):
                intake.minimum_size_estimate(Path('source'),4096,'original')

if __name__=='__main__':unittest.main()
