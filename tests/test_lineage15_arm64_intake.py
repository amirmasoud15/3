import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
import intake_lineage15_arm64 as intake


class Lineage15Tests(unittest.TestCase):
    def setUp(self):self.spec=json.loads(intake.SPEC.read_text())

    def test_merge_publisher_html_hashes_with_rss_exact_size(self):
        name=self.spec['filename'];sha='1'*64
        html='net.sf.files = '+json.dumps({name:{'sha256':sha}})+';'
        rss='<rss xmlns:media="http://search.yahoo.com/mrss/"><channel><item><title>'+name+'</title><media:content filesize="1400000000"><media:hash algo="md5">'+'a'*32+'</media:hash></media:content></item></channel></rss>'
        meta=intake.observe([html,rss],self.spec)['publisher_metadata']
        self.assertEqual(meta,{'sha256':sha,'size':1400000000,'md5':'a'*32})
        with self.assertRaisesRegex(ValueError,'disagreement'):intake.observe([rss,rss.replace('1400000000','1400000001')],self.spec)
        with self.assertRaises(ValueError):intake.observe([html],self.spec)

    def test_wrong_variant_rejected(self):
        for name in ('lineage-15.1-arm-aonly.img','lineage-15.1-arm64-ab.img'):
            with self.assertRaises(ValueError):intake.observe([name],{**self.spec,'filename':name})

    def test_size_fit_is_not_flash_approval(self):
        for size in (1000,2147483648):
            report=intake.sizing({'size':size},{'filesystem_bytes':size},{'available':True,'estimated_bytes':size},1610612736)
            self.assertEqual(report['raw_image_fits'],size<=1610612736)
            for key in ('ready_for_flash','vendor_compatibility_verified','hardware_tested','dump_created','changes_current_android10_target'):self.assertFalse(report[key])
        self.assertIsNone(intake.sizing({'size':1000},{'filesystem_bytes':1000},{'available':False},1610612736)['estimated_minimum_fits'])

    def test_actual_android_identity_and_binaries_required(self):
        props=b'ro.build.version.sdk=27\nro.build.version.release=8.1.0\nro.lineage.version=15.1-fixture\nro.product.cpu.abilist=arm64-v8a,armeabi-v7a\n'
        with patch.object(intake,'read_metadata',side_effect=[props,b'app',b'linker',b'binder']),patch.object(intake,'elf',return_value={'bits':64,'machine':'EM_AARCH64'}):
            self.assertTrue(intake.inspect(Path('fixture'),self.spec)['actual_arm64_verified'])
        for bad in (props.replace(b'sdk=27',b'sdk=28'),props.replace(b'15.1-fixture',b'16.0-fixture'),props+b'ro.build.system_root_image=true\n'):
            with patch.object(intake,'read_metadata',return_value=bad),self.assertRaises(ValueError):intake.inspect(Path('fixture'),self.spec)
        with patch.object(intake,'read_metadata',side_effect=[props,b'arm32']),patch.object(intake,'elf',return_value={'bits':32,'machine':'EM_ARM'}),self.assertRaises(ValueError):intake.inspect(Path('fixture'),self.spec)


if __name__=='__main__':unittest.main()
