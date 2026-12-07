import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
import intake_lineage16_arm64 as intake


class Lineage16Tests(unittest.TestCase):
    def setUp(self):self.spec=json.loads(intake.SPEC.read_text())

    def catalog(self,metadata):
        return 'net.sf.files = '+json.dumps({self.spec['filename']:metadata})+';'

    def test_exact_observed_arm64_candidate_and_checksum_required(self):
        candidate=intake.observe(self.catalog({'size':526200000,'sha1':'1'*40}),self.spec)
        self.assertEqual(candidate['filename'],self.spec['filename'])
        self.assertIn('_arm64_avN.',candidate['url'])
        for text in ('no matching candidate',self.catalog({'size':526200000}),self.catalog({'sha1':'1'*40})):
            with self.assertRaises(ValueError):intake.observe(text,self.spec)
        for variant in ('a64_avN','arm_avN','arm64_bvN'):
            altered={**self.spec,'filename':self.spec['filename'].replace('arm64_avN',variant)}
            with self.assertRaises(ValueError):intake.observe(altered['filename'],altered)

    def test_rss_file_size_and_checksum_bound_to_exact_item(self):
        text='<rss xmlns:media="http://search.yahoo.com/mrss/"><channel><item><title>/lineage-16.x/'+self.spec['filename']+'</title><media:content filesize="526200000"><media:hash algo="md5">'+'a'*32+'</media:hash></media:content></item></channel></rss>'
        meta=intake.observe(text,self.spec)['publisher_metadata']
        self.assertEqual(meta,{'size':526200000,'md5':'a'*32})
        wrong=text.replace('<title>/lineage-16.x/','<title>/wrong/').replace(self.spec['filename']+'</title>','other.img.xz</title>')
        wrong+='<!-- '+self.spec['filename']+' -->'
        with self.assertRaises(ValueError):intake.observe(wrong,self.spec)

    def test_lineage16_identity_must_be_actual_not_just_pie_filename(self):
        with patch.object(intake,'inspect_pie',return_value={'properties':{}}):
            for prop,valid in [(b'ro.lineage.version=16.0-20191017-UNOFFICIAL',True),
                               (b'ro.lineage.version=17.1-test',False),(b'ro.build.version.sdk=28',False)]:
                with patch.object(intake,'read_metadata',return_value=prop):
                    if valid:self.assertTrue(intake.inspect(Path('fixture'))['lineage16_identity_verified'])
                    else:
                        with self.assertRaisesRegex(ValueError,'identity'):intake.inspect(Path('fixture'))

    def test_sar_rejected_even_when_lineage16(self):
        with patch.object(intake,'inspect_pie',return_value={'properties':{'ro.build.system_root_image':'true'}}),patch.object(intake,'read_metadata',return_value=b'ro.lineage.version=16.0-test'):
            with self.assertRaisesRegex(ValueError,'SAR'):intake.inspect(Path('fixture'))

    def test_size_estimate_is_not_installation_approval(self):
        for size in (1024,self.spec['stock_system_partition_bytes']+4096):
            result=intake.summary(self.spec,{}, {'size':size},{'filesystem_bytes':size},
                                  {'available':True,'estimated_bytes':size},{},None)
            self.assertEqual(result['raw_image_fits_system_partition'],size<=self.spec['stock_system_partition_bytes'])
            self.assertEqual(result['estimated_minimum_fits_system_partition'],size<=self.spec['stock_system_partition_bytes'])
            for key in ('system_image_modified','system_candidate_created','boot_image_created','dump_created','ready_for_flash','changes_current_android10_target'):
                self.assertFalse(result[key])
        result=intake.summary(self.spec,{}, {'size':1024},{'filesystem_bytes':1024},{'available':False},{},None)
        self.assertIsNone(result['estimated_minimum_fits_system_partition'])


if __name__=='__main__':unittest.main()
