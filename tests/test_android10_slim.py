import json
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
import slim_android10_arm64 as slim


class SlimTests(unittest.TestCase):
    def test_internal_paths_reject_debugfs_injection_and_traversal(self):
        for path in ('/app/Calculator/Calculator.apk','/bin/[','/apex/com.android.runtime.release'):
            self.assertEqual(slim.safe(path),path)
        for path in ('/app/../bin','/app/./file','/app/a\nrm /etc','/app/name with spaces','/app/"foo"'):
            with self.assertRaises(ValueError):slim.safe(path)

    def test_listing_records_modes_and_sizes(self):
        result=subprocess.CompletedProcess([],0,b'/2/040755/0/0/.//\n/12/100644/0/0/build.prop/123/\n/13/040755/0/0/app//\n',b'')
        with patch.object(slim.subprocess,'run',return_value=result):
            entries=slim.listing(Path('fixture'),'/')
        self.assertEqual(entries[0]['path'],'/build.prop');self.assertEqual(entries[0]['size'],123)
        self.assertEqual(entries[1]['mode'],0o40755)

    def test_working_copy_only_copies_filesystem_not_original_avb(self):
        with tempfile.TemporaryDirectory() as tmp:
            source=Path(tmp)/'source';target=Path(tmp)/'new';source.write_bytes(b'filesys!AVB-tail')
            with patch.object(slim,'ext_info',return_value={'filesystem_bytes':8,'shared_blocks':False}),patch.object(slim,'avb_footer',return_value={'original_image_size':8}):
                report=slim.copy_filesystem(source,target)
                self.assertEqual(target.read_bytes(),b'filesys!');self.assertEqual(source.read_bytes(),b'filesys!AVB-tail')
                self.assertTrue(report['candidate_is_unsigned']);self.assertFalse(report['bootloader_or_runtime_verification_policy_modified'])
                with self.assertRaises(FileExistsError):slim.copy_filesystem(source,target)

    def test_removals_must_be_explicit_real_optional_directories(self):
        records=[{'path':'/app/Traceur','mode':0o40755,'size':0},{'path':'/app/Traceur/Traceur.apk','mode':0o100644,'size':10}]
        roots,missing,removed=slim.removal_plan({'remove_directories':[{'path':'/app/Traceur','reason':'trace UI'},{'path':'/app/Missing','reason':'optional'}]},records)
        self.assertEqual(len(removed),2);self.assertEqual(missing,['/app/Missing'])
        for path in ('/bin','/lib64/vndk-28','/product/app/webview','/product/priv-app/Settings','/framework/arm64'):
            with self.assertRaises(ValueError):slim.removal_plan({'remove_directories':[{'path':path}]},records)

    def test_framework_cache_only_removable_with_embedded_dex(self):
        records=[{'path':'/framework/oat/arm64/services.odex','mode':0o100644,'size':10},
                 {'path':'/framework/services.jar','mode':0o100644,'size':100}]
        for dex in (True,False):
            with tempfile.TemporaryDirectory() as tmp:
                work=Path(tmp)
                def dump(source,internal,target,size):
                    with zipfile.ZipFile(target,'w') as z:z.writestr('classes.dex' if dex else 'no-code',b'dex\n035\0code')
                with patch.object(slim,'dump_file',side_effect=dump):
                    if dex:self.assertEqual(slim.framework_cache_proof(Path('source'),records,work)[0]['jar'],'/framework/services.jar')
                    else:
                        with self.assertRaises(ValueError):slim.framework_cache_proof(Path('source'),records,work)

    def test_unreviewed_avb_layout_rejected_before_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            target=Path(tmp)/'new'
            with patch.object(slim,'ext_info',return_value={'filesystem_bytes':8,'shared_blocks':False}),patch.object(slim,'avb_footer',return_value={'original_image_size':12}):
                with self.assertRaises(ValueError):slim.copy_filesystem(Path('source'),target)
            self.assertFalse(target.exists())


if __name__=='__main__':unittest.main()
