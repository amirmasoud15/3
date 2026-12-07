import json
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile
import shutil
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

    @unittest.skipUnless(shutil.which('mke2fs') and shutil.which('debugfs') and shutil.which('e2fsck'),'filesystem tools required')
    def test_real_new_filesystem_replays_content_symlink_modes_and_selinux(self):
        with tempfile.TemporaryDirectory() as tmp:
            work=Path(tmp);source=work/'source.img'
            with source.open('xb') as f:f.truncate(16*1024**2)
            subprocess.run(['mke2fs','-q','-t','ext4','-F','-L','system',str(source)],check=True,capture_output=True)
            payload=work/'payload';payload.write_bytes(b'Android fixture bytes')
            for cmd in ('write '+str(payload)+' /file','symlink /link /file','ea_set /file security.selinux u:object_r:system_file:s0','set_inode_field /file uid 2000','set_inode_field /file mode 0100640'):
                subprocess.run(['debugfs','-w','-R',cmd,str(source)],check=True,capture_output=True)
            records=slim.inventory(source)
            target,report=slim.rebuild_ext4(source,records,work,16*1024**2,work/'log')
            after=slim.inventory(target)
            self.assertEqual(slim.retained_hashes(source,records,work),slim.retained_hashes(target,after,work))
            self.assertEqual(slim.xattr_digest(source,records,work),slim.xattr_digest(target,after,work))
            file=next(e for e in after if e['path']=='/file')
            self.assertEqual(file['uid'],2000);self.assertEqual(file['mode'],0o100640)
            self.assertTrue(report['filesystem_rebuilt_not_forced_shrink']);self.assertEqual(report['source_extended_attributes_replayed'],1)

    def test_verified_xz_publication_is_exclusive_and_cleans_pending(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);source=root/'system.img';source.write_bytes(b'Android image fixture'*1000);archive=root/'system.img.xz'
            original,packed=slim.pack_xz(source,archive)
            self.assertEqual(original,slim.file_hashes(source));self.assertEqual(packed,slim.file_hashes(archive))
            self.assertFalse((root/'.pending-system.img.xz').exists())
            with self.assertRaises(FileExistsError):slim.pack_xz(source,archive)
            other=root/'other.xz';pending=root/'.pending-other.xz';pending.write_bytes(b'preserve existing')
            with self.assertRaises(FileExistsError):slim.pack_xz(source,other)
            self.assertEqual(pending.read_bytes(),b'preserve existing');self.assertFalse(other.exists())

    def test_existing_report_directory_is_never_overwritten_on_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);work=root/'work';reports=root/'reports';work.mkdir();reports.mkdir();failure=reports/'failure.json';failure.write_text('preserve')
            result=subprocess.run([sys.executable,str(ROOT/'tools/slim_android10_arm64.py'),'--work',str(work),'--reports',str(reports)],capture_output=True)
            self.assertNotEqual(result.returncode,0);self.assertEqual(failure.read_text(),'preserve')

    def test_unreviewed_avb_layout_rejected_before_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            target=Path(tmp)/'new'
            with patch.object(slim,'ext_info',return_value={'filesystem_bytes':8,'shared_blocks':False}),patch.object(slim,'avb_footer',return_value={'original_image_size':12}):
                with self.assertRaises(ValueError):slim.copy_filesystem(Path('source'),target)
            self.assertFalse(target.exists())


if __name__=='__main__':unittest.main()
