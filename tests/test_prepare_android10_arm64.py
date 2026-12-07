"""Offline tests: research preparation must never masquerade as a dump builder."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
import prepare_android10_arm64 as prep


class Response(io.BytesIO):
    headers={'Content-Type':'application/octet-stream'}
    def geturl(self):return 'https://codeload.github.com/pinned'


class PreparationTests(unittest.TestCase):
    def test_default_is_offline_blocked_and_reports_size_honestly(self):
        with patch.object(prep,'acquire',side_effect=AssertionError('must not download')),contextlib.redirect_stdout(io.StringIO()) as output,contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(prep.main([]),2)
        report=json.loads(output.getvalue())
        self.assertEqual(report['android_release'],'10');self.assertEqual(report['userspace_abi'],'arm64-v8a')
        self.assertEqual(report['blockers'][0]['estimated_excess_bytes'],301772800)
        for key in ('boot_image_created','dump_created','device_written','flash_approved'):self.assertFalse(report[key])

    def test_build_without_opt_in_and_jobs_invalid_fail_before_acquisition(self):
        for args in (['--build-reference-kernel'],['--jobs','0'],['--jobs','65'],['--download-for-research']):
            with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit) as caught:prep.main(args)
            self.assertEqual(caught.exception.code,2)

    def test_existing_and_protected_workspaces_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            for path in (tmp,'/dev/research-output','/ddbr/research-output',str(ROOT/'new-tracked-output')):
                with contextlib.redirect_stdout(io.StringIO()),self.assertRaises((ValueError,FileExistsError)):
                    prep.main(['--download-for-research','--work-dir',path])
            link=Path(tmp)/'link';link.symlink_to(Path(tmp)/'not-created')
            with contextlib.redirect_stdout(io.StringIO()),self.assertRaisesRegex(ValueError,'Symlinked'):
                prep.main(['--download-for-research','--work-dir',str(link/'new')])

    def test_research_failure_records_failure_not_a_dump(self):
        with tempfile.TemporaryDirectory() as tmp:
            work=Path(tmp)/'new'
            with patch.object(prep,'acquire',side_effect=ValueError('bad checksum')),contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(prep.main(['--download-for-research','--work-dir',str(work)]),1)
            report=json.loads((work/'failure.json').read_text());self.assertFalse(report['dump_created'])
            self.assertEqual({p.name for p in work.iterdir()},{'readiness.json','failure.json'})

    def test_research_success_still_does_not_authorize_a_dump(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(prep,'acquire') as acquire,contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(prep.main(['--download-for-research','--work-dir',str(Path(tmp)/'new')]),2)
                self.assertEqual(acquire.call_count,1)

    def test_redirects_are_checked_before_following(self):
        for url in ('http://codeload.github.com/x','https://codeload.github.com.evil.test/x','https://user@codeload.github.com/x','https://codeload.github.com:444/x','file:///etc/passwd'):
            with self.assertRaises(ValueError):prep.validate_url(url,('codeload.github.com',))
        prep.validate_url('https://netix.dl.sourceforge.net/path',('sourceforge.net',))
        with self.assertRaises(ValueError):prep.AllowedRedirect(('codeload.github.com',)).redirect_request(None,None,302,'',{},'http://evil.test/x')

    def test_checksum_and_exclusive_destination(self):
        data=b'pinned binary';sha=hashlib.sha256(data).hexdigest()
        def download(path,digest=sha,limit=100):
            with patch.object(prep.urllib.request,'build_opener') as mock:
                mock.return_value.open.return_value=Response(data)
                return prep.download('https://codeload.github.com/pinned',path,digest,limit,('codeload.github.com',))
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'binary';self.assertEqual(download(path)['sha256'],sha)
            with self.assertRaises(FileExistsError):download(path)
            self.assertEqual(path.read_bytes(),data)
            for name,digest,limit in [('hash','0'*64,100),('limit',sha,1)]:
                other=Path(tmp)/name
                with self.assertRaises(ValueError):download(other,digest,limit)
                self.assertFalse(other.exists());self.assertFalse(other.with_name(name+'.part').exists())
            other=Path(tmp)/'other';partial=Path(tmp)/'other.part';partial.write_bytes(b'preserve')
            with self.assertRaises(FileExistsError):download(other)
            self.assertEqual(partial.read_bytes(),b'preserve')

    def test_tar_validation_precedes_extraction(self):
        for name,kind in [('../escape',tarfile.REGTYPE),('/absolute',tarfile.REGTYPE),('root/symlink',tarfile.SYMTYPE),('root/device',tarfile.CHRTYPE),('root/hardlink',tarfile.LNKTYPE)]:
            with tempfile.TemporaryDirectory() as tmp:
                archive=Path(tmp)/'source.tar.gz';dest=Path(tmp)/'kernel'
                with tarfile.open(archive,'w:gz') as tar:
                    item=tarfile.TarInfo(name);item.type=kind;tar.addfile(item)
                with self.assertRaises(ValueError):prep.extract_kernel(archive,dest)
                self.assertFalse(dest.exists())

    def test_internal_symlink_allowed_but_escape_and_link_parent_rejected(self):
        for link,target,extra,allowed in [('root/include/alias','../source',None,True),
                                          ('root/include/alias','../../escape',None,False),
                                          ('root/include/alias','/etc/passwd',None,False),
                                          ('root/alias','source','root/alias/file',False),
                                          ('root/alias','alias',None,False)]:
            with tempfile.TemporaryDirectory() as tmp:
                archive=Path(tmp)/'source.tar.gz';dest=Path(tmp)/'kernel'
                with tarfile.open(archive,'w:gz') as tar:
                    item=tarfile.TarInfo('root/source');item.size=4;tar.addfile(item,io.BytesIO(b'test'))
                    item=tarfile.TarInfo(link);item.type=tarfile.SYMTYPE;item.linkname=target;tar.addfile(item)
                    if extra:tar.addfile(tarfile.TarInfo(extra))
                if allowed:
                    self.assertEqual(prep.extract_kernel(archive,dest)['validated_internal_symlinks'],1)
                    self.assertEqual((dest/'include/alias').read_bytes(),b'test')
                else:
                    with self.assertRaises(ValueError):prep.extract_kernel(archive,dest)
                    self.assertFalse(dest.exists())

    def test_regular_tar_extracts_and_preserves_executable_bit(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive=Path(tmp)/'source.tar.gz';dest=Path(tmp)/'kernel'
            with tarfile.open(archive,'w:gz') as tar:
                item=tarfile.TarInfo('pinned/scripts/config');item.size=4;item.mode=0o755
                tar.addfile(item,io.BytesIO(b'test'))
            result=prep.extract_kernel(archive,dest)
            self.assertEqual((dest/'scripts/config').read_bytes(),b'test');self.assertEqual(result['validated_internal_symlinks'],0)
            self.assertEqual((dest/'scripts/config').stat().st_mode&0o777,0o755)
            with self.assertRaises(FileExistsError):prep.extract_kernel(archive,dest)


if __name__=='__main__':unittest.main()
