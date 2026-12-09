import gzip,hashlib,json,lzma,os,struct,subprocess,sys,tempfile,unittest
from pathlib import Path
import xml.etree.ElementTree as ET
from types import SimpleNamespace
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import patch_android10_tv_dump as p
from prepare_android10_tv_release import package_patcher,fs
ROOT=Path(__file__).resolve().parents[1]


def fixture():
    raw=bytearray(i%251 for i in range(32768))
    parts=[dict(name=n,offset_bytes=o,size_bytes=s,flags=0) for n,o,s in [('boot',0,512),('cache',4096,4096),('misc',8192,4096),('metadata',12288,4096),('vendor',16384,4096),('system',20480,4096),('data',24576,8192)]]
    records=b''.join(struct.pack('<16sQQI4x',v['name'].encode(),v['size_bytes'],v['offset_bytes'],v['flags']) for v in parts)
    words=struct.unpack('<'+'I'*(len(records)//4),records)
    mpt=b'MPT\0'+b'01.00.00\0\0\0\0'+struct.pack('<II',len(parts),(sum(words[:10])*len(parts))&0xffffffff)+records
    raw[512:512+len(mpt)]=mpt
    cfg={'layout':{'backup_bytes':len(raw),'mpt_offset':512,'mpt_version':'01.00.00','partitions':parts},'stock_partition_fingerprints':{v['name']:{'size':v['size_bytes'],'md5':hashlib.md5(raw[v['offset_bytes']:v['offset_bytes']+v['size_bytes']]).hexdigest()} for v in parts if v['name'] in ('boot','system','vendor')}}
    return bytes(raw),cfg,mpt

class TVReleaseTests(unittest.TestCase):
    def test_mpt_exact_geometry_checksum_and_size_are_required(self):
        raw,cfg,mpt=fixture();self.assertEqual(p.mpt_check(mpt,cfg['layout'],len(raw))['vendor']['offset_bytes'],16384)
        bad=bytearray(mpt);bad[-8]^=1
        # V1 checksum ignores later records; exact record matching must still reject it.
        with self.assertRaises(ValueError):p.mpt_check(bad,cfg['layout'],len(raw))
        with self.assertRaises(ValueError):p.mpt_check(mpt,cfg['layout'],len(raw)+1)

    def test_gzip_and_raw_preflight_extract_only_vendor_and_record_protected_ranges(self):
        raw,cfg,_=fixture()
        for compressed in (False,True):
            with tempfile.TemporaryDirectory() as tmp:
                d=Path(tmp);src=d/'input';src.write_bytes(gzip.compress(raw) if compressed else raw)
                before=src.read_bytes()
                with p.open_regular(src) as stream:report=p.inspect_input(stream,cfg,d/'vendor')
                self.assertEqual(report['raw_sha256'],hashlib.sha256(raw).hexdigest())
                self.assertEqual((d/'vendor').read_bytes(),raw[16384:20480]);self.assertEqual(src.read_bytes(),before)

    def test_wrong_firmware_is_not_accepted_as_another_dump(self):
        raw,cfg,_=fixture();raw=bytearray(raw);raw[20480]^=1
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp);(d/'in').write_bytes(gzip.compress(raw))
            with p.open_regular(d/'in') as stream,self.assertRaises(ValueError):p.inspect_input(stream,cfg,d/'vendor')

    def test_stream_patch_roundtrip_and_original_protected_bytes(self):
        raw,cfg,_=fixture()
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp);src=d/'in.gz';src.write_bytes(gzip.compress(raw));replacement=d/'new-system';replacement.write_bytes(b'S'*4096)
            plan=p.segments(len(raw),[(20480,4096,replacement),(24576,8192,None)])
            with p.open_regular(src) as f:out=p.stream_build(f,d/'out.gz',plan,hashlib.sha256(raw).hexdigest())
            keep=[{'offset_bytes':0,'size_bytes':20480,'sha256':hashlib.sha256(raw[:20480]).hexdigest()}]
            p.verify_output(d/'out.gz',out,keep)
            patched=gzip.decompress((d/'out.gz').read_bytes());self.assertEqual(patched[:20480],raw[:20480]);self.assertEqual(patched[20480:24576],b'S'*4096);self.assertEqual(patched[24576:],bytes(8192))
            self.assertEqual(gzip.decompress(src.read_bytes()),raw)

    def test_input_changed_and_overlaps_stop_construction(self):
        with self.assertRaises(ValueError):p.segments(100,[(1,50,None),(40,20,None)])
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp);src=d/'in';src.write_bytes(b'abcd')
            with p.open_regular(src) as stream,self.assertRaises(ValueError):p.stream_build(stream,d/'out',[(0,4,'keep',None)],'0'*64)

    def test_system_xz_is_bounded_hash_pinned_and_rejects_trailing_stream(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp);raw=b'system-fixture'*100;data=lzma.compress(raw);src=d/'sys.xz';src.write_bytes(data)
            spec={'image_bytes':len(raw),'image_sha256':hashlib.sha256(raw).hexdigest(),'archive_sha256':hashlib.sha256(data).hexdigest()}
            p.unpack_system(src,d/'raw',spec);self.assertEqual((d/'raw').read_bytes(),raw)
            data+=lzma.compress(b'extra');src.write_bytes(data);spec['archive_sha256']=hashlib.sha256(data).hexdigest()
            with self.assertRaises(ValueError):p.unpack_system(src,d/'bad',spec)

    def test_symlink_source_and_device_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp);(d/'file').write_bytes(b'x');(d/'link').symlink_to(d/'file')
            with self.assertRaises(OSError):p.open_regular(d/'link')
        with self.assertRaises(ValueError):p.open_regular(Path('/dev/null'))

    def test_both_reset_and_experimental_flags_are_required(self):
        args=SimpleNamespace(input=Path('does-not-exist'),build_untested=True,reset_data_and_cache=False)
        with patch.object(p.shutil,'which',return_value='/tool'),self.assertRaisesRegex(ValueError,'reset-data-and-cache'):p.run(args,{})

    def test_single_file_patcher_has_no_repo_dependency(self):
        with tempfile.TemporaryDirectory() as tmp:
            output=Path(tmp)/'patch.py';package_patcher({'release_tag':'fixture'},output)
            result=subprocess.run([sys.executable,str(output),'--help'],capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stderr);self.assertIn('--build-untested',result.stdout)
            self.assertNotIn('from make_lineage_dump import',output.read_text());self.assertNotIn('from vendor_adb_hardening import',output.read_text())

    def test_hal_init_metadata_path_supports_at_but_not_commands_or_traversal(self):
        with patch('prepare_android10_tv_release.run',return_value=b'init') as call:
            self.assertEqual(fs(Path('image'),'/etc/init/android.hardware.audio@2.0-service.rc'),b'init')
            self.assertEqual(call.call_args[0][0][2],'cat /etc/init/android.hardware.audio@2.0-service.rc')
        for name in ('/etc/../private','/etc/init/x;write','/etc/init/x\nquit','/etc/init/"x"'):
            with self.assertRaises(ValueError):fs(Path('image'),name)

    def test_home_is_permission_free_and_default_preference_uses_no_guessed_match_set(self):
        manifest=ET.parse(ROOT/'apps/tv-home/AndroidManifest.xml').getroot();self.assertEqual(manifest.findall('uses-permission'),[])
        preferred=ET.parse(ROOT/'ports/android10-arm32/preferred-tv-home.xml').getroot().find('item');self.assertEqual(preferred.get('set'),'0');self.assertEqual(preferred.get('name'),'org.arena.tvhome/.HomeActivity')
        source=(ROOT/'apps/tv-home/src/org/arena/tvhome/HomeActivity.java').read_text()
        for key in ('KEYCODE_DPAD_LEFT','KEYCODE_DPAD_RIGHT','KEYCODE_DPAD_UP','KEYCODE_DPAD_DOWN','KEYCODE_DPAD_CENTER','KEYCODE_ENTER','onBackPressed','com.android.tv.settings.MainSettings'):self.assertIn(key,source)

if __name__=='__main__':unittest.main()
