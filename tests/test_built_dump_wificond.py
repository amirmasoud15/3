import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import patch_built_dump_wificond as mod

try:
    from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
    from unicorn.arm_const import *
    EMULATOR = True
except ImportError:
    EMULATOR = False

BINARY = os.environ.get('WIFICOND_STOCK_BINARY')


class WificondTests(unittest.TestCase):
    @unittest.skipUnless(EMULATOR, 'unicorn not installed')
    def test_helper_dynamic_selection_abi_and_fail_closed_with_aslr(self):
        for base in (0, 0x100000):
            for name, link, expected in (
                ('ap0', b'../../virtual/ieee80211/phy29', 29),
                ('wlan0', b'../../virtual/ieee80211/phy27', 27),
                ('longinterfacex1', b'/sys/phy1234', 1234),
                ('ap0', b'/x/phy0', 0),
                ('ap0', b'/x/phy4294967295', 4294967295),
                ('ap0', b'/x/phy4294967296', None),
                ('ap0', b'/x/phy', None),
                ('ap0', b'/x/PHY29', None),
                ('ap0', b'/x/phy-1', None),
                ('ap0', b'phy29', None),
                ('ap0', b'/'*127, None),
                ('ap0', b'', None),
                ('ap0', None, None),
                ('', b'/x/phy29', None),
                ('../../x', b'/x/phy29', None),
                ('toolonginterface1', b'/x/phy29', None)):
                with self.subTest(base=base,name=name,link=link):
                    u=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
                    u.mem_map(base+0x10000,0x50000)
                    u.mem_map(0x700000,0x20000)
                    u.mem_write(base+mod.HELPER,mod.HELPER_CODE)
                    # Execute real BL at the audited callsite too.
                    u.mem_write(base+mod.CALL,mod.thumb_bl(mod.CALL,mod.HELPER))
                    stop=base+mod.CALL+4
                    server=0x701000; string=0x702000; text=0x703000; sp=0x71f000
                    n=name.encode()
                    if len(n)<=10: s=bytes([len(n)*2])+n+b'\0'
                    else:
                        s=struct.pack('<III',33,len(n),text);u.mem_write(text,n+b'\0')
                    u.mem_write(string,s)
                    u.mem_write(server+36,struct.pack('<I',777))
                    saved={r:0xabc000+i for i,r in enumerate((UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11))}
                    for r,v in saved.items():u.reg_write(r,v)
                    u.reg_write(UC_ARM_REG_R0,server);u.reg_write(UC_ARM_REG_R1,string);u.reg_write(UC_ARM_REG_SP,sp)
                    paths=[]
                    def hook(uc,address,size,data):
                        if address==stop:uc.emu_stop();return
                        if address==base+0x118ec:
                            ptr=uc.reg_read(UC_ARM_REG_R0)
                            path=bytes(uc.mem_read(ptr,64)).split(b'\0',1)[0]
                            paths.append(path)
                            self.assertEqual(uc.reg_read(UC_ARM_REG_SP)%8,0)
                            self.assertEqual(uc.reg_read(UC_ARM_REG_R2),127)
                            if link is None:rc=0xffffffff
                            else:
                                uc.mem_write(uc.reg_read(UC_ARM_REG_R1),link);rc=len(link)
                            uc.reg_write(UC_ARM_REG_R0,rc)
                            uc.reg_write(UC_ARM_REG_PC,uc.reg_read(UC_ARM_REG_LR))
                    u.hook_add(UC_HOOK_CODE,hook)
                    u.emu_start(base+mod.CALL+1,base+0x60000,count=3000)
                    self.assertEqual(u.reg_read(UC_ARM_REG_PC),stop)
                    self.assertEqual(u.reg_read(UC_ARM_REG_R0),int(expected is not None))
                    value=struct.unpack('<I',u.mem_read(server+36,4))[0]
                    self.assertEqual(value,777 if expected is None else expected)
                    self.assertEqual(u.reg_read(UC_ARM_REG_SP),sp)
                    for r,v in saved.items():self.assertEqual(u.reg_read(r),v)
                    if paths:self.assertEqual(paths,[b'/sys/class/net/'+n+b'/phy80211'])

    @unittest.skipUnless(BINARY, 'set WIFICOND_STOCK_BINARY for exact reviewed executable')
    def test_exact_binary_hash_branch_and_elf_allowlist(self):
        old=Path(BINARY).read_bytes();new=mod.patch_binary(old)
        self.assertEqual(len(new),len(old))
        self.assertEqual(new[mod.CALL:mod.CALL+4],mod.thumb_bl(mod.CALL,mod.HELPER))
        self.assertEqual(new[mod.HELPER:mod.HELPER+len(mod.HELPER_CODE)],mod.HELPER_CODE)
        self.assertEqual(struct.unpack_from('<II',new,52+2*32+16),(mod.HELPER+len(mod.HELPER_CODE),)*2)
        for invalid in (old[:-1],b'X'+old[1:],new):
            with self.assertRaises(ValueError):mod.patch_binary(invalid)

    def test_stream_edits_cross_chunk_boundaries_and_preserve_every_other_byte(self):
        raw=bytes(range(256))*10
        edits=[{'offset':5,'old':raw[105:115],'new':b'X'*10},
               {'offset':63,'old':raw[163:177],'new':b'Y'*14}]
        source=io.BytesIO(gzip.compress(raw));out=io.BytesIO()
        with patch.multiple(mod,SYSTEM_OFFSET=100,RAW_BYTES=len(raw),INPUT_RAW_SHA=mod.sha(raw),CHUNK=109):
            digest=mod.write_stream(source,out,edits)
            expected=bytearray(raw);expected[105:115]=b'X'*10;expected[163:177]=b'Y'*14
            self.assertEqual(out.getvalue(),expected);self.assertEqual(digest,mod.sha(expected))
            bad=[dict(edits[0],old=b'Z'*10)]
            with self.assertRaises(ValueError):mod.write_stream(source,io.BytesIO(),bad)
            with self.assertRaises(ValueError):mod.write_stream(source,io.BytesIO(),[dict(edits[0],offset=99999)])

    def test_extract_checks_compressed_and_raw_hashes_and_size(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);raw=b'a'*100+b'S'*128+b'z'*100
            data=gzip.compress(raw)
            for n,source,raw_hash,total in (
                ('valid',data,mod.sha(raw),len(raw)),
                ('wronggzip',data+b'x',mod.sha(raw),len(raw)),
                ('wrongraw',data,'0'*64,len(raw)),
                ('wrongsize',data,mod.sha(raw),len(raw)-1)):
                with self.subTest(n=n), patch.multiple(mod,SYSTEM_OFFSET=100,SYSTEM_BYTES=128,RAW_BYTES=total,INPUT_RAW_SHA=raw_hash,INPUT_GZIP_SHA=mod.sha(data)):
                    image=root/n
                    if n=='valid':
                        mod.extract_checked(io.BytesIO(source),image)
                        self.assertEqual(image.read_bytes(),b'S'*128)
                    else:
                        with self.assertRaises(ValueError):mod.extract_checked(io.BytesIO(source),image)

    def test_regular_file_guards_and_no_output_for_device(self):
        with tempfile.TemporaryDirectory() as tmp:
            r=Path(tmp)
            (r/'link').symlink_to(r,target_is_directory=True)
            for path in (r,r/'link/new',r/'link/../new',Path('/dev/thing'),r/'with space'):
                with self.assertRaises(ValueError):mod.checked_output(path)
            with patch.object(mod.shutil,'which',return_value='/tool'):
                with self.assertRaises(ValueError):mod.build('/dev/null',r/'out')
            self.assertFalse((r/'out').exists())

    def test_bad_source_preserved_and_no_partial_released(self):
        with tempfile.TemporaryDirectory() as tmp:
            r=Path(tmp);p=r/'bad.gz';p.write_bytes(b'bad input')
            with patch.object(mod.shutil,'which',return_value='/tool'),patch.object(mod.shutil,'disk_usage',return_value=type('D',(),{'free':8*1024**3})()):
                with self.assertRaises(ValueError):mod.build(p,r/'out',True)
            self.assertEqual(p.read_bytes(),b'bad input')
            self.assertEqual(json.loads((r/'out/REPORT.json').read_text())['status'],'blocked-no-dump-released')
            self.assertEqual([f.name for f in (r/'out').iterdir()],['REPORT.json'])

    @unittest.skipUnless(BINARY and shutil.which('debugfs') and shutil.which('mke2fs'), 'exact binary and ext4 tools required')
    def test_real_ext4_and_gzip_candidate_only_system_file_data_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            r=Path(tmp);fs=r/'system.img'
            subprocess.run(['mke2fs','-q','-t','ext4','-F',str(fs),'16M'],check=True,capture_output=True)
            mod.tool(['debugfs','-w','-R','mkdir /bin',str(fs)])
            # Use safe temp path for debugfs command parser.
            stock=r/'wificond';stock.write_bytes(Path(BINARY).read_bytes())
            mod.tool(['debugfs','-w','-R','write '+str(stock)+' /bin/wificond',str(fs)])
            raw=b'P'*8192+fs.read_bytes()+b'Z'*8192
            source=r/'input.gz';source.write_bytes(gzip.compress(raw,compresslevel=1));before=source.read_bytes()
            with patch.multiple(mod,SYSTEM_OFFSET=8192,SYSTEM_BYTES=fs.stat().st_size,RAW_BYTES=len(raw),INPUT_RAW_SHA=mod.sha(raw),INPUT_GZIP_SHA=mod.sha(before)):
                report=mod.build(source,r/'out',True)
            new=gzip.decompress((r/'out/stock-network-wificond-UNTESTED.img.gz').read_bytes())
            allowed=set()
            for e in report['audited_system_file_data_ranges']:allowed.update(range(e['offset_bytes'],e['offset_bytes']+e['size_bytes']))
            changed={i for i,(a,b) in enumerate(zip(raw,new)) if a!=b}
            self.assertTrue(changed);self.assertTrue(changed<=allowed)
            self.assertEqual(source.read_bytes(),before)
            self.assertEqual(len(new),len(raw));self.assertEqual(mod.sha(new),report['raw_sha256'])
            self.assertFalse(report['ready_for_flash'])
            self.assertFalse(list((r/'out').glob('work-*')))
            # Explicit system-only preflight makes no final dump.
            with patch.multiple(mod,SYSTEM_OFFSET=8192,SYSTEM_BYTES=fs.stat().st_size,RAW_BYTES=len(raw),INPUT_RAW_SHA=mod.sha(raw),INPUT_GZIP_SHA=mod.sha(before)):
                check=mod.build(source,r/'check',False)
            self.assertEqual(check['status'],'preflight-passed-no-dump-created')
            self.assertFalse(list((r/'check').glob('*.img.gz')))
            real_stream=mod.write_stream
            def bad_roundtrip(*args):
                real_stream(*args)
                return '0'*64
            with patch.multiple(mod,SYSTEM_OFFSET=8192,SYSTEM_BYTES=fs.stat().st_size,RAW_BYTES=len(raw),INPUT_RAW_SHA=mod.sha(raw),INPUT_GZIP_SHA=mod.sha(before)), patch.object(mod,'write_stream',side_effect=bad_roundtrip):
                with self.assertRaisesRegex(ValueError,'round-trip mismatch'):mod.build(source,r/'failed',True)
            self.assertFalse(list((r/'failed').glob('*.img.gz*')))
            self.assertEqual(json.loads((r/'failed/REPORT.json').read_text())['status'],'blocked-no-dump-released')



if __name__=='__main__':unittest.main()
