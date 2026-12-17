import gzip
import json
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools import remap_emmc_dump as remap


class RemapTests(unittest.TestCase):
    def test_live_layout_is_well_formed_and_target_checksum_matches(self):
        old, new = remap.check_layouts()
        self.assertEqual(old['boot']['size_bytes'], 16 * 1024 * 1024)
        self.assertEqual(new['boot']['size_bytes'], 30 * 1024 * 1024)
        self.assertEqual(new['system']['size_bytes'], 3 * 1024**3)
        self.assertEqual(new['data']['size_bytes'], old['data']['size_bytes'] - 1550 * 1024**2)
        off, table = remap.make_mpt(remap.TARGET)
        self.assertEqual(off, 37748736)
        self.assertEqual(struct.unpack_from('<I', table, 20)[0], 0xf55a57fc)
        self.assertEqual(remap.mpt_parse(table, remap.TARGET, remap.norm(remap.TARGET)[0])['checksum'], 'f55a57fc')

    def test_dtb_verifier_requires_all_three_entries(self):
        report = ("boot 1e00000 ( 30.00M)\nsystem c0000000 ( 3.00G)\n") * 3
        with patch.object(remap.shutil, 'which', return_value='/usr/bin/ampart'), patch.object(remap, 'run_tool', side_effect=['', report]):
            result = remap.update_embedded_dtb(Path('/tmp/not-opened-by-mock.img'))
        self.assertEqual(result['multi_dtb_entries_verified'], 3)
        with patch.object(remap.shutil, 'which', return_value='/usr/bin/ampart'), patch.object(remap, 'run_tool', side_effect=['', report.replace('boot 1e00000', 'boot 1000000', 1)]):
            with self.assertRaisesRegex(remap.Stop, 'did not verify all 3 DTBs'):
                remap.update_embedded_dtb(Path('/tmp/not-opened-by-mock.img'))

    def test_dtb_patch_is_scratch_file_only_and_preserves_raw_bytes(self):
        raw_bytes = b'fixture-raw-disk' * 128
        image = self._temp / 'candidate.img.gz'
        with gzip.open(image, 'wb') as out:
            out.write(raw_bytes)
        target = {'device_capacity_bytes': len(raw_bytes), 'mpt_offset_bytes': 0, 'partitions': []}
        with patch.object(remap, 'TARGET', target), patch.object(remap, 'update_embedded_dtb', return_value={'multi_dtb_entries_verified': 3}):
            result = remap.patch_embedded_dtb(image, self._temp)
        self.assertEqual(result['multi_dtb_entries_verified'], 3)
        with gzip.open(image, 'rb') as inp:
            self.assertEqual(inp.read(), raw_bytes)
        self.assertFalse((self._temp / 'candidate.img.gz.dtb.raw').exists())

    def test_build_remaps_and_preserves_unchanged_regions_on_small_fixture(self):
        old = {'backup_bytes': 8192, 'mpt_offset': 64, 'mpt_version': '01.00.00', 'partitions': [
            {'name':'reserved','offset_bytes':0,'size_bytes':512,'flags':0},
            {'name':'boot','offset_bytes':1024,'size_bytes':512,'flags':1},
            {'name':'vendor','offset_bytes':2048,'size_bytes':1024,'flags':1},
            {'name':'system','offset_bytes':4096,'size_bytes':2048,'flags':1},
            {'name':'data','offset_bytes':6656,'size_bytes':1536,'flags':4},
        ]}
        new = {'device_capacity_bytes':8192,'mpt_offset_bytes':64,'mpt_version':'01.00.00','partitions':[
            {'name':'reserved','offset_bytes':0,'size_bytes':512,'flags':0},
            {'name':'boot','offset_bytes':1024,'size_bytes':768,'flags':1},
            {'name':'vendor','offset_bytes':2304,'size_bytes':1024,'flags':1},
            {'name':'system','offset_bytes':4352,'size_bytes':2560,'flags':1},
            {'name':'data','offset_bytes':7424,'size_bytes':768,'flags':4},
        ]}
        # Target partition gaps remain 512 bytes and the last partition ends at capacity.
        raw = bytearray((i % 239 for i in range(8192)))
        records=b''.join(struct.pack('<16sQQI4x',p['name'].encode().ljust(16,b'\0'),p['size_bytes'],p['offset_bytes'],p['flags']) for p in old['partitions'])
        words=struct.unpack('<'+'I'*(len(records)//4),records)
        checksum=(sum(words[:10])*len(old['partitions']))&0xffffffff
        source_mpt=b'MPT\0'+b'01.00.00\0\0\0\0'+struct.pack('<II',len(old['partitions']),checksum)+records
        raw[64:64+len(source_mpt)]=source_mpt
        source=self._temp/'source.img.gz'
        with source.open('wb') as f:
            with gzip.GzipFile(fileobj=f,mode='wb',mtime=0) as g:g.write(raw)
        boot=self._temp/'boot';boot.write_bytes(b'B'*768)
        vendor=self._temp/'vendor';vendor.write_bytes(b'V'*1024)
        system=self._temp/'system';system.write_bytes(b'S'*2000)
        data=self._temp/'data';data.write_bytes(b'D'*768)
        target_records=b''.join(struct.pack('<16sQQI4x',p['name'].encode().ljust(16,b'\0'),p['size_bytes'],p['offset_bytes'],p['flags']) for p in new['partitions'])
        tw=struct.unpack('<'+'I'*(len(target_records)//4),target_records)
        tc=(sum(tw[:10])*len(new['partitions']))&0xffffffff
        target_mpt=b'MPT\0'+b'01.00.00\0\0\0\0'+struct.pack('<II',len(new['partitions']),tc)+target_records
        target={'device_capacity_bytes':8192,'mpt_offset_bytes':64,'mpt_version':'01.00.00','partitions':new['partitions']}
        out=self._temp/'out.img.gz'
        with patch.object(remap,'SOURCE',old),patch.object(remap,'TARGET',target),patch.object(remap,'patch_embedded_dtb',return_value={'method':'fixture','multi_dtb_entries_verified':3}):
            st=source.stat(); identity=(st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
            result=remap.build(source,out,{}, {}, {'boot':boot,'vendor':vendor,'system':system},data,target_mpt,{'source':'fixture','data_resize':{'filesystem_resized':True}},identity)
        self.assertEqual(result['status'],'created-unverified-on-device')
        with gzip.open(out,'rb') as g: image=g.read()
        self.assertEqual(len(image),8192)
        self.assertEqual(image[1024:1792],b'B'*768)
        self.assertEqual(image[2304:3328],b'V'*1024)
        self.assertEqual(image[4352:6352],b'S'*2000)
        self.assertEqual(image[6352:6912],bytes(560))
        self.assertEqual(image[7424:8192],b'D'*768)
        self.assertEqual(image[64:64+len(target_mpt)],target_mpt)
        self.assertEqual(image[512:1024],bytes(raw[512:1024]))
        self.assertTrue(out.with_name(out.name+'.REPORT.json').exists())

    def setUp(self):
        self._td=tempfile.TemporaryDirectory()
        self._temp=Path(self._td.name)

    def tearDown(self):
        self._td.cleanup()


if __name__=='__main__':
    unittest.main()
