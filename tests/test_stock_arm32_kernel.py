import hashlib
import struct
import sys
import unittest
import zlib
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import stock_arm32_kernel as k


def stock_fixture():
    page=2048
    payload=bytearray(1024);payload[36:40]=bytes.fromhex('18286f01')
    h=bytearray(struct.pack('>7I4B32s',0x27051956,0,0,len(payload),0x1080000,0x1080000,zlib.crc32(payload),5,2,2,0,b'stock'))
    struct.pack_into('>I',h,4,zlib.crc32(h));kernel=h+payload
    rd=b'private-ramdisk';dt=b'private-dtb';header=bytearray(page);header[:8]=b'ANDROID!'
    struct.pack_into('<9I',header,8,len(kernel),0x1080000,len(rd),0x1000000,len(dt),0xf00000,256,page,1)
    struct.pack_into('<IQI',header,1632,0,0,1648)
    align=lambda n:(n+page-1)//page*page
    data=header
    for part in (kernel,rd,dt):data.extend(part);data.extend(bytes(align(len(part))-len(part)))
    data.extend(bytes(k.LIMIT-len(data)))
    return bytes(data),bytes(payload),rd,dt

class ARM32StockTests(unittest.TestCase):
    def test_config_comparison_does_not_hide_missing_symbols(self):
        a=k.values('CONFIG_ARM=y\nCONFIG_OLD=y\n# CONFIG_NAMESPACES is not set\nCONFIG_CMDLINE="private"\n')
        b=k.values('CONFIG_ARM=y\nCONFIG_NEW=y\nCONFIG_NAMESPACES=y\nCONFIG_CMDLINE="different"\n')
        r=k.compare(a,b);self.assertEqual(r['changed_shared_symbols'],2);self.assertEqual(r['stock_symbols_absent_from_source'],1)
        self.assertEqual(r['source_symbols_absent_from_stock'],1);self.assertNotIn('private',str(r));self.assertNotIn('different',str(r))
    def test_duplicate_config_is_not_silently_accepted(self):
        with self.assertRaises(ValueError):k.values('CONFIG_ARM=y\n# CONFIG_ARM is not set\n')
    def test_whole_boot_fit_preserves_rd_dtb_and_addresses(self):
        stock,z,rd,dt=stock_fixture();new=z+b'NEW'*1000
        data,r=k.assemble(stock,new);self.assertEqual(len(data),k.LIMIT);self.assertTrue(r['fits_whole_boot_partition']);self.assertFalse(r['ready_for_flash'])
        self.assertEqual(data[12:16],stock[12:16]);self.assertEqual(data[20:40],stock[20:40]);self.assertIn(rd,data);self.assertIn(dt,data)
        self.assertEqual(r['kernel_zimage_bytes'],len(new));self.assertEqual(r['boot_spare_bytes']+r['boot_used_padded_bytes'],k.LIMIT)
    def test_oversize_is_rejected_not_truncated(self):
        stock,z,rd,dt=stock_fixture()
        with self.assertRaisesRegex(ValueError,'exceeds'):k.assemble(stock,z+bytes(k.LIMIT))
    def test_wrong_architecture_and_unknown_trailer_rejected(self):
        stock,z,rd,dt=stock_fixture()
        with self.assertRaises(ValueError):k.assemble(stock,b'ARM64'*100)
        bad=bytearray(stock);bad[-1]=1
        with self.assertRaises(ValueError):k.assemble(bad,z)
    def test_broken_stock_uimage_crc_rejected(self):
        stock,z,rd,dt=stock_fixture();bad=bytearray(stock);bad[2048+70]^=1
        with self.assertRaisesRegex(ValueError,'corrupt'):k.assemble(bad,z)

if __name__=='__main__':unittest.main()
