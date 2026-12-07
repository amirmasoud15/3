"""Packaging tests only. Synthetic inputs do NOT establish real board boot."""
from pathlib import Path
import struct
import json
import hashlib
import gzip
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import package_arm64_pie_boot as boot


def image(size=1024*1024):
    data=bytearray(size)
    struct.pack_into('<QQQ',data,8,0x80000,size,0)
    data[56:60]=b'ARMd'
    return bytes(data)


def stock():
    data=bytearray(boot.LIMIT)
    data[:8]=b'ANDROID!'
    struct.pack_into('<10I',data,8,4,0x1080000,4,0x1000000,4,0xf00000,256,2048,1,0)
    struct.pack_into('<IQI',data,1632,0,0,1648)
    data[64:68]=b'test'
    data[2048:2052]=b'oldk'
    data[4096:4100]=b'init'
    data[6144:6148]=b'AML_'
    return bytes(data)


class PieBootTests(unittest.TestCase):
    def test_roundtrip_size_crcs_id_and_preservation(self):
        original,raw=stock(),image()
        packaged,layout=boot.assemble(original,raw)
        report=boot.verify_packaged(packaged,original,raw)
        self.assertEqual(len(packaged),16*1024**2)
        self.assertTrue(report['stock_ramdisk_preserved'])
        self.assertTrue(report['stock_multidtb_preserved'])
        self.assertTrue(report['android_v1_sha1_id_verified'])
        self.assertTrue(report['uimage_header_and_payload_crc_verified'])
        self.assertEqual(layout['load_address'],0x1080000)
        self.assertGreater(layout['ramdisk_address'],layout['load_address']+len(raw))
        self.assertFalse(layout['loader_honors_addresses_verified'])
        self.assertEqual(packaged[64:576],original[64:576])
        self.assertEqual(boot.assemble(original,raw)[0],packaged)

    def test_pinned_amlogic_vendor_text_offset_is_not_shifted_twice(self):
        raw=bytearray(image());struct.pack_into('<Q',raw,8,0x1080000)
        _,layout=boot.assemble(stock(),bytes(raw))
        self.assertEqual(layout['physical_load_base'],0)
        self.assertEqual(layout['load_address'],0x1080000)

    def test_wrong_kernel_architecture_is_rejected(self):
        raw=bytearray(image());raw[56:60]=b'nope'
        with self.assertRaisesRegex(ValueError,'ARM64 Image'):boot.assemble(stock(),bytes(raw))

    def test_kernel_runtime_region_cannot_overlap_ramdisk(self):
        raw=bytearray(image());struct.pack_into('<Q',raw,16,boot.RAMDISK_ADDRESS)
        with self.assertRaisesRegex(ValueError,'overlaps'):boot.assemble(stock(),bytes(raw))

    def test_unknown_offset_endianness_or_memory_size_is_rejected(self):
        for offset,value in ((8,0x100000),(16,64),(24,1)):
            raw=bytearray(image());struct.pack_into('<Q',raw,offset,value)
            with self.assertRaisesRegex(ValueError,'load layout'):boot.assemble(stock(),bytes(raw))

    def test_trailer_and_recovery_dtbo_are_not_stripped(self):
        data=bytearray(stock());data[-1]=1
        with self.assertRaisesRegex(ValueError,'trailer'):boot.assemble(bytes(data),image())
        data=bytearray(stock());struct.pack_into('<I',data,1632,2048)
        with self.assertRaisesRegex(ValueError,'recovery DTBO'):boot.assemble(bytes(data),image())

    def test_header_id_corruption_is_detected(self):
        raw=image();candidate=bytearray(boot.assemble(stock(),raw)[0]);candidate[576]^=1
        with self.assertRaisesRegex(ValueError,'Noncanonical'):boot.verify_packaged(bytes(candidate),stock(),raw)

    def test_payload_corruption_is_detected_before_decompression(self):
        raw=image();candidate=bytearray(boot.assemble(stock(),raw)[0]);candidate[2115]^=1
        with self.assertRaisesRegex(ValueError,'CRC mismatch'):boot.verify_packaged(bytes(candidate),stock(),raw)

    def test_mismatched_arm64_gzip_arch_tag_is_rejected(self):
        raw=image();candidate=bytearray(boot.assemble(stock(),raw)[0]);candidate[2048+29]=2
        with self.assertRaisesRegex(ValueError,'ARM64 legacy'):boot.verify_packaged(bytes(candidate),stock(),raw)


class PublishedBundleTests(unittest.TestCase):
    @unittest.skipUnless((ROOT/'experimental/arm64-pie/boot.img').is_file(),'published candidate absent')
    def test_actual_published_boot_is_not_a_placeholder_and_matches_stock_components(self):
        folder=ROOT/'experimental/arm64-pie'
        candidate=(folder/'boot.img').read_bytes()
        report=json.loads((folder/'boot-report.json').read_text())
        profile=json.loads((ROOT/'config/stock-boot-profile.json').read_text())
        _,ramdisk,dt=boot.stock_parts(candidate)
        self.assertEqual(boot.sha(ramdisk),profile['ramdisk']['sha256'])
        self.assertEqual(boot.sha(dt),profile['second_sha256'])
        size=struct.unpack_from('<I',candidate,8)[0]
        raw=gzip.decompress(candidate[2048+64:2048+size])
        kernel_report=json.loads((folder/'unstripped-module-verification.json').read_text())
        self.assertEqual(boot.sha(raw),kernel_report['Image']['sha256'])
        self.assertEqual(boot.sha(candidate),report['boot_sha256'])
        # Stock component identities were checked independently above; now
        # verify wrapper, gzip, ID, padding and the canonical ARM64 layout.
        boot.verify_packaged(candidate,candidate,raw)
        self.assertFalse(report['ramdisk_init_is_arm64'])
        self.assertFalse(report['hardware_tested'])
        self.assertFalse(report['flash_approved'])


if __name__=='__main__':unittest.main()
