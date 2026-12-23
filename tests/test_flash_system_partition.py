"""Offline tests for tools/flash_system_partition.py. No block device is used."""
import contextlib
import gzip
import hashlib
import importlib.util
import io
import json
import lzma
from pathlib import Path
import random
import struct
import tempfile
import unittest
from unittest import mock
import zipfile

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('flash_system_partition', ROOT / 'tools/flash_system_partition.py')
tool = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tool)

MIB = 1024 ** 2
PARTS = [('bootloader', 0, 4 * MIB), ('reserved', 36 * MIB, 4 * MIB), ('vendor', 48 * MIB, 2 * MIB),
         ('system', 56 * MIB, 12 * MIB), ('data', 72 * MIB, 8 * MIB)]
DISK = 80 * MIB
SYSTEM = (56 * MIB, 12 * MIB)


def ext4(size, seed):
    data = bytearray(random.Random(seed).randbytes(size // 2) + bytes(size - size // 2))
    struct.pack_into('<I', data, 1024 + 4, size // 4096)
    struct.pack_into('<I', data, 1024 + 24, 2)
    data[1024 + 56:1024 + 58] = b'\x53\xef'
    struct.pack_into('<I', data, 1024 + 96, 0)
    return bytes(data)


def mpt(parts=PARTS, version=b'01.00.00'):
    raw = b''.join(struct.pack('<16sQQII', n.encode(), size, offset, 0, 0) for n, offset, size in parts)
    words = struct.unpack('<%dI' % (len(raw) // 4), raw)
    total = sum(words[:10]) * len(parts) if version == b'01.00.00' else sum(words)
    return b'MPT\0' + version.ljust(12, b'\0') + struct.pack('<II', len(parts), total & 0xffffffff) + raw


def sparse(chunks):
    blocks = sum(count for _, count, _ in chunks)
    out = struct.pack('<4sHHHHIIII', tool.SPARSE_MAGIC, 1, 0, 28, 12, 4096, blocks, len(chunks), 0)
    for kind, count, body in chunks:
        out += struct.pack('<HHII', kind, 0, count, 12 + len(body)) + body
    return out


class FlashTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.dev, self.sys, self.work = (self.root / n for n in ('dev', 'sys', 'work'))
        for folder in (self.dev, self.sys, self.work):
            folder.mkdir()
        self.image = ext4(8 * MIB, 1)
        self.disk = bytearray(random.Random(2).randbytes(DISK))
        self.disk[36 * MIB:36 * MIB + len(mpt())] = mpt()
        self.disk[48 * MIB:50 * MIB] = ext4(2 * MIB, 3)
        self.disk[56 * MIB:68 * MIB] = ext4(12 * MIB, 4)
        self.add_device('mmcblk2')
        for target, name, value in (
                (tool, 'SYS_BLOCK', self.sys), (tool, 'DEV', self.dev),
                (tool, 'has_path', lambda image, path: path == '/framework/framework.jar'),
                (tool.stat, 'S_ISBLK', lambda mode: True), (tool.fcntl, 'ioctl', lambda *a: 0),
                (tool.os, 'geteuid', lambda: 0), (tool.signal, 'signal', lambda *a: None)):
            patcher = mock.patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def add_device(self, name, kind='MMC', disk=None):
        node = self.sys / name
        (node / 'device').mkdir(parents=True)
        (node / 'holders').mkdir()
        for key, value in (('device/type', kind), ('ro', '0'), ('dev', '0:0'), ('size', str(DISK // 512))):
            (node / key).write_text(value + '\n')
        (self.dev / name).write_bytes(self.disk if disk is None else disk)

    def add_partition(self, name, start, size):
        node = self.sys / name
        node.mkdir()
        for key, value in (('partition', '1'), ('start', start // 512), ('size', size // 512)):
            (node / key).write_text(str(value))

    def write(self, name, data):
        path = self.work / name
        path.write_bytes(data)
        return str(path)

    def go(self, *args, answer='FLASH'):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch('builtins.input', return_value=answer):
            code = tool.main([str(a) for a in args])
        self.output = out.getvalue()
        return code

    def assert_untouched(self):
        self.assertEqual((self.dev / 'mmcblk2').read_bytes(), bytes(self.disk))

    def zipped(self, members, name='image.zip'):
        path = self.work / name
        with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as archive:
            for member, data in members:
                archive.writestr(member, data)
        return path

    def test_artifact_zip_changes_only_the_system_range_and_backup_restores_it(self):
        path = self.zipped([('lineage-system.img.xz', lzma.compress(self.image)), ('SHA256SUMS', b'x'),
                            ('build.json', b'{}')])
        self.assertEqual(self.go(path), 0)
        self.assertEqual((self.work / 'lineage-system.img').read_bytes(), self.image)
        expected = bytearray(self.disk)
        expected[SYSTEM[0]:SYSTEM[0] + len(self.image)] = self.image
        self.assertEqual((self.dev / 'mmcblk2').read_bytes(), bytes(expected))
        backup, = self.work.glob('system-backup-*.img.gz')
        self.assertEqual(gzip.decompress(backup.read_bytes()), bytes(self.disk[SYSTEM[0]:sum(SYSTEM)]))
        self.assertEqual(self.go(backup, '--no-backup'), 0, self.output)
        self.assert_untouched()
        self.assertFalse(list(self.work.glob('*.partial')))

    def test_dry_run_then_same_zip_reuses_the_image_but_not_a_different_one(self):
        path = self.zipped([('system.img', self.image)])
        self.assertEqual(self.go(path, '--dry-run'), 0)
        self.assert_untouched()
        self.assertFalse(list(self.work.glob('system-backup-*')))
        self.assertEqual(self.go(path, '--dry-run'), 0)
        self.assertIn('Comparing the existing', self.output)
        for other in (ext4(8 * MIB, 9), self.image + bytes(4096), self.image[:-4096]):
            (self.work / 'system.img').write_bytes(other)
            self.assertEqual(self.go(path), 1)
            self.assertIn('is different', self.output)
            self.assertEqual((self.work / 'system.img').read_bytes(), other)
        self.assert_untouched()

    def test_anything_but_FLASH_cancels(self):
        for answer in ('', 'y', 'flash'):
            self.assertEqual(self.go(self.write('system.img', self.image), answer=answer), 1)
        self.assert_untouched()

    def test_sparse_image_with_every_chunk_type(self):
        fill = b'\xaa\xbb\xcc\xdd'
        chunks = [(0xCAC1, 2048 - 5, self.image[:(2048 - 5) * 4096]), (0xCAC2, 2, fill), (0xCAC2, 1, b'\0' * 4),
                  (0xCAC4, 0, b'\0' * 4), (0xCAC3, 2, b'')]
        raw = self.image[:(2048 - 5) * 4096] + fill * 2048 + bytes(3 * 4096)
        self.assertEqual(self.go(self.write('system.img', sparse(chunks)), '--no-backup'), 0)
        self.assertEqual((self.work / 'system.raw.img').read_bytes(), raw)
        self.assertEqual((self.dev / 'mmcblk2').read_bytes()[SYSTEM[0]:SYSTEM[0] + len(raw)], raw)

    def test_damaged_files_never_reach_the_device(self):
        xz, gz = lzma.compress(self.image), gzip.compress(self.image)
        flipped = bytearray(xz)
        flipped[len(xz) // 2] ^= 1
        half = sparse([(0xCAC1, 4, self.image[:16384])])
        cases = [('a.img.xz', xz[:-100]), ('b.img.xz', bytes(flipped)), ('c.img.gz', gz[:-100]),
                 ('d.img', self.image[:-4096]), ('e.img', half[:-10]), ('f.img', b'not an image'),
                 ('g.zip', b'PK\x03\x04broken'), ('h.img', ext4(16 * MIB, 5))]
        for name, data in cases:
            with self.subTest(name):
                self.assertEqual(self.go(self.write(name, data)), 1)
                self.assertIn('Nothing was written', self.output)
                self.assertFalse(list(self.work.glob('*.partial')))
        self.assert_untouched()

    def test_other_images_are_refused(self):
        path = self.write('vendor.img', self.image)
        with mock.patch.object(tool, 'has_path', lambda image, name: False):
            self.assertEqual(self.go(path), 1)
            self.assertIn('not an Android system image', self.output)
        with mock.patch.object(tool, 'has_path', lambda image, name: name.startswith('/system/')):
            self.assertEqual(self.go(path), 1)
            self.assertIn('system-as-root', self.output)
        self.assert_untouched()

    def test_zip_member_choice(self):
        def pick(*names):
            with zipfile.ZipFile(self.zipped([(n, b'') for n in names])) as archive:
                return tool.pick_member(archive).filename
        self.assertEqual(pick('boot.img', 'fw/system.img', 'system_ext.img'), 'fw/system.img')
        self.assertEqual(pick('boot.img', 'my-system.img.xz'), 'my-system.img.xz')
        for names in (('a-system.img', 'b-system.img'), ('readme.txt',), ('boot.img', 'vendor.img')):
            with self.assertRaises(tool.Stop):
                pick(*names)

    def test_armbian_on_the_emmc_is_refused(self):
        self.add_partition('mmcblk2p1', 40 * MIB, 4 * MIB)  # beside Android: allowed
        path = self.write('system.img', self.image)
        self.assertEqual(self.go(path, '--dry-run'), 0)
        self.add_partition('mmcblk2p2', 44 * MIB, 36 * MIB)
        for args in ((), ('--device', self.dev / 'mmcblk2')):
            self.assertEqual(self.go(path, *args), 1)
            self.assertIn('/dev/mmcblk2p2', self.output)
        self.assert_untouched()

    def test_loop_and_device_mapper_users_are_refused(self):
        loop = self.sys / 'loop3/loop'
        loop.mkdir(parents=True)
        for name, value in (('backing_file', self.dev / 'mmcblk2'), ('offset', 48 * MIB), ('sizelimit', 2 * MIB)):
            (loop / name).write_text(str(value))
        path = self.write('system.img', self.image)
        self.assertEqual(self.go(path, '--dry-run'), 0)
        (loop / 'sizelimit').write_text('0')
        self.assertEqual(self.go(path), 1)
        self.assertIn('loop3', self.output)
        (loop / 'offset').write_text(str(70 * MIB))
        (self.sys / 'mmcblk2/holders/dm-0').mkdir()
        self.assertEqual(self.go(path), 1)
        self.assertIn('dm-0', self.output)
        self.assert_untouched()

    def test_wrong_or_ambiguous_devices_are_refused(self):
        path = self.write('system.img', self.image)
        self.add_device('mmcblk0', kind='SD')
        self.assertEqual(self.go(path, '--dry-run'), 0)
        self.assertEqual(self.go(path, '--device', self.dev / 'mmcblk0'), 1)
        self.assertIn('SD card', self.output)
        for name in (self.dev / 'mmcblk2p2', self.dev / 'sda', '/tmp/x'):
            self.assertEqual(self.go(path, '--device', name), 1)
        self.add_device('mmcblk1')
        self.assertEqual(self.go(path), 1)
        self.assertIn('More than one', self.output)
        self.assert_untouched()

    def test_bad_partition_tables_are_refused(self):
        path = self.write('system.img', self.image)
        overlap = [p if p[0] != 'data' else ('data', 60 * MIB, 8 * MIB) for p in PARTS]
        outside = [p if p[0] != 'data' else ('data', 72 * MIB, 9 * MIB) for p in PARTS]
        tables = {'none': bytes(512), 'checksum': mpt()[:20] + b'\1\2\3\4' + mpt()[24:], 'overlap': mpt(overlap),
                  'outside': mpt(outside), 'no system': mpt([p for p in PARTS if p[0] != 'system']),
                  'version': mpt(version=b'09.00.00')}
        for name, table in tables.items():
            with self.subTest(name):
                disk = bytearray(self.disk)
                disk[36 * MIB:36 * MIB + len(table)] = table
                (self.dev / 'mmcblk2').write_bytes(disk)
                self.assertEqual(self.go(path), 1)
                self.assertEqual((self.dev / 'mmcblk2').read_bytes(), bytes(disk))
        disk = bytearray(self.disk)
        disk[36 * MIB:36 * MIB + len(mpt())] = mpt(version=b'01.02.00')
        (self.dev / 'mmcblk2').write_bytes(disk)
        self.assertEqual(self.go(path, '--dry-run'), 0)
        disk[48 * MIB:50 * MIB] = bytes(2 * MIB)
        (self.dev / 'mmcblk2').write_bytes(disk)
        self.assertEqual(self.go(path), 1)
        self.assertIn('Android is not on this eMMC', self.output)

    def test_failed_backup_writes_nothing_and_failed_write_is_reported(self):
        path = self.write('system.img', self.image)
        with mock.patch.object(tool.gzip, 'GzipFile', side_effect=OSError(28, 'No space left on device')):
            self.assertEqual(self.go(path), 1)
        self.assertFalse(list(self.work.glob('system-backup-*')))
        self.assert_untouched()
        with mock.patch.object(tool.os, 'pwrite', side_effect=OSError(5, 'I/O error')):
            self.assertEqual(self.go(path), 2)
        self.assertIn('FAILED while writing', self.output)
        self.assertIn('system-backup-', self.output)
        with mock.patch.object(tool.os, 'pwrite', side_effect=lambda fd, data, offset: len(data)):
            self.assertEqual(self.go(path, '--no-backup'), 2)
        self.assertIn('does not match', self.output)

    def test_known_values_match_the_repository(self):
        stock = json.loads((ROOT / 'config/android10-tv-release.json').read_text())['stock_partition_fingerprints']
        for name, (size, md5) in tool.STOCK_PARTS.items():
            self.assertEqual({'size': size, 'md5': md5}, {k: stock[name][k] for k in ('size', 'md5')})
        sums = (ROOT / 'docs/lineage16-stock-ui/build/SHA256SUMS').read_text()
        image, = [line.split()[0] for line in sums.splitlines() if line.endswith('-system.img')]
        self.assertEqual(list(tool.KNOWN_IMAGES), [image])

    def test_changed_vendor_is_reported_for_the_known_image(self):
        path = self.write('system.img', self.image)
        with mock.patch.object(tool, 'KNOWN_IMAGES', {hashlib.sha256(self.image).hexdigest(): 'test'}):
            good = {'vendor': (2 * MIB, hashlib.md5(self.disk[48 * MIB:50 * MIB]).hexdigest())}
            with mock.patch.object(tool, 'STOCK_PARTS', good):
                self.assertEqual(self.go(path, '--dry-run'), 0)
                self.assertNotIn('WARNING', self.output)
            with mock.patch.object(tool, 'STOCK_PARTS', {'vendor': (2 * MIB, '0' * 32)}):
                self.assertEqual(self.go(path, '--dry-run'), 0)
                self.assertIn('not the stock version: vendor', self.output)


if __name__ == '__main__':
    unittest.main()
