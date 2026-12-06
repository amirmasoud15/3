import argparse
import gzip
import hashlib
import importlib.util
import io
import json
import lzma
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
SPEC = importlib.util.spec_from_file_location('dump_builder', ROOT / 'tools/make_lineage_dump.py')
builder = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(builder)


def mpt_bytes(entries, version='01.00.00'):
    records = b''.join(struct.pack('<16sQQI4x', p['name'].encode(), p['size_bytes'],
                                   p['offset_bytes'], p['flags']) for p in entries)
    words = struct.unpack('<' + 'I' * (len(records) // 4), records)
    checksum = (sum(words[:10]) * len(entries) if version == '01.00.00' else sum(words)) & 0xffffffff
    return b'MPT\0' + version.encode().ljust(12, b'\0') + struct.pack('<II', len(entries), checksum) + records


class LocalDumpTests(unittest.TestCase):
    def test_user_layout_matches_confirmed_partition_boundaries(self):
        layout = builder.load_config()['layout']
        self.assertEqual(len(layout['partitions']), 20)
        parts = {p['name']: p for p in layout['partitions']}
        self.assertEqual(parts['data']['offset_bytes'], 3814719488)
        self.assertEqual(parts['data']['offset_bytes'] + parts['data']['size_bytes'], layout['backup_bytes'])
        for left, right in zip(layout['partitions'], layout['partitions'][1:]):
            self.assertLessEqual(left['offset_bytes'] + left['size_bytes'], right['offset_bytes'])

    def test_v1_mpt_uses_published_bug_compatible_checksum_and_exact_layout(self):
        layout = {'backup_bytes': 4096, 'mpt_offset': 64, 'mpt_version': '01.00.00',
                  'partitions': [{'name': 'boot', 'size_bytes': 16, 'offset_bytes': 1024, 'flags': 1},
                                 {'name': 'data', 'size_bytes': 16, 'offset_bytes': 2048, 'flags': 4}]}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'backup'
            with path.open('wb') as out:
                out.truncate(4096)
                out.seek(64)
                out.write(mpt_bytes(layout['partitions']))
            with builder.open_regular(path) as stream:
                self.assertEqual(set(builder.parse_mpt(stream, layout)), {'boot', 'data'})
            damaged = dict(layout, partitions=[dict(p) for p in layout['partitions']])
            damaged['partitions'][1]['offset_bytes'] += 1
            with builder.open_regular(path) as stream, self.assertRaises(ValueError):
                builder.parse_mpt(stream, damaged)
            with path.open('r+b') as stream:
                stream.seek(64 + 24)
                stream.write(b'x')
            with builder.open_regular(path) as stream, self.assertRaises(ValueError):
                builder.parse_mpt(stream, layout)

    def test_special_files_and_symlinks_are_rejected_before_reading(self):
        with self.assertRaises(ValueError):
            builder.open_regular('/dev/null')
        with tempfile.TemporaryDirectory() as tmp:
            original = Path(tmp) / 'original'
            original.write_bytes(b'stock')
            link = Path(tmp) / 'link'
            link.symlink_to(original)
            with self.assertRaises(OSError):
                builder.open_regular(link)
            self.assertEqual(original.read_bytes(), b'stock')

    def test_data_policy_rejects_encryption_or_missing_entries(self):
        base = b'/dev/block/cache /cache ext4 rw wait\n'
        for flags in ('forceencrypt=footer', 'fileencryption=ice', 'encryptable=/dev/secret',
                      'metadata_encryption=aes', 'length=-16384', 'reservedsize=-1', 'verify'):
            with self.assertRaises(ValueError):
                builder.data_policy(base + ('/dev/block/data /data ext4 rw wait,' + flags).encode())
        good = builder.data_policy(base + b'/dev/block/data /data ext4 rw wait,length=-16384,encryptable=footer\n')
        self.assertEqual(good['/data']['optional_crypto_footer_bytes'], 16384)
        self.assertNotIn('/dev/', json.dumps(good))
        for bad in (base, base + b'/dev/data /data f2fs rw wait',
                    base + b'/dev/data /data ext4 rw wait\n/dev/b /data ext4 rw wait'):
            with self.assertRaises(ValueError):
                builder.data_policy(bad)

    def test_reservedsize_parser_accepts_android_units_and_rejects_ambiguous_values(self):
        for value, expected in [('0', 0), ('4096', 4096), ('4K', 4096), ('4k', 4096),
                                ('128M', 128*1024**2), ('1g', 1024**3),
                                (str(2**64-1), 2**64-1)]:
            self.assertEqual(builder.parse_reserved_size(value), expected)
        for value in ('', '-1', '+1', '1.5G', '0x1000', '128MB', '128 M', '1T',
                      '1G;bad', str(2**64), '18446744073709551615G'):
            with self.assertRaises(ValueError):
                builder.parse_reserved_size(value)
        base = b'/dev/cache /cache ext4 rw wait\n/dev/data /data ext4 rw wait,'
        policy = builder.data_policy(base + b'reservedsize=128M,encryptable=footer,length=-16384')
        self.assertEqual(policy['/data']['reserved_size_bytes'], 128*1024**2)
        self.assertEqual(policy['/data']['optional_crypto_footer_bytes'], 16384)
        self.assertEqual(builder.data_policy(base + b'reservedsize=0')['/data']['reserved_size_bytes'], 0)
        with self.assertRaises(ValueError):
            builder.data_policy(base + b'reservedsize=0,reservedsize=128M')

    def test_android_reserved_blocks_cap_and_round_down(self):
        self.assertEqual(builder.reserved_block_count(10000, 128*1024**2), 200)
        self.assertEqual(builder.reserved_block_count(10000, 4095), 0)
        self.assertEqual(builder.reserved_block_count(10000, 4097), 1)
        self.assertEqual(builder.reserved_block_count(16380, 2**64-1), 327)
        for invalid in (-1, 2**64, True, '128M'):
            with self.assertRaises(ValueError):
                builder.reserved_block_count(16380, invalid)

    @unittest.skipUnless(all(shutil.which(t) for t in ('mke2fs', 'debugfs', 'tune2fs', 'e2fsck')),
                         'e2fsprogs required')
    def test_real_reservedsize_tunes_superblock_not_partition_length_or_crypto_footer(self):
        with tempfile.TemporaryDirectory() as tmp:
            size, footer = 64*1024**2, 16384
            for index, requested in enumerate((None, 0, 4096, 128*1024**2)):
                path = Path(tmp) / ('data' + str(index) + '.img')
                result = builder.fresh_ext4(path, size, footer, 'data', reserved_bytes=requested)
                self.assertEqual(path.stat().st_size, size)
                self.assertEqual(result['filesystem_bytes'], size-footer)
                expected = min((requested or 0)//4096, ((size-footer)//4096)//50)
                self.assertEqual(result['reserved_blocks'], expected)
                self.assertEqual(result['reserved_bytes_effective'], expected*4096)
                self.assertEqual(result['reserved_gid'], 1065 if requested is not None else 0)
                with path.open('rb') as stream:
                    stream.seek(1024)
                    sb = stream.read(1024)
                    stream.seek(-footer, 2)
                    self.assertEqual(stream.read(), bytes(footer))
                self.assertEqual(struct.unpack_from('<I', sb, 8)[0], expected)
                self.assertEqual(struct.unpack_from('<I', sb, 4)[0], (size-footer)//4096)

    def test_copy_never_reads_userdata_and_range_verification_excludes_changes(self):
        class Guard(io.BytesIO):
            def read(self, size=-1):
                if size < 0 or self.tell() + size > 8:
                    raise AssertionError('Attempt to read original userdata')
                return super().read(size)
        source, target = Guard(b'PREFIX!!PERSONAL'), io.BytesIO()
        builder.copy_range(source, target, 0, 8)
        self.assertEqual(target.getvalue(), b'PREFIX!!')
        self.assertEqual(builder.preserved_ranges(12, [(2, 2), (6, 4)]), [(0, 2), (4, 2), (10, 2)])
        for changes in ([(2, 4), (4, 2)], [(11, 2)]):
            with self.assertRaises(ValueError):
                builder.preserved_ranges(12, changes)

    def test_only_verified_system_is_accepted_raw_or_xz(self):
        raw = b'pinned raw system'
        expected = {'image_bytes': len(raw), 'image_sha256': hashlib.sha256(raw).hexdigest()}
        with tempfile.TemporaryDirectory() as tmp:
            for index, data in enumerate((raw, lzma.compress(raw))):
                source, dest = Path(tmp) / ('source' + str(index)), Path(tmp) / ('out' + str(index))
                source.write_bytes(data)
                builder.unpack_system(source, dest, expected)
                self.assertEqual(dest.read_bytes(), raw)
            for index, data in enumerate((b'wrong', raw + b'extra', lzma.compress(b'wrong'))):
                source = Path(tmp) / ('bad' + str(index))
                source.write_bytes(data)
                with self.assertRaises(ValueError):
                    builder.unpack_system(source, Path(tmp) / ('badout' + str(index)), expected)

    def test_sparse_conversion_is_bounded_and_checks_crc(self):
        raw = b'ABCDWXYZ' + b'fill' * 2 + bytes(8)
        crc = zlib.crc32(raw)
        header = struct.pack('<I4H4I', 0xed26ff3a, 1, 0, 28, 12, 4, 6, 4, crc)
        chunks = (struct.pack('<2H2I', 0xcac1, 0, 2, 20) + raw[:8]
                  + struct.pack('<2H2I', 0xcac2, 0, 2, 16) + b'fill'
                  + struct.pack('<2H2I', 0xcac3, 0, 2, 12)
                  + struct.pack('<2H2I', 0xcac4, 0, 0, 16) + struct.pack('<I', crc))
        target = io.BytesIO()
        builder.expand_sparse(io.BytesIO(header + chunks), target, len(raw))
        self.assertEqual(target.getvalue(), raw)
        for data, budget in ((header + chunks[:-1], len(raw)), (header + chunks + b'x', len(raw)),
                             (header + chunks, len(raw)-1)):
            with self.assertRaises(ValueError):
                builder.expand_sparse(io.BytesIO(data), io.BytesIO(), budget)
        with tempfile.TemporaryDirectory() as tmp:
            source, dest = Path(tmp) / 'source.xz', Path(tmp) / 'raw.img'
            source.write_bytes(lzma.compress(header + chunks))
            builder.unpack_system(source, dest, {'image_bytes': len(raw), 'image_sha256': hashlib.sha256(raw).hexdigest()})
            self.assertEqual(dest.read_bytes(), raw)

    def test_bounded_decoder_rejects_truncation_and_appended_streams(self):
        encoded = lzma.compress(b'raw system')
        for data in (encoded[:-3], encoded + b'extra', encoded + lzma.compress(b'')):
            with self.assertRaises((ValueError, lzma.LZMAError)):
                list(builder.decoded_chunks(io.BytesIO(data)))

    def test_standalone_packaging_needs_no_repository_files_at_runtime(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / 'make-lineage-dump.py'
            subprocess.run([sys.executable, str(ROOT / 'tools/package_local_dump_builder.py'),
                            '--output', str(output)], check=True, stdout=subprocess.DEVNULL)
            result = subprocess.run([sys.executable, str(output), '--help'], cwd=tmp,
                                    check=True, stdout=subprocess.PIPE)
            self.assertIn(b'--build-untested', result.stdout)
            self.assertNotIn(b'BUNDLE_CONFIG = None', output.read_bytes())
            again = Path(tmp) / 'again.py'
            subprocess.run([sys.executable, str(ROOT / 'tools/package_local_dump_builder.py'),
                            '--output', str(again)], check=True, stdout=subprocess.DEVNULL)
            self.assertEqual(output.read_bytes(), again.read_bytes())

    def test_policy_failure_publishes_only_blocked_report_and_cleans_work(self):
        with tempfile.TemporaryDirectory() as tmp:
            backup, output = Path(tmp) / 'backup', Path(tmp) / 'new'
            backup.write_bytes(b'fixture vendor')
            args = argparse.Namespace(backup=backup, output=output, build_untested=True, system=None)
            with patch.object(builder.shutil, 'which', return_value='/host/tool'), \
                    patch.object(builder, 'parse_mpt', return_value={'vendor': {'offset_bytes': 0, 'size_bytes': 14}}), \
                    patch.object(builder, 'verify_stock'), \
                    patch.object(builder, 'tool', return_value=b'/dev/cache /cache ext4 rw wait\n/dev/data /data ext4 rw forceencrypt=footer'), \
                    self.assertRaises(ValueError):
                builder.run(args, builder.load_config())
            self.assertEqual([p.name for p in output.iterdir()], ['REPORT.json'])
            report = json.loads((output / 'REPORT.json').read_text())
            self.assertFalse(report['ready_for_flash'])
            self.assertEqual(report['status'], 'blocked-no-approved-dump')
            self.assertEqual(backup.read_bytes(), b'fixture vendor')

    def test_output_directory_is_never_reused(self):
        config = builder.load_config()
        with tempfile.TemporaryDirectory() as tmp:
            backup = Path(tmp) / 'backup'
            backup.write_bytes(b'input')
            output = Path(tmp) / 'existing'
            output.mkdir()
            marker = output / 'keep'
            marker.write_bytes(b'do not overwrite')
            args = argparse.Namespace(backup=backup, output=output, build_untested=True, system=None)
            with patch.object(builder.shutil, 'which', return_value='/host/tool'), \
                    patch.object(builder, 'parse_mpt'), patch.object(builder, 'verify_stock'), \
                    self.assertRaises(FileExistsError):
                builder.run(args, config)
            self.assertEqual(marker.read_bytes(), b'do not overwrite')
            self.assertEqual(backup.read_bytes(), b'input')

    @unittest.skipUnless(all(shutil.which(tool) for tool in ('mke2fs', 'debugfs', 'tune2fs', 'e2fsck')),
                         'e2fsprogs required')
    def test_real_fresh_ext4_has_empty_userdata_and_zero_footer(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'data.img'
            builder.fresh_ext4(path, 64 * 1024**2, 16384, 'data')
            with path.open('rb') as stream:
                stream.seek(-16384, 2)
                self.assertEqual(stream.read(), bytes(16384))
            names = builder.tool(['debugfs', '-R', 'ls -p /', str(path)])
            self.assertIn(b'lost+found', names)
            self.assertNotIn(b'PERSONAL', names)
            with self.assertRaises(FileExistsError):
                builder.fresh_ext4(path, 64 * 1024**2, 16384, 'data')

    @unittest.skipUnless(all(shutil.which(tool) for tool in ('mke2fs', 'debugfs', 'tune2fs', 'e2fsck')),
                         'e2fsprogs required')
    def test_synthetic_end_to_end_dump_never_copies_old_data_and_preserves_source(self):
        mib = 1024**2
        # Mock only stock authentication/known board geometry to use a 134-MiB fixture.
        parts = {
            'vendor': {'offset_bytes': 0, 'size_bytes': mib},
            'cache': {'offset_bytes': mib, 'size_bytes': 64*mib},
            'misc': {'offset_bytes': 65*mib, 'size_bytes': mib},
            'metadata': {'offset_bytes': 66*mib, 'size_bytes': mib},
            'system': {'offset_bytes': 67*mib, 'size_bytes': mib},
            'data': {'offset_bytes': 68*mib, 'size_bytes': 64*mib}}
        system_bytes = b'pinned fixture system'
        config = {'layout': {'backup_bytes': 132*mib}, 'base': {}, 'integration': {}, 'evidence': {'records': {
            'Lineage candidate created': {'image_bytes': len(system_bytes),
                                         'image_sha256': hashlib.sha256(system_bytes).hexdigest()}}}}
        with tempfile.TemporaryDirectory() as tmp:
            backup, system, output = [Path(tmp) / n for n in ('backup.img', 'system.img', 'new')]
            with backup.open('wb') as f:
                f.truncate(config['layout']['backup_bytes'])
                f.seek(123)
                f.write(b'preserved')
                f.seek(68*mib)
                f.write(b'PERSONAL-MUST-NOT-COPY')
            system.write_bytes(system_bytes)
            with backup.open('rb') as stream:
                before = builder.digest_range(stream, 0, config['layout']['backup_bytes'])
            original_tool = builder.tool
            def fixture_tool(args, timeout=600):
                if args[0] == 'debugfs' and args[2] == 'cat /etc/fstab.amlogic':
                    return b'/dev/cache /cache ext4 rw wait\n/dev/data /data ext4 rw wait,encryptable=footer,reservedsize=128M\n'
                if args[0] == 'e2fsck' and Path(args[-1]).name == 'system.img':
                    return b''  # fixture is bytes, not a real Android system
                return original_tool(args, timeout)
            def fixture_hardening(vendor, tool):
                with vendor.open('r+b') as stream:
                    stream.seek(4096)
                    stream.write(b'-1  ')
                return {'patches': [{'offset_bytes': 4096, 'size_bytes': 4}]}
            args = argparse.Namespace(backup=backup, output=output, system=system, build_untested=True)
            with patch.object(builder, 'parse_mpt', return_value=parts), \
                    patch.object(builder, 'verify_stock'), patch.object(builder, 'tool', side_effect=fixture_tool), \
                    patch.object(builder, 'review_system_integration', return_value={'boot_tested': False}), \
                    patch.object(builder, 'harden_vendor_adb', side_effect=fixture_hardening), \
                    patch.object(builder.shutil, 'disk_usage', return_value=shutil._ntuple_diskusage(100*1024**3, 0, 100*1024**3)):
                builder.run(args, config)
            report = json.loads((output / 'REPORT.json').read_text())
            self.assertFalse(report['ready_for_flash'])
            self.assertFalse(report['original_userdata_read'])
            self.assertEqual(report['tool_version'], '1.2-integration-adb')
            self.assertEqual(report['fresh_filesystems']['data']['reserved_gid'], 1065)
            self.assertEqual(report['fresh_filesystem_policy']['/data']['reserved_size_bytes'], 128*1024**2)
            self.assertTrue(report['status'].startswith('experimental-dump-created'))
            with gzip.open(next(output.glob('*.img.gz')), 'rb') as stream:
                stream.seek(123)
                self.assertEqual(stream.read(9), b'preserved')
                stream.seek(4096)
                self.assertEqual(stream.read(4), b'-1  ')
                stream.seek(67*mib)
                self.assertEqual(stream.read(len(system_bytes)), system_bytes)
                stream.seek(68*mib)
                self.assertNotEqual(stream.read(21), b'PERSONAL-MUST-NOT-COPY')
            with backup.open('rb') as stream:
                self.assertEqual(builder.digest_range(stream, 0, config['layout']['backup_bytes']), before)
            self.assertFalse(list(output.glob('work-*')))
            self.assertFalse(list(output.glob('*.partial')))


if __name__ == '__main__':
    unittest.main()
