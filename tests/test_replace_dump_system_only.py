import gzip
import hashlib
import json
import lzma
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import replace_dump_system_only as p


def fixture():
    raw = bytearray(i % 251 for i in range(32768))
    parts = [('boot', 0, 512), ('vendor', 4096, 4096), ('system', 20480, 4096), ('data', 24576, 8192)]
    entries = b''.join(struct.pack('<16sQQI4x', name.encode(), size, offset, 0) for name, offset, size in parts)
    words = struct.unpack('<' + 'I' * (len(entries) // 4), entries)
    table = b'MPT\0' + b'01.00.00'.ljust(12, b'\0') + struct.pack('<II', len(parts), sum(words[:10]) * len(parts) & 0xffffffff) + entries
    raw[512:512 + len(table)] = table
    new = b'NEW!' * 1024
    archive = lzma.compress(new)
    spec = dict(dump_bytes=len(raw), mpt_offset=512, system_offset=20480, system_bytes=len(new),
                system_sha256=hashlib.sha256(new).hexdigest(), xz_sha256=hashlib.sha256(archive).hexdigest())
    return bytes(raw), new, archive, spec, table


class SystemOnlyTests(unittest.TestCase):
    def setup_args(self, root, raw, archive, compressed=True):
        source = root / 'source'
        system = root / 'system'
        source.write_bytes(gzip.compress(raw) if compressed else raw)
        system.write_bytes(archive)
        return SimpleNamespace(input=source, system=system, output=root / 'output')

    def test_unknown_old_system_accepted_all_other_bytes_preserved(self):
        raw, new, archive, spec, _ = fixture()
        for compressed in (False, True):
            with self.subTest(compressed=compressed), tempfile.TemporaryDirectory() as tmp:
                args = self.setup_args(Path(tmp), raw, archive, compressed)
                original = args.input.read_bytes()
                report = p.replace(args, spec)
                output = gzip.decompress((args.output / 'system-only-UNTESTED.img.gz').read_bytes())
                self.assertEqual(output, raw[:20480] + new + raw[24576:])
                self.assertEqual(args.input.read_bytes(), original)
                self.assertEqual(report['old_system_sha256'], hashlib.sha256(raw[20480:24576]).hexdigest())
                self.assertTrue(report['all_non_system_bytes_verified_unchanged'])
                self.assertFalse(report['data_cache_reset'])
                self.assertFalse(report['ready_for_flash'])
                self.assertFalse(list(args.output.glob('work-*')))

    def test_raw_replacement_is_accepted_but_wrong_release_is_rejected(self):
        raw, new, archive, spec, _ = fixture()
        with tempfile.TemporaryDirectory() as tmp:
            args = self.setup_args(Path(tmp), raw, new)
            p.replace(args, spec)
        for payload in (b'BAD!' * 1024, lzma.compress(b'BAD!' * 1024)):
            with tempfile.TemporaryDirectory() as tmp:
                args = self.setup_args(Path(tmp), raw, payload)
                with self.assertRaisesRegex(ValueError, 'hash'):
                    p.replace(args, spec)
                self.assertFalse((args.output / 'system-only-UNTESTED.img.gz').exists())

    def test_geometry_is_checked_without_old_firmware_fingerprints(self):
        raw, new, archive, spec, table = fixture()
        p.check_mpt(table, spec)
        for key in ('system_offset', 'system_bytes'):
            changed = dict(spec)
            changed[key] += 1
            with self.assertRaises(ValueError):
                p.check_mpt(table, changed)
        bad = bytearray(table)
        # Last entry overlaps system; V1 checksum does not cover this entry.
        struct.pack_into('<Q', bad, 24 + 3 * 40 + 24, 20480)
        with self.assertRaisesRegex(ValueError, 'overlaps'):
            p.check_mpt(bad, spec)

    def test_truncated_extra_and_invalid_gzip_never_publish(self):
        raw, new, archive, spec, _ = fixture()
        inputs = [gzip.compress(raw[:-1]), gzip.compress(raw + b'x'), gzip.compress(raw)[:-6]]
        for payload in inputs:
            with tempfile.TemporaryDirectory() as tmp:
                args = self.setup_args(Path(tmp), raw, archive)
                args.input.write_bytes(payload)
                original = args.input.read_bytes()
                with self.assertRaises((ValueError, EOFError, OSError)):
                    p.replace(args, spec)
                self.assertEqual(args.input.read_bytes(), original)
                self.assertFalse((args.output / 'system-only-UNTESTED.img.gz').exists())
                self.assertFalse(list(args.output.glob('*.partial')))
                self.assertEqual(json.loads((args.output / 'REPORT.json').read_text())['status'], 'FAILED')

    def test_roundtrip_verification_detects_preserved_data_corruption(self):
        raw, new, archive, spec, _ = fixture()
        expected = [hashlib.sha256(raw[:20480]).hexdigest(), spec['system_sha256'], hashlib.sha256(raw[24576:]).hexdigest()]
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / 'out.gz'
            result = bytearray(raw[:20480] + new + raw[24576:])
            result[-1] ^= 1
            output.write_bytes(gzip.compress(result))
            with self.assertRaisesRegex(ValueError, 'verification'):
                p.verify(output, spec, expected)

    def test_existing_output_and_source_symlinks_devices_are_rejected(self):
        raw, new, archive, spec, _ = fixture()
        with tempfile.TemporaryDirectory() as tmp:
            args = self.setup_args(Path(tmp), raw, archive)
            args.output.mkdir()
            with self.assertRaises(FileExistsError):
                p.replace(args, spec)
            link = Path(tmp) / 'link'
            link.symlink_to(args.input)
            with self.assertRaises(OSError):
                p.regular(link)
        with self.assertRaises(ValueError):
            p.regular(Path('/dev/null'))

    def test_lzma_trailing_data_and_expansion_limit(self):
        raw, new, archive, spec, _ = fixture()
        for data in (archive + lzma.compress(b'extra'), lzma.compress(new + b'x')):
            with tempfile.TemporaryDirectory() as tmp:
                args = self.setup_args(Path(tmp), raw, data)
                cfg = dict(spec, xz_sha256=hashlib.sha256(data).hexdigest())
                with self.assertRaises(ValueError):
                    p.replace(args, cfg)


if __name__ == '__main__':
    unittest.main()
