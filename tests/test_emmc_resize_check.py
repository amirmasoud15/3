import ast
import copy
import importlib.util
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('checker', ROOT / 'tools/check_emmc_resize.py')
checker = importlib.util.module_from_spec(spec); spec.loader.exec_module(checker)
LAYOUT = json.loads((ROOT / 'config/stock-emmc-layout.json').read_text())


def encode(entries, version='01.00.00'):
    rows = b''.join(struct.pack('<16sQQI', r['name'].encode(), r['size_bytes'], r['offset_bytes'], r['flags']) + b'\0' * 4 for r in entries)
    words = struct.unpack('<' + 'I' * (len(rows) // 4), rows)
    checksum = (sum(words[:10]) * len(entries) if version == '01.00.00' else sum(words)) & 0xffffffff
    return b'MPT\0' + version.encode().ljust(12, b'\0') + struct.pack('<II', len(entries), checksum), rows


class EmmcResizeCheckTests(unittest.TestCase):
    def decoded(self):
        header, raw = encode(LAYOUT['partitions'])
        return checker.decode_mpt(header, raw, LAYOUT['backup_bytes'])

    def tables(self):
        return {'mpt': self.decoded(), 'conflicting_MBR_or_GPT_present': False}

    def used(self):
        return {'kernel_partitions': [], 'in_use_in_current_namespace': False, 'usage_assessment_complete': True}

    def test_exact_stock_mpt_and_capacity(self):
        result = self.decoded()
        self.assertTrue(result['matches_project_stock_layout'])
        plan = checker.proposed_layout(result['entries'], LAYOUT['backup_bytes'])
        self.assertEqual(plan['data_bytes'], 10720641024)
        self.assertEqual(plan['data_gib_before_filesystem_overhead'], 9.984375)
        self.assertEqual(plan['data_capacity_removed_bytes'], 1048 * checker.MIB)
        self.assertTrue(plan['arithmetic_capacity_fits'])
        self.assertIn('tee', plan['partitions_with_changed_start'])
        self.assertIn('vendor', plan['partitions_with_changed_start'])
        self.assertNotIn('bootloader', plan['partitions_with_changed_start'])

    def test_v1_checksum_weakness_does_not_authorize_changed_layout(self):
        header, raw = encode(LAYOUT['partitions'])
        changed = bytearray(raw); changed[40 + 32] ^= 1
        result = checker.decode_mpt(header, bytes(changed), LAYOUT['backup_bytes'])
        self.assertTrue(result['checksum_valid'])
        self.assertFalse(result['matches_project_stock_layout'])
        self.assertIn('only the first', result['checksum_warning'])

    def test_v2_checks_all_records(self):
        header, raw = encode(LAYOUT['partitions'], '01.02.00')
        self.assertTrue(checker.decode_mpt(header, raw, LAYOUT['backup_bytes'])['checksum_valid'])
        changed = bytearray(raw); changed[40 + 32] ^= 1
        with self.assertRaisesRegex(ValueError, 'checksum'):
            checker.decode_mpt(header, bytes(changed), LAYOUT['backup_bytes'])

    def test_bad_signature_count_checksum_and_truncation(self):
        header, raw = encode(LAYOUT['partitions'])
        invalid = [(b'bad!' + header[4:], raw),
                   (header[:16] + struct.pack('<II', 33, 0), raw),
                   (header[:20] + b'\0' * 4, raw), (header, raw[:-1])]
        for h, r in invalid:
            with self.assertRaises(ValueError): checker.decode_mpt(h, r, LAYOUT['backup_bytes'])

    def test_overlap_duplicate_and_out_of_bounds_refused(self):
        for change in ('overlap', 'duplicate', 'overflow'):
            entries = copy.deepcopy(LAYOUT['partitions'])
            if change == 'overlap': entries[1]['offset_bytes'] = 0
            elif change == 'duplicate': entries[1]['name'] = entries[0]['name']
            else: entries[-1]['size_bytes'] += 1
            header, raw = encode(entries)
            with self.assertRaises(ValueError): checker.decode_mpt(header, raw, LAYOUT['backup_bytes'])

    def test_conflicts_and_unknown_capacity_refuse_hypothetical_plan(self):
        for change in ('gpt', 'kernel', 'capacity', 'unknown_mpt', 'missing_mpt'):
            tables, used, size = self.tables(), self.used(), LAYOUT['backup_bytes']
            if change == 'gpt': tables['conflicting_MBR_or_GPT_present'] = True
            elif change == 'kernel': used['kernel_partitions'] = [{'offset_bytes': 512, 'size_bytes': 512}]
            elif change == 'capacity': size += 512
            elif change == 'unknown_mpt': tables['mpt']['matches_project_stock_layout'] = False
            else: del tables['mpt']
            report = checker.assess(tables, used, size)
            self.assertNotIn('hypothetical_plan', report)
            self.assertFalse(report['repartition_approved'])

    def test_no_result_authorizes_repartition_or_backup(self):
        used = self.used(); used['in_use_in_current_namespace'] = True
        result = checker.assess(self.tables(), used, LAYOUT['backup_bytes'])
        self.assertIn('IN_USE', result['device_use_warning'])
        self.assertTrue(result['hypothetical_plan']['arithmetic_capacity_fits'])
        for key in ('repartition_approved', 'external_backup_verified', 'bootloader_compatibility_verified', 'writes_or_partition_changes_performed'):
            self.assertFalse(result[key])

    def test_bounded_table_reads_on_sparse_regular_fixture_not_live_device(self):
        header, raw = encode(LAYOUT['partitions'])
        with tempfile.TemporaryFile() as stream:
            stream.truncate(LAYOUT['backup_bytes'])
            stream.seek(checker.MPT_OFFSET); stream.write(header + raw); stream.flush()
            result = checker.read_tables(stream.fileno(), LAYOUT['backup_bytes'], 512)
            self.assertTrue(result['mpt']['matches_project_stock_layout'])
            stream.seek(510); stream.write(b'\x55\xaa')
            stream.seek(446); stream.write(struct.pack('<B3sB3sII', 0, b'\0'*3, 0x83, b'\0'*3, 2048, 1000)); stream.flush()
            self.assertTrue(checker.read_tables(stream.fileno(), LAYOUT['backup_bytes'], 512)['conflicting_MBR_or_GPT_present'])

    def test_wrong_targets_refused_before_open(self):
        for path in ('/dev/null', '/dev/zero'):
            with self.assertRaises(ValueError): checker.inspect(path)

    def test_only_explicit_read_only_device_open_and_no_write_tools(self):
        tree = ast.parse((ROOT / 'tools/check_emmc_resize.py').read_text())
        imports = [n for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom))]
        self.assertFalse(any('subprocess' in ast.unparse(n) for n in imports))
        opens = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and ast.unparse(n.func) == 'os.open']
        self.assertEqual(len(opens), 1)
        source = (ROOT / 'tools/check_emmc_resize.py').read_text()
        self.assertIn('flags = os.O_RDONLY', source)
        for name in ('os.write', 'os.pwrite', 'os.truncate', 'os.system', 'os.execv'):
            self.assertNotIn(name + '(', source)

    def test_mounts_through_device_mapper_holder_are_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); sysfs = root / 'sys'; proc = root / 'proc'
            for name, dev in (('mmcblk1', '179:0'), ('mmcblk1p1', '179:1'), ('dm-0', '253:0')):
                node = sysfs / name; (node / 'holders').mkdir(parents=True); (node / 'dev').write_text(dev)
            node = sysfs / 'mmcblk1p1'; (node / 'partition').touch()
            (node / 'start').write_text('2048'); (node / 'size').write_text('1024')
            (node / 'holders/dm-0').mkdir()
            (proc / 'self').mkdir(parents=True)
            (proc / 'self/mountinfo').write_text('12 1 253:0 / /media/a\\040b rw - ext4 /dev/dm-0 rw\n')
            (proc / 'swaps').write_text('Filename Type Size Used Priority\n')
            result = checker.usage('mmcblk1', sysfs, proc)
            self.assertTrue(result['in_use_in_current_namespace'])
            self.assertEqual(result['mounted_filesystems'][0]['mountpoint'], '/media/a b')
            self.assertTrue(result['usage_assessment_complete'])
            self.assertEqual(result['kernel_partitions'][0]['offset_bytes'], 2048 * 512)

    def test_inventory_does_not_mistake_sd_boot_areas_or_partitions_for_emmc(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, kind in (('mmcblk0', 'SD'), ('mmcblk1', 'MMC'), ('mmcblk1boot0', 'MMC'), ('mmcblk1p1', 'MMC')):
                node = root / name; (node / 'device').mkdir(parents=True)
                (node / 'device/type').write_text(kind); (node / 'size').write_text('1024')
            rows = checker.inventory(root)
            self.assertEqual([r['device'] for r in rows], ['/dev/mmcblk0', '/dev/mmcblk1'])
            self.assertEqual(rows[1]['type'], 'MMC')


if __name__ == '__main__': unittest.main()
