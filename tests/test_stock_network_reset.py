import copy
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import patch_stock_network_reset as stock
import package_stock_network_reset as package


def apk_fixture():
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w') as z:
        z.writestr('AndroidManifest.xml', b'test compiled manifest')
        z.writestr('resources.arsc', b'test resource table')
    return out.getvalue()


def resource_fixture(wifi=('wlan0',), configs='(default)', ethernet='eth\\\\d'):
    rows = '\n'.join('    #%d (Key=0x01000000): (string8) %s' % (i, json.dumps(s)) for i, s in enumerate(wifi))
    return ('resource 0x01070001 android:array/config_tether_wifi_regexs: <bag>\n'
            '  config ' + configs + ':\n' + rows + '\n'
            'resource 0x01040001 android:string/config_ethernet_iface_regex: t=0x03\n'
            '  config (default):\n    (string8) ' + json.dumps(ethernet) + '\n')


def upstream_fixture(values=(1, 7, 0)):
    return ('resource 0x01070009 android:array/config_tether_upstream_types: <bag>\n'
            '  config (default):\n' + '\n'.join(
                '    #%d (Key=0x01000000): (integer) 0x%08x' % (i, t) for i, t in enumerate(values)) + '\n')


class StockNetworkResetTests(unittest.TestCase):
    def test_upstream_array_preserves_stock_types_and_rejects_dun_or_vpn_guess(self):
        self.assertEqual(stock.upstream_values(upstream_fixture()), [1, 7, 0])
        self.assertEqual(stock.upstream_values(upstream_fixture(stock.OVERLAY_UPSTREAM_TYPES)), stock.OVERLAY_UPSTREAM_TYPES)
        for values in ((4, 1), (17, 1), (18,), (1, 1)):
            with self.assertRaises(ValueError): stock.upstream_values(upstream_fixture(values))
        for data in ('', upstream_fixture().replace('(default)', '(en)'),
                     upstream_fixture().replace('(integer)', '(reference)')):
            with self.assertRaises(ValueError): stock.upstream_values(data)

    def test_real_aapt_v1_integer_format_and_config_before_header(self):
        # Shape observed from the real API28 compiled APK in CI.
        data = ('  config (default):\n'
                '    resource 0x7f010000 android:array/config_tether_upstream_types: <bag>\n'
                '      Parent=0x00000000(Resolved=0x00000000), Count=6\n')
        for i, t in enumerate(stock.OVERLAY_UPSTREAM_TYPES):
            data += '      #%d (Key=0x%08x): (int) 0x%08x or %d\n' % (i, 0x1000001+i, t, t)
        data += ('    resource 0x7f010001 android:array/config_tether_wifi_regexs: <bag>\n'
                 '      #0 (Key=0x01000001): (string8) "wlan0"\n')
        self.assertEqual(stock.upstream_values(data), stock.OVERLAY_UPSTREAM_TYPES)
        for invalid in (data.replace('(default)', '(en)'),
                        data.replace('0x00000009 or 9', '0x00000009 or 1'),
                        data.replace('(int)', '(reference)'), data + data):
            with self.assertRaises(ValueError): stock.upstream_values(invalid)

    def test_framework_review_requires_api28_upstream_resource_and_matching_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for sdk, upstream, bundled, valid in (
                    (28, upstream_fixture(), stock.OVERLAY_UPSTREAM_TYPES, True),
                    (29, upstream_fixture(), stock.OVERLAY_UPSTREAM_TYPES, False),
                    (28, '', stock.OVERLAY_UPSTREAM_TYPES, False),
                    (28, upstream_fixture((4, 1)), stock.OVERLAY_UPSTREAM_TYPES, False),
                    (28, upstream_fixture(), None, False)):
                def tool(args):
                    if args[0] == 'aapt': return (resource_fixture() + upstream).encode()
                    command = args[2]
                    if command == 'cat /build.prop': return ('ro.build.version.sdk=%d\n' % sdk).encode()
                    if command == 'stat /framework/framework-res.apk': return b'Type: regular'
                    if command == 'cat /framework/framework-res.apk': return b'fixture APK'
                    if command == 'cat /etc/fstab.amlogic': return b'fixture fstab'
                    return b''
                config = dict(overlay_min_sdk=28, overlay_upstream_types=bundled)
                with patch.object(stock, 'tool', side_effect=tool), patch.object(stock, 'data_policy', return_value={}) as policy:
                    if valid:
                        report, _ = stock.review_stock_framework(root/'system', root/'vendor', root, config)
                        self.assertEqual(report['upstream_policy']['stock_upstream_types'], [1, 7, 0])
                        policy.assert_called_once()
                    else:
                        with self.assertRaises(ValueError): stock.review_stock_framework(root/'system', root/'vendor', root, config)
                        policy.assert_not_called()

    def test_diagnostic_distinguishes_missing_spec_only_and_ambiguous_entries(self):
        spec_only = ('spec resource 0x01070009 android:array/config_tether_upstream_types: flags=0x00000000\n')
        missing = stock.framework_resource_diagnostic(resource_fixture())
        self.assertEqual(missing['exact_upstream_value_header_count'], 0)
        self.assertEqual(missing['related_upstream_line_count'], 0)
        diag = stock.framework_resource_diagnostic(spec_only)
        self.assertEqual(diag['exact_upstream_value_header_count'], 0)
        self.assertEqual(diag['related_upstream_line_count'], 1)
        self.assertIn('spec resource', diag['related_upstream_excerpts'][0]['context'])
        with self.assertRaisesRegex(ValueError, 'Missing framework resource.*0 value entries'):
            stock.upstream_values(spec_only)
        ambiguous = upstream_fixture() + upstream_fixture().replace('(default)', '(en)')
        diag = stock.framework_resource_diagnostic(ambiguous)
        self.assertEqual(diag['exact_upstream_value_header_count'], 2)
        self.assertIn('(en)', diag['related_upstream_excerpts'][-1]['context'])
        with self.assertRaisesRegex(ValueError, 'Ambiguous framework resource.*2 value entries'):
            stock.upstream_values(ambiguous)
        huge = spec_only * 10000
        bounded = stock.framework_resource_diagnostic(huge)
        self.assertTrue(bounded['excerpts_truncated'])
        self.assertLess(len(json.dumps(bounded)), 30000)

    def test_resource_error_retains_diagnostic_but_releases_no_dump_or_patch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); source, config, overlay, policy = self.fixture(root)
            before = hashlib.sha256(source.read_bytes()).hexdigest()
            diagnostic = stock.framework_resource_diagnostic(resource_fixture())
            error = stock.FrameworkResourceError('Missing framework resource: config_tether_upstream_types', diagnostic)
            with patch.object(stock, 'verify_stock'), \
                 patch.object(stock, 'review_stock_framework', side_effect=error), \
                 patch.object(stock, 'patch_network_vendor') as network, \
                 patch.object(stock, 'fresh_ext4') as fresh, \
                 patch.object(stock.shutil, 'which', return_value='/tool'), \
                 patch.object(stock.shutil, 'disk_usage', return_value=types.SimpleNamespace(free=64*1024**3)):
                with self.assertRaises(stock.FrameworkResourceError): stock.build(source, root / 'out', config, overlay, True)
                network.assert_not_called(); fresh.assert_not_called()
            report = json.loads((root / 'out/REPORT.json').read_text())
            self.assertEqual(report['status'], 'blocked-no-dump-released')
            saved = json.loads((root / 'out' / report['framework_resource_diagnostic_file']).read_text())
            self.assertEqual(saved, diagnostic)
            self.assertEqual(hashlib.sha256(source.read_bytes()).hexdigest(), before)
            self.assertFalse(list((root / 'out').glob('*.img.gz')))
            self.assertFalse(list((root / 'out').glob('*.partial')))
            self.assertFalse(list((root / 'out').glob('work-*')))

    def test_policy_explicitly_does_not_fake_hardware_or_vpn_capability(self):
        policy = stock.upstream_policy([1, 7, 0])
        self.assertEqual(policy['new_upstream_types'][:2], [9, 1])
        self.assertFalse(policy['STA_AP_simultaneous_operation_proven'])
        self.assertFalse(policy['VPN_sharing_implemented'])
        self.assertFalse(policy['static_IP_DNS_routes_or_iptables_injected'])
        self.assertFalse(policy['radio_HAL_combo_or_firmware_capability_modified'])
        self.assertFalse(policy['runtime_upstream_switch_and_internet_delivery_verified'])
        with self.assertRaises(ValueError): stock.upstream_policy([4])

    def test_stock_overlay_has_only_three_reviewed_resources(self):
        import xml.etree.ElementTree as ET
        res = ET.parse(ROOT / 'overlays/stock-network/res/values/config.xml').getroot()
        self.assertEqual({r.get('name') for r in res}, {'config_tether_wifi_regexs', 'config_ethernet_iface_regex', 'config_tether_upstream_types'})
        values = [int(x.text) for x in res.find('integer-array')]
        self.assertEqual(values, stock.OVERLAY_UPSTREAM_TYPES)
        self.assertFalse(res.findall('bool'))

    def test_resource_parser_accepts_only_preserved_stock_regexes(self):
        data = resource_fixture(('wlan0', 'softap.*'))
        self.assertEqual(stock.resource_values(data, 'array', 'config_tether_wifi_regexs'), ['wlan0', 'softap.*'])
        self.assertEqual(len(stock.resource_values(data, 'string', 'config_ethernet_iface_regex')), 1)
        for data in (resource_fixture(('wlan\\d',)), resource_fixture(configs='(en)'),
                     resource_fixture(('wlan0', 'wlan0')), resource_fixture() + resource_fixture()):
            with self.assertRaises(ValueError): stock.resource_values(data, 'array', 'config_tether_wifi_regexs')

    def test_sdk_requires_unique_reviewed_android_version(self):
        self.assertEqual(stock.property_sdk(b'ro.build.version.sdk=28\n'), 28)
        self.assertEqual(stock.property_sdk(b'ro.build.version.sdk=29\n'), 29)
        for data in (b'', b'ro.build.version.sdk=30\n', b'ro.build.version.sdk=28\nro.build.version.sdk=28\n'):
            with self.assertRaises(ValueError): stock.property_sdk(data)

    def test_output_paths_existing_device_and_symlinks_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(FileExistsError): stock.safe_output(root)
            (root / 'link').symlink_to(root, target_is_directory=True)
            for path in (root / 'link/new', Path('/dev/new-dump'), Path('/tmp/../proc/new'), root / 'with space'):
                with self.assertRaises(ValueError): stock.safe_output(path)

    def test_block_device_and_symlink_inputs_refused(self):
        with self.assertRaises(ValueError): stock.open_regular('/dev/null')
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'link'; path.symlink_to('/dev/null')
            with self.assertRaises(OSError): stock.open_regular(path)

    def test_bad_raw_input_refused_before_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); source = root / 'input'; source.write_bytes(b'not stock')
            overlay = apk_fixture(); config = stock.configuration()
            config.update(overlay_sha256=hashlib.sha256(overlay).hexdigest(), overlay_min_sdk=28)
            with patch.object(stock.shutil, 'which', return_value='/tool'):
                with self.assertRaises(ValueError): stock.build(source, root / 'out', config, overlay, True)
            self.assertEqual(source.read_bytes(), b'not stock')
            self.assertFalse((root / 'out').exists())

    def test_android10_only_overlay_refused_by_packager(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); apk = root / 'overlay.apk'; apk.write_bytes(apk_fixture())
            result = types.SimpleNamespace(stdout=b"package: name='org.arena.boxnetwork.overlay'\nsdkVersion:'29'\n")
            with patch.object(package.subprocess, 'run', return_value=result):
                with self.assertRaises(ValueError): package.package(root / 'tool.py', apk, Path('/aapt2'))
            self.assertFalse((root / 'tool.py').exists())

    def test_standalone_bundle_has_no_repo_imports_and_runs_help(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); apk = root / 'overlay.apk'; apk.write_bytes(apk_fixture())
            result = types.SimpleNamespace(stdout=b"  package: name='org.arena.boxnetwork.overlay'\r\n minSdkVersion:'28'  \r\n targetSdkVersion:'28'\r\n")
            resources = types.SimpleNamespace(stdout=(resource_fixture(tuple(stock.OVERLAY_WIFI), ethernet='eth0') + upstream_fixture(stock.OVERLAY_UPSTREAM_TYPES)).encode())
            with patch.object(package.subprocess, 'run', side_effect=[result, resources]):
                metadata = package.package(root / 'tool.py', apk, Path('/aapt2'))
            source = (root / 'tool.py').read_text()
            self.assertNotIn('from make_lineage_dump import', source)
            self.assertNotIn('from network_dump_patch import', source)
            self.assertNotIn('from prepare_mt7668_ap0_candidate import', source)
            self.assertFalse(metadata['contains_stock_firmware'])
            run = subprocess.run([sys.executable, str(root / 'tool.py'), '--help'], cwd=root, capture_output=True)
            self.assertEqual(run.returncode, 0, run.stderr)

    def test_source_mutation_is_detected(self):
        with tempfile.TemporaryFile() as stream:
            initial = os.fstat(stream.fileno()); stream.write(b'changed'); stream.flush()
            with self.assertRaises(ValueError): stock.unchanged_source(stream, initial)

    def fixture(self, root):
        mib = 1024**2
        sizes = [('boot', mib), ('cache', 32*mib), ('vendor', 2*mib), ('system', 4*mib), ('data', 64*mib)]
        offset = mib; entries = []
        for name, size in sizes:
            entries.append(dict(name=name, offset_bytes=offset, size_bytes=size, flags=0)); offset += size
        layout = dict(backup_bytes=offset, mpt_offset=4096, mpt_version='01.00.00', partitions=entries)
        records = b''.join(struct.pack('<16sQQI4x', r['name'].encode(), r['size_bytes'], r['offset_bytes'], 0) for r in entries)
        checksum = sum(struct.unpack('<10I', records[:40])) * len(entries) & 0xffffffff
        header = b'MPT\0' + b'01.00.00'.ljust(12, b'\0') + struct.pack('<II', len(entries), checksum)
        source = root / 'stock.img'
        with source.open('wb') as out:
            out.truncate(offset); out.seek(4096); out.write(header + records)
            for row in entries:
                out.seek(row['offset_bytes']); out.write(('ORIGINAL_' + row['name']).encode())
        overlay = apk_fixture()
        config = dict(layout=layout, firmware={}, overlay_min_sdk=28, overlay_sha256=hashlib.sha256(overlay).hexdigest())
        policy = {n: dict(optional_crypto_footer_bytes=0, reserved_size_bytes=None) for n in ('/data', '/cache')}
        return source, config, overlay, policy

    @unittest.skipUnless(all(shutil.which(t) for t in ('mke2fs', 'debugfs', 'e2fsck', 'tune2fs')), 'e2fsprogs absent')
    def test_combined_synthetic_build_preserves_stock_and_never_reads_original_data_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); source, config, overlay, policy = self.fixture(root)
            before = hashlib.sha256(source.read_bytes()).hexdigest()
            forbidden = [(r['offset_bytes'], r['offset_bytes'] + r['size_bytes']) for r in config['layout']['partitions'] if r['name'] in ('data', 'cache')]
            real_open = stock.open_regular
            class Guard:
                def __init__(self, path): self.stream = real_open(path)
                def __enter__(self): return self
                def __exit__(self, *args): self.stream.close()
                def fileno(self): return self.stream.fileno()
                def seek(self, *args): return self.stream.seek(*args)
                def read(self, size=-1):
                    start = self.stream.tell(); end = start + size if size >= 0 else source.stat().st_size
                    if any(start < hi and end > lo for lo, hi in forbidden): raise AssertionError('Original private data/cache read')
                    return self.stream.read(size)
            def network(image, data, tool):
                with image.open('r+b') as out: out.write(b'PATCHED_VENDOR!')
                return {'fixture_only': True, 'device_tested': False}
            with patch.object(stock, 'open_regular', Guard), patch.object(stock, 'verify_stock'), \
                 patch.object(stock, 'review_stock_framework', return_value=({'fixture_only': True}, policy)), \
                 patch.object(stock, 'patch_network_vendor', side_effect=network), \
                 patch.object(stock.shutil, 'which', return_value='/tool'), \
                 patch.object(stock.shutil, 'disk_usage', return_value=types.SimpleNamespace(free=64*1024**3)):
                report = stock.build(source, root / 'new', config, overlay, True)
            self.assertFalse(report['ready_for_flash'])
            self.assertFalse(report['original_userdata_read']); self.assertFalse(report['original_cache_read'])
            self.assertEqual(hashlib.sha256(source.read_bytes()).hexdigest(), before)
            raw = root / 'result.img'
            with gzip.open(root / 'new/stock-network-reset-UNTESTED.img.gz', 'rb') as src, raw.open('wb') as out: shutil.copyfileobj(src, out)
            with raw.open('rb') as result, source.open('rb') as original:
                self.assertEqual(stock.digest_range(result, 0, raw.stat().st_size), report['raw_sha256'])
                for r in report['preserved_ranges']:
                    self.assertEqual(stock.digest_range(original, r['offset_bytes'], r['size_bytes']), stock.digest_range(result, r['offset_bytes'], r['size_bytes']))
                for r in config['layout']['partitions']:
                    if r['name'] in ('cache', 'data'):
                        result.seek(r['offset_bytes'] + 1024 + 56); self.assertEqual(result.read(2), b'\x53\xef')
            self.assertFalse(list((root / 'new').glob('work-*')))
            self.assertFalse(list((root / 'new').glob('*.partial')))

    def test_failed_network_preflight_releases_no_dump(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); source, config, overlay, policy = self.fixture(root)
            before = hashlib.sha256(source.read_bytes()).hexdigest()
            with patch.object(stock, 'verify_stock'), \
                 patch.object(stock, 'review_stock_framework', return_value=({}, policy)), \
                 patch.object(stock, 'patch_network_vendor', side_effect=ValueError('HAL fingerprint mismatch')), \
                 patch.object(stock.shutil, 'which', return_value='/tool'), \
                 patch.object(stock.shutil, 'disk_usage', return_value=types.SimpleNamespace(free=64*1024**3)):
                with self.assertRaisesRegex(ValueError, 'HAL fingerprint'): stock.build(source, root / 'out', config, overlay, True)
            self.assertEqual(hashlib.sha256(source.read_bytes()).hexdigest(), before)
            self.assertFalse(list((root / 'out').glob('*.img.gz')))
            self.assertFalse(list((root / 'out').glob('work-*')))
            self.assertEqual(json.loads((root / 'out/REPORT.json').read_text())['status'], 'blocked-no-dump-released')


if __name__ == '__main__': unittest.main()
