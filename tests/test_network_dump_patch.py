import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import network_dump_patch as network
import patch_lineage_network_dump as dump
import package_network_dump_patcher as bundle


def overlay_fixture(extra=None):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, 'w') as archive:
        archive.writestr(zipfile.ZipInfo('AndroidManifest.xml'), b'fixture-only-compiled-manifest')
        archive.writestr(zipfile.ZipInfo('resources.arsc'), b'fixture-only-resources')
        if extra:
            archive.writestr(extra, b'bad')
    return stream.getvalue()


class NetworkDumpPatchTests(unittest.TestCase):
    def test_resource_overlay_scope_is_limited_and_no_code(self):
        ns = '{http://schemas.android.com/apk/res/android}'
        manifest = ET.parse(ROOT/'overlays/mt7668-network/AndroidManifest.xml').getroot()
        self.assertEqual(manifest.find('overlay').get(ns+'targetPackage'), 'android')
        self.assertEqual(manifest.find('application').get(ns+'hasCode'), 'false')
        self.assertFalse(manifest.findall('uses-permission'))
        resources = ET.parse(ROOT/'overlays/mt7668-network/res/values/config.xml').getroot()
        self.assertEqual({r.get('name') for r in resources},
                         {'config_tether_wifi_regexs', 'config_ethernet_iface_regex'})
        regexes = [e.text for e in resources.find('string-array')]
        self.assertEqual(regexes, ['wlan0', 'softap.*', 'wifi_br0', 'wigig0', 'ap0'])
        self.assertEqual(resources.find('string').text, 'eth0')

    def test_resource_apk_rejects_code_and_unsafe_paths(self):
        network.validate_overlay(overlay_fixture())
        for name in ('classes.dex', 'lib/arm/libbad.so', '../bad'):
            with self.assertRaises(ValueError):
                network.validate_overlay(overlay_fixture(name))

    def test_non_regular_inputs_rejected(self):
        with self.assertRaises(ValueError):
            dump.regular('/dev/null')
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'link'
            path.symlink_to('/dev/null')
            with self.assertRaises(OSError):
                dump.regular(path)

    def test_bad_image_refused_before_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, out = Path(tmp)/'input', Path(tmp)/'out'
            path.write_bytes(b'not a known v1.2 image')
            layout = json.loads((ROOT/'config/stock-emmc-layout.json').read_text())
            with patch.object(dump.shutil, 'which', return_value='/host/tool'):
                with self.assertRaisesRegex(ValueError, 'exact verified v1.2'):
                    dump.patch_dump(path, out, layout, overlay_fixture(), True)
            self.assertFalse(out.exists())
            self.assertEqual(path.read_bytes(), b'not a known v1.2 image')

    def test_standalone_bundle_has_no_helper_import_and_runs_without_repo(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk, output = Path(tmp)/'overlay.apk', Path(tmp)/'standalone.py'
            apk.write_bytes(overlay_fixture())
            bundle.package(output, apk)
            source = output.read_text()
            self.assertNotIn('from network_dump_patch import', source)
            self.assertNotIn('from prepare_mt7668_ap0_candidate import', source)
            result = subprocess.run([sys.executable, str(output), '--help'], cwd=tmp,
                                    capture_output=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(b'--build-untested', result.stdout)
            with self.assertRaises(FileExistsError):
                bundle.package(output, apk)

    @unittest.skipUnless(all(shutil.which(t) for t in ('mke2fs', 'debugfs', 'e2fsck')), 'e2fsprogs needed')
    def test_synthetic_compressed_dump_ext4_write_and_non_vendor_preservation(self):
        # Real ext4, real debugfs and round-trip compression; only board identity
        # and the separately tested exact-binary patch are replaced by fixtures.
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            vendor = work/'vendor.img'
            with vendor.open('wb') as stream:
                stream.truncate(16*1024**2)
            dump.host_tool(['mke2fs', '-q', '-t', 'ext4', '-F', str(vendor)])
            for directory in ('/bin', '/bin/hw', '/lib', '/lib/modules'):
                dump.host_tool(['debugfs', '-w', '-R', 'mkdir '+directory, str(vendor)])
            original = b'original service'+bytes(8192)
            candidate = b'patched! service'+bytes(8192)
            self.assertEqual(len(original), len(candidate))
            service = work/'service'
            service.write_bytes(original)
            dump.host_tool(['debugfs', '-w', '-R', 'write '+str(service)+' '+network.SERVICE_PATH, str(vendor)])
            module = work/'module'
            module.write_bytes(b'EXACT KERNEL MODULE MUST STAY')
            dump.host_tool(['debugfs', '-w', '-R', 'write '+str(module)+' /lib/modules/example.ko', str(vendor)])
            source = work/'v1.2.img.gz'
            before = b'BOOT-LOGO-IR-MPT'+bytes(4096-16)
            after = b'EXISTING V1.2 EMPTY DATA FIXTURE'+bytes(4096)
            raw = before+vendor.read_bytes()+after
            source.write_bytes(gzip.compress(raw))
            compressed_sha = hashlib.sha256(source.read_bytes()).hexdigest()
            layout = {'backup_bytes': len(raw), 'partitions': [
                {'name': 'vendor', 'offset_bytes': len(before), 'size_bytes': vendor.stat().st_size}]}
            output = work/'new'
            with patch.object(dump, 'SOURCE_GZIP_SHA256', compressed_sha), \
                 patch.object(dump, 'SOURCE_RAW_SHA256', hashlib.sha256(raw).hexdigest()), \
                 patch.object(dump.shutil, 'disk_usage', return_value=shutil._ntuple_diskusage(100*1024**3, 0, 100*1024**3)), \
                 patch.object(network, 'patch_ap0_service', return_value=(candidate, {'device_tested': False})):
                report = dump.patch_dump(source, output, layout, overlay_fixture(), True)
            self.assertFalse(report['ready_for_flash'])
            self.assertFalse(report['device_tested'])
            self.assertFalse(report['lan_driver_repair_proven'])
            self.assertEqual(report['only_changed_partition'], 'vendor')
            self.assertEqual(hashlib.sha256(source.read_bytes()).hexdigest(), compressed_sha)
            result = gzip.decompress(next(output.glob('*.img.gz')).read_bytes())
            self.assertEqual(result[:len(before)], before)
            self.assertEqual(result[-len(after):], after)
            vendor.write_bytes(result[len(before):len(before)+vendor.stat().st_size])
            self.assertEqual(dump.host_tool(['debugfs', '-R', 'cat '+network.SERVICE_PATH, str(vendor)]), candidate)
            self.assertEqual(dump.host_tool(['debugfs', '-R', 'cat '+network.OVERLAY_PATH, str(vendor)]), overlay_fixture())
            self.assertEqual(dump.host_tool(['debugfs', '-R', 'cat /lib/modules/example.ko', str(vendor)]), module.read_bytes())
            self.assertFalse(list(output.glob('work-*')))
            self.assertFalse(list(output.glob('*.partial')))
