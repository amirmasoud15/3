import hashlib
import importlib.util
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import vendor_adb_hardening as hardening
from make_lineage_dump import tool, preserved_ranges


class VendorAdbHardeningTests(unittest.TestCase):
    def test_tcp_values_change_without_changing_file_length_or_other_properties(self):
        data = (b'# service.adb.tcp.port=5555\r\nro.adb.secure=0\nservice.adb.tcp.port=5555\n'
                b'persist.adb.tcp.port=5 #keep\nsafe.payload=KEEP\n')
        edits = hardening.tcp_edits(data)
        self.assertEqual(len(edits), 2)
        output = bytearray(data)
        for edit in edits:
            self.assertEqual(len(edit['old']), len(edit['new']))
            output[edit['offset']:edit['offset']+len(edit['new'])] = edit['new']
        self.assertIn(b'ro.adb.secure=0', output)  # never claim authentication was enabled
        self.assertIn(b'service.adb.tcp.port=-1  ', output)
        self.assertIn(b'persist.adb.tcp.port=0 #keep', output)
        self.assertIn(b'safe.payload=KEEP', output)
        self.assertFalse(hardening.tcp_edits(bytes(output)))
        self.assertEqual(len(data), len(output))

    def test_rc_dynamic_forwarding_is_not_an_unconditional_numeric_default(self):
        self.assertEqual(hardening.tcp_edits(b'on init\n setprop service.adb.tcp.port ${persist.adb.tcp.port}\n', rc=True), [])
        self.assertEqual(hardening.tcp_edits(b'on property:adb.network.port=*\n setprop service.adb.tcp.port ${adb.network.port}\n', rc=True), [])
        self.assertEqual(len(hardening.tcp_edits(b'adb.network.port=5555\n')), 1)
        self.assertEqual(len(hardening.tcp_edits(b'on init\n setprop service.adb.tcp.port 5555\n', rc=True)), 1)
        for value in (b'foo', b'"5555"', b'${unknown}', b'1;bad'):
            with self.assertRaises(ValueError):
                hardening.tcp_edits(b'service.adb.tcp.port='+value)

    def test_optional_remote_feature_must_not_be_enabled_by_any_scanned_default(self):
        hardening.reject_remote_defaults(b'persist.sys.phh.remote=false\n')
        hardening.reject_remote_defaults(b'on property:persist.sys.phh.remote=true\n start phh-remotectl\n', rc=True)
        for value in (b'true', b'1', b'${unknown}'):
            with self.assertRaises(ValueError):
                hardening.reject_remote_defaults(b'persist.sys.phh.remote='+value)
            with self.assertRaises(ValueError):
                hardening.reject_remote_defaults(b'on init\n setprop persist.sys.phh.remote '+value, rc=True)

    def test_system_opt_in_exception_is_exact_hash_and_action_not_a_generic_skip(self):
        rc = b'on property:persist.sys.phh.remote=true\n setprop persist.adb.tcp.port 5555\n'
        path = '/etc/init/phh-remotectl.rc'
        profile = {'audit_run_url': 'known-audit', 'required_rc_sha256': {}, 'required_system_paths': [],
                   'candidate_rc_paths': [path], 'opt_in_tcp_actions': {path: {
                       'sha256': hashlib.sha256(rc).hexdigest(), 'action': 'on property:persist.sys.phh.remote=true'}}}
        def reader(args):
            return rc if args[2] == 'cat '+path else b''
        result = hardening.review_system_integration(Path('never-opened'), profile, reader)
        self.assertEqual(len(result['optional_tcp_adb_features_not_removed']), 1)
        profile['opt_in_tcp_actions'][path]['sha256'] = '0'*64
        with self.assertRaises(ValueError):
            hardening.review_system_integration(Path('never-opened'), profile, reader)
        profile['opt_in_tcp_actions'][path]['sha256'] = hashlib.sha256(rc).hexdigest()
        profile['opt_in_tcp_actions'][path]['action'] = 'on boot'
        with self.assertRaises(ValueError):
            hardening.review_system_integration(Path('never-opened'), profile, reader)
        def unsafe_defaults(args):
            return rc if args[2] == 'cat '+path else b'persist.sys.phh.remote=true\n'
        with self.assertRaises(ValueError):
            hardening.review_system_integration(Path('never-opened'), profile, unsafe_defaults)

    def test_vendor_avb_metadata_blocks_unsigned_patch_before_running_any_tool(self):
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp)/'vendor.img'
            image.write_bytes(bytes(64)+b'AVBf'+bytes(60))
            run = Mock()
            with self.assertRaises(ValueError):
                hardening.harden_vendor_adb(image, run)
            run.assert_not_called()

    def test_system_avb_image_is_not_modified_to_hide_an_unsafe_default(self):
        data = b'known legacy shim'
        profile = {'audit_run_url': 'known-audit', 'required_rc_sha256': {'/etc/init/apex.rc': hashlib.sha256(data).hexdigest()},
                   'required_system_paths': ['/etc/selinux/mapping/28.0.cil'], 'candidate_rc_paths': []}
        def read(args):
            request = args[2]
            if request == 'cat /etc/init/apex.rc':
                return data
            if request.startswith('stat '):
                return b'Inode: 123'
            return b'service.adb.tcp.port=5555\n'
        with self.assertRaises(ValueError):
            hardening.review_system_integration(Path('never-opened'), profile, read)

    @unittest.skipUnless(all(shutil.which(t) for t in ('mke2fs', 'debugfs', 'e2fsck')), 'e2fsprogs required')
    def test_real_ext4_only_tcp_data_changes_including_cross_block_value_and_labels(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            image = root/'vendor.img'
            with image.open('wb') as stream:
                stream.truncate(64*1024**2)
            subprocess.run(['mke2fs', '-q', '-t', 'ext4', '-F', str(image)], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            key = b'service.adb.tcp.port='
            padding_length = 4094-len(key)
            props = b'#'+b'x'*(padding_length-2)+b'\n'+key+b'5555\nro.adb.secure=0\nsafe.payload=KEEP\n'
            (root/'props').write_bytes(props)
            (root/'rc').write_bytes(b'on init\n setprop persist.adb.tcp.port 5555\n')
            for request in ('mkdir /etc', 'mkdir /etc/init', 'mkdir /etc/init/hw',
                            'write '+str(root/'props')+' /build.prop',
                            'write '+str(root/'rc')+' /etc/init/hw/network.rc',
                            'ea_set /build.prop security.selinux u:object_r:vendor_file:s0'):
                tool(['debugfs', '-w', '-R', request, str(image)])
            label_before = tool(['debugfs', '-R', 'ea_get /build.prop security.selinux', str(image)])
            self.assertIn(b'vendor_file', label_before)
            before = image.read_bytes()
            result = hardening.harden_vendor_adb(image, tool)
            after = image.read_bytes()
            self.assertGreaterEqual(len(result['patches']), 3)  # cross-block value has two physical edits
            changed = [(p['offset_bytes'], p['size_bytes']) for p in result['patches']]
            for offset, size in preserved_ranges(len(before), changed):
                self.assertEqual(before[offset:offset+size], after[offset:offset+size])
            self.assertEqual(label_before, tool(['debugfs', '-R', 'ea_get /build.prop security.selinux', str(image)]))
            updated = tool(['debugfs', '-R', 'cat /build.prop', str(image)])
            self.assertIn(b'service.adb.tcp.port=-1  ', updated)
            self.assertIn(b'ro.adb.secure=0', updated)
            self.assertIn(b'safe.payload=KEEP', updated)
            self.assertFalse(hardening.harden_vendor_adb(image, tool)['patches'])  # idempotent
            tool(['e2fsck', '-fn', str(image)])


if __name__ == '__main__':
    unittest.main()
