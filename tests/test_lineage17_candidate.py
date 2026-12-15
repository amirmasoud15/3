import hashlib
import io
import importlib.util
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
import zipfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('discover_lineage17', ROOT / 'tools/discover_lineage17.py')
discovery = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(discovery)
sys.path.insert(0, str(ROOT / 'tools'))
import prepare_lineage17 as preparation
import stock_mount_policy as mount_policy


class Lineage17SourceTests(unittest.TestCase):
    def test_only_correct_architecture_android_and_layout_are_selected(self):
        good = 'lineage-17.1-20200101-UNOFFICIAL-treble_a64_avS.img.xz'
        prefix = discovery.BASE + discovery.FOLDER + '/'
        self.assertIsNotNone(discovery.valid_candidate(prefix + good + '/download'))
        for bad in (good.replace('_a64_', '_arm64_'), good.replace('_avS', '_bvS'),
                    good.replace('17.1', '18.1'), good.replace('_a64_', '_arm_')):
            self.assertIsNone(discovery.valid_candidate(prefix + bad + '/download'))

    def test_arm64_gsi_is_distinguished_from_a64_arm32_binder64(self):
        arm64 = 'lineage-17.1-20200101-UNOFFICIAL-treble_arm64_avN.img.xz'
        a64 = 'lineage-17.1-20200101-UNOFFICIAL-treble_a64_avN.img.xz'
        prefix = discovery.BASE + discovery.FOLDER + '/'
        selected = discovery.valid_candidate(prefix + arm64 + '/download', arch='arm64')
        self.assertEqual(selected['architecture'], 'AArch64 userspace')
        self.assertEqual(selected['userspace_arch'], 'arm64')
        self.assertIsNone(discovery.valid_candidate(prefix + a64 + '/download', arch='arm64'))
        self.assertIsNone(discovery.valid_candidate(prefix + arm64 + '/download', arch='a64'))

    def test_external_hosts_and_nonproject_paths_are_rejected(self):
        name = 'lineage-17.1-20200101-UNOFFICIAL-treble_a64_avN.img.xz'
        self.assertIsNone(discovery.valid_candidate('https://evil.example/' + name))
        self.assertIsNone(discovery.valid_candidate(discovery.BASE + '/other/' + name))
        self.assertIsNone(discovery.valid_candidate(discovery.BASE + discovery.FOLDER + '/../../' + name))

    def test_html_catalog_is_data_not_executable_code(self):
        name = 'lineage-17.1-20200101-UNOFFICIAL-treble_a64_avN.img.xz'
        page = '<script>DO_NOT_EXECUTE()</script><a href="' + discovery.BASE + discovery.FOLDER + '/' + name + '/download">file</a>'
        result = discovery.candidates_from_page(page)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]['variant'], 'N')

    def test_publisher_metadata_is_parsed_without_eval(self):
        name = 'lineage-17.1-20200101-UNOFFICIAL-treble_a64_avS.img.xz'
        text = 'net.sf.files = ' + json.dumps({name: {'name': name, 'size': 10, 'sha1': 'a' * 40}}) + '; DO_NOT_EXECUTE()'
        self.assertEqual(discovery.publisher_metadata(text, name), {'size': 10, 'sha1': 'a' * 40})


class Lineage17PreparationTests(unittest.TestCase):
    def test_mount_policy_can_use_hash_linked_stock_dtbs_without_vendor_download(self):
        with tempfile.TemporaryDirectory() as temp:
            event = Path(temp) / 'event.json'
            event.write_text('{"inputs":{}}')
            with patch.dict(os.environ, {'GITHUB_EVENT_PATH': str(event)}):
                with patch.object(preparation, 'public_download', side_effect=AssertionError('unexpected download')) as download:
                    report = preparation.vendor_inspection(Path(temp), {})
        self.assertEqual(report['system_fstab']['mountpoint'], '/system')
        self.assertFalse(report['system_fstab']['verification_requested'])
        self.assertFalse(report['stock_vendor_downloaded'])
        self.assertIn('hash-linked stock boot DTBs', report['mount_policy_source'])
        download.assert_not_called()

    def test_xz_decompression_is_complete_and_bounded(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, target = Path(tmp) / 'source.xz', Path(tmp) / 'image.img'
            source.write_bytes(lzma.compress(b'example image'))
            self.assertEqual(preparation.decompress_xz(source, target), 13)
            self.assertEqual(target.read_bytes(), b'example image')
            target.unlink()
            with patch.object(preparation, 'MAX_RAW', 5):
                with self.assertRaises(ValueError):
                    preparation.decompress_xz(source, target)

    def test_xz_rejects_truncation_and_trailing_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / 'source.xz'
            encoded = lzma.compress(b'example image')
            for index, damaged in enumerate((encoded[:-4], encoded + b'extra', encoded + encoded)):
                source.write_bytes(damaged)
                with self.assertRaises(ValueError):
                    preparation.decompress_xz(source, Path(tmp) / ('target' + str(index)))

    def test_source_download_checks_publisher_hashes_and_acquisition_pin(self):
        data = b'public source bytes'
        class Response(io.BytesIO):
            headers = {'Content-Type': 'application/octet-stream'}
            def geturl(self):
                return 'https://mirror.dl.sourceforge.net/source.img.xz'
        spec = {'filename': 'source.img.xz', 'download_url': 'https://sourceforge.net/source.img.xz',
                'expected_download_sha256': hashlib.sha256(data).hexdigest()}
        selected = {'filename': spec['filename'], 'url': spec['download_url'],
                    'publisher_metadata': {'md5': hashlib.md5(data).hexdigest(), 'size': len(data)}}
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(preparation.urllib.request, 'urlopen', return_value=Response(data)):
                result = preparation.download_base(spec, selected, Path(tmp) / 'good.xz')
                self.assertEqual(result['sha256'], spec['expected_download_sha256'])
                self.assertFalse(result['publisher_signature_verified'])
            selected['publisher_metadata']['md5'] = '0' * 32
            with patch.object(preparation.urllib.request, 'urlopen', return_value=Response(data)):
                with self.assertRaises(ValueError):
                    preparation.download_base(spec, selected, Path(tmp) / 'bad.xz')
            selected['publisher_metadata'] = {}
            spec['expected_download_sha256'] = '0' * 64
            with patch.object(preparation.urllib.request, 'urlopen', return_value=Response(data)):
                with self.assertRaises(ValueError):
                    preparation.download_base(spec, selected, Path(tmp) / 'changed.xz')

    def test_fstab_verification_flags_are_not_silently_ignored(self):
        for flags, expected in (('wait', False), ('wait,avb', True),
                                ('wait,verify=/dev/block/metadata', True), ('wait,verifyatboot', True)):
            data = ('/dev/block/system /system ext4 ro ' + flags + '\n').encode()
            self.assertEqual(preparation.fstab_system(data)['verification_requested'], expected)
        with self.assertRaises(ValueError):
            preparation.fstab_system(b'/dev/a /vendor ext4 ro wait\n')
        with self.assertRaises(ValueError):
            preparation.fstab_system(b'/dev/a /system ext4 ro wait\n/dev/b /system ext4 ro wait\n')

    def test_absent_vendor_system_entry_requires_explicit_dtb_policy_path(self):
        data = b'/dev/block/vendor /vendor ext4 ro wait\n'
        self.assertIsNone(preparation.fstab_system(data, allow_absent=True))
        with self.assertRaises(ValueError):
            preparation.fstab_system(data)

    def test_fdt_parser_rejects_invalid_ranges_and_tokens(self):
        for data in (b'', b'x' * 40,
                     struct.pack('>10I', 0xd00dfeed, 44, 40, 44, 0, 17, 16, 0, 0, 4) + struct.pack('>I', 99)):
            with self.assertRaises(ValueError):
                mount_policy.dt_properties(data)
        header = struct.pack('>10I', 0xd00dfeed, 60, 40, 56, 0, 17, 16, 0, 4, 16)
        body = struct.pack('>I', 1) + b'\0' * 4 + struct.pack('>II', 2, 9) + b'abc\0'
        self.assertEqual(mount_policy.dt_properties(header + body), {})

    @unittest.skipUnless((ROOT / '.cache/stock-firmware/boot.img').exists(), 'local stock boot fixture absent')
    def test_recorded_dt_mount_policy_is_reproducible_from_stock(self):
        actual = mount_policy.inspect_boot(ROOT / '.cache/stock-firmware/boot.img')
        self.assertEqual(actual, json.loads((ROOT / 'config/stock-system-mount-policy.json').read_text()))
        self.assertTrue(all(e['fs_mgr_flags'] == ['wait'] for e in actual['system_entries']))

    def test_ext_superblock_budget_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'test.img'
            data = bytearray(8192)
            data[1080:1082] = b'\x53\xef'
            struct.pack_into('<I', data, 1028, 2)
            struct.pack_into('<I', data, 1048, 2)
            path.write_bytes(data)
            self.assertEqual(preparation.ext_info(path)['filesystem_bytes'], 8192)
            struct.pack_into('<I', data, 1028, 3)
            path.write_bytes(data)
            with self.assertRaises(ValueError):
                preparation.ext_info(path)

    def test_oversized_verified_image_cannot_be_shrunk_or_have_avb_removed(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, target = Path(tmp) / 'source.img', Path(tmp) / 'candidate.img'
            source.write_bytes(b'source not to modify')
            with patch.object(preparation, 'ext_info', return_value={'shared_blocks': False}), \
                    patch.object(preparation, 'run_tool') as tool:
                with self.assertRaises(ValueError):
                    preparation.make_candidate(source, target, 1, {'version': [1, 0]},
                                               {'system_fstab': {'verification_requested': True}})
                tool.assert_not_called()
            self.assertFalse(target.exists())
            self.assertEqual(source.read_bytes(), b'source not to modify')

    def test_fitting_source_is_byte_preserved_with_footer(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, target = Path(tmp) / 'source.img', Path(tmp) / 'candidate.img'
            source.write_bytes(b'original filesystem plus AVB metadata')
            with patch.object(preparation, 'ext_info', return_value={'shared_blocks': False}), \
                    patch.object(preparation, 'run_tool') as tool:
                report = preparation.make_candidate(source, target, 1024, {'version': [1, 0]},
                                                      {'system_fstab': {'verification_requested': False}})
                tool.assert_called_once_with(['e2fsck', '-fn', str(target)])
            self.assertFalse(report['filesystem_modified'])
            self.assertTrue(report['upstream_avb_footer_preserved'])
            self.assertEqual(source.read_bytes(), target.read_bytes())

    def test_arm64_candidate_requires_64bit_properties_binaries_zygote_and_vintf(self):
        def elf64(machine=183):
            data = bytearray(64)
            data[:7] = b'\x7fELF' + bytes((2, 1, 1))
            struct.pack_into('<H', data, 18, machine)
            return bytes(data)

        files = {
            '/build.prop': (
                b'ro.build.version.sdk=29\nro.build.version.release=10\n'
                b'ro.lineage.version=17.1-20210808-UNOFFICIAL-\n'
                b'ro.product.cpu.abilist=arm64-v8a,armeabi-v7a,armeabi\n'
                b'ro.product.cpu.abilist64=arm64-v8a\n'
            ),
            '/lib64/libbinder.so': elf64(),
            '/bin/linker64': b'../apex/com.android.runtime/bin/linker64',
            '/apex/com.android.runtime/bin/linker64': elf64(),
            '/bin/app_process': elf64(),
            '/etc/vintf/manifest.xml': b'<manifest target-level="3"/>',
            '/etc/vintf/compatibility_matrix.5.xml': b'<compatibility-matrix level="5"/>',
        }
        with patch.object(preparation, 'read_metadata', side_effect=lambda _image, path: files.get(path, b'')):
            report = preparation.inspect_android(Path('synthetic.img'), {
                'userspace_arch': 'arm64', 'userspace_elf_bits_required': 64,
                'userspace_elf_machine_required': 183,
            })
        self.assertEqual(report['userspace_arch'], 'arm64')
        self.assertEqual(report['libbinder']['elf']['bits'], 64)
        self.assertEqual(report['libbinder']['elf']['machine'], 183)
        self.assertEqual(report['critical_elfs']['linker64']['machine'], 183)
        self.assertEqual(report['critical_elfs']['linker64']['path'], '/apex/com.android.runtime/bin/linker64')
        self.assertEqual(report['critical_elfs']['app_process64']['machine'], 183)
        self.assertFalse(report['complete_linker_dependency_and_checkvintf_validation'])
        self.assertIn('/etc/vintf/compatibility_matrix.5.xml', report['vintf_static_inventory']['compatibility_matrices'])

    def test_debugfs_fast_symlink_is_resolved_with_bounded_target(self):
        elf = bytearray(64)
        elf[:7] = b'\x7fELF' + bytes((2, 1, 1))
        struct.pack_into('<H', elf, 18, 183)

        def read(image, path):
            return bytes(elf) if path == '/apex/com.android.runtime/bin/linker64' else b''

        def stat(args, **kwargs):
            internal_path = args[2].split()[1]
            if internal_path == '/bin/linker64':
                kwargs['stdout'].write(b'Inode: 123 Type: symlink\nFast link dest: ../apex/com.android.runtime/bin/linker64\n')
            else:
                kwargs['stdout'].write(b'Inode: 123 Type: directory\n')
            return subprocess.CompletedProcess(args, 0)

        with patch.object(preparation, 'read_metadata', side_effect=read):
            with patch.object(preparation.subprocess, 'run', side_effect=stat):
                path, info = preparation.read_elf_with_links(Path('synthetic.img'), ('/bin/linker64',))
        self.assertEqual(path, '/apex/com.android.runtime/bin/linker64')
        self.assertEqual((info['bits'], info['machine']), (64, 183))

    def test_intermediate_directory_symlink_is_resolved(self):
        elf = bytearray(64)
        elf[:7] = b'\x7fELF' + bytes((2, 1, 1))
        struct.pack_into('<H', elf, 18, 183)
        with patch.object(preparation, 'read_symlink_target',
                          side_effect=lambda _image, path: '/system/bin' if path == '/bin' else None):
            with patch.object(preparation, 'read_metadata',
                              side_effect=lambda _image, path: bytes(elf) if path == '/system/bin/linker64' else b''):
                path, info = preparation.read_elf_with_links(Path('synthetic.img'), ('/bin/linker64',))
        self.assertEqual(path, '/system/bin/linker64')
        self.assertEqual((info['bits'], info['machine']), (64, 183))

    def test_runtime_apex_linker_is_inspected_without_mounting_or_execution(self):
        elf = bytearray(64)
        elf[:7] = b'\x7fELF' + bytes((2, 1, 1))
        struct.pack_into('<H', elf, 18, 183)

        def fake_debugfs(args, **_kwargs):
            command = args[2].split()
            if command[0] != 'dump':
                return subprocess.CompletedProcess(args, 1)
            with zipfile.ZipFile(command[2], 'w') as package:
                package.writestr('apex_payload.img', b'bounded synthetic payload')
            return subprocess.CompletedProcess(args, 0)

        def fake_read(image, path):
            return bytes(elf) if Path(image).name == 'apex_payload.img' and path == '/bin/linker64' else b''

        with patch.object(preparation.subprocess, 'run', side_effect=fake_debugfs):
            with patch.object(preparation, 'read_metadata', side_effect=fake_read):
                path, info, scan = preparation.read_runtime_apex_linker(Path('synthetic.img'))
        self.assertIn('apex_payload.img:/bin/linker64', path)
        self.assertEqual(scan[-1], 'linker-found')
        self.assertEqual((info['bits'], info['machine']), (64, 183))

    def test_unlocated_linker_is_reported_without_claiming_verification(self):
        def elf64(machine=183):
            data = bytearray(64)
            data[:7] = b'\x7fELF' + bytes((2, 1, 1))
            struct.pack_into('<H', data, 18, machine)
            return bytes(data)
        files = {
            '/build.prop': (b'ro.build.version.sdk=29\nro.build.version.release=10\n'
                            b'ro.lineage.version=17.1-test\n'
                            b'ro.product.cpu.abilist=arm64-v8a,armeabi-v7a,armeabi\n'
                            b'ro.product.cpu.abilist64=arm64-v8a\n'),
            '/lib64/libbinder.so': elf64(),
            '/bin/app_process': elf64(),
            '/etc/vintf/manifest.xml': b'<manifest target-level="3"/>',
            '/etc/vintf/compatibility_matrix.5.xml': b'<compatibility-matrix level="5"/>',
        }
        with patch.object(preparation, 'read_metadata', side_effect=lambda _image, path: files.get(path, b'')):
            report = preparation.inspect_android(Path('synthetic.img'), {
                'userspace_arch': 'arm64', 'userspace_elf_bits_required': 64,
                'userspace_elf_machine_required': 183,
            })
        self.assertEqual(report['critical_elfs']['app_process64']['machine'], 183)
        self.assertFalse(report['critical_elfs']['linker64']['elf64_aarch64_verified'])
        self.assertFalse(report['critical_elfs']['zygote_init_rc']['verified'])

    def test_missing_vintf_is_reported_as_an_explicit_static_gate(self):
        with patch.object(preparation, 'read_metadata', return_value=b''):
            report = preparation.inspect_vintf(Path('synthetic.img'))
        self.assertFalse(report['complete_static_inventory'])
        self.assertEqual(len(report['missing_categories']), 2)

    def test_arm64_candidate_rejects_missing_arm64_abilist(self):
        def elf64():
            data = bytearray(64)
            data[:7] = b'\x7fELF' + bytes((2, 1, 1))
            struct.pack_into('<H', data, 18, 183)
            return bytes(data)
        props = (b'ro.build.version.sdk=29\nro.build.version.release=10\n'
                 b'ro.lineage.version=17.1-test\nro.product.cpu.abilist64=\n')
        with patch.object(preparation, 'read_metadata', side_effect=lambda _image, path: props if path == '/build.prop' else b''):
            with self.assertRaisesRegex(ValueError, 'arm64-v8a'):
                preparation.inspect_android(Path('synthetic.img'), {'userspace_arch':'arm64'})

    def test_wrong_android_api_is_rejected_before_any_patch(self):
        def read(image, path):
            return b'ro.build.version.sdk=28\nro.build.version.release=9\nro.lineage.version=16.0-test\n' if path == '/build.prop' else b''
        with patch.object(preparation, 'read_metadata', side_effect=read):
            with self.assertRaises(ValueError):
                preparation.inspect_android(Path('not-opened.img'))

    @unittest.skipUnless(shutil.which('mke2fs') and shutil.which('e2fsck') and shutil.which('resize2fs'),
                         'host e2fsprogs required for working-copy integration test')
    def test_real_filesystem_preparation_preserves_original(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, target = Path(tmp) / 'original.img', Path(tmp) / 'candidate.img'
            with source.open('xb') as stream:
                stream.truncate(32 * 1024**2)
            subprocess.run(['mke2fs', '-q', '-t', 'ext4', '-F', str(source)], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            before = hashlib.sha256(source.read_bytes()).hexdigest()
            report = preparation.make_candidate(source, target, 16 * 1024**2, None,
                                                  {'system_fstab': {'verification_requested': False}})
            self.assertTrue(report['filesystem_modified'])
            self.assertEqual(hashlib.sha256(source.read_bytes()).hexdigest(), before)
            self.assertLessEqual(target.stat().st_size, 32 * 1024**2)
            self.assertEqual(preparation.run_tool(['e2fsck', '-fn', str(target)]).find('UNEXPECTED'), -1)


if __name__ == '__main__':
    unittest.main()
