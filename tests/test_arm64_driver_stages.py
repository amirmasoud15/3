"""Host safety tests. No kernel, module, firmware or device operations."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT/'tools'/filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


prep = load('bt_port', 'prepare_btmtk_arm64.py')
build = load('stage_build', 'build_arm64_driver_stages.py')


class BluetoothPreparationTests(unittest.TestCase):
    def bundle(self, root, extra=None):
        source = root/'bt.tar.gz'
        files = {'btmtk_sdio.c': b'old text', 'COPYING': b'fixture license'}
        files.update(extra or {})
        with tarfile.open(source, 'w:gz') as tar:
            for name, data in files.items():
                item = tarfile.TarInfo('fixture/'+name)
                item.size = len(data)
                tar.addfile(item, io.BytesIO(data))
        profile = {'files': ['btmtk_sdio.c', 'COPYING'], 'prefix': 'fixture/',
                   'archive_sha256': hashlib.sha256(source.read_bytes()).hexdigest(), 'commit': 'fixture'}
        edits = [{'file': 'btmtk_sdio.c', 'old': 'old', 'new': 'new', 'count': 1}]
        return source, profile, edits

    def test_pinned_source_edits_and_license_preservation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, profile, edits = self.bundle(root, {'firmware.bin': b'do not stage'})
            report = prep.prepare(source, root/'new', profile, edits)
            self.assertEqual((root/'new/btmtk_sdio.c').read_bytes(), b'new text')
            self.assertTrue((root/'new/COPYING').exists())
            self.assertFalse((root/'new/firmware.bin').exists())
            self.assertFalse(report['loadable_module_ready'])
            self.assertNotIn('install:', (root/'new/Makefile').read_text())
            self.assertIn('-Werror=pointer-to-int-cast', (root/'new/Makefile').read_text())
            with self.assertRaises(FileExistsError):
                prep.prepare(source, root/'new', profile, edits)

    def test_hash_and_edit_preconditions_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, profile, edits = self.bundle(root)
            edits[0]['count'] = 2
            with self.assertRaisesRegex(ValueError, 'precondition'):
                prep.prepare(source, root/'new', profile, edits)
            self.assertFalse((root/'new').exists())
            profile['archive_sha256'] = '0'*64
            with self.assertRaisesRegex(ValueError, 'SHA256'):
                prep.prepare(source, root/'new', profile, [])

    def test_traversal_rejected_even_if_not_selected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, profile, edits = self.bundle(root, {'../escape': b'no'})
            with self.assertRaisesRegex(ValueError, 'Unsafe'):
                prep.prepare(source, root/'new', profile, edits)
            self.assertFalse((root/'new').exists())


class StageGateTests(unittest.TestCase):
    def stage(self):
        return {'id': 'fixture', 'name': 'fixture', 'required_config': ['CONFIG_BT=y'],
                'target': 'drivers/fixture/', 'expected_objects': ['drivers/fixture/test.o'], 'external': False}

    def test_missing_config_never_invokes_make_or_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'.config').write_text('CONFIG_64BIT=y\nCONFIG_COMPAT=y\n')
            with patch.object(build.subprocess, 'run') as run, patch.object(build, 'annotation'):
                report = build.run_stage(self.stage(), root, root, root, root)
                run.assert_not_called()
            self.assertEqual(report['state'], 'compile-blocked')
            self.assertFalse(report['hardware_tested'])

    def test_make_failure_cannot_use_stale_objects_as_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'.config').write_text('CONFIG_64BIT=y\nCONFIG_COMPAT=y\nCONFIG_BT=y\n')
            with patch.object(build.subprocess, 'run') as run, patch.object(build, 'inspect_object') as inspect, patch.object(build, 'annotation'):
                run.return_value.returncode = 2
                report = build.run_stage(self.stage(), root, root, root, root)
                inspect.assert_not_called()
            self.assertEqual(report['make_exit_code'], 2)
            self.assertFalse(report['loadable_module_ready'])

    def test_manifest_has_specific_objects_not_empty_directory_checks(self):
        manifest = json.loads((ROOT/'ports/android10-arm64/driver-stages.json').read_text())
        self.assertEqual(len({s['id'] for s in manifest['stages']}), len(manifest['stages']))
        for stage in manifest['stages']:
            self.assertTrue(stage['expected_objects'])
            self.assertTrue(stage['required_config'])
            for name in stage['expected_objects']:
                self.assertTrue(name.endswith('.o'))
                self.assertNotIn('built-in.o', name)
                self.assertNotIn('..', name)
        self.assertTrue(manifest['kernel']['configuration_is_compile_reference_not_board_approval'])

    def test_published_evidence_matches_every_manifest_object(self):
        manifest = json.loads((ROOT/'ports/android10-arm64/driver-stages.json').read_text())
        evidence = json.loads((ROOT/'ports/android10-arm64/p02-p08-evidence.json').read_text())
        expected = {s['id']: s for s in manifest['stages']}
        self.assertEqual({r['stage'] for r in evidence['results']}, set(expected))
        self.assertEqual(evidence['driver_stage_count'], len(expected))
        objects = 0
        for report in evidence['results']:
            stage = expected[report['stage']]
            self.assertEqual(report['make_exit_code'], 0)
            self.assertEqual(report['state'], 'arm64-object-compile-passed-NOT-INSTALLABLE')
            self.assertEqual(set(report['objects']), set(stage['expected_objects']))
            self.assertFalse(report['loadable_module_ready'])
            self.assertFalse(report['hardware_tested'])
            for obj in report['objects'].values():
                self.assertEqual(obj['elf_bits'], 64)
                self.assertEqual(obj['machine'], 'EM_AARCH64')
                self.assertGreater(obj['defined_function_count'], 0)
                self.assertRegex(obj['sha256'], r'^[0-9a-f]{64}$')
                objects += 1
        self.assertEqual(objects, evidence['verified_object_count'])

    def test_object_build_evidence_does_not_claim_complete_release_or_dual_arch_binary(self):
        evidence = json.loads((ROOT/'ports/android10-arm64/p02-p08-evidence.json').read_text())
        for key in ('new_arm32_build_performed', 'full_kernel_link_performed',
                    'module_symvers_validated', 'boot_image_created', 'board_dt_verified',
                    'android10_hal_verified', 'device_tested', 'device_or_working_dump_modified',
                    'gpu_acceleration_or_64bit_egl_gralloc_completed', 'video_decoder_modules_completed'):
            self.assertFalse(evidence[key])

    def test_compat_stereo_ioctl_translation_is_explicit_and_scoped(self):
        edits = json.loads((ROOT/'ports/android10-arm64/bluetooth/source-edits.json').read_text())
        patch_text = '\n'.join(e['new'] for e in edits)
        self.assertIn('compat_ptr(arg)', patch_text)
        self.assertIn('_IOR(BTMTK_IOCTL_MAGIC, 1, compat_uptr_t)', patch_text)
        self.assertIn('_IOW(BTMTK_IOCTL_MAGIC, 2, compat_uptr_t)', patch_text)
        self.assertIn('BUILD_BUG_ON(sizeof(struct bt_stereo_para) != 12)', patch_text)
        self.assertIn('.compat_ioctl = btmtk_fops_compat_ioctl', patch_text)


if __name__ == '__main__':
    unittest.main()
