import hashlib
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import reconcile_android10_ramdisk as q


class RamdiskReconcileTests(unittest.TestCase):
    def fixture(self):
        return [b'import /init.usb.rc\nimport /init.${ro.zygote}.rc\non boot\n    start zygote\n',
                b'on init-env\n    export ANDROID_ROOT /system\n    export BOOTCLASSPATH old\n    export SYSTEMSERVERCLASSPATH old\n',
                (q.Q_ZYGOTE_IMPORT + '\n').encode(),
                b'on init\n    export BOOTCLASSPATH /apex/runtime/core.jar\n    export SYSTEMSERVERCLASSPATH /system/framework/services.jar\n',
                b'service zygote /system/bin/app_process64 --zygote\nservice zygote_secondary /system/bin/app_process32 --zygote\n']

    def test_only_legacy_collisions_removed(self):
        args = self.fixture()
        result = q.reconcile(*args)
        self.assertEqual(result['init.rc'], args[0].replace((q.ZYGOTE_IMPORT + '\n').encode(), b''))
        self.assertEqual(result['init.environ.rc'], b'on init-env\n    export ANDROID_ROOT /system\n')
        self.assertIn(b'BOOTCLASSPATH old', args[1])

    def test_missing_or_duplicate_system_zygote_import_rejected(self):
        for apex in (b'', (q.Q_ZYGOTE_IMPORT + '\n').encode() * 2):
            args = self.fixture(); args[2] = apex
            with self.assertRaises(ValueError): q.reconcile(*args)

    def test_wrong_primary_abi_rejected(self):
        args = self.fixture(); args[4] = args[4].replace(b'app_process64', b'app_process32')
        with self.assertRaises(ValueError): q.reconcile(*args)

    def test_classpath_must_be_system_owned_and_apex_aware(self):
        for text in (b'', self.fixture()[3].replace(b'/apex/', b'/system/'), self.fixture()[3] * 2):
            args = self.fixture(); args[3] = text
            with self.assertRaises(ValueError): q.reconcile(*args)

    def test_changed_stock_not_blindly_patched(self):
        args = self.fixture(); args[0] *= 2
        with self.assertRaises(ValueError): q.reconcile(*args)

    def test_protected_and_existing_outputs_rejected(self):
        for name in ('/ddbr/new', '/dev/new', str(ROOT / 'ports/new')):
            with self.assertRaises(ValueError): q.output_path(Path(name))
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(FileExistsError): q.output_path(Path(tmp))
            link = Path(tmp) / 'link'; link.symlink_to(Path(tmp), target_is_directory=True)
            with self.assertRaises(ValueError): q.output_path(link / 'new')

    def test_hash_gate_never_edits_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'source'; path.write_bytes(b'original')
            sha = hashlib.sha256(b'original').hexdigest()
            self.assertEqual(q.digest(path, 8, sha), sha)
            with self.assertRaises(ValueError): q.digest(path, 8, '0' * 64)
            with self.assertRaises(ValueError): q.digest(path, 9, sha)
            self.assertEqual(path.read_bytes(), b'original')

    def test_stage_has_no_image_publication(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / 'new'
            entries = {name: {'data': data, 'mode': 0o100644} for name, data in zip(
                ('init.rc', 'init.environ.rc'), self.fixture()[:2])}
            system = Path(tmp) / 'system'; system.write_bytes(b'fixture')
            with patch.object(q, 'digest', return_value='fixture-hash'), \
                 patch.object(q, 'ACCEPTED_SYSTEMS', {'fixture-hash': 7}), \
                 patch.object(q, 'ramdisk_entries', return_value=entries), \
                 patch.object(q, 'read_metadata', side_effect=self.fixture()[2:] + [b'elf'] * 3), \
                 patch.object(q, 'elf', side_effect=[{'bits': 64, 'machine': 'EM_AARCH64'}] * 2 + [{'bits': 32, 'machine': 'EM_ARM'}]):
                report = q.stage(system, system, output)
            for key in ('static_first_stage_init_built', 'ramdisk_created', 'boot_image_created', 'flash_approved'):
                self.assertFalse(report[key])
            self.assertEqual({p.name for p in output.iterdir()}, {'init.rc', 'init.environ.rc', 'changes.patch', 'report.json'})


if __name__ == '__main__': unittest.main()
