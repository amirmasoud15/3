"""Read-only, hash-pinned bootstrap audit; static checks never grant boot approval."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import audit_android10_bootstrap as bootstrap


class BootstrapTests(unittest.TestCase):
    def contract_fixture(self,root):
        texts={
            'init/Android.mk':'LOCAL_MODULE := init_first_stage\nLOCAL_FORCE_STATIC_EXECUTABLE := true\nLOCAL_MODULE_PATH := $(TARGET_RAMDISK_OUT)',
            'init/Android.bp':'name: "init_second_stage"',
            'init/first_stage_init.cpp':'const char* path = "/system/bin/init";\nconst char* args[] = {path, "selinux_setup", nullptr};',
            'init/first_stage_mount.cpp':'if (!ReadFstabFromDt(&fstab)) {\nreturn !entry.fs_mgr_flags.first_stage_mount;',
        }
        spec={'files':{}}
        for name,text in texts.items():
            (root/name.replace('/','__')).write_text(text)
            spec['files'][name]=hashlib.sha256(text.encode()).hexdigest()
        contract=root/'contract.json'
        contract.write_text(json.dumps(spec))
        return contract,spec

    def test_matching_source_contract(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            contract,spec=self.contract_fixture(root)
            with patch.object(bootstrap,'CONTRACT',contract):
                self.assertEqual(bootstrap.source_contract(root),spec)

    def test_altered_source_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            contract,_=self.contract_fixture(root)
            (root/'init__Android.mk').write_text('changed')
            with patch.object(bootstrap,'CONTRACT',contract):
                with self.assertRaisesRegex(ValueError,'source changed'):
                    bootstrap.source_contract(root)

    def test_symlink_source_rejected_even_when_target_matches(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            contract,_=self.contract_fixture(root)
            original=root/'init__Android.mk'
            target=root/'same-bytes'
            target.write_bytes(original.read_bytes())
            original.unlink()
            original.symlink_to(target)
            with patch.object(bootstrap,'CONTRACT',contract):
                with self.assertRaisesRegex(ValueError,'bounded init source'):
                    bootstrap.source_contract(root)

    def test_hashed_but_wrong_semantics_rejected_without_assert(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            contract,spec=self.contract_fixture(root)
            name='init/Android.mk'
            text=(root/'init__Android.mk').read_text().replace('true','false')
            (root/'init__Android.mk').write_text(text)
            spec['files'][name]=hashlib.sha256(text.encode()).hexdigest()
            contract.write_text(json.dumps(spec))
            with patch.object(bootstrap,'CONTRACT',contract):
                with self.assertRaisesRegex(ValueError,'not established'):
                    bootstrap.source_contract(root)

    def test_boot_is_validated_before_ramdisk_is_read(self):
        with patch.object(bootstrap,'source_contract',return_value={}),patch.object(bootstrap,'stock_components',side_effect=ValueError('wrong boot')),patch.object(bootstrap,'ramdisk_entries') as parse:
            with self.assertRaisesRegex(ValueError,'wrong boot'):
                bootstrap.audit(Path('not-a-stock-boot'),Path('source'))
            parse.assert_not_called()

    @unittest.skipUnless((ROOT/'.cache/arm64-board/stock-boot.img').is_file() and (ROOT/'.cache/android10-bootstrap/init__Android.mk').is_file(),'private stock/source fixture absent')
    def test_exact_stock_dt_shape_does_not_approve_ramdisk(self):
        boot=ROOT/'.cache/arm64-board/stock-boot.img'
        before=hashlib.sha256(boot.read_bytes()).hexdigest()
        result=bootstrap.audit(boot,ROOT/'.cache/android10-bootstrap')
        self.assertEqual(result['stock_init']['bits'],32)
        self.assertFalse(result['stock_init'].get('interpreter'))
        self.assertTrue(result['stock_has_zygote32_rc'])
        self.assertFalse(result['stock_has_zygote64_32_rc'])
        self.assertEqual(len(result['dt_first_mount_shape']),3)
        for dt in result['dt_first_mount_shape']:
            self.assertTrue(dt['android_firmware_compatible'])
            self.assertTrue(dt['android_fstab_compatible'])
            self.assertEqual(len(dt['mount_entries']),4)
            self.assertTrue(all(m['android10_dt_fstab_field_shape_valid'] for m in dt['mount_entries']))
            self.assertFalse(dt['device_paths_available_at_runtime_verified'])
        for key in ('first_stage_init_built','ramdisk_created','boot_image_created','dump_created','hardware_tested','ready_for_dump_installation'):
            self.assertFalse(result[key])
        self.assertEqual(hashlib.sha256(boot.read_bytes()).hexdigest(),before)


if __name__=='__main__':unittest.main()
