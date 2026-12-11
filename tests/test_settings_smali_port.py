from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from port_settings_smali import transform,BRIDGE,METHODS,MODEL
from settings_dex_api import resolves

class SettingsSmaliPortTests(unittest.TestCase):
    def test_virtual_call_maps_to_app_local_static_bridge_with_same_registers(self):
        old='Landroid/app/AppOpsManager$OpEntry;->getDuration()I'
        text='    invoke-virtual {v2}, '+old+'\n    move-result v1\n'
        patched,stats=transform(text,{})
        self.assertIn('invoke-static {v2}, '+BRIDGE+'getDuration(Ljava/lang/Object;)I',patched)
        self.assertIn('move-result v1',patched)
        self.assertEqual(stats['methods'][old],1)

    def test_interface_range_and_callbacks_are_not_dropped(self):
        old='Lcom/android/internal/widget/ILockSettings;->checkCredential(Ljava/lang/String;IILcom/android/internal/widget/ICheckCredentialProgressCallback;)Lcom/android/internal/widget/VerifyCredentialResponse;'
        patched,_=transform('invoke-interface/range {v0 .. v4}, '+old+'\n',{})
        self.assertIn('invoke-static/range {v0 .. v4}',patched)
        self.assertIn('Ljava/lang/Object;)Lcom/android/internal/widget/VerifyCredentialResponse;',patched)

    def test_unexpected_legacy_invocation_is_not_silently_edited(self):
        with self.assertRaises(ValueError):transform('invoke-direct {v0}, '+next(iter(METHODS))+'\n',{})

    def test_stock_only_model_field_becomes_actual_model_display_not_identity_spoof(self):
        patched,stats=transform('    sget-object v5, '+MODEL+'\n',{})
        self.assertIn('getUserModel()Ljava/lang/String;\n    move-result-object v5',patched)
        self.assertEqual(stats['model_field_reads'],1)

    def test_only_exact_type_descriptors_are_relocated(self):
        text='invoke-static {}, Llibcore/util/TimeZoneFinder;->getInstance()Llibcore/util/TimeZoneFinder;\n'
        patched,stats=transform(text,{})
        self.assertNotIn('Llibcore/util/TimeZoneFinder;',patched)
        self.assertEqual(patched.count('Llibcore/timezone/TimeZoneFinder;'),2)

    def test_resource_high16_must_become_full_const_if_id_moves(self):
        text='    const/high16 v1, 0x01040000\n'
        patched,stats=transform(text,{0x01040000:0x01040033})
        self.assertEqual(patched,'    const v1, 0x1040033\n')
        self.assertEqual(sum(stats['resource_constants'].values()),1)
        self.assertEqual(transform('    const/high16 v1, 0x1040000\n',{0x01040000:0x01040033})[0],patched)

    def test_no_blind_replacement_of_unreviewed_resource_constant_context(self):
        with self.assertRaises(ValueError):transform('    const-wide v1, 0x01040000\n',{0x01040000:0x01040033})
        with self.assertRaises(ValueError):transform('    const v1, 0x01040000\n',{0x01040000:None})

    def test_array_clone_is_an_implicit_runtime_member(self):
        self.assertTrue(resolves({},'[I','methods',('clone','()Ljava/lang/Object;')))
        self.assertTrue(resolves({},'[Ljava/lang/Object;','methods',('clone','()Ljava/lang/Object;')))
        self.assertFalse(resolves({},'[I','methods',('invented','()V')))

class BluetoothProfileMigrationTests(unittest.TestCase):
    def test_removed_pie_bool_becomes_two_real_q_profile_queries(self):
        owner='Lcom/android/settingslib/bluetooth/LocalBluetoothProfileManager;'
        text='.class public '+owner+'\n    const v2, 0x11200e8\n'
        for field in ('mUsePbapPce','mUseMapClient'):
            text+='    invoke-virtual {v1, v2}, Landroid/content/res/Resources;->getBoolean(I)Z\n    move-result v1\n    iput-boolean v1, p0, '+owner+'->'+field+':Z\n'
        patched,stats=transform(text,{0x11200e8:None})
        self.assertIn('isPbapClientSupported',patched);self.assertIn('isMapClientSupported',patched)
        self.assertNotIn('->getBoolean(I)Z',patched)
        self.assertIn('const v2, 0x0',patched)
        self.assertEqual(stats['bluetooth_profile_reads'],{'mUsePbapPce':1,'mUseMapClient':1})

    def test_unrecognized_assignment_cannot_silently_disable_a_profile(self):
        owner='Lcom/android/settingslib/bluetooth/LocalBluetoothProfileManager;'
        with self.assertRaises(ValueError):transform('.class public '+owner+'\n',{})

if __name__=='__main__':unittest.main()
