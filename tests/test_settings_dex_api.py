import json
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from settings_dex_api import DexIndex,resolves,compare
from audit_settings_members import resource_names,boot_jars


def fixture():
    data=bytearray(184);data[:8]=b'dex\n035\0'
    struct.pack_into('<I',data,40,0x12345678)
    struct.pack_into('<II',data,56,3,112)
    struct.pack_into('<II',data,64,2,124)
    struct.pack_into('<II',data,72,1,132)
    struct.pack_into('<II',data,88,1,144)
    struct.pack_into('<II',data,96,1,152)
    for i,s in enumerate((b'Lfixture/Child;',b'V',b'call')):
        struct.pack_into('<I',data,112+4*i,len(data));data+=bytes([len(s)])+s+b'\0'
    struct.pack_into('<II',data,124,0,1)
    struct.pack_into('<III',data,132,1,1,0)
    struct.pack_into('<HHI',data,144,0,0,2)
    struct.pack_into('<8I',data,152,0,1,0xffffffff,0,0xffffffff,0,len(data),0)
    data+=b'\0\0\x01\0\0\x81\x02\0'
    struct.pack_into('<I',data,32,len(data))
    return data


def model(parent=None,interfaces=None,methods=None,fields=None):
    return {'parent':parent,'interfaces':interfaces or [],'methods':set(methods or []),'fields':set(fields or [])}

class SettingsDexApiTests(unittest.TestCase):
    def test_reads_defined_members_not_every_reference(self):
        parsed=DexIndex(fixture())
        self.assertEqual(parsed.methods,[('Lfixture/Child;','call','()V')])
        self.assertEqual(parsed.classes['Lfixture/Child;']['methods'],{('call','()V')})
        self.assertIsNone(parsed.classes['Lfixture/Child;']['parent'])

    def test_bounds_endianness_and_uleb_are_validated(self):
        data=fixture();struct.pack_into('<I',data,40,0)
        with self.assertRaises(ValueError):DexIndex(data)
        data=fixture();struct.pack_into('<II',data,56,1000,len(data)-2)
        with self.assertRaises(ValueError):DexIndex(data)
        data=fixture();data[-4:]=b'\xff\xff\xff\xff'
        with self.assertRaises(ValueError):DexIndex(data)

    def test_inherited_methods_and_interfaces_resolve_but_constructors_do_not(self):
        models={'Lparent;':model(methods=[('inherited','()V'),('<init>','()V')]),
                'LIface;':model(methods=[('onCallback','()V')]),
                'Lchild;':model('Lparent;',['LIface;'])}
        self.assertTrue(resolves(models,'Lchild;','methods',('inherited','()V')))
        self.assertTrue(resolves(models,'Lchild;','methods',('onCallback','()V')))
        self.assertFalse(resolves(models,'Lchild;','methods',('<init>','()V')))
        self.assertFalse(resolves(models,'Lchild;','methods',('inherited','(I)V')))

    def test_cycles_cannot_recurse_forever(self):
        self.assertFalse(resolves({'LA;':model('LB;'),'LB;':model('LA;')},'LA;','fields',('x','I')))

    def test_framework_resource_name_parser(self):
        names=resource_names('spec resource 0x01010000 android:attr/theme: flags=0x40000000\nresource 0x01040000 android:string/cancel: t=0x03')
        self.assertEqual(names[0x01010000],'android:attr/theme')
        with self.assertRaises(ValueError):resource_names('no resource records')

    def test_only_declared_bootclasspath_jars_count_and_runtime_alias_is_resolved(self):
        rc=b'export BOOTCLASSPATH /apex/com.android.runtime/javalib/core-oj.jar:/system/framework/framework.jar\n'
        with patch('audit_settings_members.fs',side_effect=lambda image,path:rc if path.endswith('init.treble-environ.rc') else b''),patch('audit_settings_members.framework_paths',return_value=['/framework/services.jar','/framework/framework.jar','/apex/com.android.runtime.debug/javalib/core-oj.jar']):
            selected=boot_jars(Path('not-opened'))
        paths=[j['physical_path'] for j in selected['jars']]
        self.assertEqual(paths,['/apex/com.android.runtime.debug/javalib/core-oj.jar','/framework/framework.jar'])
        self.assertNotIn('/framework/services.jar',paths)

    def test_unresolved_bootclasspath_does_not_silently_fall_back_to_all_framework_jars(self):
        with patch('audit_settings_members.fs',return_value=b''),self.assertRaises(ValueError):boot_jars(Path('not-opened'))

if __name__=='__main__':unittest.main()
