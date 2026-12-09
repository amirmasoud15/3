import io
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from inspect_android10_gapps32 import CORE,dex_inventory,apk_paths,framework_paths

class GAppsSettingsPortTests(unittest.TestCase):
    def test_google_core_requires_store_framework_and_play_services(self):
        self.assertEqual(CORE,{'com.android.vending','com.google.android.gsf','com.google.android.gms'})
        self.assertFalse(CORE <= {'com.android.vending','com.google.android.gms'})

    def test_jar_without_dex_does_not_invent_classes(self):
        f=io.BytesIO()
        with zipfile.ZipFile(f,'w') as z:z.writestr('META-INF/MANIFEST.MF','Manifest-Version: 1.0')
        self.assertEqual(dex_inventory(f.getvalue()),(set(),set()))

    def test_framework_search_includes_flattened_runtime_apex(self):
        lookup={'/framework':['/framework/framework.jar','/framework/arm'],
                '/apex':['/apex/com.android.runtime.debug','/apex/shim.apex'],
                '/apex/com.android.runtime.debug/javalib':['/apex/com.android.runtime.debug/javalib/core-oj.jar']}
        with patch('inspect_android10_gapps32.list_paths',side_effect=lambda image,path:lookup[path]):
            paths=framework_paths(Path('not-executed.img'))
        self.assertIn('/apex/com.android.runtime.debug/javalib/core-oj.jar',paths)
        self.assertIn('/framework/framework.jar',paths)
        self.assertEqual(len(paths),2)

    def test_apk_search_includes_product_partition_subtree(self):
        def paths(image,path):
            if path=='/product/priv-app':return ['/product/priv-app/PrebuiltGmsCore']
            if path=='/product/priv-app/PrebuiltGmsCore':return ['/product/priv-app/PrebuiltGmsCore/GmsCore.apk','/product/priv-app/PrebuiltGmsCore/oat']
            return []
        with patch('inspect_android10_gapps32.list_paths',side_effect=paths):
            self.assertEqual(apk_paths(Path('not-executed.img')),['/product/priv-app/PrebuiltGmsCore/GmsCore.apk'])

    def test_bad_dex_rejected_even_inside_jar(self):
        f=io.BytesIO()
        with zipfile.ZipFile(f,'w') as z:z.writestr('classes.dex',b'not a dex')
        with self.assertRaises(ValueError):dex_inventory(f.getvalue())

class MissingMembersTests(unittest.TestCase):
    def test_extracts_exact_missing_method_descriptor(self):
        from inspect_android10_gapps32 import referenced_missing_members
        data=bytearray(152)
        data[:8]=b'dex\n035\x00'
        struct.pack_into('<II',data,56,3,112)
        struct.pack_into('<II',data,64,2,124)
        struct.pack_into('<II',data,72,1,132)
        struct.pack_into('<II',data,88,1,144)
        for i,value in enumerate((b'Lmissing/C;',b'V',b'name')):
            struct.pack_into('<I',data,112+i*4,len(data))
            data+=bytes([len(value)])+value+b'\x00'
        struct.pack_into('<II',data,124,0,1)
        struct.pack_into('<III',data,132,1,1,0)
        struct.pack_into('<HHI',data,144,0,0,2)
        struct.pack_into('<I',data,32,len(data))
        f=io.BytesIO()
        with zipfile.ZipFile(f,'w') as z:z.writestr('classes.dex',data)
        self.assertEqual(referenced_missing_members(f.getvalue(),{'Lmissing/C;'}),
                         [{'kind':'method','class':'Lmissing/C;','name':'name','descriptor':'()V'}])
        self.assertEqual(referenced_missing_members(f.getvalue(),set()),[])

if __name__=='__main__':unittest.main()

class MinimalGAppsBasePolicyTests(unittest.TestCase):
    def test_only_reviewed_optional_packages_can_be_removed(self):
        from build_android10_gapps32_base import reviewed_policy,OPTIONAL
        assessment={'google_core_present':True,'apks':[{'package':k,'path':p+'/'+p.rsplit('/',1)[1]+'.apk'} for k,p in OPTIONAL.items()]}
        policy=reviewed_policy(assessment)
        self.assertEqual({v['package'] for v in policy['remove_directories']},set(OPTIONAL))
        self.assertFalse(CORE & set(OPTIONAL))
        assessment['apks'][0]['package']='com.google.android.gms'
        with self.assertRaises(ValueError):reviewed_policy(assessment)

    def test_google_core_missing_blocks_base_build_policy(self):
        from build_android10_gapps32_base import reviewed_policy,OPTIONAL
        a={'google_core_present':False,'apks':[{'package':k,'path':p+'/'+p.rsplit('/',1)[1]+'.apk'} for k,p in OPTIONAL.items()]}
        with self.assertRaises(ValueError):reviewed_policy(a)
