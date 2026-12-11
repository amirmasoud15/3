import io
from pathlib import Path
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from integrate_tvsettings_q import permission_definitions,allowlist,payload_hashes,legacy_usage,PUBLIC_TEST_CERT

class IntegrateSettingsTests(unittest.TestCase):
    def test_only_requested_existing_privileged_permissions_are_allowlisted(self):
        xml,names=allowlist(['android.permission.PRIV','android.permission.NORMAL','android.permission.SIG','missing'],
            {'android.permission.PRIV':0x12,'android.permission.NORMAL':0,'android.permission.SIG':2,'not.requested':0x12})
        self.assertEqual(names,['android.permission.PRIV'])
        root=ET.fromstring(xml)
        self.assertEqual(root.find('privapp-permissions').get('package'),'com.android.tv.settings')
        self.assertEqual(len(root.findall('.//permission')),1)

    def test_xml_permission_parser_is_bounded_by_permission_elements(self):
        text=''
        for i in range(100):
            text+=' E: permission\n  A: android:name(0x01010003)="android.permission.P'+str(i)+'"\n  A: android:protectionLevel(0x01010009)=(type 0x11)0x12\n'
        text+=' E: application\n  A: android:name(0x01010003)="not.a.permission"\n'
        definitions=permission_definitions(text)
        self.assertEqual(len(definitions),100)
        self.assertEqual(definitions['android.permission.P0'],0x12)
        self.assertNotIn('not.a.permission',definitions)
        with self.assertRaises(ValueError):permission_definitions('E: permission\n')

    def test_signing_may_change_only_signatures_and_zip_layout_not_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            a=Path(tmp)/'a.apk';b=Path(tmp)/'b.apk'
            for path,signature in ((a,b'old'),(b,b'new')):
                with zipfile.ZipFile(path,'w') as z:
                    z.writestr('classes.dex',b'fixture bytes');z.writestr('META-INF/CERT.RSA',signature)
            self.assertEqual(payload_hashes(a),payload_hashes(b))
            with zipfile.ZipFile(b,'a') as z:z.writestr('new-file',b'unreviewed')
            self.assertNotEqual(payload_hashes(a),payload_hashes(b))

    def test_legacy_review_redacts_literal_values_and_does_not_claim_reachability(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);p=root/'smali/a.smali';p.parent.mkdir()
            p.write_text('.class La;\n.method test()V\n const-string v0, "private fixture literal"\n sget-object v1, Lorg/arena/tvsettings/compat/ScopedAccessContract;->TABLE_PACKAGES_COLUMNS:[Ljava/lang/String;\n if-eqz v0, :done\n :done\n return-void\n.end method\n')
            r=legacy_usage(root)
            self.assertEqual(len(r['methods']),1)
            self.assertNotIn('private fixture literal',r['methods'][0]['redacted_smali'])
            self.assertIn('if-eqz',r['methods'][0]['redacted_smali'])
            self.assertFalse(r['missing_provider_semantics_resolved'])

    def test_no_legacy_reference_is_not_assumed_safe(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):legacy_usage(Path(tmp))

    def test_development_certificate_is_exactly_the_previously_observed_platform_cert(self):
        self.assertEqual(PUBLIC_TEST_CERT,'c8a2e9bccf597c2fb6dc66bee293fc13f2fc47ec77bc6b2b0d52c11f51192ab8')

if __name__=='__main__':unittest.main()
