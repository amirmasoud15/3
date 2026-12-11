import contextlib
import importlib.util
import io
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import audit_wifi_firmware as audit
from collect_integration_evidence import reassemble


class WifiFirmwareAuditTests(unittest.TestCase):
    def test_config_allowlist_never_exports_credentials_or_ssid(self):
        data = b'country_code=US\ninterface=wlan0\nssid=private\nwpa_passphrase=secret\npsk=secret\nidentity=user\n'
        self.assertEqual(audit.config_facts(data), {'country_code': ['US'], 'interface': ['wlan0']})

    def test_init_statements_are_contextual_and_exclude_secrets(self):
        data = (b'on boot\n insmod /vendor/lib/modules/dhd.ko\n'
                b'on property:wlan.driver.status=ok\n start vendor.wifi_hal\n'
                b'service hostapd /vendor/bin/hw/hostapd\n class main\n disabled\n'
                b' setprop wifi.password secret\n exec /vendor/bin/other; rm /data\n')
        facts = audit.init_facts(data)
        self.assertTrue(any('dhd.ko' in f['statement'] for f in facts))
        self.assertTrue(any(f['statement'] == 'disabled' for f in facts))
        self.assertFalse(any('secret' in f['statement'] or ';' in f['statement'] for f in facts))
        self.assertTrue(any(f['context'] == 'on property:wlan.driver.status=ok' for f in facts))

    def test_binary_literal_paths_do_not_become_commands(self):
        data = b'\x00/vendor/etc/wifi/fw_apsta.bin\x00/sys/module/dhd/parameters/firmware_path\x00/vendor/../private/wifi.bin\x00/data/user/0/private\x00'
        self.assertEqual(audit.literal_refs(data), ['/sys/module/dhd/parameters/firmware_path', '/vendor/etc/wifi/fw_apsta.bin'])

    def test_walk_never_follows_links_and_refuses_unbounded_depth(self):
        with patch.object(audit, 'entries', return_value=[{'path': '/firmware/link', 'mode': 0o120777, 'bytes': 20}]) as listing:
            self.assertEqual(audit.walk(Path('unused'), '/firmware')[0]['type'], 'symlink')
            self.assertEqual(listing.call_count, 1)
        with patch.object(audit, 'entries', return_value=[{'path': '/firmware/dir', 'mode': 0o040755, 'bytes': 1024}]):
            with self.assertRaises(ValueError):
                audit.walk(Path('unused'), '/firmware', depth=5)

    def test_report_uses_existing_checksum_framing(self):
        import json
        report = {'runtime_chipset_identified': False, 'path': '/vendor/etc/wifi'}
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            audit.emit_report(report)
        annotations = [{'title': 'Android10 integration chunk', 'message': line.split('::', 2)[2]}
                       for line in output.getvalue().splitlines()]
        self.assertEqual(reassemble(annotations), report)

    @unittest.skipUnless(shutil.which('mke2fs') and shutil.which('debugfs'), 'e2fsprogs required')
    def test_real_ext4_paths_types_and_read_only_hash(self):
        import hashlib
        with tempfile.TemporaryDirectory() as tmp:
            image, config = Path(tmp)/'vendor.img', Path(tmp)/'wifi.conf'
            with image.open('wb') as stream:
                stream.truncate(16*1024**2)
            subprocess.run(['mke2fs', '-q', '-F', '-t', 'ext4', str(image)], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            config.write_bytes(b'country_code=US\nssid=private\npsk=secret\n')
            for command in ('mkdir /etc', 'mkdir /etc/wifi', 'write '+str(config)+' /etc/wifi/wpa.conf',
                            'symlink /etc/wifi/link /data/vendor/wifi'):
                subprocess.run(['debugfs', '-w', '-R', command, str(image)], check=True,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            before = hashlib.sha256(image.read_bytes()).hexdigest()
            inventory = audit.walk(image, '/etc/wifi')
            by_name = {i['path']: i for i in inventory}
            self.assertEqual(by_name['/etc/wifi/link']['type'], 'symlink')
            self.assertEqual(by_name['/etc/wifi/wpa.conf']['type'], 'regular')
            self.assertEqual(audit.config_facts(audit.fs(image, '/etc/wifi/wpa.conf')), {'country_code': ['US']})
            self.assertEqual(hashlib.sha256(image.read_bytes()).hexdigest(), before)


if __name__ == '__main__':
    unittest.main()
