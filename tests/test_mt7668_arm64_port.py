"""Host-only port preparation tests; these do not emulate or load the driver."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('mt7668_port', ROOT/'tools/prepare_mt7668_arm64.py')
port = importlib.util.module_from_spec(spec)
spec.loader.exec_module(port)


class Mt7668Arm64PreparationTests(unittest.TestCase):
    def bundle(self, root, extra=None):
        archive = root/'source.tar.gz'
        makefile = '''ignored-wrapper-install-target:
\tfalse
#/***** Common part ******/
src = $(KERNEL_SRC)/$(M)
ccflags-y += -Wno-error
ccflags-y += -Wno-incompatible-pointer-types
ccflags-y += -Wno-implicit-function-declaration
DRIVER_BUILD_DATE=$(shell date +%Y%m%d%H%M%S)
obj-m += $(MODULE_NAME).o
# Compile settings
install:
\tfalse
'''
        files = {'Makefile': makefile.encode(), 'os/linux/gl_init.c': b'/* fixture */',
                 'firmware.bin': b'not staged', 'README': b'fixture'}
        files['os/linux/gl_cfg80211.c'] = b'#if KERNEL_VERSION(4, 10, 0) > CFG80211_VERSION_CODE\n'*2
        files['include/config.h'] = b'#define CFG_DC_WOW_CALLBACK 1\n'
        files['mgmt/swcr.c'] = b'(P_PARAM_NETWORK_ADDRESS) ((UINT_32) prParamNetAddr + 1);\n'*2
        files.update({f'include/fixture{i}.h': b'/* fixture */' for i in range(100)})
        if extra:
            files.update(extra)
        with tarfile.open(archive, 'w:gz') as bundle:
            for name, data in files.items():
                member = tarfile.TarInfo('MT7668-fixture/'+name)
                member.size = len(data)
                bundle.addfile(member, io.BytesIO(data))
        return archive, {'source_commit': 'fixture',
                         'source_archive_sha256': hashlib.sha256(archive.read_bytes()).hexdigest()}

    def test_preparation_is_deterministic_sdio_without_install_or_firmware(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive, profile = self.bundle(root)
            a = port.prepare(archive, root/'a', profile)
            b = port.prepare(archive, root/'b', profile)
            self.assertEqual(a, b)
            kbuild = (root/'a/Makefile').read_text()
            self.assertIn('CONFIG_MTK_COMBO_WIFI_HIF := sdio', kbuild)
            self.assertIn('-Werror=incompatible-pointer-types', kbuild)
            self.assertNotIn('-Wno-incompatible-pointer-types', kbuild)
            self.assertNotIn('src = $(KERNEL_SRC)', kbuild)
            self.assertNotIn('install:', kbuild)
            self.assertNotIn('$(shell date', kbuild)
            self.assertFalse((root/'a/firmware.bin').exists())
            self.assertEqual((root/'a/mgmt/swcr.c').read_text().count('((PUINT_8) prParamNetAddr +'), 2)
            self.assertFalse(a['loadable_module_ready'])
            self.assertFalse(a['device_tested'])
            with self.assertRaises(FileExistsError):
                port.prepare(archive, root/'a', profile)

    def test_hash_mismatch_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive, profile = self.bundle(root)
            profile['source_archive_sha256'] = '0'*64
            with self.assertRaisesRegex(ValueError, 'SHA256'):
                port.prepare(archive, root/'out', profile)
            self.assertFalse((root/'out').exists())

    def test_traversal_rejected_before_writing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive, profile = self.bundle(root, {'../escape.c': b'no'})
            with self.assertRaisesRegex(ValueError, 'Unsafe'):
                port.prepare(archive, root/'out', profile)
            self.assertFalse((root/'out').exists())
            self.assertFalse((root/'escape.c').exists())

    def test_source_edit_mismatch_stops_before_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive, profile = self.bundle(root, {'mgmt/swcr.c': b'changed upstream'})
            with self.assertRaisesRegex(ValueError, 'precondition mismatch'):
                port.prepare(archive, root/'out', profile)
            self.assertFalse((root/'out').exists())

    def test_unexpected_build_recipe_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive, profile = self.bundle(root, {'Makefile':
                b'#/***** Common part ******/\nsrc = $(KERNEL_SRC)/$(M)\n'
                b'\tcurl forbidden-install-command\n# Compile settings\n'})
            with self.assertRaisesRegex(ValueError, 'Unexpected recipe'):
                port.prepare(archive, root/'out', profile)
            self.assertFalse((root/'out').exists())

    def test_profile_does_not_claim_board_or_android_approval(self):
        profile = json.loads((ROOT/'ports/android10-arm64/mt7668/port.json').read_text())
        for key in ('loadable_module_ready', 'android10_device_compatibility_verified',
                    'kernel_bootable_on_m302a_verified'):
            self.assertFalse(profile[key])
        self.assertEqual(profile['hif'], 'sdio')
        self.assertEqual(len(profile['source_commit']), 40)


if __name__ == '__main__':
    unittest.main()
