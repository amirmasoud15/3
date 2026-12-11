import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import integrate_p291_vpu as gate


class VPUIntegrationTests(unittest.TestCase):
    def fixture(self, root):
        kernel = root / 'kernel'; kernel.mkdir()
        (kernel / 'driver.c').write_text('old\n')
        (kernel / 'driver.h').write_text('header\n')
        stock = root / 'stock'; stock.write_bytes(b'stock')
        patch = root / 'fix.patch'
        patch.write_text('--- a/driver.c\n+++ b/driver.c\n@@ -1 +1 @@\n-old\n+new\n')
        spec = {'scope': 'fixture', 'kernel_commit': 'fixture', 'stock_boot_sha256': gate.sha(stock),
                'unchanged_headers_sha256': {'driver.h': gate.sha(kernel / 'driver.h')},
                'patches': [{'patch': 'fix.patch', 'sha256': gate.sha(patch), 'files': [
                    {'file': 'driver.c', 'before_sha256': gate.sha(kernel / 'driver.c'),
                     'after_sha256': hashlib.sha256(b'new\n').hexdigest()}]}]}
        manifest = root / 'manifest.json'; manifest.write_text(json.dumps(spec))
        return kernel, stock, manifest

    def test_exact_stage_applied_and_repeat_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); kernel, stock, manifest = self.fixture(root)
            result = gate.prepare(kernel, stock, root / 'report.json', manifest)
            self.assertEqual((kernel / 'driver.c').read_text(), 'new\n')
            self.assertFalse(result['full_kernel_link_verified'])
            self.assertFalse(result['flash_approved'])
            with self.assertRaises(ValueError): gate.prepare(kernel, stock, root / 'again.json', manifest)

    def test_all_preconditions_checked_before_source_mutation(self):
        for change in ('stock', 'patch', 'header', 'late_source'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp); kernel, stock, manifest = self.fixture(root)
                if change == 'stock': stock.write_bytes(b'changed')
                elif change == 'patch': (root / 'fix.patch').write_text('wrong')
                elif change == 'header': (kernel / 'driver.h').write_text('changed')
                else:
                    spec = json.loads(manifest.read_text())
                    spec['patches'][0]['files'].append({'file': 'driver.h', 'before_sha256': '0' * 64})
                    manifest.write_text(json.dumps(spec))
                with self.assertRaises(ValueError): gate.prepare(kernel, stock, root / 'report.json', manifest)
                self.assertEqual((kernel / 'driver.c').read_text(), 'old\n')
                self.assertFalse((root / 'report.json').exists())

    def test_invalid_patch_with_correct_hash_does_not_mutate_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); kernel, stock, manifest = self.fixture(root)
            patch = root / 'fix.patch'; patch.write_text(patch.read_text().replace('-old', '-absent'))
            spec = json.loads(manifest.read_text()); spec['patches'][0]['sha256'] = gate.sha(patch)
            manifest.write_text(json.dumps(spec))
            with self.assertRaises(gate.subprocess.CalledProcessError): gate.prepare(kernel, stock, root / 'report.json', manifest)
            self.assertEqual((kernel / 'driver.c').read_text(), 'old\n')

    def test_path_escapes_and_symlinks_refused(self):
        for path in ('/dev/new', '/tmp/../ddbr/new', '/proc/new', '/sys/new'):
            with self.assertRaises(ValueError): gate.safe_root(Path(path))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); (root / 'link').symlink_to(root, target_is_directory=True)
            for name in ('../escape', '/absolute', 'link/file'):
                with self.assertRaises(ValueError): gate.within(root, name)

    def test_existing_or_nested_report_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); kernel, stock, manifest = self.fixture(root)
            report = root / 'keep'; report.write_text('keep')
            with self.assertRaises(FileExistsError): gate.prepare(kernel, stock, report, manifest)
            with self.assertRaises(ValueError): gate.prepare(kernel, stock, kernel / 'report', manifest)
            self.assertEqual(report.read_text(), 'keep')

    def test_configuration_gate_cannot_be_promoted_without_objects(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); (root / '.config').write_text('CONFIG_ARM64=y\n')
            with self.assertRaisesRegex(ValueError, 'configuration'):
                gate.verify(root, root, root / 'report.json', True)
            self.assertFalse((root / 'report.json').exists())

    def test_manifest_patches_are_exact_and_disjoint(self):
        spec = json.loads(gate.MANIFEST.read_text()); seen = set()
        self.assertEqual(spec['feature_default'], 'n')
        for stage in spec['patches']:
            self.assertEqual(gate.sha(gate.MANIFEST.parent / stage['patch']), stage['sha256'])
            for item in stage['files']:
                self.assertNotIn(item['file'], seen); seen.add(item['file'])
        self.assertEqual(len(seen), 4)
        self.assertFalse(spec['board_final_config'])
        self.assertFalse(spec['hardware_tested'])

    def compile_fixture(self, root, native=True):
        if importlib.util.find_spec('elftools') is None: self.skipTest('pyelftools absent')
        if native:
            cross = shutil.which('aarch64-linux-gnu-gcc')
            zig = ROOT / '.cache/zig/ziglang/zig'
            if cross: compiler = [cross]
            elif zig.is_file(): compiler = [str(zig), 'cc', '-target', 'aarch64-linux-musl']
            else: self.skipTest('AArch64 C compiler absent')
        else:
            host = shutil.which('gcc')
            if host is None: self.skipTest('host gcc absent')
            compiler = [host]
        source = root / 'fixture.c'; source.write_text('int fixture(void) { return 7; }\n')
        target = root / 'fixture.o'
        gate.subprocess.run(compiler + ['-O2', '-c', str(source), '-o', str(target)], check=True, capture_output=True)
        return target

    def test_real_aarch64_object_inspected_with_symbols(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = self.compile_fixture(Path(tmp))
            result = gate.inspect_elf(target, ['fixture'])
            self.assertEqual(result['elf_type'], 'ET_REL')
            self.assertEqual(result['machine'], 'EM_AARCH64')
            self.assertGreater(result['required_functions']['fixture'], 0)

    def test_missing_function_and_object_as_linked_kernel_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = self.compile_fixture(Path(tmp))
            with self.assertRaisesRegex(ValueError, 'missing'): gate.inspect_elf(target, ['absent'])
            with self.assertRaisesRegex(ValueError, 'architecture/type'): gate.inspect_elf(target, ['fixture'], linked=True)

    def test_wrong_architecture_object_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = self.compile_fixture(Path(tmp), native=False)
            with self.assertRaisesRegex(ValueError, 'architecture/type'): gate.inspect_elf(target, ['fixture'])

    @unittest.skipUnless((ROOT / '.cache/board-next/vpu-original.c').is_file(), 'reference fixtures absent')
    def test_real_four_file_patch_stack_applies_together(self):
        spec = json.loads(gate.MANIFEST.read_text())
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); kernel = root / 'kernel'
            names = list(spec['unchanged_headers_sha256']) + [i['file'] for p in spec['patches'] for i in p['files']]
            for name in names:
                src = ROOT / '.cache/board-next' / name
                if name.endswith('/vpu.c'): src = ROOT / '.cache/board-next/vpu-original.c'
                dest = kernel / name; dest.parent.mkdir(parents=True, exist_ok=True); shutil.copyfile(src, dest)
            result = gate.prepare(kernel, ROOT / '.cache/board-next/stock-boot.img', root / 'report.json')
            self.assertEqual(len(result['changes']), 4)


if __name__ == '__main__': unittest.main()
