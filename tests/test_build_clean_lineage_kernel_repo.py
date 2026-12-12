import json
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

import build_clean_lineage_kernel_repo as bcl  # noqa: E402


class BuildCleanLineageKernelRepoTests(unittest.TestCase):
    def _make_mock_upstream_repo(self, path, manifest):
        path.mkdir(parents=True, exist_ok=True)
        (path / '.gitignore').write_text('.*\n*.o\n*.bin\n!.gitignore\n', encoding='utf-8')
        (path / 'README').write_text('Upstream Linux 4.9.113\n', encoding='utf-8')
        (path / 'arch/arm/configs').mkdir(parents=True, exist_ok=True)
        (path / 'arch/arm/configs/meson64_a32_defconfig').write_text('CONFIG_ARM=y\n', encoding='utf-8')
        for row in manifest['kernel_files']:
            if row['change'] == 'modified':
                target = path / row['path']
                target.parent.mkdir(parents=True, exist_ok=True)
                if row['path'] == 'Makefile':
                    target.write_text(
                        'VERSION = 4\nPATCHLEVEL = 9\nSUBLEVEL = 113\nEXTRAVERSION =\n',
                        encoding='utf-8',
                    )
                else:
                    target.write_text('/* upstream placeholder */\n', encoding='utf-8')
        subprocess.run(['git', '-C', str(path), 'init', '-q'], check=True)
        subprocess.run(['git', '-C', str(path), 'add', '-A', '-f'], check=True)
        env = bcl._git_env('Upstream', 'upstream@example.org', '2024-01-01T00:00:00Z')
        subprocess.run(['git', '-C', str(path), 'commit', '-q', '-m', 'upstream base'], env=env, check=True)

    def _make_mock_external_cache(self, cache_dir, manifest):
        snapshot_ext = ROOT / 'source/stock-arm32-4.9.113/external-modules'
        for pid, meta in manifest['external_modules'].items():
            pdir = cache_dir / pid
            pdir.mkdir(parents=True, exist_ok=True)
            for row in meta.get('files', []):
                src = snapshot_ext / pid / row['path']
                dst = pdir / row['path']
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(src.read_bytes())
        # Add representative dotfiles, .bin firmware, non-ASCII UTF-8 files, and .o_shipped
        (cache_dir / 'mali/.version').write_text('r8p0-01rel0\n', encoding='utf-8')
        (cache_dir / 'mali/Makefile').write_text('all:\n', encoding='utf-8')
        (cache_dir / 'wifi/7668_firmware').mkdir(parents=True, exist_ok=True)
        (cache_dir / 'wifi/7668_firmware/WIFI_RAM_CODE_MT7668.bin').write_bytes(b'FWBIN')
        (cache_dir / 'wifi/说明.txt').write_text('utf8\n', encoding='utf-8')
        (cache_dir / 'tb_detect/32bit').mkdir(parents=True, exist_ok=True)
        (cache_dir / 'tb_detect/32bit/tbff_fwalg_20190319.o_shipped').write_bytes(b'\x7fELF')

    def test_snapshot_repo_build_commits_fsck_bare_push_bundle_and_archive(self):
        snapshot_dir = ROOT / 'source/stock-arm32-4.9.113'
        manifest = json.loads((snapshot_dir / 'SOURCE-MANIFEST.json').read_text(encoding='utf-8'))

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            upstream = tmp_path / 'upstream'
            ext_cache = tmp_path / 'ext-cache'
            defcfg = tmp_path / 'gxlx2_p291_droidspaces_defconfig'
            repo_dir = tmp_path / 'out-repo'
            bundle = tmp_path / 'lineage-gxlx2.bundle'
            archive = tmp_path / 'lineage-gxlx2-src.tar.xz'
            report = tmp_path / 'report.json'

            self._make_mock_upstream_repo(upstream, manifest)
            self._make_mock_external_cache(ext_cache, manifest)
            defcfg.write_text('CONFIG_ARM=y\nCONFIG_OVERLAY_FS=y\n', encoding='utf-8')

            res = bcl.build_clean_lineage_repo(
                repo_dir=repo_dir,
                branch_name='lineage-4.9-gxlx2',
                history_mode='clean-base',
                source_mode='snapshot',
                include_external_modules=True,
                upstream_kernel_dir=upstream,
                snapshot_dir=snapshot_dir,
                external_cache=ext_cache,
                defconfig_path=defcfg,
                bundle_output=bundle,
                archive_output=archive,
                report_path=report,
                verify_bare_push=True,
            )

            self.assertTrue(res['ok'])
            self.assertTrue(res['git_fsck_strict_passed'])
            self.assertTrue(res['bare_push_fsck_verified'])
            self.assertEqual(res['verified_kernel_files'], 129)
            self.assertEqual(res['external_modules']['verified_manifest_files'], 25)
            self.assertEqual(len(res['commits']), 5)

            # Verify log contains root + 5 layered commits (6 total)
            log_lines = subprocess.check_output(
                ['git', '-C', str(repo_dir), 'log', '--oneline'],
                text=True,
            ).splitlines()
            self.assertEqual(len(log_lines), 6)

            # Verify special files inside external-modules were NOT dropped by root .gitignore
            tracked_raw = subprocess.check_output(
                ['git', '-C', str(repo_dir), 'ls-files', '-z', '--', 'external-modules']
            )
            tracked_ext = {item.decode('utf-8') for item in tracked_raw.split(b'\0') if item}
            self.assertIn('external-modules/mali/.version', tracked_ext)
            self.assertIn('external-modules/wifi/7668_firmware/WIFI_RAM_CODE_MT7668.bin', tracked_ext)
            self.assertIn('external-modules/wifi/说明.txt', tracked_ext)
            self.assertIn('external-modules/tb_detect/32bit/tbff_fwalg_20190319.o_shipped', tracked_ext)
            self.assertTrue((repo_dir / 'arch/arm/configs/gxlx2_p291_droidspaces_defconfig').is_file())
            self.assertTrue((repo_dir / 'build_gxlx2_49113.sh').is_file())
            self.assertIn('LOCALVERSION="$LOCALVERSION"', (repo_dir / 'build_gxlx2_49113.sh').read_text(encoding='utf-8'))
            self.assertTrue((repo_dir / 'README.md').is_file())

            # Verify cloning from the .bundle reproduces identical HEAD and clean status
            recloned = tmp_path / 'recloned'
            subprocess.run(['git', 'clone', '-q', '--branch', 'lineage-4.9-gxlx2', str(bundle), str(recloned)], check=True)
            recloned_head = subprocess.check_output(['git', '-C', str(recloned), 'rev-parse', 'HEAD'], text=True).strip()
            self.assertEqual(recloned_head, res['head_commit'])
            self.assertEqual(
                subprocess.check_output(['git', '-C', str(recloned), 'status', '--porcelain'], text=True).strip(),
                '',
            )

            # Verify .tar.xz excludes .git and includes build script + external modules + defconfig
            with tarfile.open(archive, 'r:xz') as tf:
                names = set(tf.getnames())
            self.assertFalse(any(n == 'lineage-gxlx2-src/.git' or '/.git/' in n for n in names))
            self.assertIn('lineage-gxlx2-src/build_gxlx2_49113.sh', names)
            self.assertIn('lineage-gxlx2-src/arch/arm/configs/gxlx2_p291_droidspaces_defconfig', names)
            self.assertIn('lineage-gxlx2-src/external-modules/mali/.version', names)

    def test_kernel_only_option_omits_external_modules(self):
        snapshot_dir = ROOT / 'source/stock-arm32-4.9.113'
        manifest = json.loads((snapshot_dir / 'SOURCE-MANIFEST.json').read_text(encoding='utf-8'))

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            upstream = tmp_path / 'upstream'
            defcfg = tmp_path / 'gxlx2_p291_droidspaces_defconfig'
            repo_dir = tmp_path / 'out-repo'
            self._make_mock_upstream_repo(upstream, manifest)
            defcfg.write_text('CONFIG_ARM=y\n', encoding='utf-8')

            res = bcl.build_clean_lineage_repo(
                repo_dir=repo_dir,
                source_mode='snapshot',
                include_external_modules=False,
                upstream_kernel_dir=upstream,
                snapshot_dir=snapshot_dir,
                defconfig_path=defcfg,
            )
            self.assertEqual(len(res['commits']), 4)
            self.assertFalse((repo_dir / 'external-modules').exists())
            self.assertIsNone(res['external_modules'])
            self.assertNotIn('external-modules', (repo_dir / 'build_gxlx2_49113.sh').read_text(encoding='utf-8'))


if __name__ == '__main__':
    unittest.main()
