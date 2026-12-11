"""Offline tests for tools/port_kernel_backports.py and backports-4.9.113.json."""
import hashlib
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import port_kernel_backports as bk  # noqa: E402
import port_kernel_edits as pe  # noqa: E402

MANIFEST_PATH = ROOT / 'ports/stock-arm32-droidspaces/backports-4.9.113.json'


class PortKernelBackportsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads(MANIFEST_PATH.read_text())

    def test_manifest_pins_and_local_overlays_match_hashes(self):
        self.assertTrue(self.manifest['local_overlays'])
        overlay_root = ROOT / 'ports/stock-arm32-droidspaces/overlays'
        for row in self.manifest['local_overlays']:
            data = (overlay_root / row['source']).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), row['sha256'])
            self.assertFalse(Path(row['target']).is_absolute())

        self.assertEqual({s['id'] for s in self.manifest['sources']},
                         {'lineage-4.9-q', 'thirdreality-amlogic'})
        for src in self.manifest['sources']:
            self.assertRegex(src['commit'], r'^[0-9a-f]{40}$')
            targets = [f['target'] for f in src['files']]
            self.assertEqual(len(targets), len(set(targets)))
            for f in src['files']:
                self.assertRegex(f['blob'], r'^[0-9a-f]{40}$')
                self.assertRegex(f['sha256'], r'^[0-9a-f]{64}$')
                self.assertFalse(Path(f['target']).is_absolute())

        tunnel_sync = (overlay_root / 'tunnel_sync.c').read_text()
        for expected in (
            '"amlogic, tunnel_sync"',
            'vt_session_create',
            'vt_producer_connect',
            'vt_queue_buffer',
            'vt_dequeue_buffer',
            'v4lvideo_alloc_file',
            'v4lvideo_keep_vf',
            'vf_tunnel_sync_unreg_provider',
        ):
            self.assertIn(expected, tunnel_sync)

    def test_rejects_traversal_and_checksum_mismatch(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            for bad in ('../escape.c', '/tmp/abs.c'):
                with self.assertRaises(ValueError):
                    bk.safe_rel_path(tmp, bad)
            bad_manifest = {
                'local_overlays': [{
                    'source': 'tunnel_sync.c',
                    'target': 'drivers/tunnel_sync.c',
                    'sha256': '0' * 64,
                }],
                'sources': [],
                'source_edits': [],
            }
            with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
                bk.apply_backports(tmp, bad_manifest)

    def test_full_end_to_end_backport_and_edits_against_local_cache(self):
        ik = ROOT / '.cache/inspect_k'
        l18 = ROOT / '.cache/los18'
        tr = ROOT / '.cache/thirdreality'
        if not (ik.is_dir() and l18.is_dir() and tr.is_dir()):
            self.skipTest('Local .cache/{inspect_k,los18,thirdreality} mirrors unavailable')

        shared = json.loads((ROOT / 'ports/stock-arm32-droidspaces/source-edits.json').read_text())
        v49113 = json.loads((ROOT / 'ports/stock-arm32-droidspaces/source-edits-4.9.113.json').read_text())
        gxlx2 = json.loads((ROOT / 'ports/stock-arm32-droidspaces/source-edits-gxlx2-4.9.113.json').read_text())
        overrides = json.loads((ROOT / 'ports/stock-arm32-droidspaces/port-overrides-4.9.113.json').read_text())
        combined = [
            *[{**e, 'spec': 'source-edits.json'} for e in shared],
            *[{**e, 'spec': 'source-edits-4.9.113.json'} for e in v49113],
            *[{**e, 'spec': 'source-edits-gxlx2-4.9.113.json'} for e in gxlx2],
        ]

        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            (tmp / 'Makefile').write_text((ik / 'Makefile').read_text())
            for fn in sorted({e['file'] for e in combined} | {e['file'] for e in self.manifest['source_edits']}):
                src = ik / fn
                if src.is_file():
                    dst = tmp / fn
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src, dst)

            res_edits = pe.port(tmp, combined, overrides)
            self.assertEqual(res_edits['blocking'], [])

            res_bk = bk.apply_backports(
                tmp,
                self.manifest,
                local_caches={'lineage-4.9-q': l18, 'thirdreality-amlogic': tr},
            )
            self.assertEqual(res_bk['copied_count'], 76)
            self.assertEqual(res_bk['source_edit_count'], len(self.manifest['source_edits']))
            self.assertTrue((tmp / 'drivers/amlogic/media/video_processor/videosync/tunnel_sync.c').is_file())
            self.assertTrue((tmp / 'drivers/amlogic/media/common/uvm/meson_uvm_core.c').is_file())
            self.assertTrue((tmp / 'drivers/amlogic/media/video_processor/videotunnel/videotunnel.c').is_file())
            self.assertTrue((tmp / 'drivers/amlogic/media/enhancement/amvecm/hdr/am_hdr10_tmo_fw.c').is_file())
            self.assertTrue((tmp / 'drivers/amlogic/media/frame_sync/tsync.c').is_file())
            self.assertTrue((tmp / 'drivers/amlogic/media/frame_sync/ptsserv.c').is_file())
            self.assertTrue((tmp / 'drivers/amlogic/media/frame_sync/timestamp.c').is_file())
            self.assertTrue((tmp / 'drivers/amlogic/media/frame_sync/tsync_pcr.c').is_file())
            self.assertTrue((tmp / 'include/linux/amlogic/media/registers/regs/viu_regs.h').is_file())
            self.assertTrue((tmp / 'include/linux/amlogic/media/registers/regs/vpp_regs.h').is_file())


if __name__ == '__main__':
    unittest.main()
