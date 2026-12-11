import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

import prepare_49113_edited_source as prep  # noqa: E402


def _make_fake_kernel(root, extra_files=None, modified_makefile=False):
    root.mkdir(parents=True, exist_ok=True)
    ver_line = 'VERSION = 4\nPATCHLEVEL = 9\nSUBLEVEL = 113\n'
    if modified_makefile:
        ver_line += 'KBUILD_CFLAGS += -Wno-stringop-truncation\n'
    (root / 'Makefile').write_text(ver_line, encoding='utf-8')
    (root / 'arch/arm').mkdir(parents=True, exist_ok=True)
    (root / 'arch/arm/Kconfig').write_text('config ARM\n', encoding='utf-8')
    for rel, content in (extra_files or {}).items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding='utf-8')


class Prepare49113EditedSourceTest(unittest.TestCase):
    def test_export_and_materialize_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            upstream = root / 'upstream'
            patched = root / 'patched'
            _make_fake_kernel(upstream, {'net/netfilter/xt_qtaguid.c': 'int orig = 1;\n'})
            _make_fake_kernel(
                patched,
                {
                    'net/netfilter/xt_qtaguid.c': 'int orig = 2;\n',
                    'drivers/amlogic/pinctrl/pinctrl-meson-gxlx.c': '/* gxlx */\n',
                },
                modified_makefile=True,
            )
            # Ignore .git directory in patched tree
            (patched / '.git').mkdir()
            (patched / '.git/HEAD').write_text('ref: refs/heads/main\n', encoding='utf-8')

            ext_work = root / 'ext'
            (ext_work / 'bluetooth').mkdir(parents=True)
            (ext_work / 'bluetooth/Makefile').write_text('obj-m += btmtksdio.o\n', encoding='utf-8')
            (ext_work / 'media/drivers/frame_provider/decoder/utils').mkdir(parents=True)
            (ext_work / 'media/drivers/frame_provider/decoder/utils/vdec.c').write_text('u32 debug = 2;\n', encoding='utf-8')
            (ext_work / 'media/drivers/frame_provider/decoder/utils/vdec_sync.c').write_text('/* sync */\n', encoding='utf-8')
            (ext_work / 'media/drivers/frame_provider/decoder/utils/vdec_sync.h').write_text('#pragma once\n', encoding='utf-8')
            (ext_work / 'media/drivers/common/chips').mkdir(parents=True)
            (ext_work / 'media/drivers/common/chips/chips.c').write_text('/* chips */\n', encoding='utf-8')
            (ext_work / 'media/drivers/common/chips/decoder_cpu_ver_info.c').write_text('/* ver */\n', encoding='utf-8')
            (ext_work / 'media/drivers/stream_input/amports').mkdir(parents=True)
            (ext_work / 'media/drivers/stream_input/amports/amstream.c').write_text('/* amstream */\n', encoding='utf-8')
            (ext_work / 'media/drivers/stream_input/parser').mkdir(parents=True)
            (ext_work / 'media/drivers/stream_input/parser/tsdemux.c').write_text('/* tsdemux.c */\n', encoding='utf-8')
            (ext_work / 'media/drivers/stream_input/parser/tsdemux.h').write_text('/* tsdemux.h */\n', encoding='utf-8')
            (ext_work / 'media/drivers/frame_provider/decoder/utils/Makefile').write_text('obj-y += vdec_sync.o\n', encoding='utf-8')
            (ext_work / 'mali').mkdir(parents=True)
            (ext_work / 'tb_detect').mkdir(parents=True)
            (ext_work / 'wifi/drv_wlan/MT6632/wlan/os/linux').mkdir(parents=True)
            (ext_work / 'wifi/drv_wlan/MT6632/wlan/os/linux/gl_hook_api.c').write_text('/* hook */\n', encoding='utf-8')
            (ext_work / 'wifi/drv_wlan/MT6632/wlan/os/linux/gl_bow.c').write_text('/* bow */\n', encoding='utf-8')
            (ext_work / 'wifi/drv_wlan/MT6632/wlan/os/linux/gl_cfg80211.c').write_text('/* cfg */\n', encoding='utf-8')
            (ext_work / 'wifi/drv_wlan/MT6632/wlan/nic').mkdir(parents=True)
            (ext_work / 'wifi/drv_wlan/MT6632/wlan/nic/nic.c').write_text('/* nic */\n', encoding='utf-8')
            (ext_work / 'wifi/drv_wlan/MT6632/wlan/mgmt').mkdir(parents=True)
            (ext_work / 'wifi/drv_wlan/MT6632/wlan/mgmt/cnm_mem.c').write_text('/* cnm */\n', encoding='utf-8')
            (ext_work / 'hdr10_tmo_alg').mkdir(parents=True)
            (ext_work / 'hdr10_tmo_alg/hdr10_tmo_alg.c').write_text('/* hdr10 */\n', encoding='utf-8')

            tgt_cfg = root / 'TARGET.config'
            tgt_cfg.write_text('CONFIG_ARM=y\n', encoding='utf-8')

            out_dir = root / 'edited'
            manifest = prep.export_edited_sources(
                kernel_dir=patched,
                upstream_kernel_dir=upstream,
                output_dir=out_dir,
                external_work_dir=ext_work,
                target_redacted_config=tgt_cfg,
                source_run_id='12345',
            )
            self.assertEqual(manifest['kernel_edited_file_count'], 3)
            self.assertFalse((out_dir / 'kernel/arch/arm/Kconfig').exists())
            self.assertFalse((out_dir / 'kernel/.git').exists())
            self.assertTrue((out_dir / 'kernel-config/TARGET-REDACTED.config').is_file())
            self.assertEqual(manifest['external_modules']['mali']['exported_file_count'], 0)
            self.assertEqual(manifest['external_modules']['bluetooth']['exported_file_count'], 1)
            self.assertEqual(manifest['external_modules']['media']['exported_file_count'], 9)

            rebuilt = root / 'rebuilt'
            shutil.copytree(upstream, rebuilt)
            res = prep.materialize_edited_sources(out_dir, rebuilt)
            self.assertEqual(res['applied_kernel_files'], 3)
            self.assertEqual((rebuilt / 'net/netfilter/xt_qtaguid.c').read_text(), 'int orig = 2;\n')
            self.assertEqual((rebuilt / 'drivers/amlogic/pinctrl/pinctrl-meson-gxlx.c').read_text(), '/* gxlx */\n')

            # Tamper check
            (out_dir / 'kernel/Makefile').write_text('tampered\n', encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'SHA-256 or byte mismatch'):
                prep.materialize_edited_sources(out_dir, rebuilt)


if __name__ == '__main__':
    unittest.main()
