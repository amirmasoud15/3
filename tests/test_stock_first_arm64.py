"""Exact stock authority and ARM64 data preservation, never whole-board approval."""
import copy
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import audit_stock_first_arm64 as audit
import verify_stock_hdmi_map as verify
from gxlx_pinctrl_port import StockMemory

SLOTS=list(verify.SLOTS)


def fixture():
    rows=[(0xc0000000+i*0x10000,0x1000,0) for i in range(9)]
    raw=bytearray(256)
    struct.pack_into('<I',raw,0,0x12345678)
    raw[4:8]=b'code'
    packed=b''.join(struct.pack('<III',*r) for r in rows)
    raw[16:16+len(packed)]=packed
    layout={'stock_dispatch_control_words':{'0x0':0x12345678},'stock_dispatch_address':4,
            'stock_dispatch_bytes':4,'stock_dispatch_sha256':hashlib.sha256(b'code').hexdigest(),
            'stock_map_address':16,'stock_map_entries':9,'stock_map_entry_bytes':12,
            'stock_map_sha256':hashlib.sha256(packed).hexdigest(),
            'slot_names':SLOTS,'stock_hdmi_gxlx2_ic_type':16}
    return bytes(raw),layout


class StockFirstTests(unittest.TestCase):
    def test_bounded_hash_and_controlflow_recovery(self):
        raw,layout=fixture()
        result=audit.recover_media(StockMemory(raw,0),layout)
        self.assertEqual(result['stock_selector_ic_type'],16)
        self.assertEqual(len(result['map']),9)
        self.assertFalse(result['arm32_code_executed_or_translated'])

    def test_changed_dispatcher_is_rejected(self):
        raw,layout=fixture();bad=bytearray(raw);bad[0]^=1
        with self.assertRaisesRegex(ValueError,'control-flow'):
            audit.recover_media(StockMemory(bytes(bad),0),layout)

    def test_changed_map_is_rejected(self):
        raw,layout=fixture();bad=bytearray(raw);bad[16]^=1
        with self.assertRaisesRegex(ValueError,'map hash'):
            audit.recover_media(StockMemory(bytes(bad),0),layout)

    def test_nonzero_runtime_pointer_and_overflow_are_rejected(self):
        for row in ((0xc0000000,4096,1),(0xfffffffc,4096,0)):
            rows=[row]+[(0xc0000000,4096,0)]*8
            with self.assertRaises(ValueError):audit.validate_map(rows)

    def test_native_pointer_width_and_sentinel_are_checked(self):
        raw,layout=fixture();media=audit.recover_media(StockMemory(raw,0),layout)
        rows=[(r['physical_address'],r['size'],0) for r in media['map'].values()]+[(0,0,0)]*5+[(0xffffffff,0,0)]
        packed=b''.join(struct.pack('<IIQ',*r) for r in rows)
        self.assertTrue(verify.verify_rows(packed,media['map']))
        bad=bytearray(packed);bad[14*16]=0
        with self.assertRaisesRegex(ValueError,'sentinel'):verify.verify_rows(bytes(bad),media['map'])
        bad=bytearray(packed);bad[9*16]=1
        with self.assertRaisesRegex(ValueError,'SC2-only'):verify.verify_rows(bytes(bad),media['map'])
        with self.assertRaisesRegex(ValueError,'size'):verify.verify_rows(packed[:108],media['map'])

    def test_rendered_table_does_not_claim_or_apply_selector_port(self):
        raw,layout=fixture();media=audit.recover_media(StockMemory(raw,0),layout)
        result=audit.render_map(media)
        self.assertIn('NOT a complete HDMI port',result)
        self.assertIn('[REG_IDX_END]',result)
        self.assertNotIn('case MESON_CPU_ID_GXLX2',result)

    def test_config_differences_are_review_items_not_boot_proof(self):
        stock=audit.decode_config('CONFIG_ARM=y\nCONFIG_AMLOGIC_FOO=y\nCONFIG_USB_BAR=y\n')
        reference=audit.decode_config('CONFIG_ARM64=y\n# CONFIG_USB_BAR is not set\n')
        result=audit.config_differences(stock,reference)
        self.assertEqual([r['option'] for r in result],['CONFIG_AMLOGIC_FOO','CONFIG_USB_BAR'])
        self.assertTrue(all(r['requires_dt_and_driver_classification'] for r in result))
        self.assertTrue(all(not r['device_failure_proven'] for r in result))

    @unittest.skipUnless((ROOT/'.cache/arm64-board/stock-boot.img').is_file() and (ROOT/'.cache/arm64-board/kernel/drivers/amlogic/media/vout/hdmitx/hdmi_tx_20/hw/reg_ops.c').is_file(),'private stock/source fixtures absent')
    def test_real_stock_two_gxlx2_dts_require_type16_and_have_distinct_map(self):
        report,header=audit.audit(ROOT/'.cache/arm64-board/stock-boot.img',ROOT/'.cache/arm64-board/kernel',ROOT/'experimental/arm64-pie/kernel.config')
        self.assertEqual([dt['stock_ic_type'] for dt in report['dt_hdmi_selection']],[3,16,16])
        self.assertEqual(len(report['reference_default_map_differences']),5)
        self.assertEqual(report['media']['map']['HDMITX_REG_IDX']['physical_address'],0xda808000)
        for key in ('generated_table_integrated_into_driver','full_hdmi_driver_port_complete','stock_equivalent_arm64_kernel_complete','new_boot_image_created','flash_approved'):
            self.assertFalse(report[key])
        self.assertEqual(header,(ROOT/'ports/android10-arm64/stock-first/stock-gxlx2-hdmi-map.h').read_text())


if __name__=='__main__':unittest.main()
