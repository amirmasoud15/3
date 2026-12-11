"""Stock HPD/DDC per-function dispatch port; never whole-chip alias or boot proof."""
import copy
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import port_gxlx2_hdmi_mmio as mmio
import port_gxlx2_hdmi_pinio as pin
import verify_gxlx2_hdmi_pinio as verify
from gxlx_pinctrl_port import StockMemory

SOURCE=ROOT/'.cache/arm64-board/kernel'
STOCK=ROOT/'.cache/arm64-board/stock-boot.img'
HAVE=STOCK.is_file() and all((SOURCE/n).is_file() for n in pin.profile()['input_files_sha256'])


class PinIOTests(unittest.TestCase):
    def test_arm_branch_decoder_signed_offsets(self):
        self.assertEqual(pin.arm_bl_target(0x1000,0xeb000002),0x1010)
        self.assertEqual(pin.arm_bl_target(0x1000,0xebfffffc),0xff8)
        for word in (0xea000002,0x1b000002,0xe1a00000):
            with self.assertRaises(ValueError):pin.arm_bl_target(0x1000,word)

    def test_only_three_local_cases_no_whole_chip_alias(self):
        text='\n'.join('\tcase MESON_CPU_ID_GXM:\n\t\treturn '+fn+'('+args+');' for fn,args in [('hdmitx_hpd_hw_op_gxl','cmd'),('read_hpd_gpio_gxl',''),('hdmitx_ddc_hw_op_gxl','cmd')])
        result=pin.transform(text)
        self.assertEqual(result.count('case MESON_CPU_ID_GXLX2:'),3)
        self.assertNotIn('#define',result)
        self.assertNotIn('chip_type =',result)
        with self.assertRaises(ValueError):pin.transform(result)
        with self.assertRaises(ValueError):pin.transform(text+text)

    def test_extractor_rejects_prototype_and_keeps_nested_switch(self):
        text='\nint sample(int x);\nint sample(int x)\n{\n switch(x) { default: return x; }\n}\n'
        self.assertEqual(verify.function(text,'sample'),'int sample(int x)\n{\n switch(x) { default: return x; }\n}\n')
        with self.assertRaises(ValueError):verify.function('\nint sample(void);','sample')

    def test_stock_dispatch_table_and_call_operand_tamper_rejected(self):
        # Bounded synthetic ARM words test the verifier, not stock evidence.
        raw=bytearray(256)
        struct.pack_into('<I',raw,0,0xe79ff103)
        for i in range(16):struct.pack_into('<I',raw,16+4*i,96)
        struct.pack_into('<I',raw,96,0xe1a00004)
        struct.pack_into('<I',raw,100,0xeb000005) # target 128
        p={'stock_functions':{},'stock_control_words':{},'dispatch':{'demo':{
            'table_address':16,'table_entries':16,'type_bias':1,'gxlx2_id':16,
            'table_words':[96]*16,'indirect_jump_address':0,'indirect_jump_word':0xe79ff103,
            'gxlx2_entry':96,'gxlx2_call_instruction':100,'gxlx2_call_word':0xeb000005,
            'gxlx2_target_address':128}}}
        pin.verify_stock(StockMemory(bytes(raw),0),p)
        for at in (0,16+4*15,96,100):
            bad=bytearray(raw);bad[at]^=1
            with self.assertRaises(ValueError):pin.verify_stock(StockMemory(bytes(bad),0),p)

    @unittest.skipUnless(HAVE,'private stock/source fixtures absent')
    def test_exact_stock_and_post_mmio_source_apply_only_three_cases(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree=Path(tmp);self.inputs(tree)
            before=(tree/pin.HW).read_text()
            report=pin.prepare(STOCK,tree)
            self.assertEqual(report['dispatch_cases_added'],3)
            self.assertTrue(report['existing_gpio_helpers_unmodified'])
            self.assertFalse(report['whole_chip_alias_added'])
            self.assertFalse(report['full_hdmi_port_complete'])
            self.assertFalse(report['flash_approved'])
            self.assertEqual((tree/pin.HW).read_text(),pin.transform(before))
            verify.pinned_inputs(tree,pin.profile())
            with self.assertRaises(ValueError):pin.prepare(STOCK,tree)

    @unittest.skipUnless(HAVE and shutil.which('gcc'),'private source and host gcc needed')
    def test_actual_c_helpers_dispatch_and_stock_trace_oracle(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree=Path(tmp);self.inputs(tree);pin.prepare(STOCK,tree)
            result=verify.verify(tree)
            self.assertEqual(result['cases_checked'],2508)
            self.assertTrue(result['stock_gxlx2_gpio_operand_traces_match'])
            self.assertTrue(result['other_reference_dispatch_ids_preserved'])
            self.assertFalse(result['hardware_tested'])

    @unittest.skipUnless(HAVE,'private stock/source fixtures absent')
    def test_changed_last_input_rejected_before_any_edit(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree=Path(tmp);self.inputs(tree)
            last=list(pin.profile()['input_files_sha256'])[-1]
            (tree/last).write_text((tree/last).read_text()+'\n/* changed */\n')
            before=(tree/pin.HW).read_bytes()
            with self.assertRaisesRegex(ValueError,'precondition'):pin.prepare(STOCK,tree)
            self.assertEqual((tree/pin.HW).read_bytes(),before)

    @staticmethod
    def inputs(tree):
        mp=json.loads((mmio.PORT/'mmio-port.json').read_text())
        for name in set(mp['reference_files_sha256'])|set(pin.profile()['input_files_sha256']):
            dest=tree/name;dest.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(SOURCE/name,dest)
        mmio.prepare(STOCK,tree)


if __name__=='__main__':unittest.main()
