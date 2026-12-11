"""Pinned clock dispatch and bounded emulation regression; not a hardware test."""
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import port_gxlx2_hdmi_clock as clock
import port_gxlx2_hdmi_mmio as mmio
import port_gxlx2_hdmi_pinio as pinio
import verify_gxlx2_hdmi_clock as verify
from stock_hdmi_clock_trace import TraceMachine
from gxlx_pinctrl_port import StockMemory

SOURCE=ROOT/'.cache/arm64-board/kernel';STOCK=ROOT/'.cache/arm64-board/stock-boot.img'
HAVE=STOCK.is_file() and all((SOURCE/n).is_file() for n in clock.profile()['input_files_sha256'])
UNICORN=importlib.util.find_spec('unicorn') is not None


class ClockTests(unittest.TestCase):
    def test_extractor_handles_static_void_but_rejects_missing_body(self):
        self.assertEqual(verify.function('\nstatic void f(int x)\n{\n if (x) { return; }\n}\n','f'),'static void f(int x)\n{\n if (x) { return; }\n}\n')
        with self.assertRaises(ValueError):verify.function('\nvoid f(void);','f')

    @unittest.skipUnless(UNICORN,'bounded emulator dependency absent')
    def test_instruction_budget_rejects_infinite_loop(self):
        machine=self.synthetic([0xeafffffe])
        with self.assertRaisesRegex(ValueError,'budget'):machine.run('fixture')

    @unittest.skipUnless(UNICORN,'bounded emulator dependency absent')
    def test_emulated_write_outside_stack_is_forbidden(self):
        machine=self.synthetic([0xe5801000,0xe12fff1e])
        with self.assertRaisesRegex(ValueError,'sandbox violation|outside emulated stack'):machine.run('fixture',[0x300000,123])

    @unittest.skipUnless(UNICORN,'bounded emulator dependency absent')
    def test_stop_must_be_within_pinned_selected_function(self):
        with self.assertRaisesRegex(ValueError,'Stop must'):self.synthetic([0xe12fff1e]).run('fixture',stop=0x40004)

    @unittest.skipUnless(HAVE,'private stock/source fixtures absent')
    def test_pinned_inputs_four_fixes_and_prior_opt_in_are_retained(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree=Path(tmp);self.inputs(tree)
            report=clock.prepare(STOCK,tree)
            self.assertEqual(report['missing_hpll_sspll_dispatch_cases_added'],2)
            self.assertTrue(report['gxlx2_phy_bit17_intermediate_set_removed'])
            self.assertTrue(report['gxlx2_fe_clock_stock_fixed_divider_restored'])
            self.assertFalse(report['whole_chip_alias_added'])
            self.assertFalse(report['full_hdmi_port_complete'])
            for name in ('hdmi_tx_main.c','hdmi_tx_main_drm.c'):
                self.assertIn(mmio.GATE,(tree/(clock.PREFIX+name)).read_text())
            self.assertIn(clock.FE,(tree/clock.CLK).read_text())
            with self.assertRaises(ValueError):clock.prepare(STOCK,tree)

    @unittest.skipUnless(HAVE,'private stock/source fixtures absent')
    def test_bad_final_input_does_not_edit_either_source_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree=Path(tmp);self.inputs(tree)
            last=list(clock.profile()['input_files_sha256'])[-1]
            (tree/last).write_text((tree/last).read_text()+'\n/* altered */\n')
            before={n:(tree/n).read_bytes() for n in (clock.HW,clock.CLK)}
            with self.assertRaisesRegex(ValueError,'precondition'):clock.prepare(STOCK,tree)
            self.assertEqual(before,{n:(tree/n).read_bytes() for n in before})

    @unittest.skipUnless(HAVE and UNICORN and shutil.which('gcc'),'private fixtures, emulator and host compiler needed')
    def test_native_c_matches_stock_traces_and_exposes_four_pre_port_mismatches(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree=Path(tmp);self.inputs(tree);r=verify.verify(STOCK,tree)
            self.assertEqual(r['stock_comparison_cases'],432)
            self.assertEqual(r['pre_port_mismatch_cases'],266)
            self.assertEqual(r['pre_port_mismatch_operations'],[0,1,7,8])
            self.assertEqual(r['old_id_differential_cases'],144)
            self.assertFalse(r['hardware_tested'])
            self.assertFalse(r['phy_mode_selection_from_vic_and_full_clock_mode_tables_verified'])

    @staticmethod
    def synthetic(words):
        raw=struct.pack('<'+'I'*len(words),*words)
        p={'stock_functions':{'fixture':{'address':0x40000,'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}},
           'stock_control_words':{},'dispatch_proofs':{},'emulation_hooks':{},'delay_pointer_address':0xc147f218}
        return TraceMachine(StockMemory(raw,0x40000),p)

    @staticmethod
    def inputs(tree):
        mp=json.loads((clock.PORT/'mmio-port.json').read_text())
        names=set(mp['reference_files_sha256'])|set(pinio.profile()['input_files_sha256'])|set(clock.profile()['input_files_sha256'])
        for name in names:
            target=tree/name;target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(SOURCE/name,target)
        mmio.prepare(STOCK,tree);pinio.prepare(STOCK,tree)


if __name__=='__main__':unittest.main()
