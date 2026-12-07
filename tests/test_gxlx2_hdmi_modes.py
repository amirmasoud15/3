"""Typed mode tables, semantic sentinel translation and actual consumer regression."""
import copy
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
import port_gxlx2_hdmi_modes as modes
import port_gxlx2_hdmi_clock as clock
import port_gxlx2_hdmi_mmio as mmio
import port_gxlx2_hdmi_pinio as pinio
import verify_gxlx2_hdmi_modes as verify
from gxlx_pinctrl_port import StockMemory

SOURCE=ROOT/'.cache/arm64-board/kernel';STOCK=ROOT/'.cache/arm64-board/stock-boot.img'
HAVE=STOCK.is_file() and all((SOURCE/n).is_file() for n in modes.profile()['input_files_sha256'])
EMU=importlib.util.find_spec('unicorn') is not None


def fixture(group=None,params=None):
    row=(group or [512,795,0,0,0,0,0,0])+(params or [3450000,1,2,2,6,1,1,1,0xffffffff])
    data=struct.pack('<17I',*row);raw=b'\0'*16+data
    p={'stock_row_bytes':68,'group_max':8,'stock_vic_end':795,'reference_vic_end':796,
       'stock_format_pointer_table':{'address':0,'bytes':4,'sha256':modes.sha(raw[:4])},'stock_format_names':[],
       'stock_tables':{n:{'address':16,'bytes':68,'rows':1,'sha256':modes.sha(data)} for n in modes.ORDER},
       'vic_symbols':{'512':'HDMI_VIC_FAKE'}}
    return StockMemory(raw,0),p


class ModeTests(unittest.TestCase):
    def test_typed_render_uses_semantic_sentinel_and_no_arm32_pointers(self):
        mem,p=fixture();tables=modes.recover(mem,p);header=modes.render(tables,p)
        self.assertEqual(header.count('static struct hw_enc_clk_val_group'),4)
        self.assertIn('HDMI_VIC_END == 796',header)
        self.assertIn('HDMI_VIC_FAKE, HDMI_VIC_END',header)
        self.assertNotIn('(void *)',header)
        self.assertIn('sizeof(struct hw_enc_clk_val_group) == 68',header)

    def test_corrupt_data_hash_rejected(self):
        mem,p=fixture();raw=bytearray(mem.raw);raw[16]^=1
        with self.assertRaisesRegex(ValueError,'hash/size'):modes.recover(StockMemory(bytes(raw),0),p)

    def test_invalid_group_and_divisors_fail_even_with_recomputed_hash(self):
        for group,params in [([512]*8,None),([512,795,1,0,0,0,0,0],None),([512,512,795,0,0,0,0,0],None),
                             ([123,795,0,0,0,0,0,0],None),(None,[3450000,3,2,2,6,1,1,1,0xffffffff])]:
            mem,p=fixture(group,params)
            with self.assertRaises(ValueError):modes.recover(mem,p)

    def test_only_sentinel_slots_translated_in_elf_expectation(self):
        mem,p=fixture(params=[3450000,1,2,2,6,1,795,1,0xffffffff])
        data=verify.expected_bytes(mem,p,modes.ORDER[0]);words=struct.unpack('<17I',data)
        self.assertEqual(words[1],796);self.assertEqual(words[14],795)

    @unittest.skipUnless(HAVE and EMU,'private fixtures and bounded emulator needed')
    def test_real_source_tables_recover_55_rows_and_1024x600_stock_rate(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree=Path(tmp);self.inputs(tree);r=modes.prepare(STOCK,tree)
            self.assertEqual(r['rows_recovered'],55);self.assertEqual(r['real_vic_names_stock_reference_matched'],52)
            self.assertTrue(r['type16_only_selects_stock_tables']);self.assertTrue(r['other_chips_keep_reference_tables'])
            self.assertFalse(r['all_stock_table_pll_rates_supported_by_native_helper'])
            self.assertEqual(r['stock_noop_pll_rates_preserved'],[3960000,4640625,4950000,5568750])
            self.assertEqual((tree/modes.TABLE).read_bytes(),(modes.PORT/'stock-gxlx2-clock-tables.h').read_bytes())
            self.assertIn('4115866U',(tree/modes.TABLE).read_text())
            self.assertNotIn('4032000U',(tree/modes.TABLE).read_text())
            self.assertFalse(r['full_hdmi_clock_path_verified']);self.assertFalse(r['flash_approved'])
            with self.assertRaises(ValueError):modes.prepare(STOCK,tree)

    @unittest.skipUnless(HAVE and EMU and shutil.which('gcc'),'private fixtures, emulator and host compiler needed')
    def test_actual_consumer_stock_oracle_and_legacy_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree=Path(tmp);self.inputs(tree);r=verify.verify_host(STOCK,tree)
            self.assertEqual(r['consumer_cases'],2624000);self.assertEqual(r['stock_type16_cases'],131200)
            self.assertEqual(r['legacy_and_other_type_cases'],2492800);self.assertEqual(r['pre_port_type16_mismatches'],344)
            self.assertFalse(r['hardware_tested'])

    @unittest.skipUnless(HAVE and EMU,'private fixtures and emulator needed')
    def test_bad_last_input_rejected_before_header_or_driver_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree=Path(tmp);self.inputs(tree)
            last=list(modes.profile()['input_files_sha256'])[-1];(tree/last).write_text('changed\n')
            before=(tree/modes.CLK).read_bytes()
            with self.assertRaisesRegex(ValueError,'precondition'):modes.prepare(STOCK,tree)
            self.assertEqual((tree/modes.CLK).read_bytes(),before);self.assertFalse((tree/modes.TABLE).exists())

    @unittest.skipUnless(HAVE and EMU,'private fixtures and emulator needed')
    def test_wrong_format_name_is_not_accepted_as_numeric_vic_alias(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree=Path(tmp);self.inputs(tree);p=copy.deepcopy(modes.profile())
            path=tree/modes.PARAMETERS;text=path.read_text().replace('"1024x600p60hz"','"wrong-format"');path.write_text(text)
            p['input_files_sha256'][modes.PARAMETERS]=modes.sha(text.encode())
            with self.assertRaisesRegex(ValueError,'semantics'):modes.inputs(tree,p)

    @staticmethod
    def inputs(tree):
        mp=json.loads((modes.PORT/'mmio-port.json').read_text())
        names=set(mp['reference_files_sha256'])|set(pinio.profile()['input_files_sha256'])|set(clock.profile()['input_files_sha256'])|set(modes.profile()['input_files_sha256'])
        for n in names:
            dest=tree/n;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(SOURCE/n,dest)
        mmio.prepare(STOCK,tree);pinio.prepare(STOCK,tree);clock.prepare(STOCK,tree)


if __name__=='__main__':unittest.main()
