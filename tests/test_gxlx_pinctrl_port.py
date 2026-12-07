"""Offline stock-table safety checks, not board validation."""
import copy
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import gxlx_pinctrl_port as port
import verify_gxlx_pinctrl as verify
import audit_gxlx_dt_coverage as coverage


class GxlxPortTests(unittest.TestCase):
    def setUp(self):
        self.tables=json.loads((port.BOARD/'stock-tables.json').read_text())

    def test_table_manifest_hash_is_reviewed_and_runtime_is_not_approved(self):
        profile=json.loads((port.BOARD/'port.json').read_text())
        self.assertEqual(profile['stock_tables_sha256'],hashlib.sha256((port.BOARD/'stock-tables.json').read_bytes()).hexdigest())
        self.assertFalse(profile['board_install_approved'])
        self.assertFalse(profile['hardware_tested'])
        self.assertFalse(profile['full_stock_parity_verified'])
        for t in self.tables.values():port.validate_tables(t)

    def test_gpio_ids_and_split_h_banks_preserve_stock_not_gxl(self):
        data=self.tables['periphs'];pins={p['name']:p['id'] for p in data['pins']}
        self.assertEqual((len(data['pins']),len(data['banks'])),(103,9))
        self.assertEqual(pins['BOOT_0'],29)
        self.assertEqual(pins['GPIOX_6'],88)
        self.assertEqual(pins['GPIOX_17'],99)
        banks={b['name']:b for b in data['banks']}
        self.assertEqual((banks['H2']['first'],banks['H2']['last'],banks['H2']['irq']),(26,27,110))
        self.assertEqual((banks['H3']['first'],banks['H3']['last'],banks['H3']['irq']),(28,28,112))
        self.assertEqual(len(self.tables['aobus']['pins']),11)

    def test_orphan_debug_names_are_preserved_as_evidence_not_invented_mux(self):
        unresolved=self.tables['periphs']['inherited_unresolved_function_groups']
        self.assertEqual(len(unresolved),10)
        self.assertEqual({r['function'] for r in unresolved},{'jtag','pdm'})
        groups={g['name'] for g in self.tables['periphs']['groups']}
        self.assertNotIn('jtag_tdi_0',groups)

    def test_malformed_or_overlapping_bank_tables_fail(self):
        data=copy.deepcopy(self.tables['periphs']);data['banks'][0]['first']-=1
        with self.assertRaisesRegex(ValueError,'overlap'):port.validate_tables(data)
        data=copy.deepcopy(self.tables['periphs']);data['pins'][0]['id']=200
        with self.assertRaisesRegex(ValueError,'numbering'):port.validate_tables(data)
        data=copy.deepcopy(self.tables['aobus']);data['groups'][0]['pins']=[999]
        with self.assertRaisesRegex(ValueError,'invalid pins'):port.validate_tables(data)

    def test_binary_decoder_rejects_pointer_overflow_and_wrong_struct(self):
        mem=port.StockMemory(b'\0'*128,0x1000)
        for address,size in ((0xfff,4),(0x1000,65537),(0x107f,4),(0x1000,0)):
            with self.assertRaises(ValueError):mem.read(address,size)
        with self.assertRaisesRegex(ValueError,'layout'):port.decode_controller(mem,0x1000,[11,39,13,2])

    def test_boot_recovery_rejects_wrong_hash_and_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);boot=root/'boot.img';boot.write_bytes(b'\0'*16777216)
            with self.assertRaisesRegex(ValueError,'SHA256'):port.recover(boot)
            link=root/'link';link.symlink_to(boot)
            with self.assertRaisesRegex(ValueError,'regular'):port.recover(link)

    def test_arm32_is_never_accepted_as_arm64_output(self):
        class WrongElf(dict):
            elfclass=32
            little_endian=True
        with self.assertRaisesRegex(ValueError,'ARM64'):verify.ObjectMemory(WrongElf(e_machine='EM_ARM',e_type='ET_REL'))

    def test_reference_initializers_preserved_without_executable_translation(self):
        reference='/* GPL fixture */\n#include "x"\nstatic int meson_gxl_periphs_init(struct meson_pinctrl *pc)\n{\n\tif (!reg) {\n\t\tdev_err(pc->dev, "could not remap register memory\\n");\n\t\treturn -ENOMEM;\n\t}\n}\nstatic int meson_gxl_aobus_init(struct meson_pinctrl *pc) { return 0; }\nstatic struct meson_pinctrl_data sentinel;'
        generated=port.generate(copy.deepcopy(self.tables),reference)
        self.assertIn('amlogic,meson-gxlx-periphs-pinctrl',generated)
        self.assertNotIn('amlogic,meson-gxl-periphs-pinctrl',generated)
        self.assertIn('release_mem_region(HHI_XTAL_DIVN_CNTL_GPIO, 4)',generated)
        self.assertIn('PINCTRL_PIN(28, "GPIOH_12")',generated)
        self.assertIn('.num_pins = 8',generated)

    def test_all_stock_dt_states_checked_without_promoting_disabled_ir_tx(self):
        report=json.loads((port.BOARD/'dt-coverage.json').read_text())
        self.assertEqual(len(report['dtbs']),3)
        self.assertFalse(report['dtb_modified'])
        self.assertFalse(report['active_dtb_identified'])
        for dtb in report['dtbs']:
            self.assertEqual(dtb['state_count'],64)
            self.assertEqual(dtb['states_matching_stock_tables'],62)
            self.assertEqual(dtb['enabled_consumer_issue_count'],0)
            self.assertEqual(len(dtb['inherited_stock_issues']),2)
            for state in dtb['inherited_stock_issues']:
                self.assertEqual(state['function'],['ir_out'])
                self.assertFalse(state['referenced_by_enabled_consumer'])

    def test_dt_coverage_respects_disabled_ancestors_and_rejects_active_bad_mux(self):
        nodes={'/':{},'/pinctrl-a':{'compatible':b'amlogic,meson-gxlx-aobus-pinctrl\0'},
            '/pinctrl-b':{'compatible':b'amlogic,meson-gxlx-periphs-pinctrl\0'},
            '/pinctrl-a/state':{'phandle':struct.pack('>I',1)},
            '/pinctrl-a/state/mux':{'function':b'not_real\0','groups':b'GPIOAO_0\0'},
            '/disabled':{'status':b'disabled\0'},
            '/disabled/consumer':{'pinctrl-0':struct.pack('>I',1)}}
        self.assertEqual(coverage.check_nodes(nodes,self.tables)['enabled_consumer_issue_count'],0)
        nodes['/disabled']['status']=b'okay\0'
        self.assertEqual(coverage.check_nodes(nodes,self.tables)['enabled_consumer_issue_count'],1)

    def test_final_link_evidence_keeps_partial_port_separate_from_stock_parity(self):
        e=json.loads((port.BOARD/'evidence.json').read_text())
        self.assertEqual(e['conclusion'],'success')
        self.assertTrue(e['gxlx_pinctrl_port_full_reference_link_passed'])
        self.assertEqual(e['stock_tables_sha256'],hashlib.sha256((port.BOARD/'stock-tables.json').read_bytes()).hexdigest())
        self.assertTrue(e['object_verification']['stock_table_values_match_arm64_object'])
        full=e['full_kernel_verification'];modules=e['kernel_and_module_verification']
        self.assertTrue(full['gxlx_init_and_tables_present_in_vmlinux'])
        self.assertEqual(full['Image'],modules['Image'])
        self.assertEqual(full['Module.symvers'],modules['Module.symvers'])
        self.assertEqual(set(modules['modules']),{'P01','P02','P06-gpu'})
        for result in modules['modules'].values():
            self.assertEqual((result['elf_bits'],result['machine']),(64,'EM_AARCH64'))
            self.assertTrue(result['vermagic'].startswith('4.9.337-arena-gxlx-ref '))
            self.assertTrue(result['kernel_symbol_crcs_match'])
            self.assertFalse(result['hardware_tested'])
            self.assertFalse(result['board_install_approved'])
        for key in ('hardware_tested','board_install_approved','full_stock_parity_verified','boot_image_created','working_v1_3_modified'):
            self.assertIs(e[key],False)
        gaps=json.loads((port.BOARD/'source-gaps.json').read_text())
        self.assertFalse(gaps['full_stock_parity_verified'])
        self.assertTrue(all(not x['resolved_by_pinctrl_port'] for x in gaps['observations']))

    def test_recover_exact_boot_when_fixture_is_available(self):
        candidates=[ROOT/'.cache/arm64-board/stock-boot.img',ROOT/'.cache/gxlx/stock-boot.img']
        path=next((p for p in candidates if p.is_file()),None)
        if path is None:self.skipTest('Exact public stock boot fixture not downloaded')
        before=hashlib.sha256(path.read_bytes()).hexdigest()
        self.assertEqual(port.recover(path),self.tables)
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),before)


if __name__=='__main__':unittest.main()
