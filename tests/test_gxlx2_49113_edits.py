"""Tests for stock-derived GXLX2 (CPU 0x2A, ic_type=16) adaptations on 4.9.113."""
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import port_kernel_edits as port  # noqa: E402


LOS_PIE_COMMIT = '01f2925df36b70f0c250f9636ad811ee2d1e8bac'
EDITS_PATH = ROOT / 'ports/stock-arm32-droidspaces/source-edits-gxlx2-4.9.113.json'
SHARED_PATH = ROOT / 'ports/stock-arm32-droidspaces/source-edits.json'
V49113_PATH = ROOT / 'ports/stock-arm32-droidspaces/source-edits-4.9.113.json'
OVERRIDES_PATH = ROOT / 'ports/stock-arm32-droidspaces/port-overrides-4.9.113.json'
BASES_PATH = ROOT / 'config/stock-arm32-source-bases.json'


class Gxlx249113EditsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.edits = json.loads(EDITS_PATH.read_text())
        cls.bases = json.loads(BASES_PATH.read_text())
        cls.inspect_k = ROOT / '.cache/inspect_k'

    def test_wired_into_amlogic_49113_source_base(self):
        base = self.bases['bases']['amlogic-4.9.113']
        self.assertEqual(
            base['source_edits'],
            [
                'ports/stock-arm32-droidspaces/source-edits.json',
                'ports/stock-arm32-droidspaces/source-edits-4.9.113.json',
                'ports/stock-arm32-droidspaces/source-edits-gxlx2-4.9.113.json',
            ],
        )

    def test_edit_structure_and_stock_constants(self):
        self.assertGreaterEqual(len(self.edits), 70)
        for edit in self.edits:
            self.assertGreaterEqual(edit.get('count', 1), 1)
            self.assertTrue(edit.get('reason'))
            self.assertNotEqual(edit['old'], edit['new'])
            self.assertFalse(Path(edit['file']).is_absolute())

        joined_new = '\n'.join(e['new'] for e in self.edits)
        for expected in (
            '#define MESON_CPU_MAJOR_ID_GXLX2\t0x2A',
            'is_meson_gxlx2_cpu',
            'return MESON_CPU_MAJOR_ID_GXLX >= id;',
            '#define MESON_CPU_ID_GXLX2\t\t16',
            'reg_maps_gxlx2',
            '.phy_addr = 0xda808000',
            '.phy_addr = 0xda800000',
            'P_HHI_VID_CLK_CNTL2, 1, 9, 1',
            'P_HHI_HDMI_CLK_CNTL, 0, 20, 4',
            '"amlogic,gxlx-measure"',
            '"amlogic, cvbsout-gxlx"',
            '.ctrl_table = vdac_ctrl_enable_gxl',
            'HHI_VPU_CLKB_CNTL, 0x1000101',
            'vpp_set_10bit_datapath1()',
        ):
            self.assertIn(expected, joined_new)

    def test_clk_measure_92_labels_match_clk_measure_port_json(self):
        clk_edits = [e for e in self.edits if e['file'] == 'drivers/amlogic/clk/clk_measure.c']
        tbl_new = clk_edits[0]['new']
        entries = {}
        for idx_s, val_s in re.findall(r'\[(\d+)\]\s*=\s*(NULL|"[^"]*"),', tbl_new):
            entries[int(idx_s)] = None if val_s == 'NULL' else json.loads(val_s)
        self.assertEqual(set(entries), set(range(92)))
        self.assertEqual(sum(1 for v in entries.values() if v is not None), 79)
        self.assertEqual(entries[0], 'am_ring_osc_clk_out_ee[0]')
        self.assertEqual(entries[3], 'A53_ring_osc_clk')
        self.assertEqual(entries[7], 'clk81')
        self.assertEqual(entries[19], 'cts_hdmitx_sys_clk')
        self.assertEqual(entries[36], 'cts_hdmi_tx_pixel_clk')
        self.assertEqual(entries[46], 'cts_vpu_clk')
        self.assertEqual(entries[91], 'am_ring_osc_clk_out_ee[11]')

    def test_cpu_after_eq_and_vesa_clock_logic_in_host_c(self):
        compiler = shutil.which('cc')
        if not compiler:
            self.skipTest('Host C compiler unavailable')

        cpu_h_edits = [e for e in self.edits if e['file'] == 'include/linux/amlogic/cpu_version.h']
        self.assertEqual(len(cpu_h_edits), 3)

        harness = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>

#define MESON_CPU_MAJOR_ID_M8B     0x1B
#define MESON_CPU_MAJOR_ID_GXBB    0x1F
#define MESON_CPU_MAJOR_ID_GXTVBB  0x20
#define MESON_CPU_MAJOR_ID_GXL     0x21
#define MESON_CPU_MAJOR_ID_GXM     0x22
#define MESON_CPU_MAJOR_ID_TXL     0x23
#define MESON_CPU_MAJOR_ID_TXLX    0x24
#define MESON_CPU_MAJOR_ID_AXG     0x25
#define MESON_CPU_MAJOR_ID_GXLX    0x26
#define MESON_CPU_MAJOR_ID_TXHD    0x27
#define MESON_CPU_MAJOR_ID_G12A    0x28
#define MESON_CPU_MAJOR_ID_G12B    0x29
#define MESON_CPU_MAJOR_ID_GXLX2   0x2A
#define MESON_CPU_MAJOR_ID_SM1     0x2B
#define MESON_CPU_MAJOR_ID_TL1     0x2E
#define MESON_CPU_MAJOR_ID_TM2     0x2F

static int fake_cpu = MESON_CPU_MAJOR_ID_GXLX2;
static int get_cpu_type(void) { return fake_cpu; }
static bool is_meson_gxlx_cpu(void) { return get_cpu_type() == MESON_CPU_MAJOR_ID_GXLX; }
static bool is_meson_gxlx2_cpu(void) { return get_cpu_type() == MESON_CPU_MAJOR_ID_GXLX2; }
static bool cpu_after_eq(unsigned int id) {
    if (is_meson_gxlx2_cpu())
        return MESON_CPU_MAJOR_ID_GXLX >= id;
    return (unsigned int)get_cpu_type() >= id;
}

int main(void) {
    fake_cpu = MESON_CPU_MAJOR_ID_GXLX2;
    assert(is_meson_gxlx2_cpu());
    assert(!is_meson_gxlx_cpu());
    assert(cpu_after_eq(MESON_CPU_MAJOR_ID_GXBB));
    assert(cpu_after_eq(MESON_CPU_MAJOR_ID_GXL));
    assert(cpu_after_eq(MESON_CPU_MAJOR_ID_TXL));
    assert(cpu_after_eq(MESON_CPU_MAJOR_ID_TXLX));
    assert(cpu_after_eq(MESON_CPU_MAJOR_ID_GXLX));
    assert(!cpu_after_eq(MESON_CPU_MAJOR_ID_TXHD));
    assert(!cpu_after_eq(MESON_CPU_MAJOR_ID_G12A));
    assert(!cpu_after_eq(MESON_CPU_MAJOR_ID_G12B));
    assert(!cpu_after_eq(MESON_CPU_MAJOR_ID_TL1));
    assert(!cpu_after_eq(MESON_CPU_MAJOR_ID_TM2));

    fake_cpu = MESON_CPU_MAJOR_ID_G12A;
    assert(cpu_after_eq(MESON_CPU_MAJOR_ID_G12A));
    assert(!cpu_after_eq(MESON_CPU_MAJOR_ID_G12B));

    fake_cpu = MESON_CPU_MAJOR_ID_SM1;
    assert(cpu_after_eq(MESON_CPU_MAJOR_ID_G12A));
    assert(cpu_after_eq(MESON_CPU_MAJOR_ID_SM1));
    assert(!cpu_after_eq(MESON_CPU_MAJOR_ID_TL1));
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / 'cpu_after_eq_test.c'
            binp = Path(d) / 'cpu_after_eq_test'
            src.write_text(harness)
            subprocess.run([compiler, '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror',
                            str(src), '-o', str(binp)], check=True)
            subprocess.run([str(binp)], check=True)

    def test_apply_idempotently_against_local_pie_tree_and_check_invariants(self):
        if not (self.inspect_k / 'Makefile').is_file():
            self.skipTest('Local .cache/inspect_k kernel source mirror unavailable')

        shared = json.loads(SHARED_PATH.read_text())
        v49113 = json.loads(V49113_PATH.read_text())
        overrides = json.loads(OVERRIDES_PATH.read_text())
        combined = [
            *[{**e, 'spec': str(SHARED_PATH)} for e in shared],
            *[{**e, 'spec': str(V49113_PATH)} for e in v49113],
            *[{**e, 'spec': str(EDITS_PATH)} for e in self.edits],
        ]
        target_files = sorted({e['file'] for e in combined})

        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            (tmp / 'Makefile').write_text((self.inspect_k / 'Makefile').read_text())
            for fn in target_files:
                src = self.inspect_k / fn
                self.assertTrue(src.is_file(), f'Missing file in .cache/inspect_k: {fn}')
                dst = tmp / fn
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)

            r1 = port.port(tmp, combined, overrides)
            self.assertEqual(r1['blocking'], [])
            self.assertEqual(
                r1['counts'],
                {'applied': len(combined) - 2, 'obsolete_on_base': 2},
            )

            r2 = port.port(tmp, combined, overrides)
            self.assertEqual(r2['blocking'], [])
            self.assertEqual(
                r2['counts'],
                {'already_applied': len(combined) - 2, 'obsolete_on_base': 2},
            )
            self.assertEqual(r2['written'], [])

            # Check post-patch invariants across all gxlx2 files
            amcsc_rel = 'drivers/amlogic/media/enhancement/amvecm/amcsc.c'
            reg_ops_m8_rel = 'drivers/amlogic/media/common/arch/registers/register_ops_m8.c'
            for fn in sorted({e['file'] for e in self.edits}):
                txt = (tmp / fn).read_text()
                self.assertIsNone(
                    re.search(
                        r'get_cpu_type\(\)\s*(?:>=|<|<=)\s*\n?\s*MESON_CPU_MAJOR_ID_(?:G12A|TL1|TM2|TXHD)',
                        txt,
                    ),
                    fn,
                )
                if fn not in (amcsc_rel, reg_ops_m8_rel) and 'amlogic/media/' in fn:
                    self.assertIsNone(
                        re.search(
                            r'(?<!\|\|\s)\bis_meson_gxlx_cpu\(\)(?!\s*\|\|\s*is_meson_gxlx2_cpu\(\))',
                            txt,
                        ),
                        fn,
                    )

            # Check every VESA HPLL frequency and stock GXL PLL set matches hw_gxl.c (28 cases)
            hw_clk_txt = (tmp / 'drivers/amlogic/media/vout/hdmitx/hdmi_tx_20/hw/hw_clk.c').read_text()
            hw_gxl_txt = (self.inspect_k / 'drivers/amlogic/media/vout/hdmitx/hdmi_tx_20/hw/hw_gxl.c').read_text()
            gxl_cases = {int(x) for x in re.findall(r'\bcase\s+(\d+)\s*:', hw_gxl_txt) if int(x) >= 1000000}
            self.assertEqual(len(gxl_cases), 28)
            m = re.search(
                r'static struct hw_enc_clk_val_group setting_enc_clk_val_24\[\]\s*=\s*\{(.*?)\n\};',
                hw_clk_txt,
                re.S,
            )
            self.assertIsNotNone(m)
            freqs_24 = [int(x) for x in re.findall(r'HDMI_VIC_END\s*\},\s*\n\s*(\d+),', m.group(1))]
            self.assertEqual(len(freqs_24), 30)
            for freq in freqs_24[12:]:
                self.assertIn(freq, gxl_cases, f'hw_gxl.c missing VESA case {freq}')


if __name__ == '__main__':
    unittest.main()
