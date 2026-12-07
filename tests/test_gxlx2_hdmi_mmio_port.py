"""GXLX2 source-stage tests. Compilation/source identity is not board parity."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import port_gxlx2_hdmi_mmio as port

PROFILE=json.loads((ROOT/'ports/android10-arm64/stock-first/mmio-port.json').read_text())
STOCK=ROOT/'.cache/arm64-board/stock-boot.img'
SOURCE=ROOT/'.cache/arm64-board/kernel'
HAVE_FIXTURE=STOCK.is_file() and all((SOURCE/name).is_file() for name in PROFILE['reference_files_sha256'])


class MmioPortTests(unittest.TestCase):
    def test_replace_count_rejects_stale_or_ambiguous_source(self):
        with self.assertRaises(ValueError):port.replace_count('x x','x','y',1)
        with self.assertRaises(ValueError):port.replace_count('z','x','y',1)
        self.assertEqual(port.replace_count('x','x','y',1),'y')

    @unittest.skipUnless(shutil.which('gcc'),'host compiler needed for pure predicate test')
    def test_actual_c_predicate_preserves_old_ids_and_excludes_stock_type16(self):
        source='#include <stdbool.h>\n#define MESON_CPU_ID_SC2 15\n'+port.POLICY+'''
int main(void) {
    unsigned int type;
    for (type = 0; type < 256; type++) {
        bool expected = type >= 15 && type != 16;
        if (hdmitx_is_sc2_class(type) != expected) return 1;
    }
    return hdmitx_is_sc2_class(0xffffffffU) ? 0 : 2;
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            exe=Path(tmp)/'policy-test'
            subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-x','c','-','-o',str(exe)],input=source,text=True,check=True,capture_output=True)
            subprocess.run([str(exe)],check=True,capture_output=True)

    def test_production_gate_is_default_disabled_and_fails_before_driver_init(self):
        self.assertIn('default n',port.OPTION)
        self.assertIn('depends on AMLOGIC_HDMITX && ARM64',port.OPTION)
        self.assertIn('!IS_ENABLED(CONFIG_AMLOGIC_GXLX2_HDMI_MMIO_PORT)',port.GATE)
        self.assertIn('return -ENODEV',port.GATE)

    @unittest.skipUnless(shutil.which('gcc'),'host compiler needed for executable gate regression')
    def test_actual_probe_gate_rejects_only_opted_out_type16_before_side_effects(self):
        # Compile and execute the generated C gate with explicit OF/config stubs.
        source=r'''
#include <stdbool.h>
#include <errno.h>
typedef unsigned int u32;
struct device { void *of_node; };
struct platform_device { struct device dev; };
static int enabled, dt_result, initialized;
static u32 dt_type;
#define CONFIG_AMLOGIC_GXLX2_HDMI_MMIO_PORT 0
#define IS_ENABLED(x) enabled
#define MESON_CPU_ID_GXLX2 16
#define dev_err(dev, message) ((void)(dev))
static int of_property_read_u32(void *node, const char *key, u32 *value)
{ (void)node; (void)key; *value=dt_type; return dt_result; }
static int probe(struct platform_device *pdev) {
'''+port.GATE+r'''
    initialized++;
    return 0;
}
int main(void) {
    struct platform_device device = {0};
    for (enabled=0; enabled<=1; enabled++) {
        for (dt_type=0; dt_type<32; dt_type++) {
            for (dt_result=-1; dt_result<=0; dt_result++) {
                initialized=0;
                bool blocked=!enabled && dt_type==16 && dt_result==0;
                int result=probe(&device);
                if (result != (blocked ? -ENODEV : 0)) return 1;
                if (initialized != (blocked ? 0 : 1)) return 2;
            }
        }
    }
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            exe=Path(tmp)/'gate-test'
            subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-x','c','-','-o',str(exe)],input=source,text=True,check=True,capture_output=True)
            subprocess.run([str(exe)],check=True,capture_output=True)

    @unittest.skipUnless(HAVE_FIXTURE,'private stock/source fixtures absent')
    def test_real_source_gets_map_selector_both_probe_gates_and_27_class_fixes(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree=Path(tmp)
            self.copy_inputs(tree)
            report=port.prepare(STOCK,tree)
            self.assertTrue(report['map_selector_source_integrated'])
            self.assertEqual(report['sc2_ordinal_comparisons_replaced'],27)
            regops=(tree/(port.PREFIX+'hw/reg_ops.c')).read_text()
            self.assertIn('case MESON_CPU_ID_GXLX2:\n\t\tmap = reg_maps_gxlx2;',regops)
            for function in ('readl(TO_PMAP_ADDR(addr))','writel(val, TO_PMAP_ADDR(addr))',
                             'readb(TO_PMAP_ADDR(hdmitx_addr))','writeb(data & 0xff, TO_PMAP_ADDR(hdmitx_addr))'):
                self.assertIn(function,regops)
            for name in PROFILE['sc2_comparison_counts']:
                text=(tree/name).read_text()
                self.assertNotIn('hdev->chip_type >= MESON_CPU_ID_SC2',text)
                self.assertNotIn('hdev->chip_type < MESON_CPU_ID_SC2',text)
            for main in ('hdmi_tx_main.c','hdmi_tx_main_drm.c'):
                text=(tree/(port.PREFIX+main)).read_text()
                self.assertIn(port.GATE,text)
                probe=text[text.index('static int amhdmitx_probe('):]
                self.assertLess(probe.index(port.GATE),probe.index('amhdmitx_device_init(&hdmitx_device)'))
                self.assertLess(probe.index(port.GATE),probe.index('amhdmitx_get_dt_info(pdev)'))
            self.assertTrue((tree/port.TABLE).is_file())
            self.assertFalse(report['full_hdmi_port_complete'])
            self.assertFalse(report['kernel_linked'])
            self.assertFalse(report['boot_image_created'])
            self.assertFalse(report['flash_approved'])
            with self.assertRaises(ValueError):port.prepare(STOCK,tree)

    @unittest.skipUnless(HAVE_FIXTURE,'private stock/source fixtures absent')
    def test_bad_final_input_does_not_partially_edit_earlier_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree=Path(tmp);self.copy_inputs(tree)
            last=list(PROFILE['reference_files_sha256'])[-1]
            (tree/last).write_text((tree/last).read_text()+'\n/* changed */\n')
            before={n:(tree/n).read_bytes() for n in PROFILE['reference_files_sha256']}
            with self.assertRaisesRegex(ValueError,'source precondition'):port.prepare(STOCK,tree)
            self.assertEqual(before,{n:(tree/n).read_bytes() for n in before})
            self.assertFalse((tree/port.TABLE).exists())

    @staticmethod
    def copy_inputs(tree):
        for name in PROFILE['reference_files_sha256']:
            target=tree/name;target.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(SOURCE/name,target)


if __name__=='__main__':unittest.main()
