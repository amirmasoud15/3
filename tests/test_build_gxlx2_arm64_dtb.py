import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

from audit_stock_arm64_board import parse_fdt, strings as fdt_strings  # noqa: E402
import build_gxlx2_arm64_dtb as b64  # noqa: E402


def _make_synthetic_stock_1cell_dtb():
    """Construct a minimal 32-bit (1-cell) stock gxlx2_p291_2g FDT covering all transformed node types."""
    root = b64.FdtNode('')
    root.props['model'] = b64.strlist_bytes('Amlogic')
    root.props['amlogic-dt-id'] = b64.strlist_bytes('gxlx2_p291_2g')
    root.props['compatible'] = b64.strlist_bytes('amlogic, Gxl')
    root.props['interrupt-parent'] = b64.u32_bytes(1)
    root.props['#address-cells'] = b64.u32_bytes(1)
    root.props['#size-cells'] = b64.u32_bytes(1)

    cpus = b64.FdtNode('cpus')
    cpus.props['#address-cells'] = b64.u32_bytes(1)
    cpus.props['#size-cells'] = b64.u32_bytes(0)
    for i in range(4):
        c = b64.FdtNode(f'cpu@{i}')
        c.props['device_type'] = b64.strlist_bytes('cpu')
        c.props['compatible'] = b64.strlist_bytes('arm,cortex-a53', 'arm,armv8')
        c.props['reg'] = b64.u32_bytes(i)
        c.props['enable-method'] = b64.strlist_bytes('psci')
        c.props['phandle'] = b64.u32_bytes(9 + i)
        cpus.children[f'cpu@{i}'] = c
    root.children['cpus'] = cpus

    timer = b64.FdtNode('timer')
    timer.props['compatible'] = b64.strlist_bytes('arm,armv7-timer')
    timer.props['interrupts'] = b64.u32_bytes(1, 13, 0xff01, 1, 14, 0xff01, 1, 11, 0xff01, 1, 10, 0xff01)
    root.children['timer'] = timer

    pmu = b64.FdtNode('arm_pmu')
    pmu.props['compatible'] = b64.strlist_bytes('arm,cortex-a15-pmu')
    pmu.props['interrupts'] = b64.u32_bytes(0, 0x89, 4)
    root.children['arm_pmu'] = pmu

    gic = b64.FdtNode('interrupt-controller@2c001000')
    gic.props['compatible'] = b64.strlist_bytes('arm,cortex-a15-gic', 'arm,cortex-a9-gic')
    gic.props['#interrupt-cells'] = b64.u32_bytes(3)
    gic.props['#address-cells'] = b64.u32_bytes(0)
    gic.props['interrupt-controller'] = b''
    gic.props['reg'] = b64.u32_bytes(0xc4301000, 0x1000, 0xc4302000, 0x100)
    gic.props['phandle'] = b64.u32_bytes(1)
    root.children['interrupt-controller@2c001000'] = gic

    iomap = b64.FdtNode('cpu_iomap')
    iomap.props['compatible'] = b64.strlist_bytes('amlogic, iomap')
    iomap.props['#address-cells'] = b64.u32_bytes(1)
    iomap.props['#size-cells'] = b64.u32_bytes(1)
    iomap.props['ranges'] = b''
    io_cbus = b64.FdtNode('io_cbus_base')
    io_cbus.props['reg'] = b64.u32_bytes(0xc1100000, 0x100000)
    iomap.children['io_cbus_base'] = io_cbus
    root.children['cpu_iomap'] = iomap

    for pnode, comp, addr in (
        ('pinctrl@14', 'amlogic,meson-gxlx-aobus-pinctrl', 0xc8100014),
        ('pinctrl@4b0', 'amlogic,meson-gxlx-periphs-pinctrl', 0xc88344b0),
    ):
        pn = b64.FdtNode(pnode)
        pn.props['compatible'] = b64.strlist_bytes(comp)
        pn.props['#address-cells'] = b64.u32_bytes(1)
        pn.props['#size-cells'] = b64.u32_bytes(1)
        pn.props['ranges'] = b''
        bk = b64.FdtNode(f'bank@{pnode.split("@")[1]}')
        bk.props['reg'] = b64.u32_bytes(addr, 0x8)
        bk.props['gpio-controller'] = b''
        bk.props['#gpio-cells'] = b64.u32_bytes(2)
        pn.children[bk.name] = bk
        root.children[pnode] = pn

    soc = b64.FdtNode('soc')
    soc.props['compatible'] = b64.strlist_bytes('simple-bus')
    soc.props['#address-cells'] = b64.u32_bytes(1)
    soc.props['#size-cells'] = b64.u32_bytes(1)
    soc.props['ranges'] = b''
    cbus = b64.FdtNode('cbus@c1100000')
    cbus.props['compatible'] = b64.strlist_bytes('simple-bus')
    cbus.props['reg'] = b64.u32_bytes(0xc1100000, 0x100000)
    cbus.props['#address-cells'] = b64.u32_bytes(1)
    cbus.props['#size-cells'] = b64.u32_bytes(1)
    cbus.props['ranges'] = b64.u32_bytes(0x0, 0xc1100000, 0x100000)
    soc.children['cbus@c1100000'] = cbus
    aobus = b64.FdtNode('aobus@c8100000')
    aobus.props['compatible'] = b64.strlist_bytes('simple-bus')
    aobus.props['reg'] = b64.u32_bytes(0xc8100000, 0x100000)
    aobus.props['#address-cells'] = b64.u32_bytes(1)
    aobus.props['#size-cells'] = b64.u32_bytes(1)
    aobus.props['ranges'] = b64.u32_bytes(0x0, 0xc8100000, 0x100000)
    uart = b64.FdtNode('serial@4c0')
    uart.props['compatible'] = b64.strlist_bytes('amlogic, meson-uart')
    uart.props['reg'] = b64.u32_bytes(0x4c0, 0x18)
    aobus.children['serial@4c0'] = uart
    soc.children['aobus@c8100000'] = aobus
    root.children['soc'] = soc

    # Intentionally match stock quirk where /saradc already has 4 cells
    saradc = b64.FdtNode('saradc')
    saradc.props['compatible'] = b64.strlist_bytes('amlogic,meson-gxl-saradc')
    saradc.props['reg'] = b64.u32_bytes(0x0, 0xc1108680, 0x0, 0x38)
    root.children['saradc'] = saradc

    mem = b64.FdtNode('memory@00000000')
    mem.props['device_type'] = b64.strlist_bytes('memory')
    mem.props['linux,usable-memory'] = b64.u32_bytes(0x100000, 0x7ff00000)
    root.children['memory@00000000'] = mem

    rmem = b64.FdtNode('reserved-memory')
    rmem.props['#address-cells'] = b64.u32_bytes(1)
    rmem.props['#size-cells'] = b64.u32_bytes(1)
    rmem.props['ranges'] = b''

    def add_rm(name, props):
        n = b64.FdtNode(name)
        for k, v in props.items():
            n.props[k] = v
        rmem.children[name] = n

    add_rm('ramoops@0x07400000', {'compatible': b64.strlist_bytes('ramoops'), 'reg': b64.u32_bytes(0x7400000, 0x100000)})
    add_rm('linux,secmon', {
        'compatible': b64.strlist_bytes('shared-dma-pool'), 'reusable': b'',
        'size': b64.u32_bytes(0x400000), 'alignment': b64.u32_bytes(0x400000),
        'alloc-ranges': b64.u32_bytes(0x10000000, 0x400000), 'phandle': b64.u32_bytes(0xe),
    })
    add_rm('linux,secos', {
        'status': b64.strlist_bytes('disable'), 'compatible': b64.strlist_bytes('amlogic, aml_secos_memory'),
        'reg': b64.u32_bytes(0x5300000, 0x2000000), 'no-map': b'', 'phandle': b64.u32_bytes(0xc6),
    })
    add_rm('linux,meson-fb', {
        'compatible': b64.strlist_bytes('shared-dma-pool'), 'reusable': b'',
        'size': b64.u32_bytes(0x800000), 'alignment': b64.u32_bytes(0x400000),
        'alloc-ranges': b64.u32_bytes(0x7f800000, 0x800000), 'phandle': b64.u32_bytes(0x3d),
    })
    add_rm('linux,ion-dev', {
        'compatible': b64.strlist_bytes('shared-dma-pool'), 'reusable': b'',
        'size': b64.u32_bytes(0x7c00000), 'alignment': b64.u32_bytes(0x400000),
        'alloc-ranges': b64.u32_bytes(0x30000000, 0x50000000), 'phandle': b64.u32_bytes(0x3b),
    })
    add_rm('linux,codec_mm_cma', {
        'compatible': b64.strlist_bytes('shared-dma-pool'), 'reusable': b'',
        'size': b64.u32_bytes(0x10400000), 'alignment': b64.u32_bytes(0x400000),
    })
    root.children['reserved-memory'] = rmem

    fb = b64.FdtNode('meson-fb')
    fb.props['compatible'] = b64.strlist_bytes('amlogic, meson-gxl')
    fb.props['mem_size'] = b64.u32_bytes(0x800000, 0x1800000, 0x100000)
    fb.props['logo_addr'] = b64.strlist_bytes('0x7f800000')
    root.children['meson-fb'] = fb

    parts = b64.FdtNode('partitions')
    for pname, sz in (('boot', 0x1000000), ('system', 0x60000000)):
        pn = b64.FdtNode(pname)
        pn.props['pname'] = b64.strlist_bytes(pname)
        pn.props['size'] = struct.pack('>Q', sz)
        parts.children[pname] = pn
    root.children['partitions'] = parts

    return b64.pack_fdt_tree(root)


class BuildGxlx2Arm64DtbTest(unittest.TestCase):
    def test_transform_synthetic_stock_dtb_to_64bit(self):
        stock_dtb = _make_synthetic_stock_1cell_dtb()
        out_dtb, audit = b64.transform_stock_gxlx2_to_arm64(stock_dtb, expanded_partitions=True)
        nodes = parse_fdt(out_dtb)

        self.assertEqual(audit['timer_compatible'], ['arm,armv8-timer'])
        self.assertEqual(audit['pmu_compatible'], ['arm,armv8-pmuv3'])
        self.assertEqual(struct.unpack('>I', nodes['/']['#address-cells'])[0], 2)
        self.assertEqual(struct.unpack('>I', nodes['/']['#size-cells'])[0], 2)
        self.assertEqual(struct.unpack('>I', nodes['/cpus']['#address-cells'])[0], 2)
        self.assertEqual(struct.unpack('>I', nodes['/cpus']['#size-cells'])[0], 0)
        self.assertEqual(struct.unpack('>II', nodes['/cpus/cpu@3']['reg']), (0, 3))
        self.assertEqual(struct.unpack('>QQ', nodes['/memory@0']['reg']), (0, 0x78000000))
        self.assertNotIn('/memory@00000000', nodes)
        self.assertNotIn('linux,usable-memory', nodes['/memory@0'])
        self.assertIn('/chosen', nodes)

        # Bus ranges & reg upgraded cleanly while /saradc stays 4 cells and /meson-fb mem_size stays 3 u32s
        self.assertEqual(struct.unpack('>QQQ', nodes['/soc/aobus@c8100000']['ranges']), (0, 0xc8100000, 0x100000))
        self.assertEqual(struct.unpack('>QQ', nodes['/soc/aobus@c8100000/serial@4c0']['reg']), (0x4c0, 0x18))
        self.assertEqual(struct.unpack('>QQ', nodes['/saradc']['reg']), (0xc1108680, 0x38))
        self.assertEqual(len(nodes['/meson-fb']['mem_size']), 12)
        self.assertEqual(fdt_strings(nodes['/meson-fb']['logo_addr']), ['0x77800000'])

        # Armbian no-map regions & secmon alignment outside 0x10000000
        self.assertIn('no-map', nodes['/reserved-memory/hwrom@0'])
        self.assertIn('no-map', nodes['/reserved-memory/secmon@5000000'])
        self.assertIn('no-map', nodes['/reserved-memory/linux,secos'])
        self.assertEqual(fdt_strings(nodes['/reserved-memory/linux,secos']['status']), ['okay'])
        self.assertIn('no-map', nodes['/reserved-memory/secmon@10000000'])
        self.assertEqual(
            struct.unpack('>QQ', nodes['/reserved-memory/linux,secmon']['alloc-ranges']),
            (0x10400000, 0x400000),
        )
        self.assertEqual(
            struct.unpack('>QQ', nodes['/reserved-memory/linux,meson-fb']['reg']),
            (0x77800000, 0x800000),
        )
        self.assertIn('reusable', nodes['/reserved-memory/linux,meson-fb'])
        self.assertEqual(
            fdt_strings(nodes['/soc/cbus@c1100000/interrupt-controller@9880']['compatible']),
            ['amlogic,meson-gpio-intc', 'amlogic,meson-gxl-gpio-intc'],
        )

        # Expanded partitions check
        self.assertEqual(struct.unpack('>Q', nodes['/partitions/boot']['size'])[0], 30 * 1024 * 1024)
        self.assertEqual(struct.unpack('>Q', nodes['/partitions/system']['size'])[0], 2560 * 1024 * 1024)

        # DTS emission & CLI smoke check
        dts_text = b64.render_dts(out_dtb)
        self.assertIn('/dts-v1/;', dts_text)
        self.assertIn('compatible = "arm,armv8-timer";', dts_text)

    def test_cli_roundtrip_with_synthetic_dtb(self):
        stock_dtb = _make_synthetic_stock_1cell_dtb()
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            in_dtb = td / 'stock.dtb'
            out_dtb = td / 'out.dtb'
            out_dts = td / 'out.dts'
            rep = td / 'report.json'
            in_dtb.write_bytes(stock_dtb)

            old_argv = sys.argv
            try:
                sys.argv = [
                    'build_gxlx2_arm64_dtb.py',
                    '--stock-dtb', str(in_dtb),
                    '--output-dtb', str(out_dtb),
                    '--emit-dts', str(out_dts),
                    '--report', str(rep),
                ]
                rc = b64.main()
            finally:
                sys.argv = old_argv

            self.assertEqual(rc, 0)
            self.assertTrue(out_dtb.is_file())
            self.assertTrue(out_dts.is_file())
            data = json.loads(rep.read_text())
            self.assertEqual(data['memory_reg_hex'], '0x0..0x78000000')
            self.assertFalse(data['expanded_partitions_applied'])

    def test_real_stock_boot_if_present(self):
        stock_boot = Path('/tmp/stock-boot.img')
        if not stock_boot.is_file():
            self.skipTest('/tmp/stock-boot.img not staged')
        dtb = b64.extract_stock_gxlx2_p291_2g_dtb(stock_boot_path=stock_boot)
        out_dtb, audit = b64.transform_stock_gxlx2_to_arm64(dtb)
        self.assertEqual(audit['node_count'], 400)
        self.assertEqual(audit['pinctrl_aobus_compatible'], ['amlogic,meson-gxlx-aobus-pinctrl'])
        self.assertEqual(audit['pinctrl_periphs_compatible'], ['amlogic,meson-gxlx-periphs-pinctrl'])
        nodes = parse_fdt(out_dtb)
        self.assertIn('/soc/cbus@c1100000/interrupt-controller@9880', nodes)
        self.assertEqual(
            struct.unpack('>QQ', nodes['/reserved-memory/linux,meson-fb']['reg']),
            (0x77800000, 0x800000),
        )
        self.assertEqual(fdt_strings(nodes['/meson-fb']['logo_addr']), ['0x77800000'])


if __name__ == '__main__':
    unittest.main()
