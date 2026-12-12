#!/usr/bin/env python3
"""Build a native 64-bit (`#address-cells = <2>; #size-cells = <2>`) DTB and DTS
for Amlogic S905L3b (`gxlx2_p291_2g`), modeled strictly on:
  1. Stock `gxlx2_p291_2g.dtb` (hardware peripherals, GXLX pinctrl, clocks, partitions, unifykey, android fstab)
  2. LineageOS 4.9 `arch/arm64/boot/dts/amlogic/{mesongxl.dtsi,gxl_p212_2g.dts}` (64-bit DT cell widths, armv8-timer, armv8-pmuv3)
  3. Armbian `meson-gxl-s905l3b-m302a.dtb` (proven 1920 MiB DRAM boundary & no-map BL2/BL31/BL32 security holes)

Pure Python 3.9+ stdlib (`parse_fdt`-compatible canonical FDT v17 output, zero external `dtc` required).
"""
import argparse
from collections import OrderedDict
import hashlib
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from audit_stock_arm64_board import parse_fdt, stock_components, strings as fdt_strings  # noqa: E402
import repartition_emmc_dump as repart  # noqa: E402

FDT_MAGIC = 0xD00DFEED
FDT_BEGIN_NODE = 1
FDT_END_NODE = 2
FDT_PROP = 3
FDT_NOP = 4
FDT_END = 9
FDT_VERSION = 17
FDT_LAST_COMP_VERSION = 16

DEFAULT_DRAM_BYTES = 0x78000000  # 1920 MiB confirmed by U-Boot arch_fixup_fdt() & Armbian dmesg
TWO_CELL_BUS_PATHS = frozenset({
    '/',
    '/cpu_iomap',
    '/pinctrl@14',
    '/pinctrl@4b0',
    '/soc',
    '/soc/cbus@c1100000',
    '/soc/aobus@c8100000',
    '/soc/periphs@c8834000',
    '/soc/hiubus@c883c000',
    '/reserved-memory',
    '/codec_io',
    '/hevc_enc',
})


class FdtNode:
    """Mutable ordered representation of a flattened device tree node."""

    def __init__(self, name):
        self.name = name
        self.props = OrderedDict()
        self.children = OrderedDict()

    def clone(self):
        copy = FdtNode(self.name)
        for k, v in self.props.items():
            copy.props[k] = bytes(v)
        for cname, child in self.children.items():
            copy.children[cname] = child.clone()
        return copy

    def find_path(self, path):
        if path in ('', '/'):
            return self
        cur = self
        for part in path.strip('/').split('/'):
            if part not in cur.children:
                return None
            cur = cur.children[part]
        return cur


def unpack_fdt_tree(dtb_bytes):
    """Parse canonical FDT blob into an FdtNode tree preserving exact property and child order."""
    if len(dtb_bytes) < 40 or len(dtb_bytes) > 4 * 1024 * 1024:
        raise ValueError('Invalid DTB size')
    magic, total, off_s, off_t, off_r, version, last, cpu, size_t, size_s = struct.unpack_from('>10I', dtb_bytes, 0)
    if magic != FDT_MAGIC or total > len(dtb_bytes) or version < 16 or last > 17:
        raise ValueError('Unsupported FDT header')
    if off_s < 40 or off_t < 40 or off_s + size_s > total or off_t + size_t > total:
        raise ValueError('FDT region out of bounds')

    mem_rsv = []
    r_pos = off_r
    while r_pos + 16 <= off_s:
        addr, sz = struct.unpack_from('>QQ', dtb_bytes, r_pos)
        r_pos += 16
        if addr == 0 and sz == 0:
            break
        mem_rsv.append((addr, sz))

    strings_blob = dtb_bytes[off_t:off_t + size_t]
    tree_blob = dtb_bytes[off_s:off_s + size_s]
    pos = 0
    stack = []
    root = None

    while pos + 4 <= len(tree_blob):
        tok, = struct.unpack_from('>I', tree_blob, pos)
        pos += 4
        if tok == FDT_BEGIN_NODE:
            end = tree_blob.find(b'\x00', pos)
            if end < 0 or end - pos > 255:
                raise ValueError('Invalid FDT node name')
            name = tree_blob[pos:end].decode('ascii')
            pos = (end + 4) & ~3
            node = FdtNode(name)
            if not stack:
                if name != '' or root is not None:
                    raise ValueError('Unexpected root node')
                root = node
            else:
                parent = stack[-1]
                if name in parent.children:
                    raise ValueError(f'Duplicate child node {name!r}')
                parent.children[name] = node
            stack.append(node)
        elif tok == FDT_END_NODE:
            if not stack:
                raise ValueError('Unbalanced FDT_END_NODE')
            stack.pop()
        elif tok == FDT_PROP:
            if not stack or pos + 8 > len(tree_blob):
                raise ValueError('Invalid FDT_PROP')
            plen, nameoff = struct.unpack_from('>II', tree_blob, pos)
            pos += 8
            end = strings_blob.find(b'\x00', nameoff)
            if end < 0 or pos + plen > len(tree_blob):
                raise ValueError('Invalid FDT_PROP bounds')
            pname = strings_blob[nameoff:end].decode('ascii')
            stack[-1].props[pname] = tree_blob[pos:pos + plen]
            pos = (pos + plen + 3) & ~3
        elif tok == FDT_NOP:
            continue
        elif tok == FDT_END:
            if stack or root is None:
                raise ValueError('Unclosed FDT tree')
            return root, mem_rsv, cpu
        else:
            raise ValueError(f'Unknown FDT token {tok:#x}')
    raise ValueError('Missing FDT_END token')


def pack_fdt_tree(root, mem_rsv=(), boot_cpuid_phys=0):
    """Serialize an FdtNode tree into canonical FDT v17 binary bytes."""
    strings_buf = bytearray()
    strings_off = {}

    def intern_string(name):
        if name not in strings_off:
            strings_off[name] = len(strings_buf)
            strings_buf.extend(name.encode('ascii') + b'\x00')
        return strings_off[name]

    struct_buf = bytearray()

    def emit_node(node):
        struct_buf.extend(struct.pack('>I', FDT_BEGIN_NODE))
        name_b = node.name.encode('ascii') + b'\x00'
        struct_buf.extend(name_b)
        while len(struct_buf) & 3:
            struct_buf.append(0)
        for pname, pval in node.props.items():
            off = intern_string(pname)
            struct_buf.extend(struct.pack('>III', FDT_PROP, len(pval), off))
            struct_buf.extend(pval)
            while len(struct_buf) & 3:
                struct_buf.append(0)
        for child in node.children.values():
            emit_node(child)
        struct_buf.extend(struct.pack('>I', FDT_END_NODE))

    emit_node(root)
    struct_buf.extend(struct.pack('>I', FDT_END))

    rsv_buf = bytearray()
    for addr, sz in mem_rsv:
        rsv_buf.extend(struct.pack('>QQ', addr, sz))
    rsv_buf.extend(struct.pack('>QQ', 0, 0))

    header_size = 40
    off_mem_rsvmap = header_size
    off_dt_struct = off_mem_rsvmap + len(rsv_buf)
    size_dt_struct = len(struct_buf)
    off_dt_strings = off_dt_struct + size_dt_struct
    size_dt_strings = len(strings_buf)
    raw_total = off_dt_strings + size_dt_strings
    pad = (4 - (raw_total & 3)) & 3
    totalsize = raw_total + pad

    header = struct.pack(
        '>10I',
        FDT_MAGIC,
        totalsize,
        off_dt_struct,
        off_dt_strings,
        off_mem_rsvmap,
        FDT_VERSION,
        FDT_LAST_COMP_VERSION,
        boot_cpuid_phys,
        size_dt_strings,
        size_dt_struct,
    )
    return header + bytes(rsv_buf) + bytes(struct_buf) + bytes(strings_buf) + (b'\x00' * pad)


def u32_bytes(*vals):
    return struct.pack(f'>{len(vals)}I', *(v & 0xFFFFFFFF for v in vals))


def u64_pairs_bytes(*pairs):
    out = bytearray()
    for a, b in pairs:
        out.extend(struct.pack('>QQ', a, b))
    return bytes(out)


def strlist_bytes(*items):
    return b''.join(s.encode('ascii') + b'\x00' for s in items)


def _unpack_u32_list(raw):
    if len(raw) % 4:
        raise ValueError(f'Expected 4-byte aligned cell array, got {len(raw)} bytes')
    return list(struct.unpack(f'>{len(raw) // 4}I', raw))


def _upgrade_1cell_pairs_to_2cell(raw):
    words = _unpack_u32_list(raw)
    if len(words) % 2:
        raise ValueError(f'Expected even number of 1-cell (addr,size) words, got {len(words)}')
    out = bytearray()
    for i in range(0, len(words), 2):
        out.extend(struct.pack('>QQ', words[i], words[i + 1]))
    return bytes(out)


def _upgrade_1cell_ranges_to_2cell(raw):
    if not raw:
        return b''
    words = _unpack_u32_list(raw)
    if len(words) % 3:
        raise ValueError(f'Expected 3-word 1-cell ranges tuples, got {len(words)} words')
    out = bytearray()
    for i in range(0, len(words), 3):
        out.extend(struct.pack('>QQQ', words[i], words[i + 1], words[i + 2]))
    return bytes(out)


def _upgrade_1cell_scalars_to_u64(raw):
    words = _unpack_u32_list(raw)
    out = bytearray()
    for w in words:
        out.extend(struct.pack('>Q', w))
    return bytes(out)


def extract_stock_gxlx2_p291_2g_dtb(stock_boot_path=None, stock_dtb_path=None, stock_multidtb_path=None):
    """Load the stock `gxlx2_p291_2g` FDT blob from standalone .dtb, multi-DTB, or stock boot.img."""
    if stock_dtb_path is not None:
        return Path(stock_dtb_path).read_bytes()
    if stock_multidtb_path is not None:
        raw = Path(stock_multidtb_path).read_bytes()
        if raw[:4] == b'AML_':
            _, count = struct.unpack_from('<II', raw, 4)
            for idx in range(count):
                entry = raw[12 + idx * 56:12 + (idx + 1) * 56]
                off, sz = struct.unpack_from('<II', entry, 48)
                dtb = raw[off:off + sz]
                nodes = parse_fdt(dtb)
                if fdt_strings(nodes['/'].get('amlogic-dt-id', b'')) == ['gxlx2_p291_2g']:
                    return dtb
            raise ValueError('gxlx2_p291_2g not found inside AML_ multi-DTB container')
        return raw
    if stock_boot_path is not None:
        exp = json.loads((ROOT / 'config/stock-boot-profile.json').read_text())
        _, dtbs, _ = stock_components(Path(stock_boot_path), exp)
        for ref, dtb in dtbs:
            if ref['identifiers'] == ['gxlx2', 'p291', '2g']:
                return dtb
        raise ValueError('gxlx2_p291_2g not found in stock boot.img')
    raise ValueError('One of --stock-dtb, --stock-multidtb, or --stock-boot is required')


def _upgrade_tree_cells_to_64bit(node, path, parent_ac, parent_sc):
    """Recursively upgrade 1-cell address/size properties to 64-bit 2-cell form."""
    if path in TWO_CELL_BUS_PATHS:
        node.props['#address-cells'] = u32_bytes(2)
        node.props['#size-cells'] = u32_bytes(2)
        if 'ranges' in node.props and node.props['ranges']:
            node.props['ranges'] = _upgrade_1cell_ranges_to_2cell(node.props['ranges'])
    elif path == '/cpus':
        node.props['#address-cells'] = u32_bytes(2)
        node.props['#size-cells'] = u32_bytes(0)

    # Upgrade `reg` according to parent's original 1-cell schema -> 2-cell schema
    if path == '/saradc':
        # Stock gxlx2_p291_2g.dtb already wrote /saradc reg as 4 cells <0x0 0xc1108680 0x0 0x38>.
        if len(node.props.get('reg', b'')) != 16:
            raise ValueError('Unexpected /saradc reg size in stock DTB')
    elif 'reg' in node.props and parent_ac == 1:
        if parent_sc == 1:
            node.props['reg'] = _upgrade_1cell_pairs_to_2cell(node.props['reg'])
        elif parent_sc == 0:
            node.props['reg'] = _upgrade_1cell_scalars_to_u64(node.props['reg'])

    if path.startswith('/reserved-memory/') and path.count('/') == 2:
        if 'alloc-ranges' in node.props:
            node.props['alloc-ranges'] = _upgrade_1cell_pairs_to_2cell(node.props['alloc-ranges'])
        for prop_name in ('size', 'alignment'):
            if prop_name in node.props:
                if len(node.props[prop_name]) == 4:
                    node.props[prop_name] = _upgrade_1cell_scalars_to_u64(node.props[prop_name])
                elif len(node.props[prop_name]) != 8:
                    raise ValueError(f'Unexpected {path}/{prop_name} byte length {len(node.props[prop_name])}')

    # Children read the node's own #address-cells / #size-cells (before our upgrade, or default 1,1).
    orig_ac = int.from_bytes(node.props['#address-cells'], 'big') if '#address-cells' in node.props else 1
    orig_sc = int.from_bytes(node.props['#size-cells'], 'big') if '#size-cells' in node.props else 1
    # Note: for nodes in TWO_CELL_BUS_PATHS or /cpus, their props were just overwritten above,
    # whereas in stock gxlx2_p291_2g.dtb all of them originally had ac=1, sc=(0 for /cpus, 1 otherwise).
    if path == '/cpus':
        orig_ac, orig_sc = 1, 0
    elif path in TWO_CELL_BUS_PATHS:
        orig_ac, orig_sc = 1, 1

    for cname, child in node.children.items():
        cpath = f'/{cname}' if path == '/' else f'{path}/{cname}'
        _upgrade_tree_cells_to_64bit(child, cpath, orig_ac, orig_sc)


def _rebuild_reserved_memory(rmem_node, dram_bytes=DEFAULT_DRAM_BYTES):
    """Apply Armbian S905L3b BL2/BL31/BL32 no-map security boundaries & keep all stock Android CMA pools < dram_bytes."""
    if dram_bytes < 0x40000000:
        raise ValueError(f'DRAM bytes unexpectedly small: {dram_bytes:#x}')

    existing = OrderedDict((k, v.clone()) for k, v in rmem_node.children.items())
    rmem_node.children.clear()

    # 1. hwrom@0 (0..16 MiB, no-map): proven in Armbian dmesg; Image_a10 starts at 0x01080000 (16.5 MiB) -> 0 overlap.
    hwrom = FdtNode('hwrom@0')
    hwrom.props['reg'] = u64_pairs_bytes((0x0, 0x01000000))
    hwrom.props['no-map'] = b''
    rmem_node.children['hwrom@0'] = hwrom

    # 2. secmon@5000000 (80..83 MiB, no-map): BL31 resident memory proven in Armbian dmesg.
    secmon_bl31 = FdtNode('secmon@5000000')
    secmon_bl31.props['reg'] = u64_pairs_bytes((0x05000000, 0x00300000))
    secmon_bl31.props['no-map'] = b''
    rmem_node.children['secmon@5000000'] = secmon_bl31

    # 3. linux,secos (83..115 MiB, no-map): proven as secmon@5300000 (32 MiB no-map) in Armbian dmesg.
    secos = existing.pop('linux,secos')
    secos.props['status'] = strlist_bytes('okay')
    secos.props['reg'] = u64_pairs_bytes((0x05300000, 0x02000000))
    secos.props['no-map'] = b''
    rmem_node.children['linux,secos'] = secos

    # 4. ramoops@0x07400000 (116..117 MiB): preserved identically for pstore panic capture.
    rmem_node.children['ramoops@0x07400000'] = existing.pop('ramoops@0x07400000')

    # 5. secmon@10000000 (256..258 MiB, no-map): proven in Armbian dmesg; prevents kernel mapping BL31/ATF aperture.
    secmon_hi = FdtNode('secmon@10000000')
    secmon_hi.props['reg'] = u64_pairs_bytes((0x10000000, 0x00200000))
    secmon_hi.props['no-map'] = b''
    rmem_node.children['secmon@10000000'] = secmon_hi

    # 6. linux,secmon (260..264 MiB, CMA): 4 MiB aligned immediately above secmon@10000000 for secmon.c dma_alloc_from_contiguous.
    linux_secmon = existing.pop('linux,secmon')
    linux_secmon.props['alloc-ranges'] = u64_pairs_bytes((0x10400000, 0x00400000))
    linux_secmon.props['size'] = struct.pack('>Q', 0x00400000)
    linux_secmon.props['alignment'] = struct.pack('>Q', 0x00400000)
    rmem_node.children['linux,secmon'] = linux_secmon

    # 7. linux,meson-fb (top 8 MiB of 1920 MiB DRAM: 0x77800000..0x78000000):
    # Use fixed `reg` + `reusable` (shared-dma-pool) so Pass-1 reserved-mem claims it before
    # dynamic `size`-only pools (like linux,vdin1_cma) grab the top 4 MiB-aligned block.
    fb_size = 0x00800000
    fb_base = dram_bytes - fb_size  # 0x77800000 for 0x78000000 DRAM
    meson_fb = existing.pop('linux,meson-fb')
    meson_fb.props.pop('size', None)
    meson_fb.props.pop('alignment', None)
    meson_fb.props.pop('alloc-ranges', None)
    meson_fb.props['reg'] = u64_pairs_bytes((fb_base, fb_size))
    rmem_node.children['linux,meson-fb'] = meson_fb

    # 8. linux,ion-dev (0x30000000 .. fb_base, strictly below linux,meson-fb & 0x78000000).
    ion_dev = existing.pop('linux,ion-dev')
    ion_dev.props['alloc-ranges'] = u64_pairs_bytes((0x30000000, fb_base - 0x30000000))
    rmem_node.children['linux,ion-dev'] = ion_dev

    # 9. Preserve all remaining stock CMA/media pools (`di_cma`, `ppmgr`, `codec_mm_cma`, `picdec`, `codec_mm_reserved`, `vdin1_cma`).
    for rem_name, rem_node in existing.items():
        rmem_node.children[rem_name] = rem_node

    return fb_base


def _ensure_gpio_intc(root):
    """Add /soc/cbus@c1100000/interrupt-controller@9880 (from mesongxl.dtsi) if absent.

    Stock gxlx2_p291_2g.dtb omitted gpio_intc, causing `meson-gxlx-pinctrl` to log
    `invalid device node of gpio INTC` and GPIO IRQ consumers (`wifi`, `bt-dev`) to fail `-22`.
    """
    cbus = root.find_path('/soc/cbus@c1100000')
    if cbus is None:
        return
    if 'interrupt-controller@9880' in cbus.children:
        return
    used_phandles = set()

    def collect(node):
        if 'phandle' in node.props and len(node.props['phandle']) == 4:
            used_phandles.add(struct.unpack('>I', node.props['phandle'])[0])
        for ch in node.children.values():
            collect(ch)

    collect(root)
    next_ph = (max(used_phandles) + 1) if used_phandles else 1

    intc = FdtNode('interrupt-controller@9880')
    intc.props['compatible'] = strlist_bytes('amlogic,meson-gpio-intc', 'amlogic,meson-gxl-gpio-intc')
    intc.props['reg'] = u64_pairs_bytes((0x9880, 0x10))
    intc.props['interrupt-controller'] = b''
    intc.props['#interrupt-cells'] = u32_bytes(2)
    intc.props['amlogic,channel-interrupts'] = u32_bytes(64, 65, 66, 67, 68, 69, 70, 71)
    intc.props['status'] = strlist_bytes('okay')
    intc.props['phandle'] = u32_bytes(next_ph)

    # Insert gpio_intc as first child of cbus (matching mesongxl.dtsi)
    reordered = OrderedDict()
    reordered['interrupt-controller@9880'] = intc
    for k, v in cbus.children.items():
        reordered[k] = v
    cbus.children = reordered


def transform_stock_gxlx2_to_arm64(stock_dtb_bytes, dram_bytes=DEFAULT_DRAM_BYTES, expanded_partitions=False):
    """Transform stock 32-bit `gxlx2_p291_2g.dtb` into native 64-bit ARM64 DTB."""
    root, mem_rsv, boot_cpuid = unpack_fdt_tree(stock_dtb_bytes)
    dt_id = fdt_strings(root.props.get('amlogic-dt-id', b''))
    if dt_id != ['gxlx2_p291_2g']:
        raise ValueError(f'Expected stock gxlx2_p291_2g DTB, got {dt_id!r}')

    # Step 1: Upgrade entire FDT tree from 1-cell to 2-cell (64-bit) addressing
    _upgrade_tree_cells_to_64bit(root, '/', 2, 2)

    # Step 2: Replace `/memory@00000000` (linux,usable-memory only) with canonical `/memory@0` (`reg`, no linux,usable-memory)
    # Preserving child insertion position via rebuild of root.children
    new_root_children = OrderedDict()
    for cname, child in root.children.items():
        if cname == 'memory@00000000':
            mem = FdtNode('memory@0')
            mem.props['device_type'] = strlist_bytes('memory')
            mem.props['reg'] = u64_pairs_bytes((0x0, dram_bytes))
            new_root_children['memory@0'] = mem
        else:
            new_root_children[cname] = child
    if 'memory@0' not in new_root_children:
        raise ValueError('Missing /memory@00000000 in stock DTB')
    if 'chosen' not in new_root_children:
        # Insert /chosen cleanly near the front (before memory@0)
        ordered = OrderedDict()
        for cname, child in new_root_children.items():
            if cname == 'memory@0':
                ordered['chosen'] = FdtNode('chosen')
            ordered[cname] = child
        new_root_children = ordered
    root.children = new_root_children

    # Step 3: Upgrade `/timer` -> `arm,armv8-timer` with level-low `0xff08` IRQ flags (per mesongxl.dtsi)
    timer = root.find_path('/timer')
    if timer is None:
        raise ValueError('Missing /timer in stock DTB')
    timer.props['compatible'] = strlist_bytes('arm,armv8-timer')
    timer.props['interrupts'] = u32_bytes(
        1, 13, 0xFF08,
        1, 14, 0xFF08,
        1, 11, 0xFF08,
        1, 10, 0xFF08,
    )

    # Step 4: Upgrade `/arm_pmu` -> `arm,armv8-pmuv3` (per mesongxl.dtsi)
    pmu = root.find_path('/arm_pmu')
    if pmu is None:
        raise ValueError('Missing /arm_pmu in stock DTB')
    pmu.props['compatible'] = strlist_bytes('arm,armv8-pmuv3')
    pmu.props['interrupts'] = u32_bytes(0, 137, 4)
    pmu.props['reg'] = u64_pairs_bytes((0xC8834680, 0x4))
    pmu.props['cpumasks'] = u32_bytes(0xF)
    pmu.props['relax-timer-ns'] = u32_bytes(10000000)
    pmu.props['max-wait-cnt'] = u32_bytes(10000)

    # Step 5: Rebuild `/reserved-memory` with Armbian S905L3b security & DRAM bounds, sync `/meson-fb`,
    # and add `/soc/cbus@c1100000/interrupt-controller@9880` (`gpio_intc`) from mesongxl.dtsi.
    rmem = root.find_path('/reserved-memory')
    if rmem is None:
        raise ValueError('Missing /reserved-memory in stock DTB')
    fb_base = _rebuild_reserved_memory(rmem, dram_bytes=dram_bytes)
    meson_fb_node = root.find_path('/meson-fb')
    if meson_fb_node is not None and 'logo_addr' in meson_fb_node.props:
        meson_fb_node.props['logo_addr'] = strlist_bytes(f'0x{fb_base:08x}')
    _ensure_gpio_intc(root)

    # Step 6: Ensure `/aliases/serial0..4` still point cleanly, and serialize FDT
    out_dtb = pack_fdt_tree(root, mem_rsv=mem_rsv, boot_cpuid_phys=boot_cpuid)

    # Optional: patch `/partitions/{boot,system}/size` when targeting the expanded 30M/2.5G eMMC layout
    partition_patch_info = None
    if expanded_partitions:
        out_dtb, partition_patch_info = repart.patch_dtb_container(
            out_dtb,
            {'boot': 30 * 1024 * 1024, 'system': 2560 * 1024 * 1024},
        )

    audit = verify_arm64_dtb(out_dtb, dram_bytes=dram_bytes)
    audit['expanded_partitions_applied'] = bool(expanded_partitions)
    audit['partition_patch_info'] = partition_patch_info
    return out_dtb, audit


def verify_arm64_dtb(dtb_bytes, dram_bytes=DEFAULT_DRAM_BYTES):
    """Verify structural and semantic invariants across all nodes of the generated 64-bit DTB."""
    nodes = parse_fdt(dtb_bytes)
    root_node, mem_rsv, boot_cpuid = unpack_fdt_tree(dtb_bytes)

    def check_node(node, path, pac, psc):
        if path in TWO_CELL_BUS_PATHS:
            ac = struct.unpack('>I', node.props['#address-cells'])[0]
            sc = struct.unpack('>I', node.props['#size-cells'])[0]
            if (ac, sc) != (2, 2):
                raise ValueError(f'{path}: expected (2,2), got ({ac},{sc})')
            if node.props.get('ranges'):
                if len(node.props['ranges']) % 24 != 0:
                    raise ValueError(f'{path}: 64-bit ranges must be multiple of 24 bytes')
        elif path == '/cpus':
            ac = struct.unpack('>I', node.props['#address-cells'])[0]
            sc = struct.unpack('>I', node.props['#size-cells'])[0]
            if (ac, sc) != (2, 0):
                raise ValueError(f'/cpus: expected (2,0), got ({ac},{sc})')

        if 'reg' in node.props:
            expected_step = 4 * (pac + psc)
            if expected_step == 0 or len(node.props['reg']) == 0 or len(node.props['reg']) % expected_step != 0:
                raise ValueError(f'{path}: invalid reg len={len(node.props["reg"])} for parent cells ({pac},{psc})')

        my_ac = struct.unpack('>I', node.props['#address-cells'])[0] if '#address-cells' in node.props else 1
        my_sc = struct.unpack('>I', node.props['#size-cells'])[0] if '#size-cells' in node.props else 1
        for cname, child in node.children.items():
            cpath = f'/{cname}' if path == '/' else f'{path}/{cname}'
            check_node(child, cpath, my_ac, my_sc)

    check_node(root_node, '/', 2, 2)

    # Memory & security checks
    if '/memory@00000000' in nodes:
        raise ValueError('Legacy /memory@00000000 still present')
    mem_props = nodes.get('/memory@0')
    if not mem_props or 'linux,usable-memory' in mem_props:
        raise ValueError('/memory@0 missing or still carries linux,usable-memory')
    if struct.unpack('>QQ', mem_props['reg']) != (0, dram_bytes):
        raise ValueError(f'/memory@0 reg mismatch: {mem_props["reg"].hex()}')

    for req_nomap in (
        ('/reserved-memory/hwrom@0', 0x0, 0x01000000),
        ('/reserved-memory/secmon@5000000', 0x05000000, 0x00300000),
        ('/reserved-memory/linux,secos', 0x05300000, 0x02000000),
        ('/reserved-memory/secmon@10000000', 0x10000000, 0x00200000),
    ):
        p, exp_base, exp_sz = req_nomap
        props = nodes.get(p)
        if not props or 'no-map' not in props:
            raise ValueError(f'Missing no-map region {p}')
        if struct.unpack('>QQ', props['reg']) != (exp_base, exp_sz):
            raise ValueError(f'{p} reg mismatch')
        if p.endswith('linux,secos') and fdt_strings(props.get('status', b'')) != ['okay']:
            raise ValueError('linux,secos must be enabled (status="okay")')

    for pool in ('linux,secmon', 'linux,ion-dev'):
        props = nodes[f'/reserved-memory/{pool}']
        sz = struct.unpack('>Q', props['size'])[0]
        al = struct.unpack('>Q', props['alignment'])[0]
        r_base, r_sz = struct.unpack('>QQ', props['alloc-ranges'])
        if r_base + r_sz > dram_bytes:
            raise ValueError(f'{pool} alloc-ranges {r_base:#x}+{r_sz:#x} exceeds DRAM {dram_bytes:#x}')
        if sz > r_sz:
            raise ValueError(f'{pool} size {sz:#x} exceeds alloc-ranges span {r_sz:#x}')
        if al and (r_base % al != 0) and (r_base + al - (r_base % al) + sz > r_base + r_sz):
            raise ValueError(f'{pool} cannot fit alignment {al:#x} inside alloc-ranges {r_base:#x}+{r_sz:#x}')

    fb_props = nodes['/reserved-memory/linux,meson-fb']
    if 'reg' not in fb_props or 'reusable' not in fb_props:
        raise ValueError('linux,meson-fb must declare fixed reg + reusable')
    fb_base, fb_sz = struct.unpack('>QQ', fb_props['reg'])
    if fb_base + fb_sz > dram_bytes:
        raise ValueError(f'linux,meson-fb {fb_base:#x}+{fb_sz:#x} exceeds DRAM {dram_bytes:#x}')

    if '/soc/cbus@c1100000' in nodes:
        gpio_intc = nodes.get('/soc/cbus@c1100000/interrupt-controller@9880')
        if not gpio_intc or 'amlogic,meson-gpio-intc' not in fdt_strings(gpio_intc.get('compatible', b'')):
            raise ValueError('Missing /soc/cbus@c1100000/interrupt-controller@9880 (gpio_intc)')

    if fdt_strings(nodes['/timer']['compatible']) != ['arm,armv8-timer']:
        raise ValueError('/timer must be arm,armv8-timer')
    if fdt_strings(nodes['/arm_pmu']['compatible']) != ['arm,armv8-pmuv3']:
        raise ValueError('/arm_pmu must be arm,armv8-pmuv3')
    if 'amlogic,meson-gxlx-aobus-pinctrl' not in fdt_strings(nodes['/pinctrl@14']['compatible']):
        raise ValueError('Missing stock GXLX AO pinctrl compatible')
    if 'amlogic,meson-gxlx-periphs-pinctrl' not in fdt_strings(nodes['/pinctrl@4b0']['compatible']):
        raise ValueError('Missing stock GXLX periphs pinctrl compatible')

    return {
        'dtb_bytes': len(dtb_bytes),
        'dtb_sha256': hashlib.sha256(dtb_bytes).hexdigest(),
        'node_count': len(nodes),
        'boot_cpuid_phys': boot_cpuid,
        'mem_rsv_count': len(mem_rsv),
        'dram_bytes': dram_bytes,
        'memory_reg_hex': f'0x0..0x{dram_bytes:x}',
        'pinctrl_aobus_compatible': fdt_strings(nodes['/pinctrl@14']['compatible']),
        'pinctrl_periphs_compatible': fdt_strings(nodes['/pinctrl@4b0']['compatible']),
        'timer_compatible': fdt_strings(nodes['/timer']['compatible']),
        'pmu_compatible': fdt_strings(nodes['/arm_pmu']['compatible']),
        'reserved_memory_children': list(root_node.find_path('/reserved-memory').children.keys()),
    }


def _format_prop_dts(pname, pval):
    if len(pval) == 0:
        return f'{pname};'
    # Try ASCII string / stringlist heuristic matching dtc
    if pval.endswith(b'\x00') and pname not in ('reg', 'ranges', 'alloc-ranges', 'size', 'alignment', 'interrupts', 'clocks', 'tbl', 'mboxes', 'keymap'):
        parts = pval[:-1].split(b'\x00')
        if all(all(32 <= b < 127 for b in part) and len(part) > 0 for part in parts):
            joined = '", "'.join(p.decode('ascii').replace('\\', '\\\\').replace('"', '\\"') for p in parts)
            return f'{pname} = "{joined}";'
    if len(pval) % 4 == 0:
        words = struct.unpack(f'>{len(pval) // 4}I', pval)
        return f'{pname} = <' + ' '.join(f'0x{w:x}' for w in words) + '>;'
    return f'{pname} = [' + ' '.join(f'{b:02x}' for b in pval) + '];'


def render_dts(dtb_bytes):
    """Render readable `/dts-v1/;` source representation from the generated 64-bit FDT."""
    root, _, _ = unpack_fdt_tree(dtb_bytes)
    lines = ['/dts-v1/;', '']

    def walk(node, indent):
        pad = '\t' * indent
        hdr = '/' if indent == 0 else node.name
        lines.append(f'{pad}{hdr} {{')
        for pname, pval in node.props.items():
            lines.append(f'{pad}\t{_format_prop_dts(pname, pval)}')
        for cname, child in node.children.items():
            lines.append('')
            walk(child, indent + 1)
        lines.append(f'{pad}}};')

    walk(root, 0)
    lines.append('')
    return '\n'.join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument('--stock-boot', type=Path, help='Path to verified stock boot.img (extracts gxlx2_p291_2g)')
    src.add_argument('--stock-dtb', type=Path, help='Path to standalone stock gxlx2_p291_2g.dtb')
    src.add_argument('--stock-multidtb', type=Path, help='Path to stock AML_ multi-DTB image')
    parser.add_argument('--output-dtb', type=Path, required=True, help='Output path for native 64-bit .dtb')
    parser.add_argument('--emit-dts', type=Path, help='Optional output path for readable .dts source')
    parser.add_argument('--report', type=Path, help='Optional JSON verification report path')
    parser.add_argument('--dram-mib', type=int, default=1920, help='DRAM size in MiB (default: 1920 = 0x78000000)')
    parser.add_argument('--expanded-partitions', action='store_true',
                        help='Also patch /partitions/{boot,system}/size to 30M/2560M')
    args = parser.parse_args()

    stock_dtb = extract_stock_gxlx2_p291_2g_dtb(
        stock_boot_path=args.stock_boot,
        stock_dtb_path=args.stock_dtb,
        stock_multidtb_path=args.stock_multidtb,
    )
    out_dtb, audit = transform_stock_gxlx2_to_arm64(
        stock_dtb,
        dram_bytes=args.dram_mib * 1024 * 1024,
        expanded_partitions=args.expanded_partitions,
    )
    args.output_dtb.parent.mkdir(parents=True, exist_ok=True)
    args.output_dtb.write_bytes(out_dtb)
    if args.emit_dts:
        args.emit_dts.parent.mkdir(parents=True, exist_ok=True)
        args.emit_dts.write_text(render_dts(out_dtb), encoding='utf-8')
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(audit, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(audit, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
