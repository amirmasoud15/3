#!/usr/bin/env python3
"""Pinned P291/2GB VPU audit and safe reference clock-level initialization fix.

Never changes DT, boot, dumps, devices or CPU identifiers. A stock DT compatible
must be followed through its actual match entry, not inferred from board name.
This is NOT a complete VPU/media port or runtime hardware validation.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct

from audit_stock_first_arm64 import stock_authority
from audit_stock_arm64_board import parse_fdt, strings
from audit_gxlx_dt_coverage import enabled
from port_gxlx_clk_measure import source_path

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT / 'ports/android10-arm64/stock-first/p291-vpu-profile.json'
PREFIX = 'drivers/amlogic/media/common/vpu/'
SOURCE = PREFIX + 'vpu.c'
FIXED_CONFIG = '''static int get_vpu_config(struct platform_device *pdev)
{
\tint ret = 0;
\tunsigned int val;
\tstruct device_node *vpu_np;

\t/* Validate defaults before using either a DT level or the fallback. */
\tif (!vpu_conf.data || !vpu_conf.data->clk_level_max ||
\t    vpu_conf.data->clk_level_max > ARRAY_SIZE(vpu_clk_table) ||
\t    vpu_conf.data->clk_level_dft >= vpu_conf.data->clk_level_max)
\t\treturn -EINVAL;

\tvpu_np = pdev->dev.of_node;
\tif (!vpu_np) {
\t\tVPUERR("don't find vpu node\\n");
\t\treturn -1;
\t}

\tval = vpu_conf.data->clk_level_dft;
\tret = of_property_read_u32(vpu_np, "clk_level", &val);
\tif (ret) {
\t\t/* Do not depend on an erroring property reader preserving val. */
\t\tval = vpu_conf.data->clk_level_dft;
\t\tVPUPR("don't find clk_level, use default setting\\n");
\t} else if (val >= vpu_conf.data->clk_level_max) {
\t\tVPUERR("clk_level is out of support, set to default\\n");
\t\tval = vpu_conf.data->clk_level_dft;
\t}

\tvpu_conf.clk_level = val;
\tVPUPR("load vpu_clk: %uHz(%u)\\n",
\t\tvpu_clk_table[val].freq, vpu_conf.clk_level);

\t/* A missing/malformed property is recovered using the validated default. */
\treturn 0;
}

'''


def sha(data):
    return hashlib.sha256(data).hexdigest()


def region(mem, item):
    raw = mem.read(item['address'], item['bytes'])
    if sha(raw) != item['sha256']:
        raise ValueError('Stock VPU region SHA256 mismatch')
    return raw


def config_function(source):
    start = source.index('static int get_vpu_config(')
    end = source.index('static void vpu_clktree_init(', start)
    return source[start:end]


def fix_source(source, profile):
    old = config_function(source)
    if sha(old.encode()) != profile['original_get_vpu_config_sha256']:
        raise ValueError('Unknown/already patched VPU config function')
    call = '\tget_vpu_config(pdev);\n'
    if source.count(call) != 1:
        raise ValueError('Expected one checked VPU probe call site')
    return source.replace(old, FIXED_CONFIG, 1).replace(
        call, '\tret = get_vpu_config(pdev);\n\tif (ret)\n\t\treturn ret;\n', 1)


def recover(boot, profile):
    _, dtbs, mem = stock_authority(boot)
    variants = [(ref, raw) for ref, raw in dtbs if ref['identifiers'] == profile['target_identifiers']]
    if len(variants) != 1:
        raise ValueError('Expected one exact P291/2GB stock DT')
    ref, raw = variants[0]
    nodes = parse_fdt(raw)
    if strings(nodes['/'].get('amlogic-dt-id', b'')) != [profile['target_dt_id']]:
        raise ValueError('Stock target DT ID mismatch')
    props = nodes.get('/vpu', {})
    compatible = strings(props.get('compatible', b''))
    if compatible != ['amlogic, vpu-gxl'] or not enabled(nodes, '/vpu'):
        raise ValueError('Stock P291 VPU binding/status changed')
    if props.get('clk_level') != struct.pack('>I', 7):
        raise ValueError('Stock P291 VPU clock level changed')
    regions = {name: region(mem, item) for name, item in profile['stock_regions'].items()}
    match = regions['gxl_of_match']
    if (len(match) != 196 or any(match[:64]) or
            match[64:192].split(b'\0', 1)[0] != compatible[0].encode() or
            struct.unpack_from('<I', match, 192)[0] != profile['stock_regions']['vpu_data_gxl']['address']):
        raise ValueError('Stock VPU OF match linkage changed')
    data = regions['vpu_data_gxl']
    pointers = {32: 'vpu_mem_pd_gxl', 36: 'vpu_clk_gate_gxl',
                48: 'vpu_hdmi_iso_pre_gxb', 52: 'vpu_hdmi_iso_gxb', 56: 'vpu_reset_gx'}
    for offset, name in pointers.items():
        if struct.unpack_from('<I', data, offset)[0] != profile['stock_regions'][name]['address']:
            raise ValueError('Stock VPU data/table pointer changed')
    if struct.unpack_from('<II', data, 24) != (20, 27) or data[8:10] != bytes((7, 8)):
        raise ValueError('Stock VPU table counts/clock limits changed')
    # Report the observed structure similarity without substituting this unused
    # match for the one actually selected by the pinned DT.
    other = regions['vpu_data_gxlx2']
    return {'selected_dt_identifiers': ref['identifiers'], 'selected_dt_id': profile['target_dt_id'],
            'selection_provenance': profile['target_selection_provenance'],
            'live_dt_readback_collected': False, 'stock_vpu_compatible': compatible[0],
            'stock_image_match_selects': 'vpu_data_gxl',
            'must_not_force_vpu_data_gxlx2_based_on_board_name': True,
            'gxl_and_gxlx2_descriptor_bytes_after_identity_equal': data[8:] == other[8:],
            'clock_level': 7, 'clock_level_default': data[8], 'clock_level_max_exclusive': data[9],
            'tables': {name: [list(row) for row in struct.iter_unpack('<' + 'I' * width, regions[name])]
                       for name, width in (('vpu_clk_table', 3), ('vpu_mem_pd_gxl', 5),
                                           ('vpu_clk_gate_gxl', 5), ('vpu_reset_gx', 2),
                                           ('vpu_hdmi_iso_pre_gxb', 5), ('vpu_hdmi_iso_gxb', 5))},
            'stock_power_iso_rows_are_opaque_until_consumer_review': True,
            'full_vpu_port_complete': False, 'hardware_tested': False, 'flash_approved': False}


def emit_probe(texts):
    """Real pinned headers with external includes removed; no fake enum values."""
    pieces = ['#define NULL ((void *)0)\n#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))\n#define EINVAL 22\n',
              'struct platform_device; struct clk;\n']
    for name in ('include/linux/amlogic/media/vpu/vpu.h', PREFIX + 'vpu.h',
                 PREFIX + 'vpu_reg.h', PREFIX + 'vpu_ctrl.h'):
        pieces.append(re.sub(r'^\s*#include[^\n]*\n', '', texts[name], flags=re.M))
    pieces.append('''
struct device_node { int present; };
struct device { struct device_node *of_node; };
struct platform_device { struct device dev; };
struct vpu_conf_s vpu_conf;
static int property_status;
static unsigned int property_level;
static int of_property_read_u32(struct device_node *node, const char *key, unsigned int *val) {
 (void)node; (void)key;
 *val = property_level;
 return property_status;
}
#undef VPUPR
#undef VPUERR
#define VPUPR(...) ((void)0)
#define VPUERR(...) ((void)0)
''')
    pieces.append(FIXED_CONFIG)
    pieces.append('''
/* Export these arrays for static ELF comparison; no kernel guest is built. */
const void * const p291_vpu_probe_tables[] = {
 vpu_clk_table, vpu_mem_pd_gxl, vpu_clk_gate_gxl, vpu_reset_gx,
 vpu_power_gxb, vpu_iso_gxb
};
const unsigned int p291_vpu_probe_layout[] = {
 ARRAY_SIZE(vpu_clk_table), ARRAY_SIZE(vpu_mem_pd_gxl),
 ARRAY_SIZE(vpu_clk_gate_gxl), ARRAY_SIZE(vpu_reset_gx),
 ARRAY_SIZE(vpu_power_gxb), ARRAY_SIZE(vpu_iso_gxb), VPU_MOD_MAX, VPU_MAX,
 sizeof(struct vpu_ctrl_s), sizeof(void *)
};
unsigned long long p291_config_probe(unsigned int level, int status,
 unsigned int fallback, unsigned int max, unsigned int node_present) {
 struct vpu_data_s data = {0};
 struct device_node node = {0};
 struct platform_device pdev = {0};
 int ret;
 data.clk_level_dft = fallback;
 data.clk_level_max = max;
 vpu_conf.data = &data;
 vpu_conf.clk_level = 0xdead;
 pdev.dev.of_node = node_present ? &node : NULL;
 property_status = status;
 property_level = level;
 ret = get_vpu_config(&pdev);
 return ((unsigned long long)(unsigned int)ret << 32) | vpu_conf.clk_level;
}
''')
    return '\n'.join(pieces)


def prepare(boot, kernel, output):
    kernel = kernel.expanduser().absolute()
    output = output.expanduser().absolute()
    if any(p.is_symlink() for p in (output, *output.parents)):
        raise ValueError('Symlinked output forbidden')
    if output.exists(): raise FileExistsError('Output must be new')
    for path in (kernel, output):
        if any(path.is_relative_to(Path(p)) for p in ('/dev', '/proc', '/sys', '/ddbr')):
            raise ValueError('Protected work path forbidden')
    if output.is_relative_to(kernel):
        raise ValueError('Keep report output separate from source tree')
    profile = json.loads(PROFILE.read_text())
    report = recover(boot, profile)
    texts = {}
    for name, expected in profile['reference_files_sha256'].items():
        data = source_path(kernel, name).read_bytes()
        if sha(data) != expected:
            raise ValueError('Pinned VPU source mismatch: ' + name)
        texts[name] = data.decode()
    changed = fix_source(texts[SOURCE], profile)
    probe = emit_probe(texts)
    output.mkdir(parents=True, exist_ok=False)
    (output / 'vpu-data-and-config-probe.c').write_text(probe)
    report['source_fix'] = {'file': SOURCE, 'before_sha256': sha(texts[SOURCE].encode()),
                            'after_sha256': sha(changed.encode()),
                            'fix': 'Initialize and bound default/DT clock level; fallback succeeds and probe propagates fatal errors; preserve valid P291 level 7 behavior',
                            'fix_addresses_proven_live_p291_failure': False}
    report['probe_source_sha256'] = sha(probe.encode())
    report['full_kernel_link_verified'] = False
    source_path(kernel, SOURCE).write_text(changed)
    (output / 'preparation.json').write_text(json.dumps(report, indent=2) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock-boot', type=Path, required=True)
    parser.add_argument('--kernel', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    prepare(args.stock_boot, args.kernel, args.output)


if __name__ == '__main__': main()
