#!/usr/bin/env python3
"""Default-disabled exact-DT P291 stock clock-off tail; never flash firmware.

The unresolved stock power/ISO row layout is NOT copied or reinterpreted here.
Only two stock tail writes are restored for an explicitly gated source stage.
"""
import argparse
import json
from pathlib import Path

from port_gxlx_clk_measure import source_path
from prepare_p291_vpu import sha, PREFIX, region, recover, PROFILE as VPU_PROFILE
from audit_stock_first_arm64 import stock_authority

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT / 'ports/android10-arm64/stock-first/p291-vpu-power-profile.json'
SOURCE = PREFIX + 'vpu_power_init.c'
KCONFIG = PREFIX + 'Kconfig'
HELPER = '''/* Exact board match: do not infer this path from RAM size or GXL enum. */
static bool p291_stock_vpu_power_path(void)
{
\tconst char *dt_id;

\tif (!IS_ENABLED(CONFIG_AMLOGIC_P291_VPU_POWER_PORT))
\t\treturn false;
\tif (of_property_read_string(of_root, "amlogic-dt-id", &dt_id))
\t\treturn false;
\treturn !strcmp(dt_id, "gxlx2_p291_2g");
}

'''
TAIL = '''
\t/* Stock tail: disable VAPB then VPU clock after domain power-down. */
\tif (p291_stock_vpu_power_path()) {
\t\tvpu_hiu_setb(HHI_VAPBCLK_CNTL, 0, 8, 1);
\t\tvpu_hiu_setb(HHI_VPU_CLK_CNTL, 0, 8, 1);
\t}
'''
OPTION = '''config AMLOGIC_P291_VPU_POWER_PORT
\tbool "Experimental P291/2GB stock VPU clock-off tail"
\tdepends on AMLOGIC_VPU && ARM64 && OF
\tdefault n
\thelp
\t  Restore two stock clock-disable writes only for the exact
\t  gxlx2_p291_2g root DT ID. This is NOT full VPU power/ISO parity.
\t  Keep disabled until full-kernel integration and board testing.

'''


def function(source, name):
    start = source.index('void ' + name + '(void)\n{')
    # Balanced C braces in these exact hash-pinned functions (no brace strings).
    opening = source.index('{', start); depth = 1; end = opening + 1
    while depth and end < len(source):
        depth += (source[end] == '{') - (source[end] == '}'); end += 1
    if depth: raise ValueError('Unbalanced function')
    return source[start:end] + '\n'


def transform(source, kconfig):
    if 'p291_stock_vpu_power_path' in source or 'AMLOGIC_P291_VPU_POWER_PORT' in kconfig:
        raise ValueError('Power stage already applied')
    include = '#include <linux/init.h>\n'
    if source.count(include) != 1 or kconfig.count('endmenu') != 1:
        raise ValueError('Power stage source anchors changed')
    old = function(source, 'vpu_power_off')
    anchor = '\n\tif (vpu_debug_print_flag)\n'
    if old.count(anchor) != 1:
        raise ValueError('Power-off tail anchor changed')
    new = old.replace(anchor, TAIL + anchor, 1)
    source = source.replace(include, include + '#include <linux/of.h>\n#include <linux/string.h>\n', 1)
    return source.replace(old, HELPER + new, 1), kconfig.replace('endmenu', OPTION + 'endmenu', 1)


def prepare(boot, kernel, output):
    output = output.expanduser().absolute(); kernel = kernel.expanduser().absolute()
    if any(p.is_symlink() for p in (output, *output.parents)):
        raise ValueError('Symlinked output forbidden')
    if output.exists(): raise FileExistsError('Output must be new')
    if output.is_relative_to(kernel): raise ValueError('Output must be separate from source')
    for path in (output, kernel):
        if any(path.is_relative_to(Path(p)) for p in ('/dev', '/sys', '/proc', '/ddbr')):
            raise ValueError('Protected work path forbidden')
    profile = json.loads(PROFILE.read_text()); board = json.loads(VPU_PROFILE.read_text())
    report = recover(boot, board)
    _, _, mem = stock_authority(boot)
    for desc in profile['stock_functions'].values(): region(mem, desc)
    texts = {}
    for name, digest in profile['reference_files_sha256'].items():
        raw = source_path(kernel, name).read_bytes()
        if sha(raw) != digest: raise ValueError('Pinned power source mismatch: ' + name)
        texts[name] = raw.decode()
    changed, config = transform(texts[SOURCE], texts[KCONFIG])
    output.mkdir(parents=True, exist_ok=False)
    changes = []
    for name, new in ((SOURCE, changed), (KCONFIG, config)):
        changes.append({'file': name, 'before_sha256': sha(texts[name].encode()), 'after_sha256': sha(new.encode())})
        source_path(kernel, name).write_text(new)
    result = {'scope': profile['scope'], 'target_dt_id': report['selected_dt_id'],
              'live_dt_readback_collected': False, 'changes': changes,
              'feature_config': profile['feature_config'], 'feature_default': 'n',
              'clock_disable_order': ['HHI_VAPBCLK_CNTL bit 8 = 0', 'HHI_VPU_CLK_CNTL bit 8 = 0'],
              'stock_iso_rows_copied': False, 'power_iso_parity_proven': False,
              'full_kernel_link_verified': False, 'boot_image_created': False,
              'hardware_tested': False, 'flash_approved': False}
    (output / 'preparation.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock-boot', required=True, type=Path)
    parser.add_argument('--kernel', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args(); prepare(args.stock_boot, args.kernel, args.output)
