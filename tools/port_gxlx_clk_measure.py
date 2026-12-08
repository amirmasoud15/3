#!/usr/bin/env python3
"""Hash-gated native GXLX clock-measure source port, never firmware/device writes.

Restores the exact DT binding and 92 stock mux labels. The existing reference
measurement function has the reviewed stock register algorithm. It is not a
clock controller/PLL port, full kernel build, or proof of measured frequencies.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct

from audit_stock_first_arm64 import stock_authority
from audit_stock_arm64_board import parse_fdt, strings
from audit_gxlx_dt_coverage import enabled

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT / 'ports/android10-arm64/stock-first/clk-measure-port.json'
SOURCE = 'drivers/amlogic/clk/clk_measure.c'
KCONFIG = 'drivers/amlogic/clk/Kconfig'
HEADER = 'drivers/amlogic/clk/stock-gxlx-clk-measure.h'
OPTION = '''
config AMLOGIC_GXLX_CLK_MEASURE_PORT
\tbool "Experimental stock-derived GXLX clock-measure binding"
\tdepends on AMLOGIC_CLK && ARM64
\tdefault n
\thelp
\t  Restore the stock amlogic,gxlx-measure binding and its exact mux
\t  labels using native pointers. This is a measurement/debug driver,
\t  not the clock controller or a qualified complete board port.
\t  Keep disabled until board integration and hardware testing.
'''


def sha(data):
    return hashlib.sha256(data).hexdigest()


def checked_region(mem, region):
    raw = mem.read(region['address'], region['bytes'])
    if sha(raw) != region['sha256']:
        raise ValueError('Stock region SHA256 mismatch')
    return raw


def label(mem, address):
    if address == 0:
        return None  # Stock unused mux slot; preserve NULL, not an empty string.
    offset = address - mem.base
    if not 0 <= offset < len(mem.raw):
        raise ValueError('Label pointer outside stock image')
    raw = mem.raw[offset:offset + 129]
    end = raw.find(b'\0')
    if end < 0 or end > 128:
        raise ValueError('Unterminated/oversized stock mux label')
    text = raw[:end].decode('ascii')
    # Empty slots are intentional, and retain their original mux indexes.
    if not re.fullmatch(r'[A-Za-z0-9_\[\]]{0,128}', text):
        raise ValueError('Unexpected stock mux label characters')
    return text


def recover(mem, profile):
    if profile['stock_table']['count'] != 92 or profile['stock_table']['bytes'] != 92 * 4:
        raise ValueError('Wrong pinned mux table shape')
    match = checked_region(mem, profile['stock_match'])
    if (len(match) != 196 or any(match[:64]) or
            match[64:192].split(b'\0', 1)[0].decode() != profile['compatible'] or
            struct.unpack_from('<I', match, 192)[0] != profile['stock_data']['address']):
        raise ValueError('Stock OF match does not select stock GXLX data')
    data = checked_region(mem, profile['stock_data'])
    table, count, function = struct.unpack('<III', data)
    if (table != profile['stock_table']['address'] or count != 92 or
            function != profile['stock_functions']['gxbb_clk_util_clk_msr']['address']):
        raise ValueError('Stock data/table/function linkage changed')
    for region in profile['stock_functions'].values():
        checked_region(mem, region)
    raw = checked_region(mem, profile['stock_table'])
    return [label(mem, pointer) for pointer in struct.unpack('<92I', raw)]


def render(labels):
    if len(labels) != 92:
        raise ValueError('Expected 92 stock labels')
    lines = ['/* SPDX-License-Identifier: GPL-2.0-or-later */',
             '/* Exact stock numeric mux indexes; pointers are emitted natively. */',
             '/* Requires struct meson_clkmsr_data and gxbb_clk_util_clk_msr. */',
             'static const char * const gxlx_clk_measure_table[] = {']
    for index, text in enumerate(labels):
        if text is not None and not re.fullmatch(r'[A-Za-z0-9_\[\]]{0,128}', text):
            raise ValueError('Unsafe label for C emission')
        lines.append('\t[%d] = %s,' % (index, 'NULL' if text is None else json.dumps(text)))
    lines += ['};', '', 'static const struct meson_clkmsr_data gxlx_clk_measure_data = {',
              '\t.clk_table = gxlx_clk_measure_table,',
              '\t.table_size = ARRAY_SIZE(gxlx_clk_measure_table),',
              '\t.clk_msr_function = gxbb_clk_util_clk_msr,', '};', '']
    return '\n'.join(lines)


def transform(source, kconfig, labels):
    anchor = 'static const struct of_device_id meson_clkmsr_dt_match[] = {\n'
    if source.count(anchor) != 1 or 'AMLOGIC_GXLX_CLK_MEASURE_PORT' in source or 'AMLOGIC_GXLX_CLK_MEASURE_PORT' in kconfig:
        raise ValueError('Source match anchor changed or port already present')
    replacement = '''#if IS_ENABLED(CONFIG_AMLOGIC_GXLX_CLK_MEASURE_PORT)
#include "stock-gxlx-clk-measure.h"
#endif

''' + anchor + '''#if IS_ENABLED(CONFIG_AMLOGIC_GXLX_CLK_MEASURE_PORT)
\t{ .compatible = "amlogic,gxlx-measure", .data = &gxlx_clk_measure_data },
#endif
'''
    return {SOURCE: source.replace(anchor, replacement), KCONFIG: kconfig + OPTION,
            HEADER: render(labels)}


def source_path(root, name):
    relative = Path(name)
    if relative.is_absolute() or '..' in relative.parts:
        raise ValueError('Unsafe source path')
    path = root / relative
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError('Symlinked source is forbidden')
    if not path.resolve().is_relative_to(root.resolve()):
        raise ValueError('Source escapes supplied tree')
    return path


def prepare(boot, kernel):
    kernel = kernel.expanduser().absolute()
    if any(kernel.is_relative_to(Path(p)) for p in ('/dev', '/proc', '/sys', '/ddbr')):
        raise ValueError('Protected source path')
    profile = json.loads(PROFILE.read_text())
    _, dtbs, mem = stock_authority(boot)
    labels = recover(mem, profile)
    bindings = []
    for reference, raw in dtbs:
        nodes = parse_fdt(raw)
        matches = [(name, props) for name, props in nodes.items()
                   if profile['compatible'] in strings(props.get('compatible', b''))]
        if len(matches) != 1:
            raise ValueError('Expected one stock clock-measure DT binding per variant')
        name, props = matches[0]
        if not enabled(nodes, name) or props.get('reg') != struct.pack('>4I', 0x875c, 4, 0x8764, 4):
            raise ValueError('Stock clock-measure status/register resources changed')
        bindings.append({'identifiers': reference['identifiers'], 'node': name,
                         'exact_compatible': profile['compatible'], 'resource_cells_match': True})
    originals = {}
    for name, expected in profile['reference_files_sha256'].items():
        raw = source_path(kernel, name).read_bytes()
        if sha(raw) != expected:
            raise ValueError('Pinned source mismatch: ' + name)
        originals[name] = raw.decode()
    generated = source_path(kernel, HEADER)
    if generated.exists():
        raise FileExistsError('Generated header must be new')
    pending = transform(originals[SOURCE], originals[KCONFIG], labels)
    paths = {name: source_path(kernel, name) for name in pending}
    # Validate all stock and source preconditions before the first edit.
    with generated.open('x') as stream:
        stream.write(pending[HEADER])
    for name in (SOURCE, KCONFIG):
        paths[name].write_text(pending[name])
    return {'scope': profile['scope'], 'stock_dt_bindings': bindings,
            'mux_labels': labels, 'mux_count': len(labels),
            'empty_slots_preserved': [i for i, value in enumerate(labels) if not value],
            'stock_function_selected': 'gxbb_clk_util_clk_msr',
            'stock_arm32_runtime_pointers_copied': False,
            'changes': [{'file': name, 'before_sha256': sha(originals[name].encode()) if name in originals else None,
                         'after_sha256': sha(value.encode())} for name, value in pending.items()],
            'feature_config': profile['feature_config'], 'feature_default': 'n',
            'full_kernel_link_verified': False, 'hardware_tested': False,
            'clock_controller_port_complete': False, 'full_board_port_complete': False,
            'boot_image_created': False, 'flash_approved': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock-boot', type=Path, required=True)
    parser.add_argument('--kernel', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    # Reserve a new report before editing; never overwrite an old report.
    with args.output.open('x') as output:
        try:
            report = prepare(args.stock_boot, args.kernel)
        except Exception:
            output.write(json.dumps({'state': 'failed', 'flash_approved': False}) + '\n')
            raise
        output.write(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    main()
