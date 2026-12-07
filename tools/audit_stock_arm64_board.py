#!/usr/bin/env python3
"""Read-only stock DT/config binding audit; publish no raw DT, MAC, serial or boot data."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import zlib

ROOT = Path(__file__).resolve().parents[1]


def parse_fdt(data):
    if len(data) < 40 or len(data) > 4*1024**2:
        raise ValueError('Invalid DTB size')
    magic, total, off_s, off_t, off_r, version, last, cpu, size_t, size_s = struct.unpack_from('>10I', data)
    if magic != 0xd00dfeed or total > len(data) or version < 16 or last > 17:
        raise ValueError('Unsupported FDT header')
    if off_s < 40 or off_t < 40 or off_s+size_s > total or off_t+size_t > total:
        raise ValueError('FDT region out of bounds')
    strings = data[off_t:off_t+size_t]
    tree = data[off_s:off_s+size_s]
    pos, stack, nodes = 0, [], {}
    while pos+4 <= len(tree):
        token = struct.unpack_from('>I', tree, pos)[0]
        pos += 4
        if token == 1:
            end = tree.find(b'\0', pos)
            if end < 0 or end-pos > 255 or len(stack) >= 64:
                raise ValueError('Invalid FDT node')
            name = tree[pos:end].decode('ascii')
            if '/' in name or (not stack and (name or nodes)):
                raise ValueError('Invalid FDT path')
            stack.append(name)
            path = '/'+('/'.join(stack[1:]))
            if path in nodes or len(nodes) >= 8192:
                raise ValueError('Duplicate/oversized FDT tree')
            nodes[path] = {}
            pos = (end+4) & ~3
        elif token == 2:
            if not stack:
                raise ValueError('Unbalanced FDT end node')
            stack.pop()
        elif token == 3:
            if not stack or pos+8 > len(tree):
                raise ValueError('FDT property outside node')
            size, offset = struct.unpack_from('>II', tree, pos)
            pos += 8
            end = strings.find(b'\0', offset)
            if end < 0 or end-offset > 255 or pos+size > len(tree):
                raise ValueError('Invalid FDT property bounds')
            name = strings[offset:end].decode('ascii')
            props = nodes['/'+('/'.join(stack[1:]))]
            if name in props or len(props) >= 1024:
                raise ValueError('Duplicate/oversized FDT properties')
            props[name] = tree[pos:pos+size]
            pos = (pos+size+3) & ~3
        elif token == 4:
            pass
        elif token == 9:
            if stack or '/' not in nodes:
                raise ValueError('Unclosed FDT tree')
            return nodes
        else:
            raise ValueError('Invalid FDT token')
    raise ValueError('FDT end token missing')


def strings(raw):
    if not raw:
        return []
    if not raw.endswith(b'\0'):
        raise ValueError('Malformed FDT string list')
    return [s.decode('ascii') for s in raw[:-1].split(b'\0')]


def stock_components(path, expected):
    if path.is_symlink() or not path.is_file() or path.stat().st_size != expected['boot_bytes']:
        raise ValueError('Expected exact regular stock boot file')
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected['boot_sha256']:
        raise ValueError('Stock boot hash mismatch')
    ks, ka, rs, ra, ss, sa, tags, page = struct.unpack_from('<8I', data, 8)
    align = lambda n: (n+page-1)//page*page
    kernel = data[page:page+ks]
    payload = kernel[64:]
    raw = zlib.decompress(payload[payload.find(b'\x1f\x8b\x08'):], 31)
    offset = raw.find(b'IKCFG_ST')
    if offset < 0:
        raise ValueError('Stock embedded config absent')
    config = zlib.decompress(raw[offset+8:], 31)
    if hashlib.sha256(config).hexdigest() != expected['kernel']['embedded_config_sha256']:
        raise ValueError('Stock config hash mismatch')
    second = data[page+align(ks)+align(rs):][:ss]
    if second[:4] != b'AML_' or struct.unpack_from('<II', second, 4) != (2, len(expected['dtbs'])):
        raise ValueError('Unexpected stock multi-DTB table')
    dtbs = []
    for i, reference in enumerate(expected['dtbs']):
        dt_offset, size = struct.unpack_from('<II', second, 12+i*56+48)
        dtb = second[dt_offset:dt_offset+size]
        if len(dtb) != size or hashlib.sha256(dtb).hexdigest() != reference['sha256']:
            raise ValueError('Stock DTB hash mismatch')
        dtbs.append((reference, dtb))
    return config.decode('ascii'), dtbs, {'partition_bytes': expected['boot_bytes'], 'page_size': page,
            'stock_kernel_bytes': ks, 'ramdisk_bytes': rs, 'second_bytes': ss}


def audit(boot, kernel):
    expected = json.loads((ROOT/'config/stock-boot-profile.json').read_text())
    config, dtbs, sizes = stock_components(boot, expected)
    # Source mentions are candidates ONLY; not proof of Kconfig enablement,
    # of_match binding, linked symbols, correct register maps or runtime probing.
    mentions = {}
    for source in kernel.rglob('*.c'):
        if source.is_symlink():
            continue
        text = source.read_text(errors='replace')
        patterns = (r'\.compatible\s*=\s*"([^"\n]+)"',
                    r'(?:CLK_OF_DECLARE|CLK_OF_DECLARE_DRIVER|TIMER_OF_DECLARE|OF_DECLARE_2)\s*\(\s*[^,]+,\s*"([^"\n]+)"')
        for pattern in patterns:
            for match in re.finditer(pattern, text):
                mentions.setdefault(match.group(1), set()).add(str(source.relative_to(kernel)))
    groups = {'gpu': ('mali', 'gpu'), 'pinctrl': ('pinctrl',), 'mmc': ('mmc', 'sd_emmc'),
              'ethernet': ('ethernet', 'dwmac', 'internal-phy'), 'usb': ('usb', 'dwc'),
              'audio': ('audio', 'sound', 'i2s', 'spdif'), 'ir': ('remote', 'meson-ir'),
              'clock': ('clock', 'clk'), 'thermal': ('thermal', 'temp-sensor'),
              'display': ('vpu', 'osd', 'hdmitx'), 'tee': ('optee', 'tee')}
    report = {'scope': 'stock DT/config to reference source audit, NOT hardware or board-boot approval',
              'stock_boot_sha256': expected['boot_sha256'], 'active_dtb_identified': False,
              'boot_component_sizes': sizes, 'dtbs': [], 'raw_dtb_or_config_published': False,
              'board_install_approved': False, 'working_dump_modified': False}
    for ref, data in dtbs:
        nodes = parse_fdt(data)
        selected = []
        for path, props in nodes.items():
            compat = strings(props.get('compatible', b''))
            haystack = (path+' '+' '.join(compat)).lower()
            roles = [role for role, keys in groups.items() if any(k in haystack for k in keys)]
            if not roles or not compat:
                continue
            ancestors = ['/']+['/'+('/'.join(path.strip('/').split('/')[:i])) for i in range(1, len(path.strip('/').split('/'))+1)]
            enabled = all(strings(nodes[a].get('status', b'okay\0'))[0] in ('okay', 'ok') for a in ancestors if a in nodes)
            item = {'path': path, 'roles': roles, 'compatible': compat, 'enabled_in_this_dtb': enabled,
                    'reference_compatible_registration_candidates': {s: sorted(mentions.get(s, [])) for s in compat},
                    'source_match_is_not_runtime_validation': True}
            for name in ('reg', 'interrupts'):
                value = props.get(name, b'')
                if value and len(value) % 4 == 0:
                    item[name+'_cells_not_decoded_addresses'] = list(struct.unpack('>'+str(len(value)//4)+'I', value))
            if 'gpu' in roles:
                # Schema shape only; never claim a successful clock lookup or
                # register/interrupt mapping merely because these fields exist.
                cell = lambda key: struct.unpack('>I', props[key])[0] if len(props.get(key, b'')) == 4 else None
                handles = {int.from_bytes(v.get('phandle', b''), 'big'): v for v in nodes.values() if len(v.get('phandle', b'')) == 4}
                table = props.get('tbl', b'')
                resolved = []
                if table and len(table) % 4 == 0:
                    for (handle,) in struct.iter_unpack('>I', table):
                        target = handles.get(handle, {})
                        resolved.append({'phandle_resolved': bool(target),
                            'required_dvfs_properties_present': all(k in target for k in ('clk_freq', 'clk_parent', 'voltage', 'keep_count', 'threshold'))})
                item['utgard_platform_shape'] = {'num_of_pp': cell('num_of_pp'),
                    'clock_names': strings(props.get('clock-names', b'')),
                    'stock_def_clock': cell('def_clock'), 'newer_def_clk': cell('def_clk'),
                    'def_clock_alias_patch_required': 'def_clock' in props and 'def_clk' not in props,
                    'dvfs_entries': resolved, 'runtime_clock_register_irq_validation': False}
            selected.append(item)
        report['dtbs'].append({'identifiers': ref['identifiers'], 'sha256': ref['sha256'], 'hardware_nodes': selected})
    prefixes = ('CONFIG_AMLOGIC_PINCTRL_', 'CONFIG_AMLOGIC_PINCONF_', 'CONFIG_ARM64_A32', 'CONFIG_MALI')
    report['stock_selected_platform_config'] = [s for s in config.splitlines() if s.startswith(prefixes) and s.endswith(('=y', '=m'))]
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--boot', type=Path, required=True)
    parser.add_argument('--kernel', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = audit(args.boot, args.kernel)
    if args.output.exists():
        raise FileExistsError('Use a new audit output path')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2)+'\n')
    print('Hash-pinned stock DT/config audited read-only; active DT not guessed.')
