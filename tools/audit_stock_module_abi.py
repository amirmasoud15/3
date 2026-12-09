#!/usr/bin/env python3
"""Read private module ZIP in memory; output metadata only, never module binaries.
CRC comparison is against the specified reference build, not all future builds.
"""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import struct
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def cstring(data, offset):
    if offset >= len(data):
        raise ValueError('String offset outside section')
    end = data.find(b'\0', offset)
    if end < 0:
        raise ValueError('Unterminated ELF string')
    return data[offset:end].decode('utf-8', errors='backslashreplace')


def module_metadata(data):
    if len(data) < 52 or data[:6] != b'\x7fELF\x01\x01':
        raise ValueError('Expected little-endian ELF32')
    kind, machine = struct.unpack_from('<HH', data, 16)
    if kind != 1 or machine != 40:
        raise ValueError('Expected relocatable EM_ARM')
    offset = struct.unpack_from('<I', data, 32)[0]
    size, count, strings_index = struct.unpack_from('<HHH', data, 46)
    if size != 40 or not count or strings_index >= count or offset + count * size > len(data):
        raise ValueError('Invalid ELF section table')
    headers = [struct.unpack_from('<10I', data, offset + n * size) for n in range(count)]
    def section(header):
        start, length = header[4:6]
        if start + length > len(data):
            raise ValueError('ELF section outside file')
        return data[start:start + length]
    strings = section(headers[strings_index])
    by_name = {cstring(strings, h[0]): h for h in headers}
    info = {}
    if '.modinfo' in by_name:
        for item in section(by_name['.modinfo']).split(b'\0'):
            key, sep, value = item.partition(b'=')
            if sep and key in (b'name', b'vermagic', b'depends', b'license', b'version', b'srcversion', b'intree'):
                info.setdefault(key.decode(), []).append(value.decode('utf-8', errors='backslashreplace'))
    versions = {}
    if '__versions' in by_name:
        raw = section(by_name['__versions'])
        if len(raw) % 64:
            raise ValueError('Unexpected ARM32 modversion record size')
        for pos in range(0, len(raw), 64):
            name = cstring(raw[pos:pos + 64], 4)
            if not name or name in versions:
                raise ValueError('Invalid or duplicate versioned symbol')
            versions[name] = '0x%08x' % struct.unpack_from('<I', raw, pos)[0]
    imports = set()
    for header in headers:
        if header[1] != 2:
            continue
        if header[6] >= count or header[9] != 16:
            raise ValueError('Invalid symbol table')
        table, names = section(header), section(headers[header[6]])
        if len(table) % 16:
            raise ValueError('Truncated symbol table')
        for pos in range(0, len(table), 16):
            name, _, _, info_byte, _, shndx = struct.unpack_from('<IIIBBH', table, pos)
            if name and shndx == 0 and info_byte >> 4 in (1, 2):
                imports.add(cstring(names, name))
    return {'architecture': 'ELF32 EM_ARM', 'modinfo': info, 'versioned_symbols': versions, 'undefined_global_or_weak_symbols': sorted(imports)}


def compare_versions(versions, exports):
    missing = sorted(set(versions) - set(exports))
    mismatched = [{'symbol': k, 'stock_crc': v, 'candidate_crc': exports[k]} for k, v in sorted(versions.items()) if k in exports and v != exports[k]]
    return {'versioned_symbol_count': len(versions), 'missing_exports': missing, 'crc_mismatches': mismatched,
            'matching_crc_count': sum(k in exports and v == exports[k] for k, v in versions.items()),
            'static_crc_checks_pass': bool(versions) and not missing and not mismatched}


def summarize(report):
    loaded = [m for m in report['modules'] if m['loaded_on_reported_device']]
    rows = []
    for module in loaded:
        check = module['against_published_candidate']
        rows.append({'name': module['name'], 'architecture': module['architecture'],
                     'versioned_symbol_count': check['versioned_symbol_count'],
                     'matching_crc_count': check['matching_crc_count'],
                     'crc_mismatch_count': len(check['crc_mismatches']),
                     'absent_from_reference_symvers_count': len(check['missing_exports']),
                     'module_layout_mismatch': next((v for v in check['crc_mismatches'] if v['symbol'] == 'module_layout'), None)})
    return {'scope': 'Selected ABI metadata only. ZIP, module bytes and full private analysis are not published.',
            'reference_candidate_manifest': report['reference_candidate_manifest'],
            'reference_symvers_sha256': report['reference_symvers_sha256'],
            'module_count': report['module_count'], 'loaded_modules_found': report['loaded_modules_found'],
            'loaded_names_missing_from_archive': report['loaded_names_missing_from_archive'],
            'selected_live_hashes_verified': report['selected_live_hashes_verified'],
            'loaded_module_crc_failure_count': sum(row['crc_mismatch_count'] > 0 for row in rows),
            'loaded_modules': rows,
            'missing_exports_interpretation': 'Absent from this exact build symbol table; external vendor modules can provide some media exports. This is separate from mismatched CRCs in available exports.',
            'ready_for_flash': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--zip', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--summary-output', type=Path, help='Optional curated metadata-only report suitable for publication')
    parser.add_argument('--candidate-dir', type=Path, default=ROOT / 'deliverables/stock-arm32', help='Directory containing manifest.json and Module.symvers for one exact build')
    args = parser.parse_args()
    candidate = args.candidate_dir
    manifest = json.loads((candidate / 'manifest.json').read_text())
    symbol_bytes = (candidate / 'Module.symvers').read_bytes()
    if manifest.get('symvers_sha256') and manifest['symvers_sha256'] != hashlib.sha256(symbol_bytes).hexdigest():
        raise ValueError('Symbol table differs from build manifest')
    exports = {p[1]: '0x%08x' % int(p[0], 16) for line in (candidate / 'Module.symvers').read_text().splitlines() if len(p := line.split()) >= 2}
    live = json.loads((ROOT / 'config/stock-arm32-live-device.json').read_text())
    selected = live['selected_module_identity']
    rows = []; seen = set()
    with zipfile.ZipFile(args.zip) as archive:
        entries = archive.infolist()
        if len(entries) > 1024 or sum(x.file_size for x in entries) > 256 * 1024**2:
            raise ValueError('Oversized module archive')
        for entry in entries:
            path = PurePosixPath(entry.filename.replace('\\', '/'))
            if path.is_absolute() or '..' in path.parts or entry.flag_bits & 1:
                raise ValueError('Unsafe/encrypted archive entry')
            if entry.is_dir() or path.suffix != '.ko':
                continue
            if entry.file_size > 64 * 1024**2 or path.stem in seen:
                raise ValueError('Oversized or duplicate module')
            seen.add(path.stem)
            data = archive.read(entry)
            row = {'name': path.stem, 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest(), 'loaded_on_reported_device': path.stem in live['loaded_module_names']}
            row.update(module_metadata(data))
            row['against_published_candidate'] = compare_versions(row['versioned_symbols'], exports)
            if path.stem in selected and row['sha256'] != selected[path.stem]['sha256']:
                raise ValueError('Selected module differs from live reported hash: ' + path.stem)
            rows.append(row)
    if not rows:
        raise ValueError('No ARM32 modules found')
    report = {'scope': 'Offline static ABI audit. Module bytes remain private; no module is loaded or modified.',
              'zip_sha256': hashlib.sha256(args.zip.read_bytes()).hexdigest(),
              'reference_candidate_manifest': manifest,
              'reference_symvers_sha256': hashlib.sha256((candidate / 'Module.symvers').read_bytes()).hexdigest(),
              'warning': 'CRC results refer ONLY to the exact reference build identified by manifest. Matching CRC/vermagic does not prove hardware behavior, complete ABI equivalence or security. No force-loading is authorized.',
              'module_count': len(rows), 'loaded_modules_found': sum(x['loaded_on_reported_device'] for x in rows),
              'loaded_names_missing_from_archive': sorted(set(live['loaded_module_names']) - seen),
              'selected_live_hashes_verified': sorted(set(selected) & seen),
              'modules': rows, 'ready_for_flash': False}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    if args.summary_output:
        args.summary_output.parent.mkdir(parents=True, exist_ok=True)
        args.summary_output.write_text(json.dumps(summarize(report), indent=2) + '\n')
    print('Audited', len(rows), 'module binaries; wrote metadata only.')


if __name__ == '__main__':
    main()
