#!/usr/bin/env python3
"""Inventory and optionally archive only newly built ARM32 .ko files.
Matching names are NOT ABI compatibility; the stock inventory is not loaded-module evidence.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
FIELDS = {'name', 'vermagic', 'depends', 'license', 'intree', 'srcversion'}


def parse_modinfo(text):
    result = {}
    for line in text.splitlines():
        match = re.match(r'\s*\[\s*[0-9a-fA-F]+\]\s+(\w+)=(.*)$', line)
        if match and match[1] in FIELDS:
            result.setdefault(match[1], []).append(match[2])
    return result


def arm32_header(data):
    return len(data) >= 52 and data[:6] == b'\x7fELF\x01\x01' and struct.unpack_from('<H', data, 16)[0] == 1 and struct.unpack_from('<H', data, 18)[0] == 40


def arm64_header(data):
    return len(data) >= 64 and data[:6] == b'\x7fELF\x02\x01' and struct.unpack_from('<H', data, 16)[0] == 1 and struct.unpack_from('<H', data, 18)[0] == 183


def canonical(name):
    return Path(name).stem.replace('-', '_')


def collect(root, readelf='arm-linux-gnueabi-readelf', arch='arm'):
    if arch not in ('arm', 'arm64'):
        raise ValueError('Unsupported module architecture: ' + str(arch))
    rows = []
    for path in sorted(root.rglob('*.ko')):
        if path.is_symlink() or not path.resolve().is_relative_to(root.resolve()):
            raise ValueError('Module path escapes build root')
        data = path.read_bytes()
        if arch == 'arm':
            if not arm32_header(data):
                raise ValueError('Module is not relocatable ELF32 EM_ARM: ' + str(path.relative_to(root)))
        elif not arm64_header(data):
            raise ValueError('Module is not relocatable ELF64 EM_AARCH64: ' + str(path.relative_to(root)))
        # Some vendor author/license strings are legacy non-UTF8. Preserve
        # their bytes as escapes; do not fail decoding unrelated fields.
        text = subprocess.check_output([readelf, '-p', '.modinfo', str(path)]).decode('utf-8', errors='backslashreplace')
        info = parse_modinfo(text)
        if not info.get('vermagic'):
            raise ValueError('Module lacks vermagic: ' + str(path.relative_to(root)))
        rows.append({'path': path.relative_to(root).as_posix(), 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest(), 'modinfo': info})
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--archive', type=Path)
    parser.add_argument('--arch', choices=('arm', 'arm64'), default='arm')
    parser.add_argument('--readelf', default=None)
    parser.add_argument('--scope', default='New in-tree modules only; not a complete replacement for vendor modules.')
    args = parser.parse_args()
    if not args.root.is_dir():
        raise ValueError('Build output root does not exist')
    readelf = args.readelf or ('aarch64-linux-gnu-readelf' if args.arch == 'arm64' else 'arm-linux-gnueabi-readelf')
    modules = collect(args.root, readelf, arch=args.arch)
    if not modules:
        raise ValueError('No built .ko files found; refusing empty delivery')
    stock = json.loads((ROOT / 'config/stock-hardware-profile.json').read_text())['images']['vendor.img']['evidence']['inventory']['/lib/modules']
    names = {canonical(m['path']) for m in modules}
    stock_ko = [m for m in stock if m.endswith('.ko')]
    report = {'scope': args.scope, 'modules': modules,
              'built_module_count': len(modules), 'stock_inventory_module_count': len(stock_ko),
              'stock_inventory_names_without_built_counterpart': [m for m in stock_ko if canonical(m) not in names],
              'module_abi_verified_against_stock': False, 'hardware_tested': False, 'ready_for_flash': False,
              'warning': 'Name match is NOT an ABI/behavior match. Do not overwrite vendor modules or force-load stock modules. Active hardware driver inventory is still required.'}
    if args.archive:
        with tarfile.open(args.archive, 'w:gz') as archive:
            for row in modules:
                path = args.root / row['path']
                info = archive.gettarinfo(str(path), arcname='kernel/' + row['path'])
                info.uid = info.gid = info.mtime = 0
                info.uname = info.gname = ''
                info.mode = 0o644
                with path.open('rb') as stream:
                    archive.addfile(info, stream)
        report['archive_sha256'] = hashlib.sha256(args.archive.read_bytes()).hexdigest()
    args.report.write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        print('::error title=ARM32 module packaging::' + (type(error).__name__ + ': ' + str(error)).replace('%', '%25').replace('\n', '%0A'))
        raise
