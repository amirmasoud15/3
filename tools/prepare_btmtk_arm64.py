#!/usr/bin/env python3
"""Hash-pinned, source-only Bluetooth preparation. No install/device operations."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import tarfile

ROOT = Path(__file__).resolve().parents[1]
PORT = ROOT/'ports/android10-arm64/bluetooth'
FLAGS = ('-Wno-error -Werror=implicit-function-declaration '
         '-Werror=incompatible-pointer-types -Werror=pointer-to-int-cast '
         '-Werror=int-to-pointer-cast -Werror=int-conversion')


def prepare(archive, output, profile=None, edits=None):
    profile = profile if profile is not None else json.loads((PORT/'port.json').read_text())
    edits = edits if edits is not None else json.loads((PORT/'source-edits.json').read_text())
    if output.exists():
        raise FileExistsError('Output must be a NEW directory')
    if archive.is_symlink() or not archive.is_file() or archive.stat().st_size > 4*1024**2:
        raise ValueError('Expected bounded regular source archive')
    data = archive.read_bytes()
    if hashlib.sha256(data).hexdigest() != profile['archive_sha256']:
        raise ValueError('Source SHA256 mismatch')
    contents = {}
    total = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as bundle:
        for member in bundle.getmembers():
            prefix = profile['prefix']
            if member.isdir() and member.name == prefix.rstrip('/'):
                continue
            if not member.name.startswith(prefix):
                raise ValueError('Unexpected source prefix')
            name = member.name[len(prefix):]
            if (name.startswith('/') or '..' in name.split('/') or
                    not (member.isfile() or member.isdir())):
                raise ValueError('Unsafe archive member')
            if member.isfile():
                total += member.size
                if member.size > 2*1024**2 or total > 8*1024**2:
                    raise ValueError('Source archive exceeds size budget')
            if name in profile['files']:
                if not member.isfile() or name in contents:
                    raise ValueError('Unexpected or duplicate source member')
                contents[name] = bundle.extractfile(member).read()
    if set(contents) != set(profile['files']):
        raise ValueError('Missing source/license files')
    for edit in edits:
        source = contents[edit['file']]
        old, new = edit['old'].encode(), edit['new'].encode()
        if source.count(old) != edit['count']:
            raise ValueError('Source edit precondition mismatch: '+edit['file'])
        contents[edit['file']] = source.replace(old, new)
    contents['Makefile'] = ('''# Experimental Kbuild only; license/provenance retained in source.
obj-m := btmtksdio.o
btmtksdio-objs := btmtk_sdio.o btmtk_main.o
ccflags-y += '''+FLAGS+'\n').encode()
    output.mkdir(parents=True)
    for name, content in contents.items():
        (output/name).write_bytes(content)
    report = {'stage': 'P02', 'state': 'source-prepared-not-compiled',
              'source_commit': profile['commit'], 'archive_sha256': profile['archive_sha256'],
              'prepared_files_sha256': {n: hashlib.sha256(b).hexdigest() for n, b in sorted(contents.items())},
              'source_edits': len(edits), 'exact_stock_source_match_proven': False,
              'firmware_staged': False, 'loadable_module_ready': False, 'device_tested': False}
    (output/'port-preparation.json').write_text(json.dumps(report, indent=2)+'\n')
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(prepare(args.archive, args.output), indent=2))
