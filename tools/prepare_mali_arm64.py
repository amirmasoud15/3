#!/usr/bin/env python3
"""Prepare pinned GPL Utgard source only; never install firmware or GPU blobs."""
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FLAGS = '-Wno-error -Werror=implicit-function-declaration -Werror=incompatible-pointer-types -Werror=pointer-to-int-cast -Werror=int-to-pointer-cast -Werror=int-conversion'


def prepare(source, output, profile=None, edits=None):
    profile = profile or json.loads((ROOT/'ports/android10-arm64/gpu/source.json').read_text())
    if output.exists():
        raise FileExistsError('Use a NEW source output directory')
    contents = {}
    for name, expected in profile['files_git_blob_sha1'].items():
        if not name.startswith(('mali/', 'utgard/platform/')) or Path(name).is_absolute() or '..' in Path(name).parts:
            raise ValueError('Unsafe manifest path')
        p = source/name
        if p.is_symlink() or not p.resolve().is_relative_to(source.resolve()) or not p.is_file() or p.stat().st_size > 2*1024**2:
            raise ValueError('Expected bounded regular source file: '+name)
        data = p.read_bytes()
        actual = hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()
        if actual != expected:
            raise ValueError('Git source blob mismatch: '+name)
        target = name[len('mali/'):] if name.startswith('mali/') else name[len('utgard/'):]
        contents[target] = data
    if contents['.version'].strip() != b'r8p0-01rel0':
        raise ValueError('Unexpected Utgard API release')
    kbuild = contents['Kbuild'].decode()
    marker = '# Get subversion revision number'
    if kbuild.count(marker) != 1:
        raise ValueError('Kbuild precondition mismatch')
    # Preserve driver object list and Amlogic platform integration. Do not invoke
    # wrapper install/clean recipes or shell out for git/svn/date build metadata.
    kbuild = kbuild.split(marker)[0]+'\nccflags-y += -DSVN_REV_STRING=\\"r8p0-01rel0-arena-reference\\"\nccflags-y += '+FLAGS+'\n'
    contents['Kbuild'] = kbuild.encode()
    contents['Makefile'] = b'# Kbuild is selected by the kernel. No install wrapper.\n'
    contents['__malidrv_build_info.c'] = b'const char *__malidrv_build_info(void) { return "r8p0-01rel0 ARM64 reference compile; board unverified"; }\n'
    edits_path = ROOT/'ports/android10-arm64/gpu/source-edits.json'
    edits = json.loads(edits_path.read_text()) if edits is None else edits
    for edit in edits:
        old, new = edit['old'].encode(), edit['new'].encode()
        data = contents[edit['file']]
        if data.count(old) != edit['count']:
            raise ValueError('GPU source edit precondition mismatch: '+edit['file'])
        contents[edit['file']] = data.replace(old, new)
    output.mkdir(parents=True)
    for name, data in contents.items():
        p = output/name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    return {'stage': 'P06-gpu', 'state': 'source-prepared-not-compiled',
            'source_commit': profile['commit'], 'file_count': len(contents),
            'source_edits': edits, 'Kbuild_sha256': hashlib.sha256(contents['Kbuild']).hexdigest(),
            'firmware_or_userspace_blob_staged': False, 'board_install_approved': False,
            'hardware_tested': False}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(prepare(args.source, args.output), indent=2))
