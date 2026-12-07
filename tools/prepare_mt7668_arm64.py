#!/usr/bin/env python3
"""Prepare source-only ARM64 SDIO Kbuild experiment; never produce/install firmware.

A compile gate is not a loadable-module, Android or board-compatibility approval.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import tarfile

ROOT = Path(__file__).resolve().parents[1]


def prepare(archive, output, profile, edits=None):
    if output.exists():
        raise FileExistsError('Use a NEW source output directory')
    if archive.is_symlink() or not archive.is_file() or archive.stat().st_size > 16*1024**2:
        raise ValueError('Expected a bounded regular source archive')
    data = archive.read_bytes()
    if hashlib.sha256(data).hexdigest() != profile['source_archive_sha256']:
        raise ValueError('Source archive SHA256 mismatch')
    prefix = 'MT7668-'+profile['source_commit']+'/'
    contents = {}
    total = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as bundle:
        for member in bundle.getmembers():
            if member.name == prefix.rstrip('/') and member.isdir():
                continue
            if not member.name.startswith(prefix):
                raise ValueError('Unexpected archive prefix')
            name = member.name[len(prefix):]
            if not name:
                continue
            if (member.issym() or member.islnk() or name.startswith('/') or
                    '..' in name.split('/') or member.isdev()):
                raise ValueError('Unsafe source archive entry')
            if not member.isfile():
                continue
            if member.size > 8*1024**2:
                raise ValueError('Oversized source member')
            total += member.size
            if total > 64*1024**2:
                raise ValueError('Source archive exceeds extraction budget')
            # Source only: never stage external firmware, calibration or EEPROM.
            if name == 'Makefile' or name.endswith(('.c', '.h')):
                if name in contents:
                    raise ValueError('Duplicate source entry')
                contents[name] = bundle.extractfile(member).read()
    if len(contents) < 100 or 'os/linux/gl_init.c' not in contents:
        raise ValueError('Incomplete expected driver source')
    if edits is None:
        edits = json.loads((ROOT/'ports/android10-arm64/mt7668/source-edits.json').read_text())
    applied = []
    for edit in edits:
        old, new = edit['old'].encode(), edit['new'].encode()
        source = contents[edit['file']]
        if source.count(old) != edit['count']:
            raise ValueError('Source edit precondition mismatch: '+edit['file'])
        contents[edit['file']] = source.replace(old, new)
        applied.append({'file': edit['file'], 'replacements': edit['count'], 'reason': edit['reason']})
    original = contents['Makefile'].decode()
    begin = original.index('#/***** Common part ******/')
    end = original.index('# Compile settings')
    # Keep source's feature definitions/object list, not platform wrapper recipes
    # that copy/install/clean modules outside the build workspace.
    kbuild = original[begin:end]
    if 'src = $(KERNEL_SRC)/$(M)' not in kbuild:
        raise ValueError('Expected legacy source path override absent')
    kbuild = kbuild.replace('src = $(KERNEL_SRC)/$(M)', '# Use the kernel-provided $(src) for external absolute M paths')
    for flag in ('-Wno-error', '-Wno-implicit-function-declaration', '-Wno-incompatible-pointer-types'):
        kbuild = kbuild.replace('ccflags-y += '+flag+'\n', '')
    kbuild = kbuild.replace('DRIVER_BUILD_DATE=$(shell date +%Y%m%d%H%M%S)', 'DRIVER_BUILD_DATE=20261206000000')
    header = '''# Source-derived experimental external Kbuild; SDIO, not USB.
# Source/license retained in original driver files; see port.json provenance.
CONFIG_MTK_COMBO_WIFI_HIF := sdio
CONFIG_MTK_WIFI_ONLY := m
CONFIG_MTK_COMBO_WIFI := m
CONFIG_MTK_PREALLOC_MEMORY := n
MODULE_NAME := wlan_mt76x8_sdio
WLAN_CHIP_ID := MT6632
PLATFORM := AML905X2
TARGET_BUILD_VARIANT := user
'''
    tail = '''
# Legacy vendor kernel globally enables -Werror. Keep ordinary warnings
# visible, while explicitly enforcing ABI-relevant errors below.
ccflags-y += -Wno-error
ccflags-y += -Werror=implicit-function-declaration
ccflags-y += -Werror=incompatible-pointer-types
ccflags-y += -Werror=pointer-to-int-cast
ccflags-y += -Werror=int-to-pointer-cast
ccflags-y += -Werror=int-conversion
'''
    prepared = (header+kbuild+tail).encode()
    if re.search(rb'^\t', prepared, re.M):
        # Tabs before Make directives are not recipes if whitespace + directives;
        # actual upstream command recipes must not survive the bounded slice.
        for line in prepared.splitlines():
            if (line.startswith(b'\t') and not line.lstrip().startswith((b'$(', b'#'))
                    and not re.match(rb'[A-Za-z_][A-Za-z_0-9-]*\s*[:+?]?=', line.lstrip())):
                raise ValueError('Unexpected recipe in Kbuild source slice')
    contents['Makefile'] = prepared
    output.mkdir(parents=True)
    for name, value in contents.items():
        target = output/name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(value)
    report = {'stage': 'P01', 'state': 'source-prepared-not-compiled',
              'source_commit': profile['source_commit'],
              'source_archive_sha256': profile['source_archive_sha256'],
              'source_file_count': len(contents), 'source_edits': applied,
              'original_makefile_sha256': hashlib.sha256(original.encode()).hexdigest(),
              'prepared_kbuild_sha256': hashlib.sha256(prepared).hexdigest(),
              'hif': 'sdio', 'architecture_requested': 'arm64',
              'firmware_or_calibration_staged': False, 'install_performed': False,
              'loadable_module_ready': False, 'device_tested': False}
    (output/'port-preparation.json').write_text(json.dumps(report, indent=2)+'\n')
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    profile = json.loads((ROOT/'ports/android10-arm64/mt7668/port.json').read_text())
    print(json.dumps(prepare(args.archive, args.output, profile), indent=2))
