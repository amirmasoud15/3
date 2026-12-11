#!/usr/bin/env python3
"""Stage narrowly scoped Q ramdisk RC fixes; NEVER produce boot.img or a dump.

Requires the exact stock boot and a pinned original or slim AOSP10 system. This fixes
legacy zygote/classpath collisions, not the missing static ARM64 first-stage
init, full Q root rc migration, SELinux, loader or board support.
"""
import argparse
import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

from audit_android10_compat import elf, ramdisk_entries
from firmware_intake import read_metadata
from make_lineage_dump import open_regular

SYSTEM_SHA = '50235314a67f6aa2a77500a61b59c73f31f18edc9af7656503912147013ba046'
SYSTEM_BYTES = 1610612736
ACCEPTED_SYSTEMS = {
    SYSTEM_SHA: SYSTEM_BYTES,
    'a7776c50daaee4d2a900637d1abe712e3b4e9014aa2b7ee11a70c883575e1142': 1808105472,
}
STOCK_SHA = '90e23cfff387d53c78fde95276c24d87a0b6baef3de97cc2241ca37336c13a47'
ZYGOTE_IMPORT = 'import /init.${ro.zygote}.rc'
Q_ZYGOTE_IMPORT = 'import /system/etc/init/zygote/init.${ro.zygote}.rc'
ROOT = Path(__file__).resolve().parents[1]


def digest(path, size, expected):
    h = hashlib.sha256()
    with open_regular(path) as stream:
        if os.fstat(stream.fileno()).st_size != size:
            raise ValueError('Unexpected input size')
        for chunk in iter(lambda: stream.read(8 * 1024**2), b''):
            h.update(chunk)
    if h.hexdigest() != expected:
        raise ValueError('Input SHA256 mismatch')
    return h.hexdigest()


def rc_lines(data):
    return [line.strip() for line in data.decode('utf-8').splitlines()
            if line.strip() and not line.lstrip().startswith('#')]


def reconcile(init_rc, environ_rc, apex_rc, treble_rc, zygote_rc):
    """Do not import zygote twice or export stale P classpaths over Q values."""
    if rc_lines(apex_rc).count(Q_ZYGOTE_IMPORT) != 1:
        raise ValueError('Expected one system-owned zygote import')
    zlines = rc_lines(zygote_rc)
    for service, binary in (('zygote', '64'), ('zygote_secondary', '32')):
        matches = [line for line in zlines if line.startswith('service ' + service + ' ')]
        if len(matches) != 1 or not matches[0].startswith(
                'service ' + service + ' /system/bin/app_process' + binary + ' '):
            raise ValueError('Expected dual-ABI Q zygote services')
    for key in ('BOOTCLASSPATH', 'SYSTEMSERVERCLASSPATH'):
        exports = [line for line in rc_lines(treble_rc) if line.startswith('export ' + key + ' ')]
        if len(exports) != 1:
            raise ValueError('Missing or ambiguous system classpath: ' + key)
    if '/apex/' not in treble_rc.decode():
        raise ValueError('Q APEX classpaths not established')
    root_lines = init_rc.decode().splitlines(keepends=True)
    if sum(line.strip() == ZYGOTE_IMPORT for line in root_lines) != 1:
        raise ValueError('Stock zygote import changed')
    fixed_init = ''.join(line for line in root_lines if line.strip() != ZYGOTE_IMPORT).encode()
    old = environ_rc.decode().splitlines(keepends=True)
    pattern = re.compile(r'export (BOOTCLASSPATH|SYSTEMSERVERCLASSPATH)\s+')
    for key in ('BOOTCLASSPATH', 'SYSTEMSERVERCLASSPATH'):
        if sum(line.strip().startswith('export ' + key + ' ') for line in old) != 1:
            raise ValueError('Stock classpath export changed: ' + key)
    fixed_env = ''.join(line for line in old if not pattern.match(line.strip())).encode()
    return {'init.rc': fixed_init, 'init.environ.rc': fixed_env}


def output_path(path):
    path = path.expanduser().absolute()
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError('Symlinked output is forbidden')
    if any(path.is_relative_to(Path(p)) for p in ('/dev', '/proc', '/sys', '/ddbr')):
        raise ValueError('Protected output is forbidden')
    if path.is_relative_to(ROOT) and not path.is_relative_to(ROOT / '.cache'):
        raise ValueError('Use .cache or an external new output directory')
    if path.exists():
        raise FileExistsError('Output must be new')
    return path


def stage(stock_boot, system, output):
    output = output_path(output)
    digest(stock_boot, 16777216, STOCK_SHA)
    with open_regular(system) as source:
        size = os.fstat(source.fileno()).st_size
    candidates = [sha for sha, count in ACCEPTED_SYSTEMS.items() if count == size]
    if len(candidates) != 1:
        raise ValueError('Not a pinned AOSP10 system size')
    system_sha = digest(system, size, candidates[0])
    with open_regular(stock_boot) as source:
        entries = ramdisk_entries(source.read())
    files = {name: read_metadata(system, name) for name in (
        '/etc/init/apex-setup.rc', '/etc/init/init.treble-environ.rc',
        '/etc/init/zygote/init.zygote64_32.rc')}
    changed = reconcile(entries['init.rc']['data'], entries['init.environ.rc']['data'],
                        *files.values())
    binaries = {}
    for name, bits in (('/bin/init', 64), ('/bin/app_process64', 64), ('/bin/app_process32', 32)):
        facts = elf(read_metadata(system, name))
        if not facts or facts['bits'] != bits or facts['machine'] != ('EM_AARCH64' if bits == 64 else 'EM_ARM'):
            raise ValueError('System binary ABI mismatch: ' + name)
        binaries[name] = facts
    # Do not replace /init with dynamic /system/bin/init: its interpreter and
    # libraries are not available before first-stage mounts.
    output.mkdir(parents=True, exist_ok=False)
    patches = []
    for name, data in changed.items():
        (output / name).write_bytes(data)
        patches.extend(difflib.unified_diff(entries[name]['data'].decode().splitlines(True),
                       data.decode().splitlines(True), 'stock/' + name, 'staged/' + name))
    (output / 'changes.patch').write_text(''.join(patches))
    report = {
        'state': 'PARTIAL-Q-RC-FIXES-NOT-A-RAMDISK-OR-BOOT',
        'stock_boot_sha256': STOCK_SHA, 'system_sha256': system_sha,
        'fixes': ['Remove legacy root zygote import; keep the system APEX-owned import',
                  'Remove P BOOTCLASSPATH and SYSTEMSERVERCLASSPATH; keep Q system exports'],
        'staged_files': {name: {'sha256': hashlib.sha256(data).hexdigest(),
                              'mode': stat.S_IMODE(entries[name]['mode'])} for name, data in changed.items()},
        'system_binaries': binaries,
        'blockers': ['Build provenance-checked static ARM64 Android10 first-stage /init',
                     'Complete Q root init.rc trigger, mount namespace, APEX and SELinux migration',
                     'Verify ro.zygote property precedence selects zygote64_32 at runtime',
                     'Complete board kernel/DT/modules and loader address/format validation',
                     'Assemble and validate cpio and boot, then recoverable hardware boot'],
        'static_first_stage_init_built': False, 'complete_root_rc_migration': False,
        'ramdisk_created': False, 'boot_image_created': False, 'dump_created': False,
        'hardware_tested': False, 'flash_approved': False,
    }
    (output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock-boot', type=Path, required=True)
    parser.add_argument('--system', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(stage(args.stock_boot, args.system, args.output), indent=2))
    return 2  # Deliberately not a completed boot build.


if __name__ == '__main__':
    sys.exit(main())
