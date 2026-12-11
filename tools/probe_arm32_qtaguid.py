#!/usr/bin/env python3
"""Compile real Android QTAGUID built-in objects WITHOUT enabling/linking them.

The original driver is bool-only and not unloadable. Do not pretend it is an
external installable module. This is a source/API and static symbol-name probe,
not a driver-lifetime fix or proof of working Android traffic accounting.
"""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess

from apply_arm64_kernel_edits import apply
from audit_stock_module_abi import module_metadata
from probe_arm32_external_drivers import (
    build_environment, diagnostics, distinct_compiler_errors, git_blob_sha,
    prepare, safe_path,
)
from stock_arm32_kernel import values

ROOT = Path(__file__).resolve().parents[1]
SOURCE_FILES = frozenset({
    'net/netfilter/xt_qtaguid.c', 'net/netfilter/xt_qtaguid_internal.h',
    'net/netfilter/xt_qtaguid_print.c', 'net/netfilter/xt_qtaguid_print.h',
    'include/linux/netfilter/xt_qtaguid.h',
})
OBJECTS = ('net/netfilter/xt_qtaguid.o', 'net/netfilter/xt_qtaguid_print.o')
BASELINE_FILES = ('.config', 'vmlinux', 'Module.symvers', 'arch/arm/boot/zImage')


def digest_file(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def baseline(out):
    result = {}
    for name in BASELINE_FILES:
        path = safe_path(out, name)
        if path.is_symlink() or not path.is_file():
            raise ValueError('Missing or symlinked baseline file: ' + name)
        result[name] = digest_file(path)
    return result


def check_config(text):
    config = values(text)
    if config.get('CONFIG_ARM') != 'y' or config.get('CONFIG_ARM64', 'n') != 'n':
        raise ValueError('QTAGUID probe requires the actual native ARM32 configuration')
    if config.get('CONFIG_NETFILTER_XT_MATCH_QTAGUID', 'n') != 'n':
        raise ValueError('QTAGUID is already enabled; this is not an integration tool')
    if config.get('CONFIG_NETFILTER_XT_MATCH_SOCKET') != 'y':
        raise ValueError('Original QTAGUID dependency requires built-in socket match')
    if config.get('CONFIG_NETFILTER_XT_MATCH_OWNER', 'n') != 'n':
        raise ValueError('Original QTAGUID replaces owner; refusing a conflicting owner match')


@contextmanager
def staged_sources(kernel, prepared, rows):
    names = [row['path'] for row in rows]
    if len(names) != len(SOURCE_FILES) or set(names) != SOURCE_FILES:
        raise ValueError('Unexpected QTAGUID source file set')
    pending = []
    for row in rows:
        source = safe_path(prepared, row['path'])
        target = safe_path(kernel, row['path'])
        if target.exists() or target.is_symlink():
            raise ValueError('Refusing to overwrite existing kernel source: ' + row['path'])
        if source.is_symlink() or not source.is_file() or source.stat().st_size > 1024 * 1024:
            raise ValueError('Invalid prepared source file')
        data = source.read_bytes()
        if (len(data) != row['bytes'] or git_blob_sha(data) != row['git_blob']
                or hashlib.sha256(data).hexdigest() != row['sha256']):
            raise ValueError('Prepared QTAGUID source identity mismatch')
        pending.append((target, data))
    created = []
    try:
        for target, data in pending:
            target.parent.mkdir(parents=True, exist_ok=True)
            # Exclusive creation: no overwritten source, including on a race.
            with target.open('xb') as stream:
                created.append(target)
                stream.write(data)
        yield
    finally:
        for target in reversed(created):
            target.unlink()


def defined_global_symbols(text):
    # nm --format=posix --defined-only --extern-only: name type value [size].
    return {parts[0] for line in text.splitlines()
            if len(parts := line.split()) >= 3 and len(parts[1]) == 1 and parts[1] in 'ABCDGRSTVW'}


def compile_command(kernel, out):
    return ['make', '--keep-going', '-C', str(kernel), 'O=' + str(out),
            'ARCH=arm', 'CROSS_COMPILE=arm-linux-gnueabi-', '-j4', *OBJECTS]


def run_probe(kernel, out, work, review, report, lifetime_edits=None):
    check_config((out / '.config').read_text())
    with (out / 'vmlinux').open('rb') as stream:
        header = stream.read(20)
    if (len(header) != 20 or header[:6] != b'\x7fELF\x01\x01'
            or struct.unpack_from('<HH', header, 16) != (2, 40)):
        raise ValueError('Expected actual ELF32 EM_ARM executable vmlinux')
    objects = [safe_path(out, name) for name in OBJECTS]
    if any(path.exists() or path.is_symlink() for path in objects):
        raise ValueError('Probe objects already exist; use a fresh built output')
    before = baseline(out)
    report['baseline_before_sha256'] = before
    candidate = review['candidate']
    source = {'id': 'qtaguid', 'repository': candidate['repository'],
              'commit': candidate['commit'],
              'files': [{'target': row['path'], 'blob': row['git_blob']} for row in candidate['files']]}
    prepared = work / 'source'
    prepare(source, prepared)
    report['verified_source_files'] = candidate['files']
    environment = build_environment(os.environ)
    try:
        with staged_sources(kernel, prepared, candidate['files']):
            if lifetime_edits is not None:
                if any(row['file'] != 'net/netfilter/xt_qtaguid.c' for row in lifetime_edits):
                    raise ValueError('Lifetime probe edits must only touch staged xt_qtaguid.c')
                report['candidate_lifetime_source_edits'] = apply(kernel, lifetime_edits)
                report['candidate_detach_patch_applied_to_isolated_sources'] = True
            result = subprocess.run(compile_command(kernel, out), stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, timeout=600, env=environment)
            text = result.stdout.decode('utf-8', errors='backslashreplace')
            report.update(compile_exit_code=result.returncode, diagnostics=diagnostics(text))
            report.update(distinct_compiler_errors(text))
            if result.returncode:
                return
            report['objects'] = []
            for name, path in zip(OBJECTS, objects):
                parsed = module_metadata(path.read_bytes())
                report['objects'].append({'path': name, 'architecture': parsed['architecture'],
                                          'bytes': path.stat().st_size, 'sha256': digest_file(path)})
            combined = work / 'qtaguid-built-in-probe.o'
            linked = subprocess.run(['arm-linux-gnueabi-ld', '-r', '-o', str(combined),
                                     *map(str, objects)], stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, env=environment)
            report['relocatable_link_exit_code'] = linked.returncode
            if linked.returncode:
                report['relocatable_link_diagnostics'] = diagnostics(linked.stdout.decode('utf-8', errors='backslashreplace'))
                return
            parsed = module_metadata(combined.read_bytes())
            defined = subprocess.check_output(['arm-linux-gnueabi-nm', '--format=posix',
                                               '--defined-only', '--extern-only', str(out / 'vmlinux')],
                                              env=environment).decode('ascii')
            imports = parsed['undefined_global_or_weak_symbols']
            missing = sorted(set(imports) - defined_global_symbols(defined))
            report.update(combined_object_sha256=digest_file(combined),
                          compiled_ARM32_builtin_objects=True,
                          undefined_combined_object_import_count=len(imports),
                          imports_missing_from_actual_vmlinux=missing,
                          static_symbol_name_resolution_pass=not missing,
                          static_symbol_check_limit='Name availability for a prospective built-in link, not module CRCs, full vmlinux integration or runtime semantics.')
    finally:
        after = baseline(out)
        report['baseline_after_sha256'] = after
        report['baseline_build_files_unchanged'] = before == after
        report['staged_source_files_removed'] = all(not (kernel / name).exists() for name in SOURCE_FILES)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--lifetime-edits', type=Path, help='Optional exact candidate detach edits, isolated staged sources only')
    args = parser.parse_args()
    review = json.loads((ROOT / 'config/stock-arm32-qtaguid-source-review.json').read_text())
    report = {'scope': 'Isolated real QTAGUID built-in object compile probe; NOT enabled or linked into the kernel image.',
              'repository': review['candidate']['repository'], 'commit': review['candidate']['commit'],
              'enabled_in_candidate_kernel': False, 'linked_into_candidate_kernel': False,
              'lifecycle_fix_applied': False,
              'candidate_detach_patch_applied_to_isolated_sources': False,
              'lifecycle_fix_validated': False, 'runtime_tested': False, 'ready_for_flash': False}
    try:
        edits = json.loads(args.lifetime_edits.read_text()) if args.lifetime_edits else None
        run_probe(args.kernel.resolve(), args.out.resolve(), args.work.resolve(), review, report, edits)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        report['error'] = type(error).__name__ + ': ' + str(error)
    report['object_probe_passed'] = (report.get('compiled_ARM32_builtin_objects') is True
                                     and report.get('static_symbol_name_resolution_pass') is True
                                     and report.get('baseline_build_files_unchanged') is True
                                     and report.get('staged_source_files_removed') is True
                                     and 'error' not in report)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2) + '\n')
    if not report['object_probe_passed']:
        message = report.get('error', report.get('distinct_compiler_errors', report.get('imports_missing_from_actual_vmlinux', 'probe failed')))
        print('::error title=QTAGUID isolated object probe::' + json.dumps(message).replace('%', '%25'))
        raise SystemExit(1)


if __name__ == '__main__':
    main()
