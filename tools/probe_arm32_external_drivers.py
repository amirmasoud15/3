#!/usr/bin/env python3
"""Reproducible, isolated external-module compile probes; never install/load modules.
Public source only. Private stock module ZIP must never be sent to CI.
"""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile
import urllib.request

from arm32_module_inventory import collect
from apply_arm64_kernel_edits import apply
from audit_stock_module_abi import compare_versions, module_metadata
from stock_arm64_kernel import module_metadata_arm64

ROOT = Path(__file__).resolve().parents[1]


def safe_path(root, name):
    path = PurePosixPath(name)
    if path.is_absolute() or '..' in path.parts or not path.parts:
        raise ValueError('Unsafe source path')
    target = root.joinpath(*path.parts)
    if not target.resolve().is_relative_to(root.resolve()):
        raise ValueError('Source path escapes root')
    return target


def git_blob_sha(data):
    return hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest()


def prepare(source, root):
    if root.exists():
        raise ValueError('Probe source root already exists; use a fresh directory')
    root.mkdir(parents=True)
    if 'local_dir' in source:
        is_noop = source.get('noop_compat_stub') is True
        sub_base = 'ports/stock-arm32-droidspaces/noop-modules' if is_noop else 'ports/stock-arm32-droidspaces/real-modules'
        allowed_root = (ROOT / sub_base).resolve()
        raw_dir = PurePosixPath(source['local_dir'])
        if raw_dir.is_absolute() or '..' in raw_dir.parts or not raw_dir.parts:
            raise ValueError('Unsafe local_dir path')
        src_dir = (ROOT / raw_dir).resolve()
        if not src_dir.is_relative_to(allowed_root) or src_dir == allowed_root or not src_dir.is_dir():
            if is_noop:
                raise ValueError('local_dir must resolve to a subdirectory of noop-modules')
            raise ValueError('local_dir is restricted to explicit noop-modules (with noop_compat_stub=true) or real-modules subdirectories')
        local_files = source.get('local_files')
        if not isinstance(local_files, dict) or not local_files:
            raise ValueError('local_dir requires pinned local_files sha256 map')
        discovered = {}
        for item in sorted(src_dir.rglob('*')):
            if item.is_symlink():
                raise ValueError('Symlinks are forbidden in local_dir')
            if item.is_dir():
                continue
            if not item.is_file():
                raise ValueError('Non-regular file in local_dir')
            rel = item.relative_to(src_dir).as_posix()
            discovered[rel] = item
        if set(discovered) != set(local_files):
            raise ValueError('local_files manifest does not match local_dir files')
        for rel, item in discovered.items():
            data = item.read_bytes()
            if hashlib.sha256(data).hexdigest() != local_files[rel]:
                raise ValueError('Pinned local file checksum mismatch: ' + rel)
            path = safe_path(root, rel)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
    elif 'files' in source:
        def fetch_file(row):
            result = subprocess.check_output(['gh', 'api', 'repos/' + source['repository'] + '/git/blobs/' + row['blob']])
            blob = json.loads(result)
            data = base64.b64decode(blob['content'], validate=False)
            if git_blob_sha(data) != row['blob']:
                raise ValueError('Git blob checksum mismatch')
            path = safe_path(root, row['target']);path.parent.mkdir(parents=True, exist_ok=True);path.write_bytes(data)
        targets = [row['target'] for row in source['files']]
        if len(targets) != len(set(targets)):
            raise ValueError('Duplicate source target')
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(fetch_file, source['files']))
    else:
        archive = root.parent / (source['id'] + '.tar.gz')
        url = 'https://codeload.github.com/' + source['repository'] + '/tar.gz/' + source['commit']
        with urllib.request.urlopen(url, timeout=90) as stream, archive.open('xb') as output:
            total = 0
            while chunk := stream.read(1024 * 1024):
                total += len(chunk)
                if total > 128 * 1024**2:
                    raise ValueError('Oversized source archive')
                output.write(chunk)
        if hashlib.sha256(archive.read_bytes()).hexdigest() != source['tar_sha256']:
            raise ValueError('Pinned source archive checksum mismatch')
        with tarfile.open(archive) as tar:
            members = tar.getmembers()
            if sum(m.size for m in members) > 256 * 1024**2:
                raise ValueError('Oversized uncompressed source')
            links = []
            for member in members:
                parts = PurePosixPath(member.name).parts
                if member.name.startswith('/') or '..' in parts:
                    raise ValueError('Unsafe tar member')
                if member.isdir():
                    continue
                if member.issym():
                    links.append(member)
                    continue
                if not member.isfile():
                    raise ValueError('Non-regular source tar member')
                if len(parts) < 2:
                    raise ValueError('Unexpected tar root')
                path = safe_path(root, '/'.join(parts[1:]));path.parent.mkdir(parents=True, exist_ok=True)
                with tar.extractfile(member) as stream:
                    path.write_bytes(stream.read())


            # Preserve internal links after extraction, including upstream dangling example-config links.
            for member in links:
                path = safe_path(root, '/'.join(PurePosixPath(member.name).parts[1:]))
                target = (path.parent / member.linkname).resolve()
                if PurePosixPath(member.linkname).is_absolute() or not target.is_relative_to(root.resolve()) or target == path.resolve():
                    raise ValueError('Unsafe source symlink')
                path.parent.mkdir(parents=True, exist_ok=True)
                path.symlink_to(member.linkname)
    if source.get('extra_files'):
        def fetch_extra(row):
            repo = row.get('repository') or source['repository']
            result = subprocess.check_output(['gh', 'api', 'repos/' + repo + '/git/blobs/' + row['blob']])
            blob = json.loads(result)
            data = base64.b64decode(blob['content'], validate=False)
            if git_blob_sha(data) != row['blob']:
                raise ValueError('Git blob checksum mismatch for extra_file: ' + row['target'])
            path = safe_path(root, row['target'])
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        targets = [row['target'] for row in source['extra_files']]
        if len(targets) != len(set(targets)):
            raise ValueError('Duplicate extra_files target')
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(fetch_extra, source['extra_files']))


def diagnostics(text):
    # Do not publish raw logs, source/config text or arbitrary module strings.
    rows = [line for line in text.splitlines() if any(term in line for term in ('error:', 'Error:', 'undefined!', 'undefined reference', 'No rule to make', 'fatal error:', 'ERROR:', '***'))]
    # Keep initial causes as well as final failures; a repeated error cascade
    # must not hide the first API mismatch behind make summary lines.
    return rows if len(rows) <= 24 else rows[:12] + rows[-12:]


def distinct_compiler_errors(text):
    # Many uses of one obsolete API can otherwise hide a second root cause.
    # Keep the first location for each distinct compiler message, bounded in JSON.
    seen = set()
    rows = []
    for line in text.splitlines():
        if 'error:' not in line:
            continue
        message = line.split('error:', 1)[1].strip()
        if message not in seen:
            seen.add(message)
            rows.append(line)
    return {'distinct_compiler_error_count': len(rows),
            'distinct_compiler_errors': rows[:64],
            'distinct_compiler_errors_omitted': max(0, len(rows) - 64)}


def unresolved_links(text):
    # Decide against the COMPLETE log, never the truncated diagnostic display.
    return [line for line in text.splitlines()
            if 'undefined!' in line or 'undefined reference' in line
            or ('undefined' in line and ('WARNING:' in line or 'ERROR:' in line))]


def build_environment(environment):
    # GitHub credentials are needed to fetch pinned blobs, never by vendor make.
    # This limits inherited secrets; it is not a filesystem/network sandbox.
    allowed = {'PATH', 'HOME', 'LANG', 'LC_ALL', 'TMPDIR', 'KCFLAGS',
               'KBUILD_BUILD_USER', 'KBUILD_BUILD_HOST',
               'KBUILD_BUILD_TIMESTAMP', 'KBUILD_BUILD_VERSION'}
    return {key: value for key, value in environment.items() if key in allowed}


def run_probe(source, directory, kernel, out, arch='arm'):
    if arch not in ('arm', 'arm64'):
        raise ValueError('Unsupported probe arch: ' + str(arch))
    cross = 'aarch64-linux-gnu-' if arch == 'arm64' else 'arm-linux-gnueabi-'
    prepare(source, directory)
    source_edits = apply(directory, source.get('source_edits', []))
    make = ['make', '--keep-going', f'ARCH={arch}', f'CROSS_COMPILE={cross}', '-j4']
    if source['id'] == 'mali':
        command = make + ['-C', str(directory), 'KDIR=' + str(out)] + source.get('make_vars', [])
    else:
        module = directory / source.get('module_subdir', '.')
        command = make + ['-C', str(kernel), 'O=' + str(out), 'M=' + str(module), 'modules'] + source.get('make_vars', [])
        if source['id'] == 'bluetooth':
            command.append('AUTOCONF_H=' + str(out / 'include/generated/autoconf.h'))
        if source['id'] == 'media':
            command.append('EXTRA_CFLAGS=-I' + str(directory / 'drivers/include'))
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=900,
                            env=build_environment(os.environ))
    text = result.stdout.decode('utf-8', errors='backslashreplace')
    row = {'id': source['id'], 'repository': source.get('repository', 'local:' + source.get('local_dir', '')),
           'commit': source.get('commit', 'local-noop-stub' if source.get('noop_compat_stub') else 'local-real-module'),
           'build_exit_code': result.returncode, 'source_edits': source_edits, 'diagnostics': diagnostics(text), 'runtime_tested': False, 'ready_for_flash': False}
    if source.get('noop_compat_stub') is True:
        row['noop_compat_stub'] = True
        if source.get('stub_scope'):
            row['stub_scope'] = source['stub_scope']
    if source.get('prebuilt_objects'):
        row['prebuilt_objects'] = source['prebuilt_objects']
    row.update(distinct_compiler_errors(text))
    if result.returncode == 0:
        row['modules'] = collect(directory, readelf=cross + 'readelf', arch=arch)
        if not row['modules']:
            raise ValueError(f'Successful make produced no {arch.upper()} module')
        # Local check for undefined exports is not hardware/Android ABI approval.
        row['compiled_ARM64_modules' if arch == 'arm64' else 'compiled_ARM32_modules'] = True
        exports = {}
        for symbols in [out / 'Module.symvers'] + sorted(directory.rglob('Module.symvers')):
            for line in symbols.read_text().splitlines():
                parts = line.split()
                if len(parts) >= 2:
                    exports[parts[1]] = '0x%08x' % int(parts[0], 16)
        checks = []
        parse_mod = module_metadata_arm64 if arch == 'arm64' else module_metadata
        for module in row['modules']:
            parsed = parse_mod((directory / module['path']).read_bytes())
            check = compare_versions(parsed['versioned_symbols'], exports)
            checks.append({'module': module['path'], **check})
        row['rebuilt_module_version_checks'] = checks
        row['rebuilt_module_version_checks_pass'] = all(check['static_crc_checks_pass'] for check in checks)
        unresolved = unresolved_links(text)
        row['unresolved_link_diagnostic_count'] = len(unresolved)
        row['unresolved_link_diagnostics'] = unresolved[-18:]
        row['link_checks_pass'] = row['rebuilt_module_version_checks_pass'] and not unresolved
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel', required=True, type=Path)
    parser.add_argument('--out', required=True, type=Path)
    parser.add_argument('--work', required=True, type=Path)
    parser.add_argument('--report', required=True, type=Path)
    parser.add_argument('--arch', choices=('arm', 'arm64'), default='arm')
    parser.add_argument('--profile', type=Path,
                        default=ROOT / 'ports/stock-arm32-droidspaces/external-probes.json')
    args = parser.parse_args()
    profile_path = args.profile if args.profile.is_absolute() else (ROOT / args.profile)
    if str(profile_path.resolve()).startswith(('/dev', '/sys', '/proc')):
        raise SystemExit('profile must be a regular file path')
    profile = json.loads(profile_path.read_text())
    results = []
    for source in profile['sources']:
        try:
            row = run_probe(source, args.work.resolve() / source['id'], args.kernel.resolve(), args.out.resolve(), arch=args.arch)
        except (ValueError, OSError, subprocess.SubprocessError) as error:
            row = {'id': source['id'], 'repository': source.get('repository', 'local:' + source.get('local_dir', '')),
                   'commit': source.get('commit', 'local-noop-stub' if source.get('noop_compat_stub') else 'local-real-module'), 'build_exit_code': -1,
                   'error': type(error).__name__ + ': ' + str(error), 'runtime_tested': False, 'ready_for_flash': False}
            if source.get('noop_compat_stub') is True:
                row['noop_compat_stub'] = True
        results.append(row)
        if row['build_exit_code'] or not row.get('link_checks_pass', False):
            message = source['id'] + ': ' + json.dumps(row.get('diagnostics', row.get('error', 'failed')))
            print('::warning title=External ARM32 probe::' + message.replace('%', '%25'))
    report = {'scope': profile['scope'], 'results': results, 'all_compile_probes_passed': all(row['build_exit_code'] == 0 and row.get('link_checks_pass', False) for row in results),
              'stock_hardware_equivalence_verified': False, 'ready_for_flash': False}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2) + '\n')
    if not report['all_compile_probes_passed']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
