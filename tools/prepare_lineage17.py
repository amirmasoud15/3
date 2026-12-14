#!/usr/bin/env python3
"""Prepare a bounded, UNTESTED system-only candidate from a specific public GSI.

No device or stock image is modified. Android/vendor binaries are never executed.
No signature/verity bypass is performed. Device functionality remains untested.
"""
import argparse
import hashlib
import json
import lzma
import os
import posixpath
from pathlib import Path
import re
import resource
import shutil
import struct
import subprocess
from urllib.parse import urlparse
import urllib.request
import xml.etree.ElementTree as ET
import tempfile
import zipfile

from discover_lineage17 import discover
from firmware_intake import load_expected, public_download, read_metadata
from hardware_probe import binder_abi_probe, elf_probe

GIB = 1024**3
MAX_RAW = 8 * GIB
PROPS = ('/build.prop', '/etc/prop.default', '/system/build.prop', '/system/etc/prop.default')


def notice(title, value):
    payload = json.dumps(value, separators=(',', ':'), ensure_ascii=True)
    if len(payload) > 3500:
        raise ValueError('Notice too large')
    print('::notice title=' + title + '::' + payload.replace('%', '%25'), flush=True)


def file_hashes(path):
    hashes = {name: hashlib.new(name) for name in ('md5', 'sha1', 'sha256')}
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(8 * 1024**2), b''):
            for digest in hashes.values():
                digest.update(chunk)
    return {'size': path.stat().st_size, **{name: digest.hexdigest() for name, digest in hashes.items()}}


def download_base(spec, selected, path):
    if selected['filename'] != spec['filename'] or selected['url'] != spec['download_url']:
        raise ValueError('Selected publisher entry differs from the pinned source')
    request = urllib.request.Request(spec['download_url'], headers={'User-Agent': 'StockFirmwareCompatibilityAudit/1.0'})
    with urllib.request.urlopen(request, timeout=120) as response:
        final_host = urlparse(response.geturl()).hostname or ''
        if final_host != 'sourceforge.net' and not final_host.endswith('.sourceforge.net'):
            raise ValueError('Unexpected download redirect host')
        if 'text/html' in response.headers.get('Content-Type', ''):
            raise ValueError('Publisher returned HTML instead of the image')
        count = 0
        with path.open('xb') as output:
            while True:
                chunk = response.read(8 * 1024**2)
                if not chunk:
                    break
                count += len(chunk)
                if count > 2 * GIB:
                    raise ValueError('Compressed source exceeds size budget')
                output.write(chunk)
    hashes = file_hashes(path)
    metadata = selected.get('publisher_metadata', {})
    compared = []
    for key in ('size', 'md5', 'sha1', 'sha256'):
        if key in metadata:
            if metadata[key] != hashes[key]:
                raise ValueError('Publisher source checksum/size mismatch')
            compared.append(key)
    if spec.get('expected_download_sha256') and hashes['sha256'] != spec['expected_download_sha256']:
        raise ValueError('Source changed from the previously pinned acquisition')
    return {**hashes, 'publisher_metadata_compared': compared,
            'publisher_signature_verified': False,
            'source_url': spec['download_url']}


def decompress_xz(source, target):
    decompressor = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=512 * 1024**2)
    size = 0
    with source.open('rb') as stream, target.open('xb') as output:
        while True:
            chunk = stream.read(1024**2)
            if not chunk:
                break
            while True:
                data = decompressor.decompress(chunk, max_length=8 * 1024**2)
                chunk = b''
                size += len(data)
                if size > MAX_RAW:
                    raise ValueError('Decompressed source exceeds size budget')
                output.write(data)
                if decompressor.eof:
                    if decompressor.unused_data or stream.read(1):
                        raise ValueError('Unexpected data after XZ stream')
                    return size
                if decompressor.needs_input:
                    break
    raise ValueError('Incomplete XZ stream')


def run_tool(args, allowed=(0,), timeout=300):
    env = dict(os.environ, LC_ALL='C')
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            timeout=timeout, check=False, env=env)
    if result.returncode not in allowed:
        raise ValueError('Host filesystem tool failed: ' + args[0])
    return result.stdout.decode('utf-8', errors='replace')


def ext_info(path):
    with path.open('rb') as stream:
        stream.seek(1024)
        sb = stream.read(1024)
    if len(sb) != 1024 or sb[56:58] != b'\x53\xef':
        raise ValueError('Expected a raw ext filesystem')
    log_block = struct.unpack_from('<I', sb, 24)[0]
    if log_block > 6:
        raise ValueError('Invalid filesystem block size')
    incompat = struct.unpack_from('<I', sb, 96)[0]
    blocks = struct.unpack_from('<I', sb, 4)[0]
    if incompat & 0x80:
        blocks |= struct.unpack_from('<I', sb, 336)[0] << 32
    fs_bytes = blocks * (1024 << log_block)
    if not 0 < fs_bytes <= path.stat().st_size:
        raise ValueError('Filesystem exceeds the image')
    return {'block_size': 1024 << log_block, 'blocks': blocks,
            'filesystem_bytes': fs_bytes,
            'shared_blocks': bool(struct.unpack_from('<I', sb, 100)[0] & 0x4000)}


def avb_footer(path):
    if path.stat().st_size < 64:
        return None
    with path.open('rb') as stream:
        stream.seek(-64, 2)
        raw = stream.read(64)
    if raw[:4] != b'AVBf':
        return None
    magic, major, minor, original_size, offset, size = struct.unpack_from('>4sIIQQQ', raw)
    if original_size > path.stat().st_size or offset + size > path.stat().st_size - 64:
        raise ValueError('Malformed AVB footer')
    return {'version': [major, minor], 'original_image_size': original_size,
            'vbmeta_offset': offset, 'vbmeta_size': size}


def fstab_system(data, allow_absent=False):
    entries = []
    for line in data.decode('utf-8', errors='strict').splitlines():
        line = line.split('#', 1)[0].strip()
        if not line:
            continue
        fields = line.split()
        if len(fields) >= 5 and fields[1] == '/system':
            entries.append({'mountpoint': fields[1], 'fstype': fields[2],
                            'mount_flags': fields[3].split(','), 'fs_mgr_flags': fields[4].split(',')})
    if not entries and allow_absent:
        return None
    if len(entries) != 1 or entries[0]['fstype'] != 'ext4':
        raise ValueError('One unambiguous ext4 system fstab entry is required')
    entries[0]['verification_requested'] = any(
        flag.split('=', 1)[0] in ('avb', 'verify', 'verifyatboot')
        for flag in entries[0]['fs_mgr_flags'])
    return entries[0]


def recorded_dt_mount_policy():
    policy = json.loads(Path('config/stock-system-mount-policy.json').read_text())
    boot = json.loads(Path('config/stock-boot-profile.json').read_text())
    if (policy['source_boot_sha256'] != boot['boot_sha256'] or
            policy['source_second_sha256'] != boot['second_sha256']):
        raise ValueError('DTB mount-policy provenance does not match stock boot')
    entries = policy['system_entries']
    comparable = [{k: v for k, v in item.items() if k in
                   ('mountpoint', 'fstype', 'mount_flags', 'fs_mgr_flags', 'verification_requested')}
                  for item in entries]
    if len(comparable) != 3 or any(item != comparable[0] for item in comparable):
        raise ValueError('All three stock DTBs must agree on system mount policy')
    return comparable[0]


def vendor_inspection(work, expected):
    event = json.loads(Path(os.environ['GITHUB_EVENT_PATH']).read_text())
    file_id = event.get('inputs', {}).get('stock_vendor_id', '')
    if not isinstance(file_id, str) or not re.fullmatch(r'[A-Za-z0-9_-]{10,200}', file_id):
        entry = recorded_dt_mount_policy()
        return {'system_fstab': entry,
                'mount_policy_source': 'three hash-linked stock boot DTBs; raw-device/runtime policy remains unverified',
                'fstab_sha256': None, 'manifest_target_level': None,
                'stock_vendor_modified': False, 'raw_stock_vendor_in_artifact': False,
                'stock_vendor_downloaded': False}
    directory = work / 'stock'
    public_download(directory, expected, 'vendor.img', file_id)
    image = directory / 'vendor.img'
    fstab = read_metadata(image, '/etc/fstab.amlogic')
    if not fstab:
        raise ValueError('Expected stock fstab is missing')
    entry = fstab_system(fstab, allow_absent=True)
    policy_source = 'hash-verified stock vendor fstab'
    if entry is None:
        entry = recorded_dt_mount_policy()
        policy_source = 'vendor has no system entry; all three hash-linked stock boot DTBs agree'
    manifest = read_metadata(image, '/etc/vintf/manifest.xml')
    if b'<!DOCTYPE' in manifest.upper() or b'<!ENTITY' in manifest.upper():
        raise ValueError('Unsafe manifest')
    root = ET.fromstring(manifest)
    level = root.get('target-level')
    if level is not None and not re.fullmatch(r'[0-9]{1,2}', level):
        raise ValueError('Unexpected VINTF target level')
    return {'system_fstab': entry, 'mount_policy_source': policy_source, 'fstab_sha256': hashlib.sha256(fstab).hexdigest(),
            'manifest_target_level': level, 'stock_vendor_modified': False,
            'raw_stock_vendor_in_artifact': False}


def inspect_vintf(image):
    manifests = (
        '/etc/vintf/manifest.xml', '/etc/manifest.xml',
        '/etc/vintf/manifest/manifest.xml',
        '/system/etc/vintf/manifest.xml', '/system/etc/vintf/manifest/manifest.xml',
    )
    matrices = (
        '/etc/vintf/compatibility_matrix.xml', '/etc/vintf/compatibility_matrix.5.xml',
        '/etc/vintf/compatibility_matrix.6.xml', '/etc/vintf/compatibility_matrix.7.xml',
        '/etc/compatibility_matrix.xml', '/system/etc/vintf/compatibility_matrix.xml',
        '/system/etc/vintf/compatibility_matrix.5.xml', '/system/etc/vintf/compatibility_matrix.6.xml',
    )
    result = {'manifests': {}, 'compatibility_matrices': {}}
    for label, paths in (('manifests', manifests), ('compatibility_matrices', matrices)):
        for path in paths:
            data = read_metadata_resolved(image, path)
            if not data:
                continue
            if b'<!DOCTYPE' in data.upper() or b'<!ENTITY' in data.upper():
                raise ValueError('VINTF XML contains a forbidden DTD/entity')
            root = ET.fromstring(data)
            result[label][path] = {
                'sha256': hashlib.sha256(data).hexdigest(),
                'root_tag': root.tag.split('}')[-1],
                'target_level': root.get('target-level'),
                'hal_count': sum(1 for node in root.iter() if node.tag.split('}')[-1] == 'hal'),
            }
    result['missing_categories'] = []
    if not result['manifests']:
        result['missing_categories'].append('system/framework VINTF manifest not found at supported paths')
    if not result['compatibility_matrices']:
        result['missing_categories'].append('framework compatibility matrix not found at supported paths')
    result['complete_static_inventory'] = not result['missing_categories']
    return result


def read_symlink_target(image, path):
    """Read only a bounded debugfs-reported fast-symlink target for a fixed path."""
    limit = 64 * 1024

    def child_limits():
        resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    with tempfile.TemporaryFile() as output:
        try:
            result = subprocess.run(
                ['debugfs', '-R', f'stat {path}', str(image)],
                stdout=output, stderr=subprocess.DEVNULL, timeout=20,
                check=False, preexec_fn=child_limits,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        if result.returncode:
            return None
        output.seek(0)
        details = output.read(limit).decode('utf-8', errors='replace')
    match = re.search(r'(?m)^\s*Fast link dest: (.+?)\s*$', details)
    if not match:
        return None
    target = match.group(1)
    return target if len(target) <= 256 and re.fullmatch(r'[A-Za-z0-9._+/-]+', target) else None


def resolve_ext_path(image, internal_path):
    """Resolve fixed ext4 paths across a bounded chain of fast symlinks."""
    if not internal_path.startswith('/'):
        return None
    path = posixpath.normpath(internal_path)
    for _ in range(16):
        parts = [part for part in path.split('/') if part]
        changed = False
        for index, component in enumerate(parts):
            prefix = '/' + '/'.join(parts[:index + 1])
            target = read_symlink_target(image, prefix)
            if not target:
                continue
            target_path = target if target.startswith('/') else posixpath.join(posixpath.dirname(prefix), target)
            suffix = parts[index + 1:]
            path = posixpath.normpath(posixpath.join(target_path, *suffix))
            if not path.startswith('/') or path == '/..' or path.startswith('/../'):
                return None
            changed = True
            break
        if not changed:
            return path
    return None


def read_metadata_resolved(image, internal_path):
    path = resolve_ext_path(image, internal_path)
    return read_metadata(image, path) if path else b''


def read_elf_with_links(image, candidates):
    """Read one fixed-path ELF, resolving only bounded, sanitized symlink targets."""
    for initial in candidates:
        path = resolve_ext_path(image, initial) or initial
        seen = set()
        for _ in range(8):
            if path in seen:
                break
            seen.add(path)
            data = read_metadata(image, path)
            info = elf_probe(data)
            if info:
                return path, info
            target = None
            if data:
                try:
                    target = data.decode('ascii').strip()
                except UnicodeDecodeError:
                    pass
            if target is None:
                target = read_symlink_target(image, path)
            if not target or len(target) > 256 or not re.fullmatch(r'[A-Za-z0-9._+/-]+', target):
                break
            path = posixpath.normpath(target if target.startswith('/') else posixpath.join(posixpath.dirname(path), target))
            if not path.startswith('/') or path.startswith('/../') or path == '/..':
                break
    return None, None



def read_runtime_apex_linker(image):
    """Inspect the Android Runtime APEX payload without mounting or executing it."""
    max_apex_bytes = 256 * 1024**2

    def child_limits():
        resource.setrlimit(resource.RLIMIT_FSIZE, (max_apex_bytes, max_apex_bytes))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    def listing_limits():
        resource.setrlimit(resource.RLIMIT_FSIZE, (2 * 1024**2, 2 * 1024**2))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    apex_paths = [
        '/apex/com.android.runtime.release.apex',
        '/apex/com.android.runtime.apex',
        '/system/apex/com.android.runtime.release.apex',
        '/system/apex/com.android.runtime.apex',
        '/system_ext/apex/com.android.runtime.release.apex',
        '/system_ext/apex/com.android.runtime.apex',
        '/product/apex/com.android.runtime.release.apex',
        '/product/apex/com.android.runtime.apex',
        '/system_root/system/apex/com.android.runtime.release.apex',
        '/system_root/system/apex/com.android.runtime.apex',
        '/system_root/system_ext/apex/com.android.runtime.release.apex',
        '/system_root/system_ext/apex/com.android.runtime.apex',
    ]
    # Some Android 10 vendor builds suffix preinstalled APEX package filenames.
    for directory in ('/apex', '/system/apex', '/system_ext/apex', '/product/apex',
                      '/system_root/system/apex', '/system_root/system_ext/apex'):
        resolved_directory = resolve_ext_path(image, directory)
        if not resolved_directory:
            continue
        with tempfile.TemporaryFile() as listing:
            try:
                result = subprocess.run(
                    ['debugfs', '-R', f'ls -l {resolved_directory}', str(image)],
                    stdout=listing, stderr=subprocess.DEVNULL, timeout=20,
                    check=False, preexec_fn=listing_limits,
                )
                if result.returncode == 0:
                    listing.seek(0)
                    text = listing.read(2 * 1024 * 1024).decode('ascii', errors='ignore')
                    for name in re.findall(r'(?m)(?:^|\s)(com\.android\.runtime[\w.@+-]*\.apex)$', text):
                        apex_paths.append(resolved_directory.rstrip('/') + '/' + name)
            except (OSError, subprocess.TimeoutExpired):
                pass
    apex_paths = tuple(dict.fromkeys(apex_paths))
    scan = []
    for apex_path in apex_paths:
        resolved_apex = resolve_ext_path(image, apex_path)
        if not resolved_apex:
            scan.append('invalid-path')
            continue
        with tempfile.TemporaryDirectory(prefix='lineage17-apex-') as temp_dir:
            archive_path = Path(temp_dir) / 'runtime.apex'
            try:
                result = subprocess.run(
                    ['debugfs', '-R', f'dump {resolved_apex} {archive_path}', str(image)],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=45,
                    check=False, preexec_fn=child_limits,
                )
            except (OSError, subprocess.TimeoutExpired):
                scan.append('missing')
                continue
            if result.returncode or not archive_path.is_file():
                scan.append('missing')
                continue
            if archive_path.stat().st_size > max_apex_bytes:
                scan.append('apex-oversize')
                continue
            payload_path = Path(temp_dir) / 'apex_payload.img'
            try:
                with zipfile.ZipFile(archive_path) as package:
                    info = package.getinfo('apex_payload.img')
                    if info.file_size > max_apex_bytes:
                        scan.append('payload-oversize')
                        continue
                    total = 0
                    with package.open(info) as payload, payload_path.open('xb') as destination:
                        while chunk := payload.read(1024 * 1024):
                            total += len(chunk)
                            if total > max_apex_bytes:
                                raise ValueError('Runtime APEX payload exceeds static inspection limit')
                            destination.write(chunk)
            except KeyError:
                scan.append('no-payload-entry')
                continue
            except (OSError, zipfile.BadZipFile, RuntimeError):
                scan.append('invalid-apex')
                continue
            path, elf = read_elf_with_links(payload_path, ('/bin/linker64',))
            if elf:
                return f'{apex_path}!/apex_payload.img:{path}', elf, scan + ['linker-found']
            scan.append('payload-without-linker')
    return None, None, scan


def inspect_android(image, spec=None):
    spec = spec or {
        'userspace_arch': 'a64', 'userspace_elf_bits_required': 32,
        'userspace_elf_machine_required': 40,
    }
    arch = spec.get('userspace_arch', 'a64')
    expected_bits = spec.get('userspace_elf_bits_required', 32)
    expected_machine = spec.get('userspace_elf_machine_required', 40)
    properties, paths = {}, []
    root_properties = read_metadata_resolved(image, '/build.prop')
    if not root_properties:
        raise ValueError('Not the required A-only/non-SAR system filesystem layout')
    allowed = {'ro.build.version.sdk', 'ro.build.version.release', 'ro.lineage.version',
               'ro.product.cpu.abilist', 'ro.product.cpu.abilist32', 'ro.product.cpu.abilist64',
               'ro.build.version.security_patch', 'ro.build.system_root_image'}
    for path in PROPS:
        data = read_metadata_resolved(image, path)
        if data:
            paths.append(path)
        for line in data.decode('utf-8', errors='replace').splitlines():
            key, sep, value = line.partition('=')
            if sep and key.strip() in allowed:
                value = value.strip()
                if len(value) <= 256 and not any(ord(c) < 32 for c in value):
                    properties[key.strip()] = value
    if properties.get('ro.build.version.sdk') != '29' or properties.get('ro.build.version.release') != '10':
        raise ValueError('The source does not declare Android 10 API 29')
    if not properties.get('ro.lineage.version', '').startswith('17.1-'):
        raise ValueError('The source is not the required LineageOS 17.1 base')
    if arch == 'arm64':
        if 'arm64-v8a' not in properties.get('ro.product.cpu.abilist64', '').split(','):
            raise ValueError('AArch64 source must advertise arm64-v8a in abilist64')
        if 'arm64-v8a' not in properties.get('ro.product.cpu.abilist', '').split(','):
            raise ValueError('AArch64 source must advertise arm64-v8a in the primary ABI list')
        library_paths = ('/lib64/libbinder.so', '/system/lib64/libbinder.so')
    else:
        library_paths = ('/lib/libbinder.so', '/system/lib/libbinder.so')
    library_path, library = next(
        ((path, data) for path in library_paths if (data := read_metadata_resolved(image, path))),
        (None, b''),
    )
    elf = elf_probe(library)
    if not elf or elf['bits'] != expected_bits or elf['machine'] != expected_machine:
        raise ValueError(f'Candidate libbinder must be ELF{expected_bits} machine {expected_machine}')
    binder = binder_abi_probe(library) if expected_bits == 32 else {
        'status': 'ELF64/AArch64 static identity; runtime BINDER_VERSION unconfirmed',
        'binder_write_read_ioctl_literals': elf.get('binder_write_read_ioctl_literals', []),
    }
    critical_elfs = {}
    if arch == 'arm64':
        for label, candidates in {
            'linker64': ('/bin/linker64', '/system/bin/linker64', '/bin/linker', '/system/bin/linker',
                          '/apex/com.android.runtime/bin/linker64', '/apex/com.android.runtime/bin/linker',
                          '/system/apex/com.android.runtime/bin/linker64'),
            'app_process64': ('/bin/app_process64', '/system/bin/app_process64',
                              '/bin/app_process', '/system/bin/app_process',
                              '/apex/com.android.runtime/bin/app_process64',
                              '/system/apex/com.android.runtime/bin/app_process64'),
        }.items():
            path, info = read_elf_with_links(image, candidates)
            apex_scan = []
            if not info and label == 'linker64':
                path, info, apex_scan = read_runtime_apex_linker(image)
            if label == 'linker64' and not info:
                critical_elfs[label] = {
                    'status': 'not statically located in system or inspected runtime APEX',
                    'elf64_aarch64_verified': False,
                    'runtime_resolution': 'not tested',
                }
                continue
            if not info or info['bits'] != 64 or info['machine'] != 183:
                detail = '; runtime APEX scan=' + ','.join(apex_scan) if apex_scan else ''
                raise ValueError(f'AArch64 source has an invalid ELF64/AArch64 {label}{detail}')
            critical_elfs[label] = {'path': path, **info}
        zygote_rc_paths = (
            '/etc/init/hw/init.zygote64_32.rc', '/etc/init/init.zygote64_32.rc',
            '/etc/init/hw/init.zygote64.rc', '/etc/init/init.zygote64.rc',
            '/etc/init/hw/init.zygote.rc', '/etc/init/init.zygote.rc',
            '/etc/init/hw/zygote.rc', '/etc/init/zygote.rc',
            '/system/etc/init/hw/init.zygote64_32.rc', '/system/etc/init/hw/init.zygote64.rc',
            '/system/etc/init/hw/init.zygote.rc', '/system/etc/init/zygote.rc',
        )
        zygote_rc = next(((path, read_metadata_resolved(image, path)) for path in zygote_rc_paths
                          if read_metadata_resolved(image, path)), (None, b''))
        if zygote_rc[1] and b'app_process' in zygote_rc[1] and b'zygote' in zygote_rc[1]:
            critical_elfs['zygote_init_rc'] = {'path': zygote_rc[0],
                                               'sha256': hashlib.sha256(zygote_rc[1]).hexdigest(),
                                               'verified': True}
        else:
            critical_elfs['zygote_init_rc'] = {
                'status': 'not found in supported static init RC paths',
                'verified': False,
            }
    vintf = inspect_vintf(image)
    return {'userspace_arch': arch, 'properties': properties, 'property_paths': paths,
            'layout': 'non-SAR A-only', 'libbinder': {'path': library_path, 'elf': elf, 'abi': binder},
            'critical_elfs': critical_elfs, 'vintf_static_inventory': vintf,
            'complete_linker_dependency_and_checkvintf_validation': False}


def make_candidate(raw, target, budget, source_avb, stock):
    before = ext_info(raw)
    verified = stock['system_fstab']['verification_requested']
    if raw.stat().st_size <= budget:
        # Do not strip a valid upstream footer or resize an already fitting image.
        shutil.copyfile(raw, target)
        run_tool(['e2fsck', '-fn', str(target)])
        return {'filesystem_modified': False, 'verification_unresolved': True,
                'reason': 'Source already fits; original bytes and any AVB footer preserved',
                'upstream_avb_footer_preserved': source_avb is not None,
                'actions': ['read-only filesystem check passed'], 'filesystem': before}
    if verified or source_avb is not None:
        raise ValueError('Oversized source has AVB metadata or stock verification flags; refusing AVB/verity surgery')
    shutil.copyfile(raw, target)
    actions = []
    if before['shared_blocks']:
        run_tool(['e2fsck', '-fy', '-E', 'unshare_blocks', str(target)], allowed=(0, 1))
        actions.append('unshared ext4 blocks on working copy')
    run_tool(['e2fsck', '-fy', str(target)], allowed=(0, 1))
    run_tool(['resize2fs', '-M', str(target)])
    after = ext_info(target)
    if after['filesystem_bytes'] > budget:
        raise ValueError('Minimum real filesystem still exceeds the stock system partition')
    with target.open('r+b') as stream:
        stream.truncate(after['filesystem_bytes'])
    run_tool(['e2fsck', '-fn', str(target)])
    actions += ['minimized ext4 working-copy filesystem', 'trimmed file to real filesystem size',
                'read-only final filesystem check passed']
    return {'filesystem_modified': True, 'actions': actions, 'filesystem': ext_info(target),
            'upstream_avb_footer_removed': source_avb is not None,
            'avb_policy': 'No verification flag in inspected stock mount entries; bootloader/runtime verification still unproven',
            'verification_unresolved': True}


def prepare(work, output, spec_path):
    root = Path.cwd().resolve()
    work, output = work.resolve(), output.resolve()
    if work == root or output == root or not work.is_relative_to(root) or not output.is_relative_to(root):
        raise ValueError('Only subdirectories of the repository workspace are accepted')
    if work.exists() or output.exists():
        raise ValueError('Use fresh working and output directories')
    work.mkdir(parents=True)
    output.mkdir(parents=True)
    spec = json.loads(spec_path.read_text())
    report = {'status': 'started', 'source': spec, 'ready_for_flash': False,
              'boot_tested': False, 'hardware_tested': False, 'compiled_from_source': False}
    report_path = output / 'COMPATIBILITY.json'
    try:
        discovery = discover(arch=spec.get('userspace_arch', 'a64'))
        selected = next((c for c in discovery['candidates'] if c['filename'] == spec['filename']), None)
        if not selected:
            raise ValueError('Pinned release is not present in the publisher catalog')
        compressed = work / spec['filename']
        report['download'] = download_base(spec, selected, compressed)
        notice('Lineage source verified', report['download'])
        unpacked = work / 'upstream-unpacked.img'
        decompress_xz(compressed, unpacked)
        with unpacked.open('rb') as stream:
            magic = stream.read(4)
        raw = unpacked
        if magic == b'\x3a\xff\x26\xed':
            with unpacked.open('rb') as stream:
                header = stream.read(28)
            values = struct.unpack('<I4H4I', header)
            if values[1] != 1 or not 0 < values[6] * values[5] <= MAX_RAW:
                raise ValueError('Invalid or oversized Android sparse source')
            raw = work / 'upstream-raw.img'
            run_tool(['simg2img', str(unpacked), str(raw)])
        report['source_raw_size'] = raw.stat().st_size
        report['source_filesystem'] = ext_info(raw)
        report['source_avb_footer'] = avb_footer(raw)
        notice('Lineage source filesystem', {'raw_bytes': report['source_raw_size'],
                                            'filesystem': report['source_filesystem'],
                                            'avb_footer': report['source_avb_footer']})
        report['android'] = inspect_android(raw, spec)
        notice('Lineage Android ABI', report['android'])
        expected = load_expected(Path('config/stock-firmware.json'))
        report['stock'] = vendor_inspection(work, expected)
        notice('Stock system mount policy', report['stock'])
        target = work / 'system-candidate.img'
        report['transformation'] = make_candidate(raw, target, spec['system_partition_budget_bytes'],
                                                  report['source_avb_footer'], report['stock'])
        final_android = inspect_android(target, spec)
        if final_android != report['android']:
            raise ValueError('Android properties/ABI changed during filesystem preparation')
        report['candidate'] = file_hashes(target)
        report['candidate']['fits_user_reported_system_partition'] = target.stat().st_size <= spec['system_partition_budget_bytes']
        report['preservation'] = {'stock_boot_modified': False, 'stock_kernel_modified': False,
                                  'stock_bootloader_modified': False, 'stock_logo_modified': False,
                                  'stock_vendor_modified': False, 'stock_files_copied_into_system': False}
        archive = output / f"system-lineage17.1-{spec['userspace_arch']}-av{selected['variant']}-aonly-UNTESTED.img.xz"
        with target.open('rb') as source, lzma.open(archive, 'xb', preset=1) as dest:
            shutil.copyfileobj(source, dest, 8 * 1024**2)
        report['archive'] = file_hashes(archive)
        report['status'] = 'experimental-system-candidate-created'
        root_note = ('Upstream avS includes superuser; root policy and runtime behavior are not audited.'
                     if selected['variant'] == 'S' else 'Upstream avN is the no-superuser variant.')
        report['remaining_gates'] = ['Stock boot/init and AVB acceptance not runtime-tested',
                                    'Static VINTF inventory only; formal checkvintf and full dependency closure remain',
                                    'No device boot, HDMI/audio/video/Wi-Fi/IR/suspend testing',
                                    root_note,
                                    'Not a USB disk image or USB Burning Tool package']
        if not report['android']['critical_elfs'].get('linker64', {}).get('elf64_aarch64_verified', True):
            report['remaining_gates'].append(
                'AArch64 linker64 was not statically located in the system or inspected runtime APEX; linker ELF/runtime resolution remains unverified')
        if not report['android']['critical_elfs'].get('zygote_init_rc', {}).get('verified', True):
            report['remaining_gates'].append(
                '64-bit zygote init RC was not found at supported static paths; runtime zygote configuration remains unverified')
        if not report['android']['vintf_static_inventory'].get('complete_static_inventory', False):
            report['remaining_gates'].extend(report['android']['vintf_static_inventory']['missing_categories'])
        (output / 'SHA256SUMS').write_text(report['archive']['sha256'] + '  ' + archive.name + '\n')
        architecture_text = 'AArch64/ELF64' if spec['userspace_arch'] == 'arm64' else 'ARM32 + Binder64'
        (output / 'README.fa.md').write_text(
            '# ایمیج system آزمایشی — هنوز فلش نکنید\n\n'
            f"این candidate از منبع غیررسمی LineageOS 17.1 با معماری {architecture_text} تهیه شده است؛ build تازه از سورس نیست. "
            'Android 10/API 29، ABI، وضعیت linker/zygote و inventory ایستای VINTF در COMPATIBILITY.json ثبت شده‌اند؛ '
            'این کنترل‌ها جای تست runtime یا checkvintf کامل را نمی‌گیرند.\n\n'
            'این فایل تصویر system است، نه تصویر دیسک USB و نه بستهٔ USB Burning Tool. '
            'کرنل، boot، بوت‌لودر، لوگو و vendor داخل این artifact نیستند. '
            'هیچ ادعای بوت‌پذیری یا سلامت سخت‌افزاری وجود ندارد.\n\n'
            f"{root_note} این منبع قدیمی و غیررسمی است و ارتقای امنیتی محسوب نمی‌شود. "
            'هیچ دستور نصب خودکار یا دورزدن بررسی صحت ارائه نشده است.\n')
        notice('Lineage candidate created', {'status': report['status'], 'image_bytes': report['candidate']['size'],
                                           'image_sha256': report['candidate']['sha256'],
                                           'archive_sha256': report['archive']['sha256'], 'archive_bytes': report['archive']['size'],
                                           'filesystem_modified': report['transformation']['filesystem_modified'],
                                           'upstream_avb_footer_preserved': bool(report['source_avb_footer']) and not report['transformation']['filesystem_modified'],
                                           'ready_for_flash': False})
    except Exception as error:
        report['status'] = 'blocked-before-candidate-release'
        report['error_type'] = type(error).__name__
        # Locally controlled messages only; do not expose HTTP URLs or Drive IDs.
        safe = str(error)
        report['reason'] = safe if isinstance(error, ValueError) and 'http' not in safe.lower() else 'Download/tool/format failure; inspect stage notices'
        notice('Lineage candidate blocked', {'status': report['status'], 'reason': report['reason']})
        raise
    finally:
        with report_path.open('x') as stream:
            json.dump(report, stream, indent=2)
            stream.write('\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, default=Path('.cache/lineage17-prepare'))
    parser.add_argument('--output', type=Path, default=Path('candidate-output'))
    parser.add_argument('--spec', type=Path, default=Path('config/lineage17-base.json'))
    args = parser.parse_args()
    os.umask(0o077)
    try:
        prepare(args.work, args.output, args.spec)
    except Exception:
        raise SystemExit('Candidate preparation stopped; no verified bootable release is claimed. See stage notices and COMPATIBILITY.json.') from None
