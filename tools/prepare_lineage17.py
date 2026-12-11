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
from pathlib import Path
import re
import shutil
import struct
import subprocess
from urllib.parse import urlparse
import urllib.request
import xml.etree.ElementTree as ET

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


def vendor_inspection(work, expected):
    event = json.loads(Path(os.environ['GITHUB_EVENT_PATH']).read_text())
    file_id = event.get('inputs', {}).get('stock_vendor_id', '')
    if not isinstance(file_id, str) or not re.fullmatch(r'[A-Za-z0-9_-]{10,200}', file_id):
        raise ValueError('A temporarily public stock vendor ID is required for fstab inspection')
    directory = work / 'stock'
    public_download(directory, expected, 'vendor.img', file_id)
    image = directory / 'vendor.img'
    fstab = read_metadata(image, '/etc/fstab.amlogic')
    if not fstab:
        raise ValueError('Expected stock fstab is missing')
    entry = fstab_system(fstab, allow_absent=True)
    policy_source = 'hash-verified stock vendor fstab'
    if entry is None:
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
        entry = comparable[0]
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


def inspect_android(image):
    properties, paths = {}, []
    root_properties = read_metadata(image, '/build.prop')
    if not root_properties:
        raise ValueError('Not the required A-only/non-SAR system filesystem layout')
    allowed = {'ro.build.version.sdk', 'ro.build.version.release', 'ro.lineage.version',
               'ro.product.cpu.abilist', 'ro.product.cpu.abilist32', 'ro.product.cpu.abilist64',
               'ro.build.version.security_patch', 'ro.build.system_root_image'}
    for path in PROPS:
        data = read_metadata(image, path)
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
    library = read_metadata(image, '/lib/libbinder.so')
    elf = elf_probe(library)
    if not elf or elf['bits'] != 32 or elf['machine'] != 40:
        raise ValueError('Candidate libbinder must be ELF32 ARM')
    binder = binder_abi_probe(library)
    if binder.get('binder_struct_bits') != [64]:
        raise ValueError('Candidate Binder64 compiler ABI was not established')
    return {'properties': properties, 'property_paths': paths, 'layout': 'non-SAR A-only',
            'libbinder': {'elf': elf, 'abi': binder}}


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
        discovery = discover()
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
        report['android'] = inspect_android(raw)
        notice('Lineage Android ABI', report['android'])
        expected = load_expected(Path('config/stock-firmware.json'))
        report['stock'] = vendor_inspection(work, expected)
        notice('Stock system mount policy', report['stock'])
        target = work / 'system-candidate.img'
        report['transformation'] = make_candidate(raw, target, spec['system_partition_budget_bytes'],
                                                  report['source_avb_footer'], report['stock'])
        final_android = inspect_android(target)
        if final_android != report['android']:
            raise ValueError('Android properties/ABI changed during filesystem preparation')
        report['candidate'] = file_hashes(target)
        report['candidate']['fits_stock_system_partition'] = target.stat().st_size <= spec['system_partition_budget_bytes']
        report['preservation'] = {'stock_boot_modified': False, 'stock_kernel_modified': False,
                                  'stock_bootloader_modified': False, 'stock_logo_modified': False,
                                  'stock_vendor_modified': False, 'stock_files_copied_into_system': False}
        archive = output / 'system-lineage17.1-a64-aonly-UNTESTED.img.xz'
        with target.open('rb') as source, lzma.open(archive, 'xb', preset=1) as dest:
            shutil.copyfileobj(source, dest, 8 * 1024**2)
        report['archive'] = file_hashes(archive)
        report['status'] = 'experimental-system-candidate-created'
        report['remaining_gates'] = ['Stock boot/init and AVB acceptance not runtime-tested',
                                    'No formal checkvintf or complete ELF dependency test',
                                    'No device boot, HDMI/audio/video/Wi-Fi/IR/suspend testing',
                                    'Upstream S variant contains superuser; stock vendor security defaults remain',
                                    'Not a USB disk image or USB Burning Tool package']
        (output / 'SHA256SUMS').write_text(report['archive']['sha256'] + '  ' + archive.name + '\n')
        (output / 'README.fa.md').write_text(
            '# ایمیج system آزمایشی — هنوز فلش نکنید\n\n'
            'این فایل از یک پایهٔ غیررسمی LineageOS 17.1 مورخ 2021-08-08 تهیه شده، نه build جدید از سورس. '
            'ARM32 + Binder64 و API 29 به‌صورت استاتیک کنترل شده‌اند. '
            'این تصویر دیسک USB نیست و نباید روی دیسک آرمبیان یا کل eMMC نوشته شود.\n\n'
            'کرنل، boot، بوت‌لودر، لوگو و vendor استوک داخل این بسته نیستند و تغییر نکرده‌اند. '
            'این به‌تنهایی تضمین نمی‌کند که boot استوک این system را اجرا کند. '
            'IR و سایر سخت‌افزارها هنوز تست نشده‌اند. فایل COMPATIBILITY.json را بخوانید.\n\n'
            'پایه قدیمی و دارای superuser است؛ محیط تولید یا ارتقای امنیتی محسوب نمی‌شود. '
            'برای اولین تست، دسترسی شبکه و تنظیمات ADB استوک باید جداگانه ممیزی شوند. '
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
