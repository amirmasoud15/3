#!/usr/bin/env python3
"""Read-only boot/system/vendor integration evidence. No firmware is executed."""
import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
import zlib

from hardware_probe import parse_listing
from make_lineage_dump import download_system, unpack_system
from stock_boot_audit import inflate

LIMIT = 16 * 1024**2
BOOT_SHA = '90e23cfff387d53c78fde95276c24d87a0b6baef3de97cc2241ca37336c13a47'
SAFE_PATH = re.compile(r'/[A-Za-z0-9_./@+${}-]{1,240}')


def ramdisk_entries(data):
    if hashlib.sha256(data).hexdigest() != BOOT_SHA:
        raise ValueError('Stock boot SHA-256 mismatch')
    ks, ka, rs, ra, ss, sa, tags, page, version = struct.unpack_from('<9I', data, 8)
    if data[:8] != b'ANDROID!' or page != 2048 or version != 1:
        raise ValueError('Unexpected stock boot layout')
    offset = page + (ks + page - 1) // page * page
    raw = inflate(data[offset:offset+rs], 64 * 1024**2)
    entries, offset = {}, 0
    while raw[offset:offset+6] in (b'070701', b'070702'):
        header = raw[offset:offset+110]
        if len(header) != 110:
            raise ValueError('Short CPIO header')
        values = [int(header[6+i*8:14+i*8], 16) for i in range(13)]
        size, namesize = values[6], values[11]
        if not 1 <= namesize <= 4096 or offset+110+namesize > len(raw):
            raise ValueError('Invalid CPIO name')
        name = raw[offset+110:offset+110+namesize-1].decode('ascii').removeprefix('./')
        start = (offset+110+namesize+3) & ~3
        if start+size > len(raw):
            raise ValueError('Invalid CPIO size')
        if name == 'TRAILER!!!':
            return entries
        if name in entries or name.startswith('/') or '..' in name.split('/'):
            raise ValueError('Unsafe/duplicate CPIO name')
        entries[name] = {'mode': values[1], 'data': raw[start:start+size]}
        offset = (start+size+3) & ~3
    raise ValueError('Missing CPIO trailer')


def fs(image, path, command='cat'):
    if not (path == '/' or SAFE_PATH.fullmatch(path)) or '..' in path.split('/') or command not in ('cat', 'ls -p', 'stat'):
        raise ValueError('Unsafe read-only debugfs request')
    with tempfile.TemporaryFile() as output:
        subprocess.run(['debugfs', '-R', command+' '+path, str(image)], stdout=output,
                       stderr=subprocess.DEVNULL, check=True, timeout=40)
        output.seek(0)
        data = output.read(LIMIT+1)
        if len(data) > LIMIT:
            raise ValueError('Metadata read exceeds limit: '+path)
        return data


def names(image, directory):
    return parse_listing(fs(image, directory, 'ls -p'))


def elf(data):
    if not data.startswith(b'\x7fELF'):
        return None
    from elftools.elf.elffile import ELFFile
    binary = ELFFile(io.BytesIO(data))
    result = {'bits': binary.elfclass, 'machine': binary['e_machine'], 'needed': []}
    for segment in binary.iter_segments():
        if segment['p_type'] == 'PT_INTERP':
            result['interpreter'] = segment.get_interp_name()
        elif segment['p_type'] == 'PT_DYNAMIC':
            for tag in segment.iter_tags():
                if tag.entry.d_tag == 'DT_NEEDED' and re.fullmatch(r'[A-Za-z0-9_.@+-]{1,128}', tag.needed):
                    result['needed'].append(tag.needed)
    return result


def rc_facts(data):
    exports, imports, commands, services = {}, [], set(), []
    text = data.decode('utf-8', errors='replace')
    lines = [line.split('#', 1)[0].strip() for line in text.splitlines()]
    for line in lines:
        fields = line.split()
        if not fields:
            continue
        if fields[0] == 'export' and len(fields) == 3 and fields[1] in ('BOOTCLASSPATH', 'SYSTEMSERVERCLASSPATH'):
            paths = fields[2].split(':')
            if all(SAFE_PATH.fullmatch(p) for p in paths):
                exports[fields[1]] = paths
        if fields[0] == 'import' and len(fields) == 2 and SAFE_PATH.fullmatch(fields[1]):
            imports.append(fields[1])
        if fields[0] == 'service' and len(fields) >= 3 and re.fullmatch(r'[A-Za-z0-9_.@+-]{1,128}', fields[1]) and SAFE_PATH.fullmatch(fields[2]):
            services.append({'name': fields[1], 'executable': fields[2]})
        if re.fullmatch(r'[a-z_]{1,40}', fields[0]):
            commands.add(fields[0])
    return {'sha256': hashlib.sha256(data).hexdigest(), 'exports': exports, 'imports': imports,
            'commands': sorted(commands), 'services': services,
            'apex_bootstrap_exec': bool(re.search(r'(?m)^\s*exec(?: +[^\n]*)? +/system/bin/apexd +--bootstrap(?:\s|$)', text)),
            'apex_tmpfs_mount': bool(re.search(r'(?m)^\s*mount +tmpfs +tmpfs +/apex(?:\s|$)', text))}


def xml(data):
    if b'<!DOCTYPE' in data.upper() or b'<!ENTITY' in data.upper():
        raise ValueError('Unsafe VINTF XML')
    return ET.fromstring(data)


def analyze(boot, system, vendor=None):
    entries = ramdisk_entries(boot.read_bytes())
    report = {'stock_boot_sha256': BOOT_SHA, 'stock_init': elf(entries['init']['data']),
              'stock_rc': {}, 'candidate_rc': {}, 'candidate_inventory': {}, 'candidate_probes': {},
              'boot_tested': False, 'ready_for_flash': False, 'formal_checkvintf_run': False,
              'full_linker_namespace_resolution_proven': False}
    for path in ('init.rc', 'init.environ.rc', 'init.zygote32.rc', 'init.usb.rc', 'init.usb.configfs.rc'):
        report['stock_rc']['/'+path] = rc_facts(entries[path]['data'])
    for directory in ('/', '/bin', '/etc/init', '/etc/init/hw', '/etc/vintf', '/etc/selinux',
                      '/etc/selinux/mapping', '/etc/init/zygote', '/framework', '/apex', '/phh', '/lib/vndk-28', '/lib/vndk-sp-28'):
        listing = names(system, directory)
        report['candidate_inventory'][directory] = listing
    rc_paths = ['/etc/init/'+name for name in report['candidate_inventory']['/etc/init'] if name.endswith('.rc')]
    rc_paths += ['/etc/init/hw/'+name for name in report['candidate_inventory']['/etc/init/hw'] if name.endswith('.rc')]
    rc_paths += ['/etc/init/zygote/'+name for name in report['candidate_inventory']['/etc/init/zygote'] if name.endswith('.rc')]
    rc_paths += ['/phh/'+name for name in report['candidate_inventory']['/phh'] if name.endswith('.rc')]
    for path in rc_paths:
        report['candidate_rc'][path] = rc_facts(fs(system, path))
    for path in ('/bin/init', '/bin/apexd', '/bin/app_process32', '/bin/linker', '/bin/checkvintf',
                 '/bin/servicemanager', '/bin/hwservicemanager', '/lib/libc.so'):
        data = fs(system, path)
        result = {'size': len(data), 'elf': elf(data)}
        if data:
            result['sha256'] = hashlib.sha256(data).hexdigest()
        if 0 < len(data) < 256 and data.startswith(b'/') and SAFE_PATH.fullmatch(data.decode('ascii', errors='replace').strip()):
            result['symlink_target_candidate'] = data.decode('ascii').strip()
        report['candidate_probes'][path] = result
    classpaths = report['stock_rc']['/init.environ.rc']['exports']
    report['stock_classpaths_missing_in_candidate'] = {}
    for variable, paths in classpaths.items():
        report['stock_classpaths_missing_in_candidate'][variable] = [p for p in paths if not re.search(rb'Inode: +[0-9]+', fs(system, p.removeprefix('/system'), 'stat'))]
    # Report candidate references to /apex and classpath exports without publishing raw rc files.
    report['candidate_classpath_exports'] = {p: facts['exports'] for p, facts in report['candidate_rc'].items() if facts['exports']}
    report['candidate_apex_commands'] = {p: [c for c in f['commands'] if 'apex' in c] for p, f in report['candidate_rc'].items() if any('apex' in c for c in f['commands'])}
    report['candidate_flattened_apex'] = {}
    for name in report['candidate_inventory']['/apex']:
        if name.startswith('com.android.'):
            report['candidate_flattened_apex'][name] = names(system, '/apex/'+name)
    report['candidate_vintf_matrices'] = {}
    for name in report['candidate_inventory']['/etc/vintf']:
        if name.startswith('compatibility_matrix') and name.endswith('.xml'):
            root = xml(fs(system, '/etc/vintf/'+name))
            report['candidate_vintf_matrices'][name] = {'level': root.get('level'), 'type': root.get('type'),
                'required_hal_names': sorted({h.findtext('name', '') for h in root.findall('hal') if h.get('optional') != 'true'})}
    if vendor:
        with vendor.open('rb') as stream:
            stream.seek(-64, 2)
            report['vendor_avb_footer_present'] = stream.read(4) == b'AVBf'
        root = xml(fs(vendor, '/etc/vintf/manifest.xml'))
        report['vendor_vintf'] = {'target_level': root.get('target-level'), 'hal_names': sorted({h.findtext('name', '') for h in root.findall('hal')})}
        version = fs(vendor, '/etc/selinux/plat_sepolicy_vers.txt').strip()
        report['vendor_sepolicy_version'] = version.decode('ascii') if re.fullmatch(rb'[0-9]{1,3}\.[0-9]{1,3}', version) else None
        report['vendor_ir_assets'] = {p: hashlib.sha256(fs(vendor, p)).hexdigest() for p in
            ('/etc/remote.cfg', '/etc/remote.txt', '/etc/init/init.hbg.remote.rc', '/usr/keylayout/Generic.kl') if fs(vendor, p)}
        vendor_bins = names(vendor, '/bin/hw')
        selected = ['/bin/remotecfg', '/lib/egl/libGLES_mali.so', '/lib/hw/gralloc.amlogic.so']
        selected += ['/bin/hw/'+n for n in vendor_bins if re.search('graphics|audio|remotecontrol', n)]
        system_dirs = ('/lib', '/lib/vndk-28', '/lib/vndk-sp-28', '/lib/vndk', '/lib/vndk-sp', '/apex/com.android.runtime/lib/bionic')
        vendor_dirs = ('/lib', '/lib/hw', '/lib/egl')
        providers = {}
        for origin, image, directories in [('vendor', vendor, vendor_dirs), ('system', system, system_dirs)]:
            for directory in directories:
                for name in names(image, directory):
                    providers.setdefault(name, []).append(origin+directory+'/'+name)
        report['vendor_elf_probes'] = {}
        for path in selected:
            info = elf(fs(vendor, path))
            if info:
                report['vendor_elf_probes'][path] = {'elf': info, 'direct_needed_name_candidates': {n: providers.get(n, []) for n in info['needed']}}
    report['security_properties'] = {}
    security_keys = ('ro.secure', 'ro.adb.secure', 'ro.debuggable', 'service.adb.tcp.port',
                     'persist.adb.tcp.port', 'persist.sys.usb.config', 'ro.zygote', 'ro.vndk.version')
    for origin, image in [('system', system), ('vendor', vendor)]:
        if not image:
            continue
        for path in ('/build.prop', '/default.prop', '/etc/prop.default'):
            values = {}
            for line in fs(image, path).decode('utf-8', errors='replace').splitlines():
                key, sep, value = line.partition('=')
                if key.strip() in security_keys and sep and re.fullmatch(r'[A-Za-z0-9_,.-]{1,64}', value.strip()):
                    values[key.strip()] = value.strip()
            if values:
                report['security_properties'][origin+path] = values
    report['stock_init_command_literals'] = {key: key.encode() in entries['init']['data'] for key in
        ('perform_apex_config', 'load_apex_configs', 'apexd.status', 'updatable')}
    report['scope'] = 'Static integration facts, not a full dependency, init-parser, VINTF, AVB or boot acceptance test'
    return report


def emit_report(report):
    raw = json.dumps(report, separators=(',', ':'), sort_keys=True).encode()
    if len(raw) > 120000:
        raise ValueError('Report exceeds evidence limit')
    packed = zlib.compress(raw, 9)
    chunks = [packed[i:i+2200] for i in range(0, len(packed), 2200)]
    if len(chunks) > 8:
        raise ValueError('Compressed report exceeds the eight-annotation budget')
    for i, data in enumerate(chunks):
        item = {'encoding': 'zlib+base64', 'part': i, 'parts': len(chunks), 'sha256': hashlib.sha256(raw).hexdigest(), 'data': base64.b64encode(data).decode()}
        print('::notice title=Android10 integration chunk::'+json.dumps(item, separators=(',', ':')), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--boot', type=Path)
    parser.add_argument('--test-hardening', action='store_true', help='Patch only verified private working vendor; never boot/system')
    args = parser.parse_args()
    work = Path('.cache/android10-integration')
    work.mkdir(parents=True, exist_ok=False)
    config = {n: json.loads((Path('config')/p).read_text()) for n, p in (
        ('base', 'lineage17-base.json'), ('evidence', 'lineage17-candidate-evidence.json'))}
    archive, system = work/'base.img.xz', work/'system.img'
    print('AUDIT STAGE: Downloading pinned system', flush=True)
    for attempt in range(3):
        try:
            download_system(archive, config['base'])
            break
        except (urllib.error.URLError, TimeoutError) as error:
            if archive.exists():
                archive.unlink()
            print('::warning::System download network error attempt '+str(attempt+1)+'; HTTP '+str(getattr(error, 'code', 'unavailable')), flush=True)
            if attempt == 2:
                raise
            time.sleep(10 * (attempt+1))
    unpack_system(archive, system, config['evidence']['records']['Lineage candidate created'])
    print('AUDIT STAGE: Pinned system raw hash verified', flush=True)
    boot = args.boot or work/'boot.img'
    if not args.boot:
        url = 'https://api.github.com/repos/amirmasoud15/2/contents/boot.img?ref=3b1b60e3a8e3cc755685208c300b38e57d9bd5f2'
        print('AUDIT STAGE: Downloading exact public stock boot reference', flush=True)
        headers = {'Accept': 'application/vnd.github.raw+json', 'User-Agent': 'AndroidCompatibilityAudit'}
        if os.environ.get('GH_TOKEN'):
            headers['Authorization'] = 'Bearer '+os.environ['GH_TOKEN']
        req = urllib.request.Request(url, headers=headers)
        for attempt in range(3):
            try:
                with urllib.request.urlopen(req, timeout=90) as response:
                    data = response.read(16777217)
                break
            except (urllib.error.URLError, TimeoutError):
                if attempt == 2:
                    raise
                time.sleep(10 * (attempt+1))
        if len(data) != 16777216 or hashlib.sha256(data).hexdigest() != BOOT_SHA:
            raise ValueError('Public stock boot reference does not match verified stock boot')
        boot.write_bytes(data)
    print('AUDIT STAGE: Stock boot reference ready', flush=True)
    vendor = None
    event = json.loads(Path(os.environ['GITHUB_EVENT_PATH']).read_text())
    file_id = event.get('inputs', {}).get('stock_vendor_id', '')
    if file_id:
        if not re.fullmatch(r'[A-Za-z0-9_-]{10,200}', file_id):
            raise ValueError('Invalid vendor reference')
        from firmware_intake import public_download, load_expected
        public_download(work, load_expected('config/stock-firmware.json'), 'vendor.img', file_id)
        vendor = work/'vendor.img'
    print('AUDIT STAGE: Analyzing init, classpaths, APEX, VINTF and ELF', flush=True)
    report = analyze(boot, system, vendor)
    if args.test_hardening:
        if vendor is None:
            raise ValueError('Verified vendor is required for the real hardening test')
        from make_lineage_dump import tool, preserved_ranges, digest_range
        from vendor_adb_hardening import harden_vendor_adb, review_system_integration
        profile = json.loads(Path('config/android10-integration-profile.json').read_text())
        report['integration_preflight'] = review_system_integration(system, profile, tool)
        original = work/'vendor-original.img'
        vendor.rename(original)
        import shutil
        shutil.copyfile(original, vendor)
        report['hardening_test'] = harden_vendor_adb(vendor, tool)
        if not report['hardening_test']['patches']:
            raise ValueError('Expected audited TCP default was not found in vendor')
        changed = [(p['offset_bytes'], p['size_bytes']) for p in report['hardening_test']['patches']]
        with original.open('rb') as before, vendor.open('rb') as after:
            for offset, size in preserved_ranges(original.stat().st_size, changed):
                if digest_range(before, offset, size) != digest_range(after, offset, size):
                    raise ValueError('Vendor changed outside explicitly recorded TCP data bytes')
        report['hardening_test']['all_other_vendor_bytes_identical'] = True
        report['hardening_test']['patched_vendor_sha256'] = hashlib.sha256(vendor.read_bytes()).hexdigest()
        if harden_vendor_adb(vendor, tool)['patches']:
            raise ValueError('Hardening was not idempotent')
    Path('reports').mkdir(exist_ok=True)
    Path('reports/android10-integration.json').write_text(json.dumps(report, indent=2)+'\n')
    emit_report(report)


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        message = str(error) if type(error) is ValueError else type(error).__name__+' HTTP '+str(getattr(error, 'code', 'unavailable'))
        print('::error::Static integration audit failed: '+message.replace('%', '%25').replace('\n', '%0A').replace('\r', '%0D'))
        raise SystemExit(1) from None
