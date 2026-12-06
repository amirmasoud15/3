#!/usr/bin/env python3
"""Inspect exact stock vendor offline. Never load modules, execute firmware or read userdata."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import time

from audit_android10_compat import fs, emit_report
from firmware_intake import public_download, load_expected, checksums

NAME = re.compile(r'[A-Za-z0-9_.@+-]{1,160}')
RELEVANT = re.compile(r'wifi|wlan|hostap|supplicant|dhd|preload|80211', re.I)
MODULE = re.compile(r'^(?:81|87|88|bcmdhd|dhd|ssv|sprdwl|uwe|wlan_|mt7|mtprealloc).*[.]ko$')
ROOTS = ('/etc/wifi', '/etc/firmware', '/firmware', '/lib/firmware')
SAFE_CONFIG = {'driver', 'interface', 'ctrl_interface', 'ctrl_interface_group',
               'update_config', 'ap_scan', 'p2p_disabled', 'p2p_no_group_iface',
               'country_code', 'ieee80211n', 'ieee80211ac', 'hw_mode', 'channel',
               'wowlan_triggers', 'driver_param', 'ap_max_inactivity'}


def entries(image, directory):
    result = []
    for line in fs(image, directory, 'ls -p').decode('ascii', errors='replace').splitlines():
        fields = line.split('/')
        if len(fields) < 7 or not NAME.fullmatch(fields[5]) or fields[5] in ('.', '..'):
            continue
        try:
            mode = int(fields[2], 8)
            size = int(fields[6] or 0)
        except ValueError:
            continue
        if not 0 <= size <= 1024**3:
            raise ValueError('Unexpected filesystem entry size')
        result.append({'path': directory.rstrip('/')+'/'+fields[5], 'mode': mode, 'bytes': size})
    return sorted(result, key=lambda item: item['path'])


def walk(image, directory, depth=0):
    result = []
    for item in entries(image, directory):
        kind = 'directory' if stat.S_ISDIR(item['mode']) else 'symlink' if stat.S_ISLNK(item['mode']) else 'regular' if stat.S_ISREG(item['mode']) else 'other'
        result.append({'path': item['path'], 'bytes': item['bytes'], 'type': kind})
        if kind == 'directory':
            if depth >= 5:
                raise ValueError('Firmware directory depth exceeds audit budget')
            result.extend(walk(image, item['path'], depth+1))
        if len(result) > 1000:
            raise ValueError('Firmware inventory exceeds audit budget')
    return result


def digest(data):
    return {'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}


def config_facts(data):
    facts = {}
    for line in data.decode('utf-8', errors='replace').splitlines():
        key, sep, value = line.partition('=')
        key, value = key.strip(), value.split('#', 1)[0].strip()
        if sep and key in SAFE_CONFIG and re.fullmatch(r'[A-Za-z0-9_./,:@ +\-=]{0,180}', value):
            facts.setdefault(key, []).append(value)
    return facts


def init_facts(data):
    """Keep startup statements, never SSIDs, passwords or arbitrary configuration text."""
    facts, context = [], ''
    for raw in data.decode('ascii', errors='replace').splitlines():
        line = raw.split('#', 1)[0].strip()
        if line.startswith(('on ', 'service ')):
            context = line
        if not re.fullmatch(r'[A-Za-z0-9_./:$@{}= +,*()\-]{1,350}', line):
            continue
        if re.search(r'password|passphrase|psk|identity|ssid|credential|token', line, re.I):
            continue
        if (RELEVANT.search(line) or RELEVANT.search(context)) and line.startswith((
                'import ', 'service ', 'insmod ', 'exec ', 'write ', 'setprop ', 'start ', 'stop ',
                'disabled', 'oneshot', 'class ', 'user ', 'group ', 'socket ', 'interface ', 'seclabel ',
                'mkdir ', 'chown ', 'chmod ')):
            facts.append({'context': context[:350], 'statement': line})
    return facts[:160]


def literal_refs(data):
    strings = re.findall(rb'[\x20-\x7e]{5,400}', data)
    paths = set()
    for raw in strings:
        text = raw.decode('ascii')
        for path in re.findall(r'/(?:vendor|system|odm|sys/module|data/vendor/wifi|data/misc/wifi)/[A-Za-z0-9_./+\-]{1,190}', text):
            if any(word in path.lower() for word in ('wifi', 'wlan', 'firmware', 'nvram', 'hostap', '.ko', 'dhd', 'fwpath')):
                if '..' not in path.split('/'):
                    paths.add(path)
    return sorted(paths)[:120]


def module_facts(data):
    from elftools.elf.elffile import ELFFile
    elf = ELFFile(io.BytesIO(data))
    result = {'bits': elf.elfclass, 'machine': elf['e_machine'], 'modinfo': {}}
    section = elf.get_section_by_name('.modinfo')
    if section is not None:
        for raw in section.data().split(b'\0'):
            key, sep, value = raw.partition(b'=')
            if sep and key in (b'name', b'vermagic', b'depends', b'firmware') and re.fullmatch(rb'[A-Za-z0-9_./ +,:\-]{0,220}', value):
                result['modinfo'].setdefault(key.decode(), []).append(value.decode())
    return result


def analyze(image):
    inventory = []
    for root in ROOTS:
        inventory.extend(walk(image, root))
    if len(inventory) > 1400:
        raise ValueError('Combined firmware inventory exceeds budget')
    report = {'scope': 'Static stock-vendor firmware, module and init references. Active chipset and hotspot failure are NOT determined.',
              'runtime_chipset_identified': False, 'hotspot_failure_cause_proven': False,
              'stock_files_modified': False, 'firmware_inventory': inventory,
              'init_files': {}, 'wifi_config_facts': {}, 'modules': {}, 'userspace_probes': {},
              'selected_firmware_digests': {}}
    # No link following. Firmware can be a symlink into a read-only image path not inventoried here.
    for item in inventory:
        if item['type'] != 'regular' or item['bytes'] > 16*1024**2:
            continue
        path = item['path']
        if path.endswith(('.conf', '.cfg', '.ini')):
            data = fs(image, path)
            report['wifi_config_facts'][path] = {**digest(data), 'allowlisted_values': config_facts(data)}
        elif len(report['selected_firmware_digests']) < 64:
            report['selected_firmware_digests'][path] = digest(fs(image, path))
    for root in ('/etc/init', '/etc/init/hw'):
        for item in entries(image, root):
            path = item['path']
            if not path.endswith('.rc') or not stat.S_ISREG(item['mode']):
                continue
            data = fs(image, path)
            facts = init_facts(data)
            if facts:
                report['init_files'][path] = {**digest(data), 'startup': facts}
    for item in entries(image, '/lib/modules'):
        path = item['path']
        if stat.S_ISREG(item['mode']) and MODULE.fullmatch(path.rsplit('/', 1)[-1]):
            data = fs(image, path)
            report['modules'][path] = {**digest(data), **module_facts(data), 'literal_paths': literal_refs(data)}
    for root in ('/bin', '/bin/hw', '/lib', '/lib/hw'):
        for item in entries(image, root):
            path = item['path']
            if not stat.S_ISREG(item['mode']) or not RELEVANT.search(path.rsplit('/', 1)[-1]):
                continue
            data = fs(image, path)
            report['userspace_probes'][path] = {**digest(data), 'literal_paths': literal_refs(data)}
    all_paths = sorted({p for group in ('modules', 'userspace_probes') for facts in report[group].values() for p in facts.get('literal_paths', [])})
    report['referenced_vendor_path_presence'] = {}
    for path in all_paths:
        if path.startswith('/vendor/'):
            stat_text = fs(image, path.removeprefix('/vendor'), 'stat')
            report['referenced_vendor_path_presence'][path] = bool(re.search(rb'Inode: +[0-9]+', stat_text))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vendor', type=Path, help='Optional existing raw vendor, still hash-verified')
    args = parser.parse_args()
    work = Path('.cache/wifi-firmware-audit')
    work.mkdir(parents=True, exist_ok=False)
    expected = load_expected('config/stock-firmware.json')
    image = args.vendor
    if image is None:
        inputs = json.loads(Path(os.environ['GITHUB_EVENT_PATH']).read_text()).get('inputs', {})
        file_id = inputs.get('stock_vendor_id', '')
        if not re.fullmatch(r'[A-Za-z0-9_-]{10,200}', file_id):
            raise ValueError('A verified vendor reference is required')
        for attempt in range(3):
            try:
                public_download(work, expected, 'vendor.img', file_id)
                break
            except Exception:
                partial = work/'vendor.img.partial'
                if partial.is_file():
                    partial.unlink()
                if attempt == 2:
                    raise ValueError('Verified vendor download unavailable; private reference not logged') from None
                time.sleep(5*(attempt+1))
        image = work/'vendor.img'
    before = checksums(image, expected['vendor.img'])
    report = analyze(image)
    if checksums(image, expected['vendor.img']) != before:
        raise ValueError('Read-only audit unexpectedly changed its input')
    report['verified_input'] = before
    Path('reports').mkdir(exist_ok=True)
    Path('reports/wifi-firmware-audit.json').write_text(json.dumps(report, indent=2)+'\n')
    emit_report(report)


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        message = str(error) if isinstance(error, ValueError) else type(error).__name__
        print('::error::Wi-Fi static audit failed: '+message.replace('%', '%25').replace('\n', '%0A').replace('\r', '%0D'))
        raise SystemExit(1) from None
