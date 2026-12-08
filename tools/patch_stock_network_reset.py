#!/usr/bin/env python3
"""Offline STOCK-only network candidate + empty data/cache in a NEW dump FILE.

Raw regular-file input only. No flash/mount/ADB/download commands. Checks first,
then builds only with --build-untested. Original data/cache sectors are not read.
Preserves stock upstream/carrier policy. NOT a hardware STA+AP enabler.
Network activation, original-stock boot and restore compatibility need device tests.
"""
import argparse
import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import tempfile
from make_lineage_dump import open_regular, parse_mpt, digest_range, copy_range, data_policy, fresh_ext4, preserved_ranges, verify_stock, tool
from network_dump_patch import patch_network_vendor, validate_overlay

BUNDLE_CONFIG = None
BUNDLE_OVERLAY = None
CHUNK = 8 * 1024**2
TOOL_VERSION = 'stock-network-reset-3-preserve-stock-upstream'
OVERLAY_WIFI = ['wlan0', 'softap.*', 'wifi_br0', 'wigig0', 'ap0']
# Names known from API28 references only. Unknown OEM types are preserved,
# never relabelled as USB/VPN or removed from the unmodified stock resources.
UPSTREAM_NAMES = {9: 'Ethernet', 1: 'Wi-Fi STA', 7: 'Bluetooth PAN',
                  0: 'Mobile', 4: 'Mobile DUN', 5: 'Mobile HIPRI', 6: 'WiMAX'}
UPSTREAM_MODE = 'preserve-stock-resources'


def configuration():
    if BUNDLE_CONFIG is not None: return BUNDLE_CONFIG
    root = Path(__file__).resolve().parents[1] / 'config'
    return {k: json.loads((root / p).read_text()) for k, p in
            [('layout', 'stock-emmc-layout.json'), ('firmware', 'stock-firmware.json')]}


def safe_output(path):
    path = path.expanduser().absolute()
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError('Symlinked output paths refused')
    path = Path(os.path.abspath(path))
    if any(path.is_relative_to(Path(p)) for p in ('/dev', '/sys', '/proc')):
        raise ValueError('Output must be a regular working directory')
    if path.exists(): raise FileExistsError('Use a NEW output directory; existing files are never overwritten')
    if not path.parent.is_dir(): raise ValueError('Output parent must already exist')
    if not re.fullmatch(r'[A-Za-z0-9_./+-]+', str(path)):
        raise ValueError('Output path must have no spaces/special characters (debugfs safety)')
    return path


def property_sdk(data):
    values = re.findall(rb'^ro\.build\.version\.sdk\s*=\s*([0-9]+)\s*$', data, re.M)
    if len(values) != 1: raise ValueError('Cannot uniquely identify stock Android SDK')
    sdk = int(values[0])
    if sdk not in (28, 29): raise ValueError('Only reviewed Android 9/10 resource conventions are supported')
    return sdk


class FrameworkResourceError(ValueError):
    def __init__(self, message, diagnostic):
        super().__init__(message)
        self.diagnostic = diagnostic


def framework_resource_diagnostic(dump):
    # Bounded, resource-only evidence, not the complete framework dump or any
    # userdata. Preserve qualifier/spec/value context without accepting it.
    lines = dump.splitlines()
    header_pattern = r'^[ \t]*resource[ \t]+0x[0-9a-fA-F]+[ \t]+([^\n]*)'
    parsed = re.findall(header_pattern, dump, re.M)
    exact = [h for h in parsed if re.match(
        r'(?:android:)?array/config_tether_upstream_types\s*:', h)]
    related = [i for i, line in enumerate(lines) if re.search(r'tether[^\n]*upstream', line, re.I)]
    excerpts = []
    for i in related[:12]:
        excerpts.append({'line_1_based': i + 1,
                         'context': '\n'.join(line[:300] for line in lines[max(0, i-2):i+22])[:1800]})
    return {'aapt_resource_dump_sha256': hashlib.sha256(dump.encode('utf-8')).hexdigest(),
            'parsed_resource_header_count': len(parsed),
            'exact_upstream_value_header_count': len(exact),
            'related_upstream_line_count': len(related),
            'related_upstream_excerpts': excerpts,
            'excerpts_truncated': len(related) > 12,
            'interpretation': 'Evidence only. Missing or ambiguous resources still block the build; no fallback is inferred.'}


def resource_variants(dump, kind, name):
    # Actual aapt v1 grammar: config is BEFORE its resource entries and applies
    # until the next config/type/package. Never pick the first matching entry.
    events = list(re.finditer(
        r'(?m)^[ \t]*(?:resource[ \t]+(?P<id>0x[0-9a-fA-F]+)[ \t]+(?P<resource>[^\r\n]+)'
        r'|config[ \t]+(?P<config>[^:\r\n]+):[ \t]*$'
        r'|(?P<reset>(?:type[ \t]+[0-9]+|Package[ \t]+[0-9]+)[^\r\n]*))', dump))
    variants = []; config = None
    for i, event in enumerate(events):
        if event['reset'] is not None: config = None
        if event['config'] is not None:
            raw = event['config'].strip()
            config = 'default' if raw in ('(default)', '()') else raw.strip('()')
        if event['resource'] is None: continue
        if not re.match(r'(?:android:)?' + re.escape(kind + '/' + name) + r'\s*:', event['resource']): continue
        if config is None: raise ValueError('Missing configuration header for resource: ' + name)
        end = events[i+1].start() if i+1 < len(events) else len(dump)
        variants.append({'config': config, 'resource_id': event['id'].lower(),
                         'block': dump[event.start():end]})
    if not variants: raise ValueError('Missing framework resource: ' + name + ' (0 value entries)')
    if len({v['resource_id'] for v in variants}) != 1:
        raise ValueError('Ambiguous resource IDs: ' + name)
    if len({v['config'] for v in variants}) != len(variants):
        raise ValueError('Duplicate framework resource configuration: ' + name)
    return variants


def resource_block(dump, kind, name):
    variants = resource_variants(dump, kind, name)
    if len(variants) != 1 or variants[0]['config'] != 'default':
        raise ValueError('Qualified framework resource needs manual review: ' + name)
    return variants[0]['block']


def integer_array_values(block):
    tokens = re.findall(r'\((?:integer|int)\)\s*(0x[0-9a-fA-F]+|[0-9]+)(?:[ \t]+or[ \t]+([0-9]+))?[ \t]*$', block, re.M)
    entries = re.findall(r'(?m)^\s*#([0-9]+)\s*\(', block)
    counts = re.findall(r'\bCount=([0-9]+)\b', block)
    parents = re.findall(r'\bParent=(0x[0-9a-fA-F]+)', block)
    if (not tokens or len(tokens) != len(entries) or
            [int(i) for i in entries] != list(range(len(entries))) or
            counts != [str(len(tokens))] or len(parents) != 1 or int(parents[0], 16) != 0):
        raise ValueError('Unsupported upstream array format, count, parent or reference; manual review needed')
    values = [int(t, 16) if t.startswith('0x') else int(t) for t, display in tokens]
    if any(display and int(display) != value for (token, display), value in zip(tokens, values)):
        raise ValueError('Inconsistent hex/decimal upstream display')
    if len(set(values)) != len(values): raise ValueError('Duplicate stock upstream types need review')
    return values


def upstream_values(dump):
    # Retained for callers that explicitly require one unqualified array.
    return integer_array_values(resource_block(dump, 'array', 'config_tether_upstream_types'))


def upstream_policy(dump):
    variants = resource_variants(dump, 'array', 'config_tether_upstream_types')
    rows = [{'config': v['config'], 'types': integer_array_values(v['block'])} for v in variants]
    defaults = [v for v in rows if v['config'] == 'default']
    if len(defaults) != 1: raise ValueError('Need exactly one default stock upstream array')
    default = defaults[0]['types']
    # This tool no longer rewrites upstream selection. Without these entries,
    # it cannot claim even resource-level native Wi-Fi/Ethernet upstream support.
    if not {1, 9}.issubset(default):
        raise ValueError('Stock default lacks Wi-Fi/Ethernet upstream entries; separate stock-specific implementation needed')
    return {'mode': UPSTREAM_MODE,
            'stock_default_upstream_types': default,
            'stock_upstream_variants': rows,
            'variant_count': len(rows),
            'uninterpreted_stock_type_ids': sorted({t for v in rows for t in v['types'] if t not in UPSTREAM_NAMES}),
            'stock_order_and_all_qualified_arrays_preserved': True,
            'overlay_overrides_upstream_resource': False,
            'stock_framework_resources_modified': False,
            'new_upstream_types_added': [],
            'stock_default_already_lists_WiFi_and_Ethernet': True,
            'uses_android_tethering_for_DHCP_DNS_forwarding_and_NAT': True,
            'static_IP_DNS_routes_or_iptables_injected': False,
            'framework_carrier_DUN_normalization_not_bypassed': True,
            'radio_HAL_combo_or_firmware_capability_modified': False,
            'STA_AP_simultaneous_operation_proven': False,
            'WiFi_to_hotspot_requires_simultaneous_STA_AP_in_HAL_driver_firmware': True,
            'USB_networking_only_if_Android_exposes_a_supported_upstream_network': True,
            'VPN_sharing_implemented': False, 'internet_quality_based_failover_implemented': False,
            'runtime_upstream_switch_and_internet_delivery_verified': False}


def validate_interface_only_overlay_resources(dump):
    # Exact allowlist: no upstream, carrier policy or capability overrides,
    # including spec-only entries, qualified entries, booleans and extra types.
    names = set(re.findall(r'(?m)^[ \t]*(?:spec[ \t]+)?resource[ \t]+0x[0-9a-fA-F]+[ \t]+(?:[^:\s]+:)?([^:\s]+)\s*:', dump))
    if names != {'array/config_tether_wifi_regexs', 'string/config_ethernet_iface_regex'}:
        raise ValueError('Overlay must contain ONLY interface resources; stock upstream/carrier resources must not be overridden')
    if (resource_values(dump, 'array', 'config_tether_wifi_regexs') != OVERLAY_WIFI or
            resource_values(dump, 'string', 'config_ethernet_iface_regex') != ['eth0']):
        raise ValueError('Compiled overlay interface resources do not match reviewed policy')


def resource_values(dump, kind, name):
    block = resource_block(dump, kind, name)
    strings = re.findall(r'\(string(?:8|16)?\)\s*("(?:[^"\\]|\\.)*")', block)
    if not strings: raise ValueError('Unsupported resource value representation: ' + name)
    try: values = [json.loads(s) for s in strings]
    except ValueError as exc: raise ValueError('Invalid quoted resource string') from exc
    if kind == 'string' and len(values) != 1: raise ValueError('Ambiguous string resource')
    if kind == 'array':
        if len(set(values)) != len(values): raise ValueError('Duplicate array entries need review')
        if any(v not in OVERLAY_WIFI for v in values):
            raise ValueError('Overlay would remove a stock Wi-Fi regex; a stock-specific overlay is needed')
    return values


def review_stock_framework(system, vendor, work, config):
    props = []
    for path in ('/build.prop', '/system/build.prop'):
        data = tool(['debugfs', '-R', 'cat ' + path, str(system)])
        if b'ro.build.version.sdk=' in data: props.append(data)
    if len(props) != 1: raise ValueError('Unexpected stock system filesystem root/build.prop')
    sdk = property_sdk(props[0])
    overlay_sdk = config['overlay_min_sdk']
    if overlay_sdk > sdk: raise ValueError('Overlay requires a newer Android SDK than stock; refusing Android10-only v1.3 overlay')
    framework = []
    for path in ('/framework/framework-res.apk', '/system/framework/framework-res.apk'):
        info = tool(['debugfs', '-R', 'stat ' + path, str(system)])
        if re.search(rb'Type: +regular', info): framework.append(path)
    if len(framework) != 1: raise ValueError('Cannot uniquely locate stock framework-res.apk')
    apk = work / 'framework-res.apk'
    apk.write_bytes(tool(['debugfs', '-R', 'cat ' + framework[0], str(system)]))
    dumped = tool(['aapt', 'dump', '--values', 'resources', str(apk)]).decode('utf-8', errors='strict')
    try:
        wifi = resource_values(dumped, 'array', 'config_tether_wifi_regexs')
        ethernet = resource_values(dumped, 'string', 'config_ethernet_iface_regex')
        if sdk != 28:
            raise ValueError('Upstream selection audit is API28-specific; Android10 automatic upstream policy needs separate review')
        if config.get('upstream_mode') != UPSTREAM_MODE or config.get('overlay_upstream_types') is not None:
            raise ValueError('Need stock-policy-preserving overlay; refusing older upstream-overriding package')
        upstream = upstream_policy(dumped)
    except ValueError as exc:
        raise FrameworkResourceError(str(exc), framework_resource_diagnostic(dumped)) from exc
    fstab = tool(['debugfs', '-R', 'cat /etc/fstab.amlogic', str(vendor)])
    for line in fstab.decode('utf-8').splitlines():
        fields = line.split('#', 1)[0].split()
        if len(fields) >= 5 and fields[1] == '/vendor':
            if any(f.split('=')[0] in ('verify', 'avb', 'verifyatboot') for f in fields[4].split(',')):
                raise ValueError('Stock vendor verification policy requires separate boot review')
    return {'stock_sdk': sdk, 'overlay_min_sdk': overlay_sdk,
            'stock_wifi_regexes_preserved_by_candidate': wifi,
            'old_ethernet_regex': ethernet[0], 'new_ethernet_regex': 'eth0',
            'resource_activation_verified_on_device': False,
            'upstream_policy': upstream}, data_policy(fstab)


def unchanged_source(source, initial):
    now = os.fstat(source.fileno())
    if (initial.st_size, initial.st_mtime_ns, initial.st_ctime_ns, initial.st_ino, initial.st_dev) != (
            now.st_size, now.st_mtime_ns, now.st_ctime_ns, now.st_ino, now.st_dev):
        raise ValueError('Input changed during operation; no final dump released')


def build(source_path, output, config, overlay, create=False):
    output = safe_output(output)
    validate_overlay(overlay)
    if hashlib.sha256(overlay).hexdigest() != config['overlay_sha256']:
        raise ValueError('Overlay package hash mismatch')
    for name in ('debugfs', 'mke2fs', 'tune2fs', 'e2fsck', 'aapt'):
        if not shutil.which(name): raise ValueError('Missing ' + name + '; install e2fsprogs and aapt')
    with open_regular(source_path) as source:
        initial = os.fstat(source.fileno())
        if source.read(2) == b'\x1f\x8b': raise ValueError('Use the original RAW stock .img, not a compressed file')
        source.seek(0)
        parts = parse_mpt(source, config['layout'])
        verify_stock(source, parts, config)
        total = config['layout']['backup_bytes']
        required = 32 * 1024**3 if create else 3 * 1024**3
        if shutil.disk_usage(output.parent).free < required:
            raise ValueError('Need at least %d GiB free on output filesystem' % (required // 1024**3))
        output.mkdir(exist_ok=False)
        report = {'tool_version': TOOL_VERSION, 'status': 'checking', 'input_is_raw_stock_file': True,
                  'upstream_and_concurrency_runtime_verified': False,
                  'input_modified': False, 'original_userdata_read': False, 'original_cache_read': False,
                  'modified_partitions': ['vendor', 'data', 'cache'],
                  'system_boot_kernel_DTB_partition_layout_preserved': True,
                  'network_patch_same_HAL_algorithm_as_v1_3': True,
                  'network_activation_verified_on_stock': False, 'ready_for_flash': False,
                  'device_tested': False, 'device_written': False,
                  'warning': 'PRIVATE TO THIS BOX. Full restore resets all current data to this output. Not a full-chip/eMMC boot-area backup. No flashing commands.'}
        final = output / 'stock-network-reset-UNTESTED.img.gz'
        partial = output / (final.name + '.partial')
        try:
            with tempfile.TemporaryDirectory(prefix='work-', dir=output) as tmp:
                work = Path(tmp)
                images = {}
                for name in ('vendor', 'system'):
                    images[name] = work / (name + '.img')
                    row = parts[name]
                    with images[name].open('xb') as target:
                        copy_range(source, target, row['offset_bytes'], row['size_bytes'], 0)
                report['framework_review'], policies = review_stock_framework(images['system'], images['vendor'], work, config)
                report['fresh_filesystem_policy'] = policies
                # Stage and check the real patch on a PRIVATE vendor clone. Never
                # accepts a hash-mismatched HAL or releases a half-patched dump.
                report['network_patch'] = patch_network_vendor(images['vendor'], overlay, tool)
                unchanged_source(source, initial)
                if not create:
                    report['status'] = 'preflight-passed-no-dump-created'
                    print('Preflight passed; no dump built. Review REPORT.json before --build-untested.', flush=True)
                    return report
                report['status'] = 'building-after-preflight'
                fresh = {}; report['fresh_filesystems'] = {}
                for name in ('data', 'cache'):
                    fresh[name] = work / (name + '.img'); p = policies['/' + name]
                    report['fresh_filesystems'][name] = fresh_ext4(fresh[name], parts[name]['size_bytes'],
                        p['optional_crypto_footer_bytes'], name, reserved_bytes=p['reserved_size_bytes'])
                changed = [(parts[n]['offset_bytes'], parts[n]['size_bytes']) for n in ('vendor', 'cache', 'data')]
                preserved = preserved_ranges(total, changed)
                raw = work / 'dump.img'; report['preserved_ranges'] = []
                with raw.open('x+b') as target:
                    target.truncate(total)
                    # Copy ONLY preserved regions. Original data and cache are
                    # never read, copied, hashed or included in the new output.
                    for offset, size in preserved:
                        copy_range(source, target, offset, size)
                        expected = digest_range(source, offset, size)
                        if digest_range(target, offset, size) != expected:
                            raise ValueError('Preservation failure outside vendor/data/cache')
                        report['preserved_ranges'].append({'offset_bytes': offset, 'size_bytes': size, 'sha256': expected})
                    report['replacement_sha256'] = {}
                    for name, path in [('vendor', images['vendor']), *fresh.items()]:
                        row = parts[name]
                        with path.open('rb') as image:
                            expected = digest_range(image, 0, row['size_bytes'])
                            copy_range(image, target, 0, row['size_bytes'], row['offset_bytes'])
                        if digest_range(target, row['offset_bytes'], row['size_bytes']) != expected:
                            raise ValueError('Replacement readback failed: ' + name)
                        report['replacement_sha256'][name] = expected
                    target.flush(); os.fsync(target.fileno())
                    report['raw_sha256'] = digest_range(target, 0, total)
                print('Preflight passed; empty data/cache and network candidate built. Compressing...', flush=True)
                with raw.open('rb') as stream, partial.open('xb') as target:
                    with gzip.GzipFile(filename='', fileobj=target, mode='wb', compresslevel=1, mtime=0) as archive:
                        shutil.copyfileobj(stream, archive, CHUNK)
                    target.flush(); os.fsync(target.fileno())
                with gzip.open(partial, 'rb') as stream:
                    digest = hashlib.sha256(); count = 0
                    while True:
                        chunk = stream.read(CHUNK)
                        if not chunk: break
                        digest.update(chunk); count += len(chunk)
                if count != total or digest.hexdigest() != report['raw_sha256']:
                    raise ValueError('Gzip full round-trip verification failed')
                unchanged_source(source, initial)
                with partial.open('rb') as stream:
                    report['gzip_sha256'] = digest_range(stream, 0, partial.stat().st_size)
                report.update(raw_bytes=total, gzip_bytes=partial.stat().st_size,
                              status='experimental-stock-network-reset-created-NOT-DEVICE-VALIDATED')
                (output / 'SHA256SUMS').write_text(report['gzip_sha256'] + '  ' + final.name + '\n')
                partial.rename(final)
                print('Created ' + str(final) + '; not device validated; NO RESTORE performed.', flush=True)
        except BaseException as exc:
            report['status'] = 'blocked-no-dump-released'
            report['failure'] = str(exc)[:1500]
            if isinstance(exc, FrameworkResourceError):
                diagnostic_name = 'FRAMEWORK-RESOURCE-DIAGNOSTIC.json'
                (output / diagnostic_name).write_text(json.dumps(exc.diagnostic, indent=2) + '\n')
                report['framework_resource_diagnostic_file'] = diagnostic_name
                print('Framework resource diagnostic saved: ' + str(output / diagnostic_name), flush=True)
            partial.unlink(missing_ok=True)
            raise
        finally:
            (output / 'REPORT.json').write_text(json.dumps(report, indent=2) + '\n')
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', action='version', version=TOOL_VERSION)
    parser.add_argument('--input', required=True, type=Path, help='Original RAW stock backup FILE, never /dev/mmcblk*')
    parser.add_argument('--output', required=True, type=Path, help='NEW directory on external ext4 storage')
    parser.add_argument('--overlay', type=Path, help='Repository mode only; standalone has built-in APK')
    parser.add_argument('--build-untested', action='store_true', help='Run all preflight checks THEN build an experimental new FILE')
    args = parser.parse_args()
    config = configuration()
    if BUNDLE_OVERLAY is None:
        if args.overlay is None: parser.error('Repository mode needs --overlay from the stock overlay CI build')
        overlay = args.overlay.read_bytes()
        metadata = json.loads(args.overlay.with_suffix('.json').read_text())
        config = dict(config, **metadata)
    else:
        if args.overlay is not None: parser.error('Standalone overlay cannot be replaced')
        overlay = base64.b64decode(BUNDLE_OVERLAY, validate=True)
    try:
        build(args.input, args.output, config, overlay, args.build_untested)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print('STOP: ' + str(exc), file=__import__('sys').stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
