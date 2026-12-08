#!/usr/bin/env python3
"""Bundle stock-only reset/network tool; no stock firmware or user data embedded."""
import argparse
import ast
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess
from network_dump_patch import validate_overlay
from patch_stock_network_reset import resource_values, upstream_values, OVERLAY_WIFI, OVERLAY_UPSTREAM_TYPES

ROOT = Path(__file__).resolve().parents[1]
HELPERS = ('open_regular', 'parse_mpt', 'digest_range', 'copy_range', 'tool',
           'parse_reserved_size', 'reserved_block_count', 'data_policy',
           'fresh_ext4', 'preserved_ranges', 'verify_stock')


def package(output, overlay, aapt2):
    data = overlay.read_bytes(); validate_overlay(data)
    badging = subprocess.run([str(aapt2), 'dump', 'badging', str(overlay)], check=True,
                             capture_output=True, timeout=60).stdout.decode()
    sdk = re.findall(r"(?m)^\s*(?:sdkVersion|minSdkVersion):\s*'([0-9]+)'\s*$", badging)
    packages = re.findall(r"(?m)^\s*package:\s+name='([^']+)'", badging)
    if sdk != ['28'] or packages != ['org.arena.boxnetwork.overlay']:
        raise ValueError('Need stock-compatible API28 network overlay, NOT old API29 v1.3 APK; observed badging: ' + repr(badging[:2500]))
    resources = subprocess.run(['aapt', 'dump', '--values', 'resources', str(overlay)],
                               check=True, capture_output=True, timeout=60).stdout.decode()
    resources = resources.replace('org.arena.boxnetwork.overlay:', 'android:')
    if (resource_values(resources, 'array', 'config_tether_wifi_regexs') != OVERLAY_WIFI or
            resource_values(resources, 'string', 'config_ethernet_iface_regex') != ['eth0'] or
            upstream_values(resources) != OVERLAY_UPSTREAM_TYPES):
        raise ValueError('Compiled APK does not contain the exact upstream-aware policy')
    source = (ROOT / 'tools/patch_stock_network_reset.py').read_text()
    original = (ROOT / 'tools/make_lineage_dump.py').read_text()
    definitions = {n.name: ast.get_source_segment(original, n) for n in ast.parse(original).body
                   if isinstance(n, ast.FunctionDef)}
    marker = 'from make_lineage_dump import ' + ', '.join(
        ('open_regular', 'parse_mpt', 'digest_range', 'copy_range', 'data_policy', 'fresh_ext4', 'preserved_ranges', 'verify_stock', 'tool'))
    if source.count(marker) != 1: raise ValueError('Unexpected filesystem helper imports')
    source = source.replace(marker, '\n\n'.join(definitions[name] for name in HELPERS))
    network = (ROOT / 'tools/network_dump_patch.py').read_text()
    helper = (ROOT / 'tools/prepare_mt7668_ap0_candidate.py').read_text().split('\ndef main():', 1)[0]
    helper = helper.replace('def patch(data):', 'def patch_ap0_service(data):')
    marker = 'from prepare_mt7668_ap0_candidate import patch as patch_ap0_service'
    if network.count(marker) != 1: raise ValueError('Unexpected HAL helper import')
    network = network.replace(marker, helper)
    marker = 'from network_dump_patch import patch_network_vendor, validate_overlay'
    if source.count(marker) != 1: raise ValueError('Unexpected network helper import')
    source = source.replace(marker, network)
    config = {k: json.loads((ROOT / 'config' / p).read_text()) for k, p in
              [('layout', 'stock-emmc-layout.json'), ('firmware', 'stock-firmware.json')]}
    config.update(overlay_min_sdk=28, overlay_sha256=hashlib.sha256(data).hexdigest(),
                  overlay_upstream_types=OVERLAY_UPSTREAM_TYPES)
    for marker, value in [('BUNDLE_CONFIG = None', 'BUNDLE_CONFIG = ' + repr(config)),
                          ('BUNDLE_OVERLAY = None', 'BUNDLE_OVERLAY = ' + repr(base64.b64encode(data).decode()))]:
        if source.count(marker) != 1: raise ValueError('Unexpected bundle marker')
        source = source.replace(marker, value)
    compile(source, str(output), 'exec')
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open('x', encoding='utf-8', newline='\n') as stream: stream.write(source)
    return {'standalone_sha256': hashlib.sha256(output.read_bytes()).hexdigest(),
            'overlay_sha256': config['overlay_sha256'], 'overlay_min_sdk': 28,
            'overlay_upstream_types': OVERLAY_UPSTREAM_TYPES,
            'STA_AP_concurrency_proven': False, 'runtime_internet_delivery_verified': False,
            'contains_stock_firmware': False, 'contains_device_backup': False,
            'device_tested': False, 'ready_for_flash': False}


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output', type=Path, required=True); p.add_argument('--overlay', type=Path, required=True)
    p.add_argument('--aapt2', type=Path, required=True)
    a = p.parse_args(); print(json.dumps(package(a.output, a.overlay, a.aapt2), sort_keys=True))
