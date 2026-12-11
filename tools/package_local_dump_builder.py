#!/usr/bin/env python3
"""Reproducibly package the local-only builder plus public manifests as ONE file."""
import argparse
import hashlib
import json
from pathlib import Path


def package(output):
    root = Path(__file__).resolve().parents[1]
    config = {name: json.loads((root / 'config' / filename).read_text()) for name, filename in (
        ('layout', 'stock-emmc-layout.json'), ('firmware', 'stock-firmware.json'),
        ('base', 'lineage17-base.json'), ('evidence', 'lineage17-candidate-evidence.json'),
        ('integration', 'android10-integration-profile.json'))}
    source = (root / 'tools/make_lineage_dump.py').read_text()
    helper_import = 'from vendor_adb_hardening import harden_vendor_adb, review_system_integration'
    if source.count(helper_import) != 1:
        raise ValueError('Expected one hardening helper import')
    source = source.replace(helper_import, (root / 'tools/vendor_adb_hardening.py').read_text())
    marker = 'BUNDLE_CONFIG = None'
    if source.count(marker) != 1:
        raise ValueError('Expected one standalone configuration marker')
    source = source.replace(marker, 'BUNDLE_CONFIG = json.loads(' + repr(json.dumps(config, sort_keys=True, separators=(',', ':'))) + ')')
    compile(source, str(output), 'exec')
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open('x', encoding='utf-8', newline='\n') as stream:
        stream.write(source)
    return hashlib.sha256(output.read_bytes()).hexdigest()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    print(package(args.output) + '  ' + args.output.name)
