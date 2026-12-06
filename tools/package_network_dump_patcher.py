#!/usr/bin/env python3
"""Bundle offline patcher + board geometry + resource-only overlay, no stock code."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
from network_dump_patch import validate_overlay


def package(output, overlay_path):
    root = Path(__file__).resolve().parents[1]
    data = overlay_path.read_bytes()
    validate_overlay(data)
    source = (root/'tools/patch_lineage_network_dump.py').read_text()
    helper = (root/'tools/prepare_mt7668_ap0_candidate.py').read_text().split('\ndef main():', 1)[0]
    helper = helper.replace('def patch(data):', 'def patch_ap0_service(data):')
    network = (root/'tools/network_dump_patch.py').read_text()
    marker = 'from prepare_mt7668_ap0_candidate import patch as patch_ap0_service'
    if network.count(marker) != 1:
        raise ValueError('Unexpected network helper imports')
    network = network.replace(marker, helper)
    marker = 'from network_dump_patch import patch_network_vendor, validate_overlay'
    if source.count(marker) != 1:
        raise ValueError('Unexpected patcher helper imports')
    source = source.replace(marker, network)
    layout = json.loads((root/'config/stock-emmc-layout.json').read_text())
    for marker, value in [('BUNDLE_LAYOUT = None', 'BUNDLE_LAYOUT = '+repr(layout)),
                          ('BUNDLE_OVERLAY = None', 'BUNDLE_OVERLAY = '+repr(base64.b64encode(data).decode()))]:
        if source.count(marker) != 1:
            raise ValueError('Unexpected bundle marker')
        source = source.replace(marker, value)
    compile(source, str(output), 'exec')
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open('x', encoding='utf-8', newline='\n') as stream:
        stream.write(source)
    return hashlib.sha256(output.read_bytes()).hexdigest()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--overlay', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    print(package(args.output, args.overlay)+'  '+args.output.name)
