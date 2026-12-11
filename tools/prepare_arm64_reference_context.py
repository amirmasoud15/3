#!/usr/bin/env python3
"""Recover only hash-verified reference kernel files; never package boot.img."""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile

ROOT = Path(__file__).resolve().parents[1]


def extract(package, output, evidence):
    if output.exists():
        raise FileExistsError('Reference output must be new')
    if package.is_symlink() or not package.is_file() or package.stat().st_size > 128*1024**2:
        raise ValueError('Expected bounded reference package')
    verify = evidence['verification']
    wanted = {'Image': verify['Image'], 'Module.symvers': verify['Module.symvers'],
              'kernel-config': verify['kernel_config']}
    contents = {}
    with tarfile.open(package, 'r:gz') as archive:
        for member in archive.getmembers():
            name = member.name.removeprefix('./')
            if name not in wanted:
                continue
            if not member.isfile() or name in contents or member.size != wanted[name]['size_bytes']:
                raise ValueError('Unexpected reference component')
            data = archive.extractfile(member).read()
            if hashlib.sha256(data).hexdigest() != wanted[name]['sha256']:
                raise ValueError('Reference hash mismatch: '+name)
            contents[name] = data
    if set(contents) != set(wanted):
        raise ValueError('Missing reference components')
    output.mkdir(parents=True)
    for name, data in contents.items():
        (output/name).write_bytes(data)
    return {'kernel_release': verify['kernel_release'], 'all_reference_hashes_match': True}


def compression_probe(image, output, boot_sizes):
    data = image.read_bytes()
    if len(data) < 64 or data[56:60] != b'ARMd':
        raise ValueError('Not a raw ARM64 Image')
    compressed = gzip.compress(data, compresslevel=9, mtime=0)
    if gzip.decompress(compressed) != data:
        raise ValueError('Compression round-trip failed')
    if output.exists():
        raise FileExistsError('Compression probe output already exists')
    output.write_bytes(compressed)
    page = boot_sizes['page_size']
    align = lambda n: (n+page-1)//page*page
    # Size model ONLY: a 64-byte legacy wrapper + gzip stream. The ARM64
    # loader/load address/ramdisk/DT boot protocol is deliberately not invented.
    model = page+align(64+len(compressed))+align(boot_sizes['ramdisk_bytes'])+align(boot_sizes['second_bytes'])
    return {'state': 'compression-size-probe-NOT-A-BOOT-IMAGE',
            'raw_image_bytes': len(data), 'gzip_bytes': len(compressed),
            'gzip_sha256': hashlib.sha256(compressed).hexdigest(),
            'roundtrip_verified': True, 'modeled_android_v1_component_bytes': model,
            'stock_boot_partition_bytes': boot_sizes['partition_bytes'],
            'size_model_fits': model <= boot_sizes['partition_bytes'],
            'loader_protocol_verified': False, 'boot_image_created': False,
            'flash_approved': False}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--package', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--reports', type=Path, required=True)
    args = parser.parse_args()
    evidence = json.loads((ROOT/'ports/android10-arm64/kernel-link-evidence.json').read_text())
    print(extract(args.package, args.output, evidence))
    sizes = json.loads((ROOT/'ports/android10-arm64/stock-board-evidence.json').read_text())['boot_component_sizes']
    args.reports.mkdir(parents=True, exist_ok=True)
    result = compression_probe(args.output/'Image', args.reports/'Image.gz-NOT-FOR-FLASH', sizes)
    (args.reports/'compression-probe.json').write_text(json.dumps(result, indent=2)+'\n')
    print('::notice title=Compression size probe::'+json.dumps(result, separators=(',', ':')))
