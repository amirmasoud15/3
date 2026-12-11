#!/usr/bin/env python3
"""Combine hash-pinned VPU patches and verify REAL kernel objects, not probes.

The reference g12a configuration is explicitly not a final P291 board config.
No image packaging, device I/O, module installation, or flashing is performed.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / 'ports/android10-arm64/stock-first/p291-vpu-integration.json'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def safe_root(path):
    path = path.expanduser().absolute()
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError('Symlinked work path forbidden')
    path = Path(os.path.abspath(path))
    if any(path.is_relative_to(Path(p)) for p in ('/dev', '/sys', '/proc', '/ddbr')):
        raise ValueError('Protected path forbidden')
    return path


def within(root, name):
    relative = Path(name)
    if relative.is_absolute() or '..' in relative.parts:
        raise ValueError('Unsafe relative path')
    path = root / relative
    if any(p.is_symlink() for p in (path, *path.parents)) or not path.resolve().is_relative_to(root.resolve()):
        raise ValueError('Symlink/escaping source path')
    return path


def prepare(kernel, stock, report, manifest=MANIFEST):
    kernel = safe_root(kernel); report = safe_root(report)
    if report.exists(): raise FileExistsError('Report must be new')
    if report.is_relative_to(kernel): raise ValueError('Report must be outside source')
    spec = json.loads(manifest.read_text())
    if sha(stock) != spec['stock_boot_sha256']: raise ValueError('Stock boot hash mismatch')
    # Check ALL inputs and patch text before the first source mutation.
    for name, digest in spec['unchanged_headers_sha256'].items():
        if sha(within(kernel, name)) != digest: raise ValueError('Pinned header changed: ' + name)
    for stage in spec['patches']:
        patch = within(manifest.parent, stage['patch'])
        if sha(patch) != stage['sha256']: raise ValueError('Pinned patch changed')
        for item in stage['files']:
            if sha(within(kernel, item['file'])) != item['before_sha256']:
                raise ValueError('Pinned source changed/already patched: ' + item['file'])
        subprocess.run(['patch', '--dry-run', '--batch', '--fuzz=0', '-p1', '-i', str(patch.resolve())],
                       cwd=kernel, check=True, capture_output=True, timeout=30)
    for stage in spec['patches']:
        subprocess.run(['patch', '--batch', '--fuzz=0', '-p1', '-i', str(within(manifest.parent, stage['patch']).resolve())],
                       cwd=kernel, check=True, capture_output=True, timeout=30)
    changes = []
    for stage in spec['patches']:
        for item in stage['files']:
            if sha(within(kernel, item['file'])) != item['after_sha256']:
                raise ValueError('Unexpected patched source hash')
            changes.append(item)
    result = {'scope': spec['scope'], 'kernel_commit': spec['kernel_commit'],
              'stock_boot_sha256': spec['stock_boot_sha256'], 'changes': changes,
              'patches': spec['patches'], 'full_kernel_link_verified': False,
              'board_final_config': False, 'hardware_tested': False, 'flash_approved': False}
    report.parent.mkdir(parents=True, exist_ok=True)
    with report.open('x') as out: out.write(json.dumps(result, indent=2) + '\n')
    return result


def inspect_elf(path, required, linked=False):
    from elftools.elf.elffile import ELFFile
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        if (elf.elfclass != 64 or not elf.little_endian or elf['e_machine'] != 'EM_AARCH64' or
                elf['e_type'] not in (('ET_EXEC', 'ET_DYN') if linked else ('ET_REL',))):
            raise ValueError('Wrong kernel ELF architecture/type: ' + str(path))
        table = elf.get_section_by_name('.symtab')
        if table is None: raise ValueError('Kernel ELF symbols required')
        functions = {s.name: s for s in table.iter_symbols()
                     if s['st_info']['type'] == 'STT_FUNC' and s['st_shndx'] != 'SHN_UNDEF' and s['st_size'] > 0}
        if not set(required).issubset(functions):
            raise ValueError('Required real driver function missing: ' + ','.join(sorted(set(required) - functions.keys())))
        if linked:
            for name in required:
                section = elf.get_section(functions[name]['st_shndx'])
                if not section['sh_flags'] & 4: raise ValueError('Linked function is not executable')
        return {'sha256': sha(path), 'bytes': path.stat().st_size, 'machine': 'EM_AARCH64',
                'elf_type': elf['e_type'], 'defined_functions': len(functions),
                'required_functions': {name: functions[name]['st_size'] for name in required}}


def verify(kernel, output, report, feature, linked=False, manifest=MANIFEST):
    spec = json.loads(manifest.read_text()); report = safe_root(report)
    if report.exists(): raise FileExistsError('Report must be new')
    config = (output / '.config').read_text().splitlines()
    if not set(spec['required_config']).issubset(config): raise ValueError('Required real kernel configuration missing')
    option = spec['feature_config']
    expected = option + '=y' if feature else '# ' + option + ' is not set'
    if expected not in config: raise ValueError('Feature gate configuration differs')
    for stage in spec['patches']:
        for item in stage['files']:
            if sha(within(kernel, item['file'])) != item['after_sha256']:
                raise ValueError('Patched source changed before verification')
    objects = {name: inspect_elf(within(output, name), functions) for name, functions in spec['objects'].items()}
    result = {'scope': spec['scope'], 'kernel_commit': spec['kernel_commit'],
              'configuration_sha256': sha(output / '.config'), 'feature_enabled': feature,
              'feature_default': 'n', 'objects': objects, 'real_kernel_headers_used': True,
              'kernel_configuration': 'g12a reference only, NOT final stock-derived P291 board config',
              'board_final_config': False, 'other_board_ports_included': False,
              'full_kernel_link_verified': False, 'full_vpu_port_complete': False,
              'boot_image_created': False, 'hardware_tested': False, 'flash_approved': False}
    if linked:
        required = sorted({name for names in spec['objects'].values() for name in names})
        result['vmlinux'] = inspect_elf(output / 'vmlinux', required, linked=True)
        image = output / 'arch/arm64/boot/Image'
        header = image.read_bytes()[:64]
        if len(header) != 64 or header[56:60] != b'ARM\x64': raise ValueError('Invalid ARM64 Image header')
        result['Image'] = {'sha256': sha(image), 'bytes': image.stat().st_size, 'is_boot_img': False}
        result['full_kernel_link_verified'] = True
    report.parent.mkdir(parents=True, exist_ok=True)
    with report.open('x') as out: out.write(json.dumps(result, indent=2) + '\n')
    # Compact durable GitHub check notice, with no kernel logs interpreted as instructions.
    print('::notice title=P291 real-kernel compile gate::' + json.dumps(result, separators=(',', ':')))
    return result


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel', type=Path, required=True); p.add_argument('--report', type=Path, required=True)
    p.add_argument('--stock-boot', type=Path); p.add_argument('--output', type=Path)
    p.add_argument('--feature', choices=('0', '1'), default='0'); p.add_argument('--linked', action='store_true')
    a = p.parse_args()
    if a.stock_boot:
        prepare(a.kernel, a.stock_boot, a.report)
    else:
        if a.output is None: p.error('--output required for verification')
        verify(a.kernel, a.output, a.report, a.feature == '1', a.linked)
