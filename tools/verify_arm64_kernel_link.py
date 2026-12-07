#!/usr/bin/env python3
"""Fail-closed ELF/CRC checks for a reference build, never flash approval."""
import argparse
import hashlib
import json
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[1]


def fingerprint(path):
    return {'sha256': hashlib.sha256(path.read_bytes()).hexdigest(), 'size_bytes': path.stat().st_size}


def parse_symvers(path):
    exports = {}
    for line in path.read_text().splitlines():
        columns = line.split()
        if len(columns) < 3:
            raise ValueError('Malformed Module.symvers')
        crc, symbol = int(columns[0], 16), columns[1]
        if symbol in exports and exports[symbol] != crc:
            raise ValueError('Conflicting symbol CRC: '+symbol)
        exports[symbol] = crc
    if 'module_layout' not in exports:
        raise ValueError('Module.symvers has no module_layout CRC')
    return exports


def check_versions(data, exports):
    # Linux 4.9 struct modversion_info is 64 bytes: unsigned long + name.
    # Only the verified little-endian ARM64 module format is accepted here.
    if not data or len(data) % 64:
        raise ValueError('Missing or malformed module version records')
    seen = set()
    for offset in range(0, len(data), 64):
        crc = struct.unpack_from('<Q', data, offset)[0]
        name = data[offset+8:offset+64].split(b'\0', 1)[0].decode('ascii')
        if name in seen or name not in exports or crc != exports[name]:
            raise ValueError('Unmatched/duplicate module CRC: '+name)
        seen.add(name)
    if 'module_layout' not in seen:
        raise ValueError('Module lacks kernel layout CRC')
    return seen


def check_vmlinux(elf, relocatable):
    if elf.elfclass != 64 or not elf.little_endian or elf['e_machine'] != 'EM_AARCH64':
        raise ValueError('vmlinux is not little-endian AArch64')
    # ARM64 RANDOMIZE_BASE selects RELOCATABLE; its real kernel ELF is ET_DYN.
    allowed = ('ET_EXEC', 'ET_DYN') if relocatable else ('ET_EXEC',)
    if elf['e_type'] not in allowed:
        raise ValueError('vmlinux ELF type does not match kernel relocation config: '+str(elf['e_type']))
    segments = list(elf.iter_segments())
    if any(s['p_type'] == 'PT_INTERP' for s in segments):
        raise ValueError('Userspace interpreter in kernel ELF')
    entry = elf['e_entry']
    if not any(s['p_type'] == 'PT_LOAD' and s['p_flags'] & 1 and
               s['p_vaddr'] <= entry < s['p_vaddr']+s['p_memsz'] for s in segments):
        raise ValueError('Kernel entry is outside executable load segments')
    return {'elf_bits': 64, 'machine': 'EM_AARCH64', 'elf_type': elf['e_type'],
            'relocatable_config': relocatable, 'executable_entry_checked': True}


def inspect_module(path, release, exports, expected_aliases):
    from elftools.elf.elffile import ELFFile
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        if not (elf.elfclass == 64 and elf.little_endian and elf['e_machine'] == 'EM_AARCH64'
                and elf['e_type'] == 'ET_REL'):
            raise ValueError('Not an ARM64 kernel module: '+path.name)
        modinfo = elf.get_section_by_name('.modinfo')
        if modinfo is None:
            raise ValueError('Not a linked module: missing .modinfo')
        info = modinfo.data().decode().split('\0')
        vermagic = next((s[9:] for s in info if s.startswith('vermagic=')), '')
        if not vermagic.startswith(release+' ') or 'modversions' not in vermagic.split():
            raise ValueError('vermagic mismatch: '+path.name)
        aliases = [s[6:] for s in info if s.startswith('alias=')]
        if not set(expected_aliases).issubset(aliases):
            raise ValueError('Expected device aliases absent: '+path.name)
        if not any(s.startswith('license=') for s in info):
            raise ValueError('Module license metadata missing')
        section = elf.get_section_by_name('__versions')
        versions = check_versions(section.data() if section else b'', exports)
        symbols = elf.get_section_by_name('.symtab')
        if symbols is None or elf.get_section_by_name('.gnu.linkonce.this_module') is None:
            raise ValueError('Linked module metadata absent')
        imported = {s.name for s in symbols.iter_symbols()
                    if s['st_shndx'] == 'SHN_UNDEF' and s['st_info']['bind'] == 'STB_GLOBAL' and s.name}
        if not imported or not imported.issubset(exports) or not imported.issubset(versions):
            raise ValueError('Unresolved/unversioned kernel imports: '+str(sorted(imported-versions | imported-exports.keys())))
    return {**fingerprint(path), 'elf_bits': 64, 'machine': 'EM_AARCH64',
            'vermagic': vermagic, 'aliases': aliases, 'versioned_symbol_count': len(versions),
            'checked_kernel_import_count': len(imported), 'kernel_symbol_crcs_match': True,
            'board_install_approved': False, 'hardware_tested': False}


def verify(output, wifi, bluetooth, profile):
    from elftools.elf.elffile import ELFFile
    config_file = output/'.config'
    config = set(config_file.read_text().splitlines())
    if not set(profile['required_config']).issubset(config):
        raise ValueError('Required kernel configuration missing')
    if set(profile['forbidden_config']) & config:
        raise ValueError('Forbidden kernel configuration enabled')
    release = (output/'include/config/kernel.release').read_text().strip()
    if not release.endswith(profile['localversion']):
        raise ValueError('Reference-only release suffix missing: '+repr(release))
    image = output/'arch/arm64/boot/Image'
    with image.open('rb') as stream:
        header = stream.read(64)
    if len(header) != 64 or header[56:60] != b'ARM\x64':
        raise ValueError('Invalid ARM64 raw Image header')
    vmlinux = output/'vmlinux'
    with vmlinux.open('rb') as stream:
        elf = ELFFile(stream)
        kernel_elf = check_vmlinux(elf, 'CONFIG_RELOCATABLE=y' in config)
    symvers = output/'Module.symvers'
    exports = parse_symvers(symvers)
    if len(exports) < 1000:
        raise ValueError('Suspiciously incomplete kernel exports')
    report = {'stage': 'P00-reference-link', 'state': 'reference-kernel-and-modules-linked-NOT-FOR-FLASH',
              'kernel_release': release, 'kernel_source_commit': profile['commit'],
              'kernel_config': fingerprint(config_file), 'Image': fingerprint(image),
              'vmlinux': {**fingerprint(vmlinux), **kernel_elf}, 'Module.symvers': fingerprint(symvers),
              'kernel_export_count': len(exports), 'modules': {},
              'board_dt_verified': False, 'android10_runtime_verified': False,
              'hardware_tested': False, 'boot_image_created': False,
              'flash_approved': False, 'new_arm32_build_performed': False}
    for directory, module in zip((wifi, bluetooth), profile['external_modules']):
        report['modules'][module['stage']] = inspect_module(directory/module['filename'], release, exports, module['aliases'])
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('output', 'wifi', 'bluetooth', 'report'):
        parser.add_argument('--'+name, type=Path, required=True)
    args = parser.parse_args()
    profile = json.loads((ROOT/'ports/android10-arm64/kernel/reference.json').read_text())
    try:
        report = verify(args.output, args.wifi, args.bluetooth, profile)
    except Exception as exc:
        failure = {'state': 'reference-link-verification-blocked', 'reason': str(exc),
                   'flash_approved': False, 'hardware_tested': False}
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.with_name('verification-failure.json').write_text(json.dumps(failure, indent=2)+'\n')
        message = str(exc).replace('%', '%25').replace('\r', '%0D').replace('\n', '%0A')
        print('::error title=Reference verification failed::'+message, flush=True)
        raise
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2)+'\n')
    print('::notice title=Reference link verification::'+json.dumps(report, separators=(',', ':')))
