#!/usr/bin/env python3
"""Inspect real-header AArch64 VPU probe and emulate only clock-config wrapper.

No whole kernel, physical MMIO, syscalls or devices are exposed. Data matches
are reported separately from ordinal/ISO differences; none imply VPU parity.
"""
import argparse
import io
import itertools
import json
from pathlib import Path
import struct

from prepare_p291_vpu import PROFILE, recover, sha

TABLE_NAMES = ('vpu_clk_table', 'vpu_mem_pd_gxl', 'vpu_clk_gate_gxl',
               'vpu_reset_gx', 'vpu_power_gxb', 'vpu_iso_gxb')
WIDTHS = (3, 5, 5, 2, 5, 5)
STOCK_NAMES = (*TABLE_NAMES[:4], 'vpu_hdmi_iso_pre_gxb', 'vpu_hdmi_iso_gxb')


class Probe:
    def __init__(self, raw):
        from elftools.elf.elffile import ELFFile
        elf = ELFFile(io.BytesIO(raw))
        if (elf.elfclass != 64 or not elf.little_endian or elf['e_machine'] != 'EM_AARCH64'
                or elf['e_type'] != 'ET_EXEC'):
            raise ValueError('Expected linked little-endian AArch64 probe')
        if any(s['p_type'] in ('PT_INTERP', 'PT_DYNAMIC') for s in elf.iter_segments()):
            raise ValueError('Probe must be static')
        self.loads = [(s['p_vaddr'], s['p_memsz'], s.data(), s['p_flags'])
                      for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']
        if not self.loads or any(not 0x1000000 <= a < a + n <= 0x80000000 or n > 1024**2
                                 for a, n, _, _ in self.loads):
            raise ValueError('Invalid/big probe load range')
        symbols = elf.get_section_by_name('.symtab')
        if symbols is None: raise ValueError('Need probe symbols')
        self.symbols = {s.name: (s['st_value'], s['st_size']) for s in symbols.iter_symbols()
                        if s['st_shndx'] != 'SHN_UNDEF'}
        self.layout = struct.unpack('<10I', self.symbol('p291_vpu_probe_layout', 40))
        if self.layout[:6] != (10, 20, 27, 6, 2, 2) or self.layout[8:] != (20, 8):
            raise ValueError('Unexpected native table/struct ABI')
        ptrs = struct.unpack('<6Q', self.symbol('p291_vpu_probe_tables', 48))
        self.tables = {}
        for name, width, count, pointer in zip(TABLE_NAMES, WIDTHS, self.layout, ptrs):
            address, size = self.symbols[name]
            if address != pointer or size != width * count * 4:
                raise ValueError('Native table pointer/size mismatch')
            self.tables[name] = [list(row) for row in struct.iter_unpack('<' + 'I' * width, self.read(pointer, size))]

    def read(self, address, size):
        for start, _, raw, _ in self.loads:
            if start <= address and address + size <= start + len(raw):
                return raw[address - start:address - start + size]
        raise ValueError('Read outside file-backed probe')

    def symbol(self, name, size):
        address, length = self.symbols[name]
        if size != length: raise ValueError('Native symbol size mismatch')
        return self.read(address, size)

    def run_config(self, args):
        from unicorn import (Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE,
                             UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC)
        from unicorn.arm64_const import (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
                                        UC_ARM64_REG_X3, UC_ARM64_REG_X4, UC_ARM64_REG_SP,
                                        UC_ARM64_REG_LR)
        u = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        permissions = {}
        for address, size, raw, flags in self.loads:
            permission = ((UC_PROT_READ if flags & 4 else 0) |
                          (UC_PROT_WRITE if flags & 2 else 0) | (UC_PROT_EXEC if flags & 1 else 0))
            for page in range(address & ~4095, (address + size + 4095) & ~4095, 4096):
                permissions[page] = permissions.get(page, 0) | permission
        for page, permission in permissions.items(): u.mem_map(page, 4096, permission)
        for address, _, raw, _ in self.loads: u.mem_write(address, raw)
        stack, stop = 0x300000, 0x10000
        u.mem_map(stack, 65536, UC_PROT_READ | UC_PROT_WRITE)
        u.mem_map(stop, 4096, UC_PROT_READ | UC_PROT_EXEC)
        u.reg_write(UC_ARM64_REG_SP, stack + 65536 - 64)
        u.reg_write(UC_ARM64_REG_LR, stop)
        for reg, value in zip((UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
                               UC_ARM64_REG_X3, UC_ARM64_REG_X4), args):
            u.reg_write(reg, value & 0xffffffff)
        allowed = [self.symbols[name] for name in ('p291_config_probe', 'get_vpu_config') if name in self.symbols]
        done = False
        def code(uc, address, size, _):
            nonlocal done
            if address == stop:
                done = True; uc.emu_stop(); return
            if not any(start <= address < start + length for start, length in allowed):
                raise ValueError('Code execution outside isolated config probe')
        def write(uc, access, address, size, value, _):
            if stack <= address and address + size <= stack + 65536: return
            if not any(start <= address and address + size <= start + length and flags & 2
                       for start, length, _, flags in self.loads):
                raise ValueError('Write outside probe data/stack')
        u.hook_add(UC_HOOK_CODE, code); u.hook_add(UC_HOOK_MEM_WRITE, write)
        u.emu_start(self.symbols['p291_config_probe'][0], 0xffffffffffffffff, timeout=100000, count=2000)
        if not done: raise ValueError('Config probe exceeded execution budget')
        if u.reg_read(UC_ARM64_REG_SP) != stack + 65536 - 64:
            raise ValueError('Config probe did not restore stack')
        packed = u.reg_read(UC_ARM64_REG_X0)
        ret = struct.unpack('<i', struct.pack('<I', packed >> 32))[0]
        return ret, packed & 0xffffffff


def expected_config(level, status, fallback, maximum, node_present):
    if maximum == 0 or maximum > 10 or fallback >= maximum:
        return -22, 0xdead
    if not node_present: return -1, 0xdead
    return 0, fallback if status != 0 or level >= maximum else level


def compare_tables(stock, native):
    result = []
    for stock_name, name in zip(STOCK_NAMES, TABLE_NAMES):
        before, after = stock['tables'][stock_name], native.tables[name]
        if len(before) != len(after): raise ValueError('Table row count differs')
        differences = [{'row': i, 'stock': a, 'reference': b}
                       for i, (a, b) in enumerate(zip(before, after)) if a != b]
        item = {'stock_table': stock_name, 'reference_table': name, 'rows': len(before),
                'raw_rows_equal': not differences, 'differences': differences}
        if name in ('vpu_mem_pd_gxl', 'vpu_clk_gate_gxl'):
            item['register_value_bit_length_columns_equal'] = all(a[1:] == b[1:] for a, b in zip(before, after))
            item['module_id_differences_not_silently_rewritten'] = bool(differences)
        if name in ('vpu_power_gxb', 'vpu_iso_gxb'):
            item['consumer_layout_review_required'] = True
        result.append(item)
    return result


def verify(boot, image):
    profile = json.loads(PROFILE.read_text())
    stock = recover(boot, profile)
    raw = image.read_bytes(); probe = Probe(raw)
    cases = 0
    for args in itertools.product((0, 1, 6, 7, 8, 9, 0xffffffff), (-22, -2, 0),
                                  (0, 3, 7, 8, 9), (0, 1, 4, 8, 10, 11), (0, 1)):
        expected = expected_config(*args)
        actual = probe.run_config(args)
        if actual != expected: raise ValueError('Native clock-config case mismatch: ' + repr(args))
        cases += 1
    return {'scope': 'Pinned stock-image VPU data comparison and isolated fixed config probe; NOT full VPU/board port',
            'native_elf_sha256': sha(raw), 'native_machine': 'EM_AARCH64',
            'target_dt_id': profile['target_dt_id'], 'live_dt_readback_collected': False,
            'stock_match_selects': stock['stock_image_match_selects'],
            'native_layout': {'module_max': probe.layout[6], 'vpu_max': probe.layout[7],
                              'ctrl_struct_bytes': probe.layout[8], 'pointer_bytes': probe.layout[9]},
            'table_comparison': compare_tables(stock, probe),
            'fixed_clock_config_cases_passed': cases,
            'valid_p291_level_7_case': list(probe.run_config((7, 0, 7, 8, 1))),
            'missing_property_fallback_case': list(probe.run_config((0xffffffff, -2, 7, 8, 1))),
            'logging_stubbed_in_probe': True, 'full_kernel_link_verified': False,
            'full_vpu_port_complete': False, 'hardware_tested': False, 'flash_approved': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock-boot', type=Path, required=True)
    parser.add_argument('--native-elf', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    with args.output.open('x') as output:
        output.write(json.dumps(verify(args.stock_boot, args.native_elf), indent=2) + '\n')


if __name__ == '__main__': main()
