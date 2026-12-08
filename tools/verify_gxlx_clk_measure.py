#!/usr/bin/env python3
"""Offline clock-measure ARM32 vs AArch64 function/table validation.

Only isolated selected function ranges execute in Unicorn, with fake registers,
fixed return hooks and instruction budgets. No kernel guest, physical MMIO,
host syscalls, device access or real clock-frequency proof is provided.
"""
import argparse
import io
import json
from pathlib import Path
import struct

from audit_stock_first_arm64 import stock_authority
from port_gxlx_clk_measure import PROFILE, SOURCE, HEADER, recover, sha, render

MMIO = 0x200000
STACK = 0x300000
EXIT = 0x10000


def probe_source(kernel, profile, labels):
    source = (kernel / SOURCE).read_text()
    start = source.index('static unsigned int gxbb_clk_util_clk_msr(')
    end = source.index('static unsigned int meson_clk_util_ring_msr(', start)
    body = source[start:end]
    if sha(body.encode()) != profile['reference_measure_function_sha256']:
        raise ValueError('Reference measurement algorithm changed')
    if (kernel / HEADER).read_text() != render(labels):
        raise ValueError('Generated clock mux header differs from exact stock recovery')
    return '''#define NULL ((void *)0)
#define ARRAY_SIZE(x) (sizeof(x)/sizeof((x)[0]))
static volatile unsigned int *msr_clk_reg0 = (void *)0x200000;
static volatile unsigned int *msr_clk_reg2 = (void *)0x200004;
#define readl_relaxed(p) (*(volatile unsigned int *)(p))
#define writel_relaxed(v,p) (*(volatile unsigned int *)(p) = (v))
''' + body + '''
struct meson_clkmsr_data {
 const char * const *clk_table;
 unsigned int table_size;
 unsigned int (*clk_msr_function)(unsigned int clk_mux);
};
''' + render(labels) + '''
unsigned int native_measure(unsigned int mux) {
 return gxlx_clk_measure_data.clk_msr_function(mux);
}
const struct meson_clkmsr_data *probe_data(void) {return &gxlx_clk_measure_data;}
'''


class NativeImage:
    def __init__(self, data, labels):
        from elftools.elf.elffile import ELFFile
        elf = ELFFile(io.BytesIO(data))
        if elf.elfclass != 64 or not elf.little_endian or elf['e_machine'] != 'EM_AARCH64' or elf['e_type'] != 'ET_EXEC':
            raise ValueError('Expected a linked little-endian AArch64 static executable probe')
        if any(segment['p_type'] in ('PT_INTERP', 'PT_DYNAMIC') for segment in elf.iter_segments()):
            raise ValueError('Dynamic probe is forbidden')
        self.segments = [(s['p_vaddr'], s['p_memsz'], s.data()) for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']
        if not self.segments or any(size > 1024**2 or addr < 0x1000000 or addr + size > 0x80000000 for addr, size, _ in self.segments):
            raise ValueError('Probe load ranges outside bounded sandbox')
        symbols = elf.get_section_by_name('.symtab')
        if symbols is None:
            raise ValueError('Probe needs symbols')
        self.symbols = {s.name: (s['st_value'], s['st_size']) for s in symbols.iter_symbols() if s['st_shndx'] != 'SHN_UNDEF'}
        raw = self.read_symbol('gxlx_clk_measure_data', 24)
        table, count, function = struct.unpack('<QI4xQ', raw)
        if count != 92 or function != self.symbols['gxbb_clk_util_clk_msr'][0]:
            raise ValueError('Native struct ABI or function pointer changed')
        ptrs = struct.unpack('<92Q', self.read(table, 92 * 8))
        actual = []
        for pointer in ptrs:
            if not pointer:
                actual.append(None)
            else:
                text = bytearray()
                for offset in range(129):
                    b = self.read(pointer + offset, 1)
                    if b == b'\0': break
                    text.extend(b)
                else: raise ValueError('Unterminated native label')
                actual.append(text.decode('ascii'))
        if actual != labels:
            raise ValueError('Native table differs from stock mux indexes/NULL slots')

    def read(self, address, size):
        for start, _, data in self.segments:
            if start <= address and address + size <= start + len(data):
                return data[address - start:address - start + size]
        raise ValueError('Native pointer outside file-backed load segments')

    def read_symbol(self, name, expected):
        address, size = self.symbols[name]
        if size != expected: raise ValueError('Unexpected native symbol size: ' + name)
        return self.read(address, size)


def trace(mem, profile, native, mux, result_value, busy_reads):
    from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_ARCH_ARM64, UC_MODE_ARM as ARM64_MODE,
                         UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE,
                         UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC)
    from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC
    from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_SP, UC_ARM64_REG_LR, UC_ARM64_REG_PC
    is_native = native is not None
    if is_native:
        uc = Uc(UC_ARCH_ARM64, ARM64_MODE)
        r0, sp, lr, pc = UC_ARM64_REG_X0, UC_ARM64_REG_SP, UC_ARM64_REG_LR, UC_ARM64_REG_PC
        start, size = native.symbols['native_measure']
        helper, helper_size = native.symbols['gxbb_clk_util_clk_msr']
        ranges = [(start, size), (helper, helper_size)]
    else:
        uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        r0, sp, lr, pc = UC_ARM_REG_R0, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC
        desc = profile['stock_functions']['gxbb_clk_util_clk_msr']
        start, size = desc['address'], desc['bytes']
        ranges = [(start, size)]
    pages = set()
    def map_at(address, size, protection):
        for page in range(address & ~4095, (address + size + 4095) & ~4095, 4096):
            if page not in pages:
                uc.mem_map(page, 4096, protection); pages.add(page)
    if is_native:
        for address, size, data in native.segments:
            map_at(address, size, UC_PROT_READ | UC_PROT_EXEC)
            uc.mem_write(address, data)
    else:
        map_at(start, size, UC_PROT_READ | UC_PROT_EXEC)
        uc.mem_write(start, mem.read(start, size))
        pointer = profile['stock_measure_global_address']
        map_at(pointer, 8, UC_PROT_READ)
        uc.mem_write(pointer, struct.pack('<II', MMIO, MMIO + 4))
        for address in profile['emulation_hooks'].values(): map_at(address, 4, UC_PROT_READ | UC_PROT_EXEC)
    map_at(MMIO, 8, UC_PROT_READ | UC_PROT_WRITE)
    map_at(STACK, 65536, UC_PROT_READ | UC_PROT_WRITE)
    map_at(EXIT, 4, UC_PROT_READ | UC_PROT_EXEC)
    uc.reg_write(r0, mux); uc.reg_write(sp, STACK + 65536 - 64); uc.reg_write(lr, EXIT)
    events = []; finished = False; polling = 0; measuring = False
    def code(u, address, size, _):
        nonlocal finished
        if address == EXIT:
            finished = True; u.emu_stop(); return
        if any(begin <= address < begin + length for begin, length in ranges): return
        if not is_native and address == profile['emulation_hooks']['mcount']:
            u.reg_write(sp, u.reg_read(sp) + 4)
        elif not is_native and address == profile['emulation_hooks']['trace_io']: pass
        else: raise ValueError('Execution outside selected function/hook ranges')
        u.reg_write(pc, u.reg_read(lr))
    def read(u, access, address, size, value, _):
        nonlocal polling
        if not MMIO <= address < MMIO + 8: return
        if size != 4 or address not in (MMIO, MMIO + 4): raise ValueError('Unexpected register read')
        if address == MMIO + 4: value = result_value
        elif measuring:
            value = (0x80000000 if polling < busy_reads else 0) | ((mux << 20) | 0x9003f)
            polling += 1
        else: value = struct.unpack('<I', bytes(u.mem_read(address, 4)))[0]
        u.mem_write(address, struct.pack('<I', value))
        events.append(['read', address - MMIO, value])
    def write(u, access, address, size, value, _):
        nonlocal measuring
        if STACK <= address and address + size <= STACK + 65536: return
        if address != MMIO or size != 4: raise ValueError('Write outside sandbox stack/register model')
        events.append(['write', 0, value])
        if value & (1 << 16): measuring = True
    uc.hook_add(UC_HOOK_CODE, code)
    uc.hook_add(UC_HOOK_MEM_READ, read)
    uc.hook_add(UC_HOOK_MEM_WRITE, write)
    uc.emu_start(start, 0xffffffffffffffff if is_native else 0xffffffff, timeout=200000, count=10000)
    if not finished: raise ValueError('Function did not return within emulation budget')
    if uc.reg_read(sp) != STACK + 65536 - 64: raise ValueError('Function stack was not restored')
    return {'events': events, 'result': uc.reg_read(r0) & 0xffffffff}


def verify(boot, image):
    profile = json.loads(PROFILE.read_text())
    _, _, mem = stock_authority(boot)
    labels = recover(mem, profile)
    raw = image.read_bytes()
    native = NativeImage(raw, labels)
    cases = 0
    for mux in range(92):
        for value in (0, 1, 63, 64, 0xfffff, 0xffffffff):
            for busy in (0, 2):
                stock = trace(mem, profile, None, mux, value, busy)
                port = trace(mem, profile, native, mux, value, busy)
                expected = (((value + 31) & 0xffffffff) & 0xfffff) >> 6
                if stock != port or port['result'] != expected * 1000000:
                    raise ValueError('Stock/native register trace or arithmetic mismatch')
                cases += 1
    return {'scope': 'Isolated modeled-register function traces and native ABI table, NOT full kernel or physical clocks',
            'native_elf_sha256': sha(raw), 'native_elf_machine': 'EM_AARCH64',
            'native_struct_bytes': 24, 'native_pointer_bytes': 8, 'mux_slots_verified': 92,
            'null_slots': [i for i, text in enumerate(labels) if text is None],
            'stock_native_trace_cases_passed': cases, 'busy_reads_tested': [0, 2],
            'nonterminating_hardware_busy_case_not_solved': True,
            'stock_reference_arithmetic_matches': True, 'full_kernel_link_verified': False,
            'hardware_tested': False, 'full_board_port_complete': False, 'flash_approved': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock-boot', required=True, type=Path)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--emit-probe', type=Path)
    group.add_argument('--native-elf', type=Path)
    parser.add_argument('--kernel', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if args.emit_probe:
        if args.kernel is None: parser.error('--kernel required for --emit-probe')
        profile = json.loads(PROFILE.read_text())
        _, _, mem = stock_authority(args.stock_boot)
        text = probe_source(args.kernel, profile, recover(mem, profile))
        with args.emit_probe.open('x') as output: output.write(text)
    else:
        if args.output is None: parser.error('--output required for --native-elf')
        with args.output.open('x') as output:
            output.write(json.dumps(verify(args.stock_boot, args.native_elf), indent=2) + '\n')


if __name__ == '__main__': main()
