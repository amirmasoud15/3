#!/usr/bin/env python3
"""Execute pinned AO helper code against synthetic state, never physical MMIO."""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from audit_stock_first_arm64 import stock_authority
from audit_stock_arm64_board import parse_fdt
from prepare_p291_vpu import region
from port_p291_vpu_ao import PROFILE, SOURCE, transform
from trace_p291_vpu_power import NativePower


def extract_helper(text):
    start = text.index('void vpu_ao_setb(')
    end = text.index('\nunsigned int vpu_cbus_read(', start)
    return text[start:end]


def probe_source(source):
    raw = source.read_bytes(); profile = json.loads(PROFILE.read_text())
    if hashlib.sha256(raw).hexdigest() != profile['reference_source_sha256']:
        raise ValueError('Pinned reference AO source required')
    return '''/* Standalone exact AO helper text, not the full driver. */
__attribute__((noinline)) unsigned int vpu_ao_read(unsigned int reg) {
 __asm__ volatile("" : "+r"(reg) :: "memory"); return reg;
}
__attribute__((noinline)) void vpu_ao_write(unsigned int reg, unsigned int value) {
 __asm__ volatile("" :: "r"(reg), "r"(value) : "memory");
}
''' + extract_helper(transform(raw.decode())) + '\n'


def native_case(machine, args, seed):
    from unicorn import (Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE,
                         UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC)
    from unicorn.arm64_const import (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
                                    UC_ARM64_REG_X3, UC_ARM64_REG_SP, UC_ARM64_REG_LR, UC_ARM64_REG_PC)
    u = Uc(UC_ARCH_ARM64, UC_MODE_ARM); pages = {}
    for address, size, raw, flags in machine.loads:
        prot = (UC_PROT_READ if flags & 4 else 0) | (UC_PROT_WRITE if flags & 2 else 0) | (UC_PROT_EXEC if flags & 1 else 0)
        for page in range(address & ~4095, (address + size + 4095) & ~4095, 4096):
            pages[page] = pages.get(page, 0) | prot
    for address, prot in pages.items(): u.mem_map(address, 4096, prot)
    for address, _, raw, _ in machine.loads: u.mem_write(address, raw)
    stack, stop = 0x200000, 0x10000
    u.mem_map(stack, 65536, UC_PROT_READ | UC_PROT_WRITE); u.mem_map(stop, 4096, UC_PROT_READ | UC_PROT_EXEC)
    regs = (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3)
    for register, value in zip(regs, args): u.reg_write(register, value)
    u.reg_write(UC_ARM64_REG_SP, stack + 65536 - 64); u.reg_write(UC_ARM64_REG_LR, stop)
    symbols = machine.symbols; calls = []; done = False
    start, length = symbols['vpu_ao_setb']
    def code(uc, address, size, _):
        nonlocal done
        if address == stop: done = True; uc.emu_stop(); return
        if address == symbols['vpu_ao_read'][0]:
            calls.append(['read', uc.reg_read(regs[0]) & 0xffffffff]); uc.reg_write(regs[0], seed)
        elif address == symbols['vpu_ao_write'][0]:
            calls.append(['write', uc.reg_read(regs[0]) & 0xffffffff, uc.reg_read(regs[1]) & 0xffffffff])
        elif start <= address < start + length: return
        else: raise ValueError('Unexpected native AO execution')
        uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
    def write(uc, access, address, size, value, _):
        if not stack <= address or address + size > stack + 65536:
            raise ValueError('Native CPU write outside stack')
    u.hook_add(UC_HOOK_CODE, code); u.hook_add(UC_HOOK_MEM_WRITE, write)
    u.emu_start(start, 0xffffffffffffffff, count=2000, timeout=200000)
    if not done or u.reg_read(UC_ARM64_REG_SP) != stack + 65536 - 64:
        raise ValueError('Native AO budget/stack failure')
    return calls


class StockAO:
    def __init__(self, boot):
        self.profile = json.loads(PROFILE.read_text())
        _, dtbs, self.mem = stock_authority(boot)
        for desc in self.profile['stock_functions'].values(): region(self.mem, desc)
        found = False
        for meta, data in dtbs:
            if meta['identifiers'] != ['gxlx2', 'p291', '2g']: continue
            raw = parse_fdt(data)[self.profile['stock_aobus_dt_path']]['reg']
            if struct.unpack('>II', raw) != (self.profile['stock_aobus_dt_physical_base'], self.profile['stock_aobus_dt_bytes']):
                raise ValueError('Stock target AO mapping changed')
            found = True
        if not found: raise ValueError('Target DT absent')

    def run(self, args, seed):
        from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ,
                             UC_HOOK_MEM_WRITE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC)
        from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
                                       UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC)
        u = Uc(UC_ARCH_ARM, UC_MODE_ARM); pages = {}; p = self.profile
        for desc in p['stock_functions'].values():
            for page in range(desc['address'] & ~4095, (desc['address'] + desc['bytes'] + 4095) & ~4095, 4096):
                pages[page] = UC_PROT_READ | UC_PROT_EXEC
        for address in p['stock_hooks'].values(): pages[address & ~4095] = UC_PROT_READ | UC_PROT_EXEC
        for address in (p['stock_aobus_base_pointer_address'], p['stock_aobus_limit_address']):
            pages[address & ~4095] = UC_PROT_READ
        for page, prot in pages.items(): u.mem_map(page, 4096, prot)
        for desc in p['stock_functions'].values(): u.mem_write(desc['address'], self.mem.read(desc['address'], desc['bytes']))
        stack, stop, base = 0x200000, 0x10000, 0x40000000
        size = p['stock_aobus_dt_bytes']
        u.mem_map(stack, 65536, UC_PROT_READ | UC_PROT_WRITE); u.mem_map(stop, 4096, UC_PROT_READ | UC_PROT_EXEC)
        # This memory is private emulator RAM, NOT real MMIO. Its maximum offset
        # is a synthetic size-1 fixture, not a recovered live iomap limit value.
        u.mem_map(base, size, UC_PROT_READ | UC_PROT_WRITE)
        u.mem_write(p['stock_aobus_base_pointer_address'], struct.pack('<I', base))
        u.mem_write(p['stock_aobus_limit_address'], struct.pack('<I', size - 1))
        if args[0] + 4 <= size: u.mem_write(base + args[0], struct.pack('<I', seed))
        regs = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
        for reg, value in zip(regs, args): u.reg_write(reg, value)
        u.reg_write(UC_ARM_REG_SP, stack + 65536 - 64); u.reg_write(UC_ARM_REG_LR, stop)
        events = []; done = False
        def code(uc, address, length, _):
            nonlocal done
            if address == stop: done = True; uc.emu_stop(); return
            if address == p['stock_hooks']['mcount']:
                uc.reg_write(UC_ARM_REG_SP, uc.reg_read(UC_ARM_REG_SP) + 4)
            elif address in (p['stock_hooks']['printk'], p['stock_hooks']['debug_io']): pass
            elif any(d['address'] <= address < d['address'] + d['bytes'] for d in p['stock_functions'].values()): return
            else: raise ValueError('Unexpected stock AO execution: ' + hex(address))
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        def read(uc, access, address, length, value, _):
            if base <= address < base + size:
                events.append(['read', address - base, length, int.from_bytes(uc.mem_read(address, length), 'little')])
        def write(uc, access, address, length, value, _):
            if base <= address and address + length <= base + size:
                events.append(['write', address - base, length, value]); return
            if stack <= address and address + length <= stack + 65536: return
            raise ValueError('Stock CPU write outside stack/simulated AO memory')
        u.hook_add(UC_HOOK_CODE, code); u.hook_add(UC_HOOK_MEM_READ, read); u.hook_add(UC_HOOK_MEM_WRITE, write)
        u.emu_start(p['stock_functions']['vpu_ao_setb']['address'], 0xffffffff, count=3000, timeout=200000)
        if not done or u.reg_read(UC_ARM_REG_SP) != stack + 65536 - 64:
            raise ValueError('Stock AO budget/stack failure')
        return events


def expected(args, seed):
    reg, value, bit, length = args
    if reg & 3 or not length or bit >= 32 or length > 32 - bit: return []
    mask = ((1 << length) - 1) << bit
    return [['read', reg], ['write', reg, ((seed & ~mask) | ((value << bit) & mask)) & 0xffffffff]]


def verify(boot, elf):
    machine = NativePower(elf.read_bytes()); stock = StockAO(boot)
    count = 0
    for bit in range(32):
        for length in range(1, 33 - bit):
            for seed, value in ((0, 0xffffffff), (0xffffffff, 0), (0xa5a55a5a, 0xdeadbeef), (0x12345678, 1)):
                args = (232, value, bit, length)
                if native_case(machine, args, seed) != expected(args, seed):
                    raise ValueError('Native valid AO mask mismatch')
                count += 1
    invalids = [(r, 0xffffffff, b, n) for r in (0, 1, 3, 232, 10019)
                for b, n in ((0, 0), (32, 1), (31, 2), (0, 33), (0xffffffff, 1), (0, 0xffffffff))]
    invalids += [(1, 0, 1, 1), (3, 1, 0, 32), (10019, 1, 17, 1)]
    for args in invalids:
        if native_case(machine, args, 0xabcdef01): raise ValueError('Malformed field touched bus')
    comparisons = []
    for args in ((232, 0, 8, 1), (232, 1, 9, 1), (232, 0xabcd, 8, 16), (0, 0xff, 0, 8),
                 (232, 0x12345678, 0, 32)):
        seed = 0xa5a55a5a; observed = stock.run(args, seed); native = native_case(machine, args, seed)
        translated = [['read', observed[0][1]], ['write', observed[1][1], observed[1][3]]]
        if translated != native: raise ValueError('Valid stock AO behavior differs')
        comparisons.append({'arguments': args, 'seed': seed, 'stock_simulated_accesses': observed, 'native_bus_calls': native})
    anomalies = []
    for args in ((1, 0, 1, 0), (0, 0, 0, 0), (10019, 1, 17, 1)):
        anomalies.append({'arguments': args, 'seed': 0xa5a55a5a,
                          'stock_simulated_accesses': stock.run(args, 0xa5a55a5a),
                          'native_hardened_calls': native_case(machine, args, 0xa5a55a5a)})
    from trace_p291_vpu_power import run_stock
    consumer_replays = {}
    for name in ('vpu_power_on', 'vpu_power_off'):
        replays = []
        for event in run_stock(boot, name)['events']:
            if event[0] != 'vpu_ao_setb': continue
            args = tuple(event[1:])
            native = native_case(machine, args, 0xa5a55a5a)
            if native: raise ValueError('Observed malformed stock ISO call was not rejected')
            replays.append({'arguments': args,
                            'stock_simulated_accesses': stock.run(args, 0xa5a55a5a),
                            'native_hardened_calls': native})
        if len(replays) != 10: raise ValueError('Stock AO consumer trace changed')
        consumer_replays[name] = replays
    return {'scope': 'Real stock AO helper + bus functions on synthetic RAM; actual hardened native helper with bus hooks',
            'stock_consumer_ao_replays': consumer_replays,
            'stock_consumer_replays_are_independent_seeded_calls_not_continuous_bus_state': True,
            'native_elf_sha256': hashlib.sha256(elf.read_bytes()).hexdigest(),
            'native_valid_cases_passed': count, 'native_invalid_cases_passed': len(invalids),
            'stock_valid_case_comparisons': comparisons, 'stock_anomalies_not_copied': anomalies,
            'all_528_valid_32bit_fields_tested_with_four_patterns': True,
            'full_width_field_native_defined_and_stock_machine_code_sample_equal': True,
            'stock_aobus_limit_fixture': 'DT size minus one, synthetic runtime state, not live readback',
            'real_mmio_exposed': False, 'full_power_iso_parity_proven': False,
            'full_kernel_link_verified': False, 'hardware_tested': False, 'flash_approved': False}


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', type=Path); p.add_argument('--emit-probe', type=Path)
    p.add_argument('--stock-boot', type=Path); p.add_argument('--elf', type=Path); p.add_argument('--output', type=Path)
    a = p.parse_args()
    if a.emit_probe:
        if a.source is None: p.error('--source required')
        text = probe_source(a.source)
        with a.emit_probe.open('x') as out: out.write(text)
    else:
        if any(v is None for v in (a.stock_boot, a.elf, a.output)): p.error('--stock-boot --elf --output required')
        report = verify(a.stock_boot, a.elf)
        with a.output.open('x') as out: out.write(json.dumps(report, indent=2) + '\n')
