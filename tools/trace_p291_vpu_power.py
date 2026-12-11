#!/usr/bin/env python3
"""Bounded offline VPU power-consumer traces: no kernel guest or physical MMIO.

Stock register helpers and delays are intercepted, never executed. Native probe
uses exact source/header text; all helper calls are intercepted too. Raw ISO
mismatches remain failures of parity, not silently normalized into success.
"""
import argparse
import io
import json
from pathlib import Path
import re
import struct

from audit_stock_first_arm64 import stock_authority
from prepare_p291_vpu import PROFILE as BOARD_PROFILE, PREFIX, region, recover, sha
from port_p291_vpu_power import PROFILE, SOURCE, function, transform


HOOKS = ('vpu_ao_setb', 'vpu_hiu_setb', 'vpu_cbus_clr_mask', 'vpu_cbus_set_mask', 'udelay', 'usleep_range')
COUNTS = (4, 4, 2, 2, 1, 2)


def probe_source(kernel, feature):
    board = json.loads(BOARD_PROFILE.read_text()); profile = json.loads(PROFILE.read_text())
    texts = {}
    for name in ('include/linux/amlogic/media/vpu/vpu.h', PREFIX + 'vpu.h', PREFIX + 'vpu_reg.h', PREFIX + 'vpu_ctrl.h'):
        raw = (kernel / name).read_bytes()
        if sha(raw) != board['reference_files_sha256'][name]:
            raise ValueError('Pinned probe header mismatch')
        texts[name] = raw.decode()
    original = (kernel / SOURCE).read_text()
    if sha(original.encode()) != profile['reference_files_sha256'][SOURCE]:
        raise ValueError('Need original pinned power source for probe')
    changed, _ = transform(original, 'endmenu\n')
    pieces = ['#define NULL ((void *)0)\n#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))\n',
              'typedef _Bool bool;\n#define true 1\n#define false 0\nstruct clk; struct platform_device;\n',
              '#define CONFIG_AMLOGIC_P291_VPU_POWER_PORT %d\n#define IS_ENABLED(x) (x)\n' % int(feature)]
    for name, text in texts.items(): pieces.append(re.sub(r'^\s*#include[^\n]*\n', '', text, flags=re.M))
    pieces.append('''
#undef VPUPR
#undef VPUERR
#define VPUPR(...) ((void)0)
#define VPUERR(...) ((void)0)
struct device_node { int unused; };
static struct device_node root_node;
struct device_node *of_root = &root_node;
unsigned int p291_probe_dt_mode;
static int of_property_read_string(struct device_node *node, const char *key, const char **value) {
 (void)node; (void)key;
 if (p291_probe_dt_mode == 2) return -1;
 if (p291_probe_dt_mode == 0) *value = "gxlx2_p291_2g";
 else if (p291_probe_dt_mode == 1) *value = "gxlx2_p291_1g";
 else *value = "gxlx_p271_2g";
 return 0;
}
static int strcmp(const char *a, const char *b) {
 while (*a && *a == *b) { a++; b++; }
 return (unsigned char)*a - (unsigned char)*b;
}
int vpu_debug_print_flag;
static struct vpu_data_s probe_data = {
 .chip_type = VPU_CHIP_GXL,
 .mem_pd_table_cnt = ARRAY_SIZE(vpu_mem_pd_gxl), .mem_pd_table = vpu_mem_pd_gxl,
 .power_table = vpu_power_gxb, .iso_table = vpu_iso_gxb, .reset_table = vpu_reset_gx
};
struct vpu_conf_s vpu_conf = { .data = &probe_data };
''')
    for name, argc in zip(HOOKS, COUNTS):
        params = ', '.join('unsigned int a%d' % i for i in range(argc))
        operands = ', '.join('"r"(a%d)' % i for i in range(argc))
        pieces.append('__attribute__((noinline)) void %s(%s) { __asm__ volatile("" :: %s : "memory"); }\n' % (name, params, operands))
    # This exact source fragment contains helper + power_off, but no other driver code.
    helper_start = changed.index('/* Exact board match:')
    helper_end = changed.index('void vpu_power_off(void)', helper_start)
    pieces += [changed[helper_start:helper_end], function(changed, 'vpu_power_on'), function(changed, 'vpu_power_off')]
    return '\n'.join(pieces)


def run_stock(boot, name):
    from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ,
                         UC_HOOK_MEM_WRITE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC)
    from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
                                   UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC)
    profile = json.loads(PROFILE.read_text()); board = json.loads(BOARD_PROFILE.read_text())
    recover(boot, board)
    _, _, mem = stock_authority(boot)
    for desc in profile['stock_functions'].values(): region(mem, desc)
    if name not in profile['stock_functions']: raise ValueError('Unknown stock power function')
    desc = profile['stock_functions'][name]; start = desc['address']; end = start + desc['bytes']
    u = Uc(UC_ARCH_ARM, UC_MODE_ARM); pages = set()
    def mapping(address, size, permission):
        for page in range(address & ~4095, (address + size + 4095) & ~4095, 4096):
            if page not in pages: u.mem_map(page, 4096, permission); pages.add(page)
    # Map only the selected function and data needed by it, not the whole kernel.
    mapping(start, desc['bytes'], UC_PROT_READ | UC_PROT_EXEC)
    u.mem_write(start, mem.read(start, desc['bytes']))
    for key in ('vpu_data_gxl', 'vpu_mem_pd_gxl', 'vpu_reset_gx',
                'vpu_hdmi_iso_pre_gxb', 'vpu_hdmi_iso_gxb'):
        item = board['stock_regions'][key]
        # Adjacent bytes are copied EXACTLY to observe the bounded stock loop
        # overrun. They are not presented as additional valid table entries.
        length = 100 if key in ('vpu_hdmi_iso_pre_gxb', 'vpu_hdmi_iso_gxb') else item['bytes']
        mapping(item['address'], length, UC_PROT_READ)
        u.mem_write(item['address'], mem.read(item['address'], length))
    for address in profile['stock_hooks'].values():
        mapping(address, 4, UC_PROT_READ | UC_PROT_EXEC)
    mapping(profile['stock_delay_pointer_address'], 4, UC_PROT_READ)
    stack, stop, delay = 0x200000, 0x10000, 0x11000
    mapping(stack, 65536, UC_PROT_READ | UC_PROT_WRITE)
    for address in (stop, delay): mapping(address, 4, UC_PROT_READ | UC_PROT_EXEC)
    for address in (profile['stock_vpu_conf_address'], profile['stock_debug_flag_address']):
        mapping(address, 4, UC_PROT_READ)
    u.mem_write(profile['stock_vpu_conf_address'], struct.pack('<I', board['stock_regions']['vpu_data_gxl']['address']))
    u.mem_write(profile['stock_debug_flag_address'], b'\0' * 4)
    u.mem_write(profile['stock_delay_pointer_address'], struct.pack('<I', delay))
    u.reg_write(UC_ARM_REG_SP, stack + 65536 - 64); u.reg_write(UC_ARM_REG_LR, stop)
    hooks = {value: key for key, value in profile['stock_hooks'].items()}
    regs = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
    events = []; reads = []; done = False
    # Read offsets and table bounds are observed, not used to repair stock memory.
    phases = ({'power': (0xc09d9a78, 0xc09d9a98), 'iso': (0xc09d9bf8, 0xc09d9c18)} if name == 'vpu_power_on'
              else {'iso': (0xc09d9c90, 0xc09d9cac), 'power': (0xc09d9da4, 0xc09d9dc0)})
    table_names = {'power': 'vpu_hdmi_iso_pre_gxb', 'iso': 'vpu_hdmi_iso_gxb'}
    def code(uc, address, size, _):
        nonlocal done
        if address == stop: done = True; uc.emu_stop(); return
        if start <= address < end: return
        kind = hooks.get(address)
        values = [uc.reg_read(r) for r in regs]
        if address == delay:
            events.append(['busy_delay_raw', values[0]])
        elif kind == '__gnu_mcount_nc': uc.reg_write(UC_ARM_REG_SP, uc.reg_read(UC_ARM_REG_SP) + 4)
        elif kind == 'printk': pass
        elif kind in HOOKS:
            events.append([kind] + values[:COUNTS[HOOKS.index(kind)]])
        else: raise ValueError('Execution outside stock function/hook ranges: ' + hex(address))
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
    def read(uc, access, address, size, value, _):
        pc = uc.reg_read(UC_ARM_REG_PC)
        for phase, (lo, hi) in phases.items():
            table = board['stock_regions'][table_names[phase]]
            if lo <= pc <= hi and table['address'] <= address < table['address'] + 100:
                offset = address - table['address']
                reads.append({'phase': phase, 'offset': offset, 'bytes': size,
                              'outside_declared_table': offset + size > table['bytes']})
    def write(uc, access, address, size, value, _):
        if not stack <= address or address + size > stack + 65536:
            raise ValueError('Stock CPU write outside emulated stack')
    u.hook_add(UC_HOOK_CODE, code); u.hook_add(UC_HOOK_MEM_READ, read); u.hook_add(UC_HOOK_MEM_WRITE, write)
    u.emu_start(start, 0xffffffff, count=20000, timeout=500000)
    if not done: raise ValueError('Stock power trace exceeded instruction/time budget')
    if u.reg_read(UC_ARM_REG_SP) != stack + 65536 - 64: raise ValueError('Stock stack not restored')
    return {'events': events, 'iso_table_reads': reads,
            'outside_table_reads': [event for event in reads if event['outside_declared_table']]}


class NativePower:
    def __init__(self, raw):
        from elftools.elf.elffile import ELFFile
        elf = ELFFile(io.BytesIO(raw))
        if elf.elfclass != 64 or not elf.little_endian or elf['e_machine'] != 'EM_AARCH64' or elf['e_type'] != 'ET_EXEC':
            raise ValueError('Expected linked little-endian AArch64 power probe')
        if any(s['p_type'] in ('PT_DYNAMIC', 'PT_INTERP') for s in elf.iter_segments()):
            raise ValueError('Dynamic probe forbidden')
        self.loads = [(s['p_vaddr'], s['p_memsz'], s.data(), s['p_flags']) for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']
        if not self.loads or any(not 0x1000000 <= a < a + n <= 0x80000000 or n > 1024**2 for a, n, _, _ in self.loads):
            raise ValueError('Unbounded probe mapping')
        table = elf.get_section_by_name('.symtab')
        if table is None: raise ValueError('Probe symbols required')
        self.symbols = {s.name: (s['st_value'], s['st_size']) for s in table.iter_symbols() if s['st_shndx'] != 'SHN_UNDEF'}

    def run(self, name, mode):
        from unicorn import (Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE,
                             UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC)
        from unicorn.arm64_const import (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
                                        UC_ARM64_REG_X3, UC_ARM64_REG_SP, UC_ARM64_REG_LR, UC_ARM64_REG_PC)
        if name not in ('vpu_power_on', 'vpu_power_off') or mode not in (0, 1, 2, 3):
            raise ValueError('Unknown native power function/DT fixture')
        u = Uc(UC_ARCH_ARM64, UC_MODE_ARM); permissions = {}
        for address, size, raw, flags in self.loads:
            protection = (UC_PROT_READ if flags & 4 else 0) | (UC_PROT_WRITE if flags & 2 else 0) | (UC_PROT_EXEC if flags & 1 else 0)
            for page in range(address & ~4095, (address + size + 4095) & ~4095, 4096):
                permissions[page] = permissions.get(page, 0) | protection
        for page, flags in permissions.items(): u.mem_map(page, 4096, flags)
        for address, _, raw, _ in self.loads: u.mem_write(address, raw)
        u.mem_write(self.symbols['p291_probe_dt_mode'][0], struct.pack('<I', mode))
        stack, stop = 0x200000, 0x10000
        u.mem_map(stack, 65536, UC_PROT_READ | UC_PROT_WRITE); u.mem_map(stop, 4096, UC_PROT_READ | UC_PROT_EXEC)
        u.reg_write(UC_ARM64_REG_SP, stack + 65536 - 64); u.reg_write(UC_ARM64_REG_LR, stop)
        registers = (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3)
        hooks = {self.symbols[key][0]: (key, count) for key, count in zip(HOOKS, COUNTS)}
        allowed = [self.symbols[key] for key in (name, 'p291_stock_vpu_power_path', 'of_property_read_string', 'strcmp') if key in self.symbols]
        events = []; done = False
        def code(uc, address, size, _):
            nonlocal done
            if address == stop: done = True; uc.emu_stop(); return
            if address in hooks:
                kind, count = hooks[address]
                events.append([kind] + [uc.reg_read(reg) & 0xffffffff for reg in registers[:count]])
                uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR)); return
            if not any(a <= address < a + n for a, n in allowed):
                raise ValueError('Execution outside native function/hook ranges: ' + hex(address))
        def write(uc, access, address, size, value, _):
            if not stack <= address or address + size > stack + 65536:
                raise ValueError('Native power CPU write outside emulated stack')
        u.hook_add(UC_HOOK_CODE, code); u.hook_add(UC_HOOK_MEM_WRITE, write)
        u.emu_start(self.symbols[name][0], 0xffffffffffffffff, count=20000, timeout=500000)
        if not done: raise ValueError('Native power trace exceeded budget')
        if u.reg_read(UC_ARM64_REG_SP) != stack + 65536 - 64: raise ValueError('Native stack not restored')
        return events


def compare(boot, enabled, disabled):
    on = NativePower(enabled.read_bytes()); off = NativePower(disabled.read_bytes())
    stock = {name: run_stock(boot, name) for name in ('vpu_power_on', 'vpu_power_off')}
    traces = {}
    tail = [['vpu_hiu_setb', 0x7d, 0, 8, 1], ['vpu_hiu_setb', 0x6f, 0, 8, 1]]
    for name in stock:
        baseline = off.run(name, 0); active = on.run(name, 0)
        if (active != baseline + tail if name == 'vpu_power_off' else active != baseline):
            raise ValueError('Native stage changed more than the two intended tail writes')
        for mode in (1, 2, 3):
            if on.run(name, mode) != baseline or off.run(name, mode) != baseline:
                raise ValueError('Wrong/missing DT or disabled config was not preserved')
        stock_hw = [e for e in stock[name]['events'] if e[0] in HOOKS[:4] and e[0] != 'vpu_ao_setb']
        native_hw = [e for e in active if e[0] in HOOKS[:4] and e[0] != 'vpu_ao_setb']
        if stock_hw != native_hw: raise ValueError('Non-AO register trace still differs from stock')
        if name == 'vpu_power_off' and stock[name]['events'][-2:] != tail:
            raise ValueError('Exact stock power-off tail not established')
        traces[name] = {'stock': stock[name], 'native_enabled_target': active, 'native_disabled': baseline,
                        'non_ao_register_calls_equal_with_stage_enabled': True,
                        'full_register_and_delay_trace_equal': stock[name]['events'] == active}
    return {'scope': 'Isolated power consumers with intercepted helpers/delays, NOT physical power behavior',
            'native_enabled_elf_sha256': sha(enabled.read_bytes()), 'native_disabled_elf_sha256': sha(disabled.read_bytes()),
            'exact_target_dt_id': 'gxlx2_p291_2g', 'native_gate_cases_passed': 16,
            'feature_default': 'n', 'two_tail_writes_verified': tail, 'traces': traces,
            'stock_iso_consumer_reads_beyond_pinned_two_row_tables': any(t['stock']['outside_table_reads'] for t in traces.values()),
            'delays_not_equated_busy_vs_sleep': True, 'power_iso_parity_proven': False,
            'full_kernel_link_verified': False, 'hardware_tested': False, 'flash_approved': False}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel', type=Path)
    parser.add_argument('--emit-probe', type=Path)
    parser.add_argument('--feature', choices=('0', '1'), default='1')
    parser.add_argument('--stock-boot', type=Path)
    parser.add_argument('--enabled-elf', type=Path)
    parser.add_argument('--disabled-elf', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if args.emit_probe:
        if args.kernel is None: parser.error('--kernel required')
        text = probe_source(args.kernel, args.feature == '1')
        with args.emit_probe.open('x') as out: out.write(text)
    else:
        if any(value is None for value in (args.stock_boot, args.enabled_elf, args.disabled_elf, args.output)):
            parser.error('--stock-boot, --enabled-elf, --disabled-elf, --output required')
        with args.output.open('x') as out:
            out.write(json.dumps(compare(args.stock_boot, args.enabled_elf, args.disabled_elf), indent=2) + '\n')
