#!/usr/bin/env python3
"""Decode the actual linked-in ARM64 object tables; compare with stock semantics."""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from gxlx_pinctrl_port import BOARD, validate_tables


class ObjectMemory:
    def __init__(self, elf):
        if (elf.elfclass != 64 or not elf.little_endian or elf['e_machine'] != 'EM_AARCH64'
                or elf['e_type'] != 'ET_REL'):
            raise ValueError('Expected little-endian ARM64 object')
        self.elf = elf
        self.symbols = elf.get_section_by_name('.symtab')
        if self.symbols is None:
            raise ValueError('Object has no symbols')
        self.relocations = {}
        for section in elf.iter_sections():
            if section['sh_type'] != 'SHT_RELA':
                continue
            symtab = elf.get_section(section['sh_link'])
            for r in section.iter_relocations():
                if r['r_info_type'] != 257:  # R_AARCH64_ABS64 data pointer
                    continue
                symbol = symtab.get_symbol(r['r_info_sym'])
                target = symbol['st_shndx']
                if not isinstance(target, int):
                    continue
                key = (section['sh_info'], r['r_offset'])
                if key in self.relocations:
                    raise ValueError('Duplicate data relocation')
                self.relocations[key] = (target, symbol['st_value']+r['r_addend'])

    def symbol(self, name, size=None):
        matches = self.symbols.get_symbol_by_name(name)
        if not matches or len(matches) != 1 or not isinstance(matches[0]['st_shndx'], int):
            raise ValueError('Required defined symbol missing: '+name)
        symbol = matches[0]
        if size is not None and symbol['st_size'] != size:
            raise ValueError('Unexpected ARM64 struct size: '+name)
        return symbol['st_shndx'], symbol['st_value']

    @staticmethod
    def add(pointer, offset):
        return pointer[0], pointer[1]+offset

    def read(self, pointer, size):
        if pointer is None or not 0 < size <= 65536:
            raise ValueError('Invalid object pointer/size')
        section, offset = pointer
        data = self.elf.get_section(section).data()
        if offset < 0 or offset+size > len(data):
            raise ValueError('Object pointer outside data section')
        return data[offset:offset+size]

    def word(self, pointer):
        return struct.unpack('<I', self.read(pointer, 4))[0]

    def pointer(self, at):
        if at in self.relocations:
            target = self.relocations[at]
            self.read(target, 1)
            return target
        if self.read(at, 8) == b'\0'*8:
            return None
        raise ValueError('Non-relocated non-null ARM64 pointer')

    def string(self, pointer):
        from gxlx_pinctrl_port import IDENT
        value = bytearray()
        for i in range(81):
            char = self.read(self.add(pointer, i), 1)
            if char == b'\0':
                text = value.decode('ascii')
                if not IDENT.fullmatch(text):
                    raise ValueError('Invalid object table identifier')
                return text
            value.extend(char)
        raise ValueError('Unbounded object table string')


def decode(mem, domain):
    d = mem.symbol('meson_gxlx_'+domain+'_pinctrl_data', 104)
    ptr = lambda offset: mem.pointer(mem.add(d,offset))
    word = lambda offset: mem.word(mem.add(d,offset))
    npins, ngroups, nfuncs, nbanks = [word(n) for n in (56,60,64,68)]
    if not (1 <= npins <= 256 and 1 <= ngroups <= 512 and 1 <= nfuncs <= 64 and 1 <= nbanks <= 16):
        raise ValueError('Unbounded ARM64 table count')
    if any(ptr(n) is not None for n in (40,80,88,96)):
        raise ValueError('Unexpected pinconf/mux data layout')
    if ptr(8) != mem.symbol('meson_gxlx_'+domain+'_init'):
        raise ValueError('Wrong controller initializer')
    if ptr(72) is not None or mem.read(mem.add(d,72),8) != b'\0'*8:
        raise ValueError('Expected unresolved external meson8_pmx_ops reference')
    # The external pinmux ops relocation is not dereferenced by ObjectMemory.
    # Require the exact unresolved dependency, not an omitted/null initializer.
    section = mem.elf.get_section(d[0])
    relocation_name_found = False
    for rel in mem.elf.iter_sections():
        if rel['sh_type'] == 'SHT_RELA' and rel['sh_info'] == d[0]:
            symbols = mem.elf.get_section(rel['sh_link'])
            for r in rel.iter_relocations():
                if r['r_offset'] == d[1]+72 and r['r_info_type'] == 257:
                    relocation_name_found = symbols.get_symbol(r['r_info_sym']).name == 'meson8_pmx_ops'
    if not relocation_name_found:
        raise ValueError('Common pinmux ops reference absent')
    pins, groups, funcs, banks = [], [], [], []
    for i in range(npins):
        p = mem.add(ptr(16),24*i)
        if mem.pointer(mem.add(p,16)) is not None:
            raise ValueError('Unexpected pin driver data')
        pins.append({'id':mem.word(p),'name':mem.string(mem.pointer(mem.add(p,8)))})
    for i in range(ngroups):
        p = mem.add(ptr(24),32*i)
        count = mem.word(mem.add(p,16))
        if not 1 <= count <= npins or mem.read(mem.add(p,20),1) != b'\0':
            raise ValueError('Invalid ARM64 group layout')
        pd = mem.pointer(mem.add(p,24))
        gpio = mem.read(pd,1)[0]
        if gpio not in (0,1):
            raise ValueError('Invalid bool in mux data')
        groups.append({'name':mem.string(mem.pointer(p)),
            'pins':list(struct.unpack('<'+str(count)+'I',mem.read(mem.pointer(mem.add(p,8)),count*4))),
            'is_gpio':bool(gpio),'reg':mem.word(mem.add(pd,4)),'bit':mem.word(mem.add(pd,8))})
    for i in range(nfuncs):
        p = mem.add(ptr(32),24*i)
        count = mem.word(mem.add(p,16))
        if not 1 <= count <= ngroups:
            raise ValueError('Invalid ARM64 function layout')
        items = mem.pointer(mem.add(p,8))
        funcs.append({'name':mem.string(mem.pointer(p)),
                      'groups':[mem.string(mem.pointer(mem.add(items,8*j))) for j in range(count)]})
    for i in range(nbanks):
        p = mem.add(ptr(48),64*i)
        first,last,irq,*regs = struct.unpack('<IIi10I',mem.read(mem.add(p,8),52))
        banks.append({'name':mem.string(mem.pointer(p)), 'first':first,'last':last,'irq':irq,'regs':regs})
    result = {'name':mem.string(ptr(0)),'pins':pins,'groups':groups,'functions':funcs,'banks':banks}
    validate_tables(result)
    return result


def verify(path, expected):
    from elftools.elf.elffile import ELFFile
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        mem = ObjectMemory(elf)
        actual = {domain:decode(mem,domain) for domain in expected}
        if actual != expected:
            raise ValueError('Actual ARM64 object differs from stock pinmux tables')
        matches = mem.symbol('meson_gxlx_pinctrl_dt_match',600)
        for i,domain in enumerate(expected):
            entry = mem.add(matches,200*i)
            name = mem.read(mem.add(entry,64),128).split(b'\0',1)[0].decode('ascii')
            if name != 'amlogic,meson-gxlx-'+domain+'-pinctrl' or mem.pointer(mem.add(entry,192)) != mem.symbol('meson_gxlx_'+domain+'_pinctrl_data'):
                raise ValueError('Stock compatible points to wrong controller')
        if mem.read(mem.add(matches,400),200) != b'\0'*200:
            raise ValueError('DT match sentinel absent')
    return {'state':'gxlx-arm64-object-stock-tables-verified-NOT-FOR-FLASH','elf_bits':64,'machine':'EM_AARCH64',
            'object_sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'object_size_bytes':path.stat().st_size,
            'stock_table_values_match_arm64_object':True,'stock_compatible_matches_verified':True,
            'counts':{k:{n:len(t[n]) for n in ('pins','groups','functions','banks')} for k,t in actual.items()},
            'hardware_tested':False,'full_kernel_linked_with_this_port':False,'board_install_approved':False,
            'dtb_modified':False,'full_stock_parity_verified':False}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--object',type=Path,required=True)
    parser.add_argument('--report',type=Path,required=True)
    args = parser.parse_args()
    result = verify(args.object,json.loads((BOARD/'stock-tables.json').read_text()))
    args.report.parent.mkdir(parents=True,exist_ok=True)
    args.report.write_text(json.dumps(result,indent=2)+'\n')
    print('::notice title=GXLX ARM64 table verification::'+json.dumps(result,separators=(',',':')))
