#!/usr/bin/env python3
"""Verify stock numeric HDMI map after ARM64 compilation, NOT driver behavior."""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from verify_gxlx_pinctrl import ObjectMemory

SLOTS=('CBUS_REG_IDX','PERIPHS_REG_IDX','VCBUS_REG_IDX','AOBUS_REG_IDX','HHI_REG_IDX',
       'RESET_CBUS_REG_IDX','HDMITX_REG_IDX','HDMITX_SEC_REG_IDX','ELP_ESM_REG_IDX')


def verify_rows(raw,expected):
    if len(raw)!=15*16:raise ValueError('Incorrect ARM64 register map size')
    rows=list(struct.iter_unpack('<IIQ',raw))
    for index,name in enumerate(SLOTS):
        row=expected[name]
        if rows[index]!=(row['physical_address'],row['size'],0):
            raise ValueError('ARM64 register map differs from stock: '+name)
    if any(rows[i]!=(0,0,0) for i in range(9,14)):
        raise ValueError('Newer SC2-only slots must not contain invented register addresses')
    if rows[14]!=(0xffffffff,0,0):raise ValueError('Missing reference-loop sentinel')
    return True


def verify(path,evidence):
    if path.is_symlink() or not path.is_file() or path.stat().st_size>1024**2:
        raise ValueError('Expected bounded regular ARM64 data object')
    from elftools.elf.elffile import ELFFile
    with path.open('rb') as source:
        mem=ObjectMemory(ELFFile(source))
        at=mem.symbol('reg_maps_gxlx2',15*16)
        raw=mem.read(at,15*16)
        for offset in range(0,len(raw),16):
            if mem.pointer(mem.add(at,offset+8)) is not None:
                raise ValueError('Nonzero runtime map pointer in compiled initializer')
        verify_rows(raw,evidence['media']['map'])
    return {'scope':'ARM64 compiled numeric-data probe, NOT linked HDMI driver or kernel',
            'machine':'EM_AARCH64','elf_bits':64,'struct_entry_bytes':16,'stock_slots_checked':9,
            'stock_values_match_arm64_object':True,'object_sha256':hashlib.sha256(path.read_bytes()).hexdigest(),
            'stock_boot_sha256':evidence['stock_boot_sha256'],
            'new_reference_sentinel_verified':True,'driver_selector_integrated':False,
            'hdmi_driver_behavior_ported':False,'kernel_linked_with_this_data':False,
            'boot_image_created':False,'hardware_tested':False,'flash_approved':False}


def verify_kernel(path,evidence):
    """Read actual vmlinux data/symbols, independently of the ET_REL probe."""
    if path.is_symlink() or not path.is_file() or path.stat().st_size>1024**3:
        raise ValueError('Expected bounded regular linked kernel ELF')
    from elftools.elf.elffile import ELFFile
    from verify_arm64_kernel_link import check_vmlinux
    with path.open('rb') as source:
        binary=ELFFile(source)
        # This stage uses the pinned reference CONFIG_RELOCATABLE=y build.
        details=check_vmlinux(binary,True)
        symbols=binary.get_section_by_name('.symtab')
        if symbols is None:raise ValueError('Linked kernel symbol table absent')
        entries=symbols.get_symbol_by_name('reg_maps_gxlx2')
        if not entries or len(entries)!=1:raise ValueError('Linked GXLX2 register table missing/ambiguous')
        symbol=entries[0]
        if symbol['st_size']!=15*16 or not isinstance(symbol['st_shndx'],int):
            raise ValueError('Linked GXLX2 table layout differs')
        section=binary.get_section(symbol['st_shndx'])
        offset=symbol['st_value']-section['sh_addr']
        data=section.data()
        if offset<0 or offset+15*16>len(data):raise ValueError('Linked map outside section')
        verify_rows(data[offset:offset+15*16],evidence['media']['map'])
        functions=('init_reg_map','hd_read_reg','hd_write_reg','hdmitx_rd_reg','hdmitx_wr_reg')
        for name in functions:
            found=symbols.get_symbol_by_name(name)
            if not found or not any(isinstance(v['st_shndx'],int) and v['st_size']>0 for v in found):
                raise ValueError('Linked HDMI register function absent: '+name)
    return {'scope':'Actual full kernel link with GXLX2 MMIO-stage source; NOT full board/HDMI parity',
            'kernel_elf':details,'vmlinux_sha256':hashlib.sha256(path.read_bytes()).hexdigest(),
            'stock_values_match_linked_kernel':True,'register_functions_linked':list(functions),
            'kernel_linked_with_this_data':True,'hdmi_driver_behavior_fully_ported':False,
            'phy_pll_vpu_parity_verified':False,'boot_image_created':False,
            'hardware_tested':False,'flash_approved':False}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--object',type=Path,required=True)
    parser.add_argument('--evidence',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--kernel-elf',type=Path)
    args=parser.parse_args()
    if args.output.exists():raise FileExistsError('Verification output must be new')
    evidence=json.loads(args.evidence.read_text())
    result=verify(args.object,evidence)
    if args.kernel_elf is not None:
        result={k:result[k] for k in ('machine','elf_bits','struct_entry_bytes','stock_slots_checked','stock_values_match_arm64_object','object_sha256','stock_boot_sha256','new_reference_sentinel_verified')}
        result['scope']='Actual kernel HDMI reg_ops.o numeric-map verification, not full driver behavior'
        result={'object':result,'linked_kernel':verify_kernel(args.kernel_elf,evidence)}
    args.output.write_text(json.dumps(result,indent=2)+'\n')
    title='GXLX2 actual MMIO object and kernel link' if args.kernel_elf else 'Stock-first ARM64 HDMI data probe'
    print('::notice title='+title+'::'+json.dumps(result,separators=(',',':')))
