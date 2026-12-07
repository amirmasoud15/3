#!/usr/bin/env python3
"""Hash-gated HPD/DDC dispatch port AFTER the stock GXLX2 MMIO source stage.

Stock chip16 explicitly chooses the existing GXL GPIO helpers in these three
functions. This is a local dispatch choice, NOT a whole-chip GXL alias. No ARM32
code or pointer is installed in the ARM64 source; default-off probe gates stay.
"""
import argparse
import json
from pathlib import Path

from audit_stock_first_arm64 import PORT, stock_authority
from port_gxlx2_hdmi_mmio import PREFIX, sha, replace_count, stock_mmio_contract

HW=PREFIX+'hw/hdmi_tx_hw.c'


def profile():return json.loads((PORT/'pinio-port.json').read_text())


def arm_bl_target(address,word):
    if word >> 24 != 0xeb:raise ValueError('Expected unconditional ARM BL instruction')
    offset=word & 0xffffff
    if offset & 0x800000:offset-=1 << 24
    return address+8+(offset << 2)


def verify_stock(mem,p):
    stock_mmio_contract(mem,p)
    for name,d in p['dispatch'].items():
        table=d['table_address']
        if d['table_entries']!=16 or d['type_bias']!=1 or d['gxlx2_id']!=16:
            raise ValueError('Unexpected stock dispatch shape')
        if [mem.pointer(table+4*i) for i in range(16)]!=d['table_words']:
            raise ValueError('Stock dispatch table changed: '+name)
        if mem.pointer(d['indirect_jump_address'])!=d['indirect_jump_word']:
            raise ValueError('Stock indirect dispatch changed')
        entry=mem.pointer(table+4*(16-d['type_bias']))
        call=d['gxlx2_call_instruction']
        if entry!=d['gxlx2_entry'] or call-entry not in (0,4):
            raise ValueError('Stock GXLX2 dispatch target changed')
        if call!=entry and mem.pointer(entry)!=0xe1a00004:
            raise ValueError('Stock command argument forwarding changed')
        word=mem.pointer(call)
        if word!=d['gxlx2_call_word'] or arm_bl_target(call,word)!=d['gxlx2_target_address']:
            raise ValueError('Stock GXLX2 helper call changed')


def transform(text):
    for name,args in [('hdmitx_hpd_hw_op_gxl','cmd'),('read_hpd_gpio_gxl',''),('hdmitx_ddc_hw_op_gxl','cmd')]:
        old='\tcase MESON_CPU_ID_GXM:\n\t\treturn '+name+'('+args+');'
        new='\tcase MESON_CPU_ID_GXM:\n\tcase MESON_CPU_ID_GXLX2:\n\t\treturn '+name+'('+args+');'
        text=replace_count(text,old,new,1)
    return text


def prepare(boot,source):
    p=profile()
    if sha((PORT/'mmio-port.json').read_bytes())!=p['mmio_profile_sha256']:
        raise ValueError('Preceding MMIO profile changed')
    _,_,mem=stock_authority(boot)
    verify_stock(mem,p)
    original={}
    for name,digest in p['input_files_sha256'].items():
        path=source/name
        if path.is_symlink() or not path.resolve().is_relative_to(source.resolve()):
            raise ValueError('Source path escapes supplied tree')
        data=path.read_bytes()
        if sha(data)!=digest:raise ValueError('Pinned post-MMIO source precondition failed: '+name)
        original[name]=data.decode()
    result=transform(original[HW])
    (source/HW).write_text(result)
    return {'scope':p['scope'],'reference_kernel_commit':p['reference_kernel_commit'],
            'changed_file':HW,'before_sha256':sha(original[HW].encode()),'after_sha256':sha(result.encode()),
            'stock_dispatch_proven':{name:v['reference_target'] for name,v in p['dispatch'].items()},
            'dispatch_cases_added':3,'existing_gpio_helpers_unmodified':True,
            'whole_chip_alias_added':False,'preceding_mmio_default_off_gate_retained':True,
            'full_hdmi_port_complete':False,'phy_pll_vpu_parity_verified':False,
            'kernel_linked':False,'boot_image_created':False,'hardware_tested':False,'flash_approved':False}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock-boot',type=Path,required=True)
    parser.add_argument('--kernel',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.output.exists():raise FileExistsError('Source preparation output must be new')
    if args.output.resolve().is_relative_to(args.kernel.resolve()):raise ValueError('Report must be outside kernel source')
    report=prepare(args.stock_boot,args.kernel)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(report,indent=2)+'\n')
    print('::notice title=GXLX2 HPD DDC source integration::'+json.dumps(report,separators=(',',':')))
