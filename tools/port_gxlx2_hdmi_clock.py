#!/usr/bin/env python3
"""Pinned clock/PHY source stage after GXLX2 MMIO + pin-IO stages. No boot output."""
import argparse
import json
from pathlib import Path
from audit_stock_first_arm64 import PORT, stock_authority
from port_gxlx2_hdmi_mmio import PREFIX,sha,replace_count,stock_mmio_contract
from port_gxlx2_hdmi_pinio import HW,arm_bl_target

CLK=PREFIX+'hw/hw_clk.c'
FE='''\t/* Stock GXLX2: enable FE clock, with the fixed legacy divider field. */
\tif (hdev->chip_type == MESON_CPU_ID_GXLX2) {
\t\thd_set_reg_bits(P_HHI_VID_CLK_CNTL2, 1, 9, 1);
\t\thd_set_reg_bits(P_HHI_HDMI_CLK_CNTL, 0, 20, 4);
\t\treturn;
\t}

'''


def profile():return json.loads((PORT/'clock-port.json').read_text())


def verify_stock(mem,p):
    stock_mmio_contract(mem,p)
    for name,d in p['dispatch_proofs'].items():
        entry=mem.pointer(d['table']+4*(16-d['bias']))
        if entry!=d['type16_entry'] or not 0<d['call']-entry<=8:
            raise ValueError('Stock clock dispatch changed: '+name)
        word=mem.pointer(d['call'])
        if word!=d['call_word'] or arm_bl_target(d['call'],word)!=d['target']:
            raise ValueError('Stock clock helper call changed')


def transform(texts):
    result=dict(texts)
    # Only these two missing clock dispatch cases, not a whole-chip alias.
    for target in ('set_gxl_hpll_clk_out(frac_rate, clk);','set_hpll_sspll_gxl(vic);'):
        suffix='\t\t'+target
        old=('\tcase MESON_CPU_ID_TXLX:\n' if 'clk_out' in target else '\tcase MESON_CPU_ID_GXM:\n')+suffix
        result[CLK]=replace_count(result[CLK],old,old.replace(suffix,'\tcase MESON_CPU_ID_GXLX2:\n'+suffix),1)
    result[CLK]=replace_count(result[CLK],'\tif (hdev->chip_type < MESON_CPU_ID_TM2B)\n',FE+'\tif (hdev->chip_type < MESON_CPU_ID_TM2B)\n',1)
    result[HW]=replace_count(result[HW],'\thd_set_reg_bits(phy_addr, 0x1, 17, 1);\n',
        '\t/* Stock type16 does not briefly set bit17 before clearing it. */\n\tif (hdev->chip_type != MESON_CPU_ID_GXLX2)\n\t\thd_set_reg_bits(phy_addr, 0x1, 17, 1);\n',1)
    return result


def inputs(source,p):
    result={}
    for name,digest in p['input_files_sha256'].items():
        path=source/name
        if path.is_symlink() or not path.resolve().is_relative_to(source.resolve()):raise ValueError('Source path escapes supplied tree')
        data=path.read_bytes()
        if sha(data)!=digest:raise ValueError('Pinned post-pinio precondition failed: '+name)
        result[name]=data.decode()
    return result


def prepare(boot,source):
    p=profile()
    if sha((PORT/'pinio-port.json').read_bytes())!=p['pinio_profile_sha256']:raise ValueError('Preceding pin-IO profile changed')
    _,_,mem=stock_authority(boot);verify_stock(mem,p)
    original=inputs(source,p);pending=transform(original)
    changes=[]
    for name in (CLK,HW):
        changes.append({'file':name,'before_sha256':sha(original[name].encode()),'after_sha256':sha(pending[name].encode())})
    # All stock/source hashes and replacement counts pass before either write.
    for name in (CLK,HW):(source/name).write_text(pending[name])
    return {'scope':p['scope'],'changes':changes,'missing_hpll_sspll_dispatch_cases_added':2,
            'gxlx2_phy_bit17_intermediate_set_removed':True,'gxlx2_fe_clock_stock_fixed_divider_restored':True,
            'legacy_ids_0_through_15_source_paths_preserved':True,'whole_chip_alias_added':False,
            'mmio_and_pinio_default_off_gate_retained':True,
            'phy_clock_hardware_parity_verified':False,'full_hdmi_port_complete':False,
            'kernel_linked':False,'boot_image_created':False,'hardware_tested':False,'flash_approved':False}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock-boot',type=Path,required=True)
    parser.add_argument('--kernel',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.output.exists():raise FileExistsError('Report must be new')
    if args.output.resolve().is_relative_to(args.kernel.resolve()):raise ValueError('Report must be outside kernel source')
    report=prepare(args.stock_boot,args.kernel)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(report,indent=2)+'\n')
    print('::notice title=GXLX2 clock PHY source integration::'+json.dumps(report,separators=(',',':')))
