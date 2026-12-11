#!/usr/bin/env python3
"""Recover typed stock HDMI mode tables; select them ONLY for GXLX2 type16.

Inputs must be the exact output of MMIO, pin-IO and clock source stages. Stock
ARM32 pointers and machine code are never installed into the ARM64 source.
"""
import argparse
import json
from pathlib import Path
import re
import struct

from audit_stock_first_arm64 import PORT,stock_authority
from port_gxlx2_hdmi_clock import CLK,PREFIX
from port_gxlx2_hdmi_mmio import sha

TABLE=PREFIX+'hw/stock-gxlx2-clock-tables.h'
PARAMETERS='drivers/amlogic/media/vout/hdmitx/hdmi_common/hdmi_parameters.c'
FIELDS=('hpll_clk_out','od1','od2','od3','vid_pll_div','vid_clk_div','hdmi_tx_pixel_div','encp_div','enci_div')
ORDER=('setting_enc_clk_val_24','setting_enc_clk_val_30','setting_enc_clk_val_36','setting_3dfp_enc_clk_val')


def profile():return json.loads((PORT/'mode-table-port.json').read_text())


def recover(mem,p):
    result={};used=set()
    if (p['stock_row_bytes'],p['group_max'],p['stock_vic_end'],p['reference_vic_end'])!=(68,8,795,796):
        raise ValueError('Unexpected mode-table ABI/sentinel contract')
    pointer=p['stock_format_pointer_table']
    if sha(mem.read(pointer['address'],pointer['bytes']))!=pointer['sha256']:raise ValueError('Stock format pointer table changed')
    pointers=mem.words(pointer['address'],pointer['bytes']//4)
    for f in p['stock_format_names']:
        if f['address'] not in pointers or sha(mem.read(f['address'],12))!=f['head_sha256']:
            raise ValueError('Stock format header changed')
        if mem.pointer(f['address'])!=f['vic'] or mem.pointer(f['address']+4)!=f['name_address']:
            raise ValueError('Stock format VIC/name pointer changed')
        raw=f['name'].encode()+b'\0'
        if len(raw)>80 or sha(raw)!=f['name_sha256'] or mem.read(f['name_address'],len(raw))!=raw:
            raise ValueError('Stock format name changed')
    for name,d in p['stock_tables'].items():
        raw=mem.read(d['address'],d['bytes'])
        if sha(raw)!=d['sha256'] or d['bytes']!=d['rows']*68:raise ValueError('Stock clock table hash/size changed')
        rows=[];seen=set()
        for row in struct.iter_unpack('<17I',raw):
            group=list(row[:8]);params=list(row[8:])
            if 795 not in group:raise ValueError('Missing stock group sentinel')
            end=group.index(795)
            if end==0 or any(group[end+1:]):raise ValueError('Empty group or nonzero trailing VIC slots')
            for vic in group[:end]:
                if str(vic) not in p['vic_symbols'] or vic in seen:raise ValueError('Unknown or duplicate stock VIC')
                seen.add(vic);used.add(vic)
            if not 1000000<=params[0]<=6000000 or any(v not in (1,2,4,8) for v in params[1:4]):
                raise ValueError('Unexpected PLL rate/output divisor')
            if params[4]>15 or not 1<=params[5]<=16 or any(v not in (1,2,4,8,0xffffffff) for v in params[6:]):
                raise ValueError('Unexpected downstream clock divisor')
            rows.append({'vics':group[:end],'params':params})
        result[name]=rows
    if used!=set(map(int,p['vic_symbols'])):raise ValueError('Unused or missing VIC symbol mapping')
    if used-{f['vic'] for f in p['stock_format_names']}!={512}:raise ValueError('Every real stock VIC needs a format-name proof')
    return result


def render(tables,p):
    lines=['/* SPDX-License-Identifier: GPL-2.0-or-later */',
           '/* Stock numeric clock tables, typed for the reference ABI. NOT full HDMI/board parity. */',
           '_Static_assert(sizeof(struct hw_enc_clk_val_group) == 68, "Clock row ABI changed");',
           '_Static_assert(HDMI_VIC_END == 796, "Reference sentinel changed");']
    for number,name in p['vic_symbols'].items():
        if not re.fullmatch(r'(?:HDMI|HDMIV)_[A-Za-z0-9_]+',name):raise ValueError('Invalid VIC symbol')
        lines.append(f'_Static_assert({name} == {int(number)}, "VIC semantic ABI changed");')
    for name in ORDER:
        lines.append('static struct hw_enc_clk_val_group gxlx2_'+name+'[] = {')
        for row in tables[name]:
            group=', '.join([p['vic_symbols'][str(v)] for v in row['vics']]+['HDMI_VIC_END'])
            fields=', '.join('.'+k+' = '+(str(v)+'U' if v!=0xffffffff else '0xffffffffU') for k,v in zip(FIELDS,row['params']))
            lines.append('\t{ .group = { '+group+' }, '+fields+' },')
        lines.append('};')
    return '\n'.join(lines)+'\n'


def helper():
    lines=['#include "stock-gxlx2-clock-tables.h"','',
           'struct hdmitx_clk_table { struct hw_enc_clk_val_group *rows; unsigned int count; };',
           'static struct hdmitx_clk_table hdmitx_pick_clk_table(unsigned int type,',
           '\tunsigned int depth, bool frame_packing)', '{']
    for index,(condition,name) in enumerate(zip(('frame_packing','depth == COLORDEPTH_24B','depth == COLORDEPTH_30B','depth == COLORDEPTH_36B'),(ORDER[3],ORDER[0],ORDER[1],ORDER[2]))):
        lines+=['\t'+('if' if index==0 else 'else if')+' ('+condition+') {',
                '\t\tif (type == MESON_CPU_ID_GXLX2)',
                '\t\t\treturn (struct hdmitx_clk_table) { gxlx2_'+name+', ARRAY_SIZE(gxlx2_'+name+') };',
                '\t\treturn (struct hdmitx_clk_table) { '+name+', ARRAY_SIZE('+name+') };','\t}']
    lines+=['\treturn (struct hdmitx_clk_table) { NULL, 0 };','}','']
    return '\n'.join(lines)


LOOKUP='''\ttable = hdmitx_pick_clk_table(hdev->chip_type, cd, hdev->flag_3dfp);
\tp_enc = table.rows;
\tif (!p_enc) {
\t\tpr_info("not support colordepth 48bits\\n");
\t\treturn;
\t}
\tfor (j = 0; j < table.count; j++) {
\t\tfor (i = 0; i < GROUP_MAX && p_enc[j].group[i] != HDMI_VIC_END; i++) {
\t\t\tif (vic == p_enc[j].group[i])
\t\t\t\tgoto next;
\t\t}
\t}
\tpr_info("Not find VIC = %d for hpll setting\\n", vic);
\treturn;
'''


def transform(text):
    marker='static void hdmitx_set_clk_(struct hdmitx_dev *hdev)\n'
    if text.count(marker)!=1:raise ValueError('Clock consumer signature changed')
    start=text.index(marker);lookup=text.index('\tif (hdev->flag_3dfp) {',start);end=text.index('next:\n',lookup)
    text=text[:lookup]+LOOKUP+text[end:]
    declaration='\tstruct hw_enc_clk_val_group *p_enc = NULL;\n'
    if text.count(declaration)!=1:raise ValueError('Clock consumer local changed')
    text=text.replace(declaration,declaration+'\tstruct hdmitx_clk_table table;\n')
    return text.replace(marker,helper()+'\n'+marker)


def inputs(source,p):
    result={}
    for name,digest in p['input_files_sha256'].items():
        path=source/name
        if path.is_symlink() or not path.resolve().is_relative_to(source.resolve()):raise ValueError('Source escapes tree')
        data=path.read_bytes()
        if sha(data)!=digest:raise ValueError('Pinned post-clock precondition failed: '+name)
        result[name]=data.decode()
    pairs=dict(re.findall(r'\.vic\s*=\s*(\w+),\s*\.name\s*=\s*"([^"]+)"',result[PARAMETERS]))
    for f in p['stock_format_names']:
        if pairs.get(p['vic_symbols'][str(f['vic'])])!=f['name']:raise ValueError('Stock/reference format-name semantics differ')
    rates=set(map(int,re.findall(r'case (\d+):',result[PREFIX+'hw/hw_gxl.c'].split('void set_gxl_hpll_clk_out(',1)[1].split('void set_hpll_sspll_gxl(',1)[0])))
    return result,rates


def prepare(boot,source):
    p=profile()
    if sha((PORT/'clock-port.json').read_bytes())!=p['clock_profile_sha256']:raise ValueError('Preceding clock profile changed')
    _,_,mem=stock_authority(boot);tables=recover(mem,p);texts,rates=inputs(source,p)
    missing=sorted({row['params'][0] for rows in tables.values() for row in rows}-rates)
    if missing!=p['stock_noop_pll_rates']:raise ValueError('Unreviewed unsupported native PLL rate')
    from stock_hdmi_clock_trace import TraceMachine
    from port_gxlx2_hdmi_clock import profile as clock_profile
    machine=TraceMachine(mem,clock_profile())
    for rate in missing:
        for frac in (0,1):
            if machine.run('set_gxl_hpll_clk_out',[frac,rate]):raise ValueError('Missing rate is not a stock PLL no-op')
    generated=render(tables,p);changed=transform(texts[CLK]);dest=source/TABLE
    if dest.exists() or dest.is_symlink():raise FileExistsError('Generated clock table must be new')
    dest.write_text(generated);(source/CLK).write_text(changed)
    return {'scope':p['scope'],'source_before_sha256':sha(texts[CLK].encode()),'source_after_sha256':sha(changed.encode()),
            'header_sha256':sha(generated.encode()),'rows_recovered':sum(len(v) for v in tables.values()),
            'real_vic_names_stock_reference_matched':len(p['stock_format_names']),'fake_vic_preserved_without_invented_format':512,
            'stock_sentinel':795,'reference_sentinel':796,'generated_header':TABLE,
            'type16_only_selects_stock_tables':True,'other_chips_keep_reference_tables':True,
            'all_stock_table_pll_rates_supported_by_native_helper':False,'stock_noop_pll_rates_preserved':missing,'lookup_consumer_rewritten_and_requires_regression_test':True,
            'full_hdmi_clock_path_verified':False,'full_hdmi_port_complete':False,'kernel_linked':False,
            'boot_image_created':False,'hardware_tested':False,'flash_approved':False}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock-boot',type=Path,required=True);parser.add_argument('--kernel',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.output.exists():raise FileExistsError('Report must be new')
    if args.output.resolve().is_relative_to(args.kernel.resolve()):raise ValueError('Report must be outside source')
    report=prepare(args.stock_boot,args.kernel);args.output.parent.mkdir(parents=True,exist_ok=True);args.output.write_text(json.dumps(report,indent=2)+'\n')
    print('::notice title=GXLX2 mode tables source integration::'+json.dumps(report,separators=(',',':')))
