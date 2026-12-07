#!/usr/bin/env python3
"""Stock-authoritative ARM64 port audit and exact GXLX2 HDMI data recovery.

This is NOT a binary converter, a complete media driver, or a boot producer.
The generated table deliberately is NOT selected by the reference kernel:
newer SC2 enum thresholds would misclassify stock GXLX2 ic_type=16.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import zlib

from audit_stock_arm64_board import stock_components,parse_fdt,strings
from audit_gxlx_dt_coverage import enabled
from gxlx_pinctrl_port import StockMemory

ROOT=Path(__file__).resolve().parents[1]
PORT=ROOT/'ports/android10-arm64/stock-first'
REGOPS='drivers/amlogic/media/vout/hdmitx/hdmi_tx_20/hw/reg_ops.c'
PREFIX='drivers/amlogic/media/vout/hdmitx/hdmi_tx_20/'


def sha(data):return hashlib.sha256(data).hexdigest()


def decode_config(text):
    result={}
    for line in text.splitlines():
        match=re.fullmatch(r'(CONFIG_\w+)=(.*)',line)
        if match:result[match[1]]=match[2]
        match=re.fullmatch(r'# (CONFIG_\w+) is not set',line)
        if match:result[match[1]]='n'
    return result


def validate_map(rows):
    if len(rows)!=9:raise ValueError('Expected the nine stock HDMI register slots')
    for address,size,pointer in rows:
        if not 0<address<2**32 or address%4 or not 0<size<=16*1024**2 or size%4 or pointer:
            raise ValueError('Unexpected stock register-map layout/value')
        if address+size>2**32:raise ValueError('Register region overflows physical address range')
    return [{'physical_address':a,'size':s,'runtime_pointer_initial_value':p} for a,s,p in rows]


def recover_media(mem,layout):
    for address,value in layout['stock_dispatch_control_words'].items():
        if mem.pointer(int(address,16))!=value:
            raise ValueError('Stock HDMI dispatcher control-flow proof changed')
    address=layout['stock_dispatch_address'];length=layout['stock_dispatch_bytes']
    if sha(mem.read(address,length))!=layout['stock_dispatch_sha256']:
        raise ValueError('Stock HDMI dispatcher hash changed')
    raw=mem.read(layout['stock_map_address'],layout['stock_map_entries']*layout['stock_map_entry_bytes'])
    if sha(raw)!=layout['stock_map_sha256']:raise ValueError('Stock HDMI map hash changed')
    rows=validate_map(list(struct.iter_unpack('<III',raw)))
    return {'map':dict(zip(layout['slot_names'],rows)),
            'stock_map_sha256':sha(raw),'stock_selector_ic_type':layout['stock_hdmi_gxlx2_ic_type'],
            'stock_dispatch_to_gxlx2_table_proven':True,
            'stock_loop_has_fixed_nine_entries_not_new_reference_sentinel':True,
            'arm32_code_executed_or_translated':False}


def render_map(media):
    lines=['/* SPDX-License-Identifier: GPL-2.0-or-later */',
           '/* Numeric table recovered from exact stock firmware; NOT a complete HDMI port. */',
           '/* Requires reference struct reg_map and mach_reg.h slot definitions. */',
           '/* Do not enable until ic_type=16 branch semantics are ported and verified. */',
           'static struct reg_map reg_maps_gxlx2[] = {']
    for name,row in media['map'].items():
        if not re.fullmatch(r'[A-Z_]+',name):raise ValueError('Invalid register slot name')
        lines.append(f'\t[{name}] = {{ .phy_addr = 0x{row["physical_address"]:08x}, .size = 0x{row["size"]:x} }},')
    lines+=['\t/* New reference-only SC2 slots stay zero; preserve its end sentinel. */',
            '\t[REG_IDX_END] = { .phy_addr = REG_ADDR_END },','};','']
    return '\n'.join(lines)


def compile_probe(mach_source):
    layout=json.loads((PORT/'media-layout.json').read_text())
    lines=['/* Standalone ABI/data probe only; NOT the HDMI driver. */',
           'struct reg_map { unsigned int phy_addr; unsigned int size; void *p; };',
           '_Static_assert(sizeof(struct reg_map) == 16, "Expected ARM64 reg_map layout");']
    for name in layout['slot_names']+['REG_IDX_END','REG_ADDR_END']:
        match=re.search(r'^#define '+name+r'\s+(0x[0-9a-fA-F]+|[0-9]+)\s*$',mach_source,re.M)
        if not match:raise ValueError('Ambiguous reference register slot definition: '+name)
        lines.append('#define '+name+' '+match[1])
    lines+=['#include "stock-gxlx2-hdmi-map.h"',
            'const void *stock_gxlx2_map_probe(void) { return reg_maps_gxlx2; }','']
    return '\n'.join(lines)


def default_map_differences(media,source):
    match=re.search(r'static struct reg_map reg_maps_def\[\] = \{(.*?)\n\};',source,re.S)
    if not match:raise ValueError('Reference default HDMI map not established')
    differences=[]
    for name,row in media['map'].items():
        entry=re.search(r'\['+name+r'\] = \{(.*?)\}',match[1],re.S)
        if not entry:raise ValueError('Missing corresponding register slot')
        for field,key in (('phy_addr','physical_address'),('size','size')):
            value=re.search(r'\.'+field+r'\s*=\s*(0x[0-9a-fA-F]+)',entry[1])
            if not value:raise ValueError('Nonliteral reference register field')
            reference=int(value[1],16)
            if reference!=row[key]:
                differences.append({'slot':name,'field':field,'stock':row[key],'reference_default':reference})
    return differences


def config_differences(stock,reference):
    prefixes=('CONFIG_AMLOGIC_','CONFIG_MESON_','CONFIG_USB_','CONFIG_MMC_',
              'CONFIG_SND_','CONFIG_TEE','CONFIG_SECURITY','CONFIG_VIDEO_')
    return [{'option':key,'stock':value,'reference':reference.get(key),
             'requires_dt_and_driver_classification':True,'device_failure_proven':False}
            for key,value in sorted(stock.items()) if value=='y' and reference.get(key)!='y' and key.startswith(prefixes)]


def scan_thresholds(source):
    findings=[]
    for path in sorted((source/PREFIX).rglob('*.c')):
        for lineno,line in enumerate(path.read_text().splitlines(),1):
            if re.search(r'chip_type[^;\n]*(?:>=|<=|<|>)\s*MESON_CPU_ID_',line):
                findings.append({'file':str(path.relative_to(source)),'line':lineno,'expression':line.strip(),
                                 'stock_gxlx2_semantics_verified':False})
    return findings


def stock_authority(boot):
    board=json.loads((ROOT/'ports/android10-arm64/board/stock-layout.json').read_text())
    expected=json.loads((ROOT/'config/stock-boot-profile.json').read_text())
    stock_config,dtbs,_=stock_components(boot,expected)
    image=boot.read_bytes();size,page=struct.unpack_from('<I',image,8)[0],struct.unpack_from('<I',image,36)[0]
    kernel=image[page+64:page+size]
    start=kernel.find(b'\x1f\x8b\x08')
    if start<0:raise ValueError('Stock kernel gzip absent')
    decoder=zlib.decompressobj(31)
    raw=decoder.decompress(kernel[start:],board['raw_kernel_bytes']+1)
    if not decoder.eof or len(raw)!=board['raw_kernel_bytes'] or sha(raw)!=board['raw_kernel_sha256']:
        raise ValueError('Exact stock kernel not established')
    mem=StockMemory(raw,board['raw_virtual_base'])
    return stock_config,dtbs,mem


def audit(boot,source,reference_config):
    layout=json.loads((PORT/'media-layout.json').read_text())
    expected=json.loads((ROOT/'config/stock-boot-profile.json').read_text())
    stock_config,dtbs,mem=stock_authority(boot)
    media=recover_media(mem,layout)
    for name,digest in layout['reference_files_sha256'].items():
        path=source/name
        if path.is_symlink() or sha(path.read_bytes())!=digest:
            raise ValueError('Reference source changed before stock comparison: '+name)
    regops=(source/REGOPS).read_text()
    if 'reg_maps_gxlx2' in regops:raise ValueError('Expected unported HDMI source for baseline audit')
    types=[]
    for reference,data in dtbs:
        nodes=parse_fdt(data)
        props=nodes['/amhdmitx']
        raw_type=props.get('ic_type',b'')
        if len(raw_type)!=4:raise ValueError('Ambiguous stock HDMI ic_type')
        ic_type=struct.unpack('>I',raw_type)[0]
        types.append({'identifiers':reference['identifiers'],'dtb_sha256':reference['sha256'],
                      'hdmi_compatible':strings(props['compatible']),'hdmi_enabled':enabled(nodes,'/amhdmitx'),
                      'stock_ic_type':ic_type,'reference_reads_ic_type_without_translation':True,
                      'reference_has_matching_gxlx2_map_selector':False if ic_type==16 else None,
                      'vpu_compatible':strings(nodes['/vpu']['compatible'])})
    config_text=reference_config.read_text()
    missing=config_differences(decode_config(stock_config),decode_config(config_text))
    thresholds=scan_thresholds(source)
    report={'scope':'Stock-authoritative baseline + HDMI numeric data recovery. NOT a completed board port',
            'stock_boot_sha256':expected['boot_sha256'],
            'stock_config_sha256':sha(stock_config.encode()),
            'reference_config_sha256':sha(config_text.encode()),
            'reference_config_is_final_board_configuration':False,
            'media':media,'reference_default_map_differences':default_map_differences(media,regops),'dt_hdmi_selection':types,
            'stock_enabled_configuration_differences':missing,
            'configuration_differences_are_not_all_proven_device_requirements':True,
            'hdmi_enum_order_comparisons_requiring_review':thresholds,
            'critical_findings':[
                'Two stock GXLX2 DTs pass ic_type=16 directly to the HDMI driver; the reference lacks its register map selector.',
                'Stock HDMI map has different PERIPHS size and secure/nonsecure HDMI addresses/sizes from the reference default map.',
                'New reference SC2 has ID=15; blindly adding stock GXLX2 ID=16 would enter SC2-or-newer branches.',
                'Stock vpu-gxl compatible alone does not recreate the stock GXLX2 VPU tables or behavior.',
                'The compiled g12a-derived config is a link baseline, not a stock-derived board config.'
            ],
            'generated_table_integrated_into_driver':False,'full_hdmi_driver_port_complete':False,
            'stock_equivalent_arm64_kernel_complete':False,'android10_init_ramdisk_integrated':False,
            'new_boot_image_created':False,'hardware_tested':False,'flash_approved':False}
    return report,render_map(media)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock-boot',type=Path,required=True)
    parser.add_argument('--reference-source',type=Path,required=True)
    parser.add_argument('--reference-config',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.output.exists():raise FileExistsError('Audit output must be a new directory')
    report,header=audit(args.stock_boot,args.reference_source,args.reference_config)
    args.output.mkdir(parents=True)
    (args.output/'evidence.json').write_text(json.dumps(report,indent=2)+'\n')
    (args.output/'stock-gxlx2-hdmi-map.h').write_text(header)
    (args.output/'stock-map-probe.c').write_text(compile_probe((args.reference_source/(PREFIX+'hw/mach_reg.h')).read_text()))
    print('Exact stock HDMI map recovered; stock-equivalent ARM64 kernel complete=False')
