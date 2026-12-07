#!/usr/bin/env python3
"""Apply a hash-gated stock-derived GXLX2 HDMI MMIO source stage.

This edits only a supplied pinned source tree, never a boot image or device.
Default-disabled probe gates remain until the rest of HDMI/VPU/board is ported.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re

from audit_stock_first_arm64 import PORT, stock_authority, recover_media, render_map

PREFIX='drivers/amlogic/media/vout/hdmitx/hdmi_tx_20/'
HEADER='include/linux/amlogic/media/vout/hdmi_tx/hdmi_tx_module.h'
KCONFIG='drivers/amlogic/media/vout/hdmitx/Kconfig'
TABLE=PREFIX+'hw/stock-gxlx2-hdmi-map.h'
POLICY='''/* Stock GXLX2 has DT ic_type=16 but is NOT an SC2 generation chip. */
#define MESON_CPU_ID_GXLX2\t\t16

static inline bool hdmitx_is_sc2_class(unsigned int type)
{
\treturn type >= MESON_CPU_ID_SC2 && type != MESON_CPU_ID_GXLX2;
}
'''
GATE='''
\t\t/* Register-path stage only; default off until full board qualification. */
\t\tif (!ret && hdmitx_device.chip_type == MESON_CPU_ID_GXLX2 &&
\t\t    !IS_ENABLED(CONFIG_AMLOGIC_GXLX2_HDMI_MMIO_PORT)) {
\t\t\tdev_err(&pdev->dev, "GXLX2 HDMI board port is not enabled\\n");
\t\t\treturn -ENODEV;
\t\t}
'''
OPTION='''config AMLOGIC_GXLX2_HDMI_MMIO_PORT
\tbool "Experimental stock-derived GXLX2 HDMI register path"
\tdepends on AMLOGIC_HDMITX && ARM64
\tdefault n
\thelp
\t  Enable the recovered stock GXLX2 register map and legacy register
\t  generation classification for source/link validation. This does not
\t  qualify the complete HDMI PHY/PLL/VPU or board for booting.
\t  Keep disabled on production builds until board testing is complete.

'''


def sha(data):return hashlib.sha256(data).hexdigest()


def replace_count(text,old,new,count):
    if text.count(old)!=count:raise ValueError('Source edit occurrence count changed: '+old[:80])
    return text.replace(old,new)


def stock_mmio_contract(mem,profile):
    for name,item in profile['stock_functions'].items():
        if sha(mem.read(item['address'],item['bytes']))!=item['sha256']:
            raise ValueError('Stock MMIO function changed: '+name)
    for address,word in profile['stock_control_words'].items():
        if mem.pointer(int(address,16))!=word:
            raise ValueError('Stock MMIO control instruction changed')


def transform(texts,profile,media):
    result=dict(texts)
    result[HEADER]=replace_count(result[HEADER],'#define MESON_CPU_ID_SC2\t\t15\n',
                                 '#define MESON_CPU_ID_SC2\t\t15\n'+POLICY,1)
    result[KCONFIG]=replace_count(result[KCONFIG],'endmenu\n',OPTION+'endmenu\n',1)
    for name,counts in profile['sc2_comparison_counts'].items():
        value=replace_count(result[name],'hdev->chip_type >= MESON_CPU_ID_SC2',
                            'hdmitx_is_sc2_class(hdev->chip_type)',counts['ge'])
        result[name]=replace_count(value,'hdev->chip_type < MESON_CPU_ID_SC2',
                                    '!hdmitx_is_sc2_class(hdev->chip_type)',counts['lt'])
    regops=PREFIX+'hw/reg_ops.c'
    result[regops]=replace_count(result[regops],'struct reg_map *map;\n',
                                 '#include "stock-gxlx2-hdmi-map.h"\n\nstruct reg_map *map;\n',1)
    result[regops]=replace_count(result[regops],'switch (type) {\n',
                                 'switch (type) {\n\tcase MESON_CPU_ID_GXLX2:\n\t\tmap = reg_maps_gxlx2;\n\t\tbreak;\n',1)
    # The stock reviewed register functions already have the same native
    # readl/writel/readb/writeb/SMC behavior. Do not rewrite or alias them.
    for name in (PREFIX+'hdmi_tx_main.c',PREFIX+'hdmi_tx_main_drm.c'):
        pattern=r'(\t\tret = of_property_read_u32\(pdev->dev.of_node, "ic_type",\s*&\(?hdmitx_device.chip_type\)?\);\n)'
        matches=list(re.finditer(pattern,result[name]))
        if len(matches)!=1:raise ValueError('HDMI probe ic_type reader changed')
        match=matches[0]
        result[name]=result[name][:match.end()]+GATE+result[name][match.end():]
    generated=render_map(media).replace('/* Do not enable until ic_type=16 branch semantics are ported and verified. */',
        '/* MMIO-stage integration only. Probe is default-disabled; full HDMI/board qualification remains. */')
    result[TABLE]=generated
    return result


def prepare(boot,source):
    profile=json.loads((PORT/'mmio-port.json').read_text())
    layout=json.loads((PORT/'media-layout.json').read_text())
    _,_,mem=stock_authority(boot)
    media=recover_media(mem,layout)
    stock_mmio_contract(mem,profile)
    original={}
    for name,digest in profile['reference_files_sha256'].items():
        path=source/name
        if path.is_symlink() or not path.resolve().is_relative_to(source.resolve()):
            raise ValueError('Source path escapes supplied tree')
        data=path.read_bytes()
        if sha(data)!=digest:raise ValueError('Pinned source precondition failed: '+name)
        original[name]=data.decode()
    if (source/TABLE).exists() or (source/TABLE).is_symlink():raise FileExistsError('Generated map must be new')
    pending=transform(original,profile,media)
    changes=[{'file':name,'before_sha256':sha(original[name].encode()) if name in original else None,
              'after_sha256':sha(text.encode())} for name,text in pending.items() if original.get(name)!=text]
    # All input hashes, stock proofs, paths and replacement counts pass before
    # any source file is written. Never apply this to unknown vendor trees.
    for name,text in pending.items():
        if original.get(name)!=text:(source/name).write_text(text)
    return {'scope':profile['scope'],'stock_boot_sha256':'90e23cfff387d53c78fde95276c24d87a0b6baef3de97cc2241ca37336c13a47',
            'reference_kernel_commit':profile['reference_kernel_commit'],'changes':changes,
            'stock_mmio_functions_reviewed':list(profile['stock_functions']),
            'map_selector_source_integrated':True,'stock_register_primitives_retained':True,
            'sc2_ordinal_comparisons_replaced':sum(sum(v.values()) for v in profile['sc2_comparison_counts'].values()),
            'legacy_ids_0_through_15_classification_preserved':True,
            'gxlx2_id16_is_not_sc2_class':True,
            'feature_config':profile['feature_config'],'feature_default':'n',
            'both_legacy_and_drm_probe_paths_default_gated':True,
            'full_hdmi_port_complete':False,'phy_pll_vpu_parity_verified':False,
            'final_board_config_verified':False,'kernel_linked':False,
            'boot_image_created':False,'hardware_tested':False,'flash_approved':False}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock-boot',type=Path,required=True)
    parser.add_argument('--kernel',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.output.exists():raise FileExistsError('Source preparation output must be new')
    report=prepare(args.stock_boot,args.kernel)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(report,indent=2)+'\n')
    print('::notice title=GXLX2 MMIO source integration::'+json.dumps({k:v for k,v in report.items() if k!='changes'},separators=(',',':')))
