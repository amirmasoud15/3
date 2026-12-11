#!/usr/bin/env python3
"""Test real clock consumer with stock table oracle; inspect real ARM64 ELF data.

No physical MMIO, clock measurement, image output or complete HDMI proof.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile
import struct

from audit_stock_first_arm64 import PORT,stock_authority
from port_gxlx2_hdmi_modes import CLK,PREFIX,ORDER,TABLE,profile,recover,render,transform,inputs,sha
from verify_gxlx2_hdmi_clock import function


def declarations(texts):
    common=texts['include/linux/amlogic/media/vout/hdmi_tx/hdmi_common.h']
    module=texts['include/linux/amlogic/media/vout/hdmi_tx/hdmi_tx_module.h']
    names=('hdmi_vic','hdmi_color_space','hdmi_color_depth')
    enums='\n'.join(re.search(r'enum '+name+r' \{.*?\n\};',common,re.S)[0] for name in names)
    offsets='\n'.join(re.findall(r'^#define HDMITX_(?:VIC420_OFFSET|VIC420_FAKE_OFFSET|VESA_OFFSET)\s+[^\n]+',common,re.M))
    ids='\n'.join(re.findall(r'^#define MESON_CPU_ID_\w+\s+\d+\s*$',module,re.M))
    header=re.sub(r'^#include.*$','',texts[PREFIX+'hw/hw_clk.h'],flags=re.M)
    return offsets+'\n'+enums+'\n'+ids+'\nstruct hdmitx_dev;\n'+header+'\n'


def harness(mem,p,texts):
    # Independent raw-word oracle, not produced by render()/recover().
    oracle=[]
    for name in ORDER:
        d=p['stock_tables'][name];raw=mem.read(d['address'],d['bytes'])
        oracle.append('static struct hw_enc_clk_val_group oracle_'+name+'[] = {')
        for row in struct.iter_unpack('<17I',raw):
            group=[796 if x==795 else x for x in row[:8]]
            oracle.append('{{'+','.join(str(x)+'U' for x in group)+'},'+','.join(str(x)+'U' for x in row[8:])+'},')
        oracle.append('};')
    reference='\n'.join(re.search(r'static struct hw_enc_clk_val_group '+name+r'\[\] = \{.*?\n\};',texts[CLK],re.S)[0] for name in ORDER)
    original=function(texts[CLK],'hdmitx_set_clk_')
    old=original.replace('void hdmitx_set_clk_(', 'void before_clk(')
    expected=original.replace('void hdmitx_set_clk_(', 'void oracle_clk(')
    for name in ORDER:expected=expected.replace(name,'oracle_'+name)
    changed=transform(texts[CLK]);helper=changed[changed.index('struct hdmitx_clk_table {'):changed.index('static void hdmitx_set_clk_(')]
    actual=function(changed,'hdmitx_set_clk_')
    # Clock consumers only: register-effect functions are recording stubs.
    stubs=''
    for index,name in enumerate(('set_hpll_clk_out','set_hpll_sspll','set_hpll_od1','set_hpll_od2','set_hpll_od3','set_hpll_od3_clk_div'),1):
        ty='enum hdmi_vic' if name=='set_hpll_sspll' else 'unsigned int'
        stubs+=f'static void {name}({ty} x) {{ record({index},x); }}\n'
    for index,name in enumerate(('set_vid_clk_div','set_hdmi_tx_pixel_div','set_enci_div','set_encp_div'),7):
        stubs+=f'static void {name}(struct hdmitx_dev *d,unsigned int x) {{ (void)d;record({index},x); }}\n'
    for index,name in enumerate(('hdmitx_set_cts_sys_clk','hdmitx_enable_enci_clk','hdmitx_enable_encp_clk','set_hdmitx_fe_clk'),11):
        stubs+=f'{"static " if name=="set_hdmitx_fe_clk" else ""}void {name}(struct hdmitx_dev *d) {{ (void)d;record({index},0); }}\n'
    return '#include <stdbool.h>\n#include <stdint.h>\n#include <stdio.h>\n#include <string.h>\n'+declarations(texts)+r'''
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define VIU_MUX_ENCI 1
#define pr_info(...) ((void)0)
struct format { enum hdmi_color_space cs; enum hdmi_color_depth cd; struct {int viu_mux;} hdmitx_vinfo; };
struct hdmitx_dev { unsigned int chip_type; enum hdmi_vic cur_VIC; struct format *para; bool flag_3dfp; unsigned int sspll; };
struct event {unsigned int op,value;};
static struct event journal[32];static unsigned int count;
static void record(unsigned int op,unsigned int value) {if(count<32) journal[count++]=(struct event){op,value};}
'''+stubs+reference+'\n'+'\n'.join(oracle)+'\n'+render(recover(mem,p),p)+'\n'+helper+old+expected+actual+r'''
int main(void) {
 const unsigned int ids[]={0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,31,0xffffffffU};
 struct format para={0};struct hdmitx_dev dev={0};dev.para=&para;
 unsigned int ci,depth,space,fp,vic,enci,spread;
 unsigned long total=0,stock=0,legacy=0,negative=0,accepted=0;
 struct event expect[32],prior[32];unsigned int n,prior_n;
 for(ci=0;ci<ARRAY_SIZE(ids);ci++) for(depth=4;depth<=7;depth++)
 for(space=0;space<4;space++) for(fp=0;fp<2;fp++)
 for(vic=0;vic<=1024;vic++) for(enci=0;enci<2;enci++) for(spread=0;spread<2;spread++) {
  dev.chip_type=ids[ci];dev.cur_VIC=vic;dev.flag_3dfp=fp;dev.sspll=spread;
  para.cs=space;para.cd=depth;para.hdmitx_vinfo.viu_mux=enci?VIU_MUX_ENCI:0;
  count=0;before_clk(&dev);prior_n=count;memcpy(prior,journal,count*sizeof(*journal));
  if(dev.chip_type==16){count=0;oracle_clk(&dev);stock++;if(count)accepted++;}else legacy++;
  n=count;memcpy(expect,journal,count*sizeof(*journal));
  if(dev.chip_type==16 && (n!=prior_n || memcmp(prior,expect,n*sizeof(*journal))))negative++;
  count=0;hdmitx_set_clk_(&dev);
  if(count!=n || memcmp(expect,journal,n*sizeof(*journal))) {
   fprintf(stderr,"clock lookup regression: chip=%u depth=%u cs=%u fp=%u vic=%u enci=%u ss=%u\n",dev.chip_type,depth,space,fp,vic,enci,spread);return 1;
  }
  total++;
 }
 printf("{\"consumer_cases\":%lu,\"stock_type16_cases\":%lu,\"legacy_and_other_type_cases\":%lu,\"pre_port_type16_mismatches\":%lu,\"stock_type16_accepted_cases\":%lu}\n",total,stock,legacy,negative,accepted);
 return negative?0:2;
}
'''


def verify_host(boot,source,compiler='gcc'):
    p=profile();_,_,mem=stock_authority(boot);recover(mem,p);texts,_=inputs(source,p)
    program=harness(mem,p,texts)
    with tempfile.TemporaryDirectory() as tmp:
        exe=Path(tmp)/'mode-consumer'
        subprocess.run([compiler,'-std=c11','-O2','-Wall','-Wextra','-Werror','-Wno-sign-compare','-x','c','-','-o',str(exe)],input=program,text=True,check=True,capture_output=True)
        report=json.loads(subprocess.run([str(exe)],check=True,capture_output=True,text=True,timeout=120).stdout)
    report.update(scope='Actual old/new clock-consumer C with intercepted clock helpers; stock oracle read independently as raw words. NOT physical clock execution.',
                  profile_sha256=sha((PORT/'mode-table-port.json').read_bytes()),harness_sha256=sha(program.encode()),
                  candidate_source_sha256=sha(transform(texts[CLK]).encode()),typed_header_sha256=sha(render(recover(mem,p),p).encode()),
                  yuv422_depth_override_and_frame_packing_precedence_checked=True,enci_encp_sspll_call_sequence_checked=True,
                  all_vics_0_to_1024_checked=True,unknown_vics_do_not_fall_back_to_reference_for_type16=True,
                  full_hdmi_clock_path_verified=False,hardware_tested=False,boot_image_created=False,flash_approved=False)
    return report


def expected_bytes(mem,p,name):
    d=p['stock_tables'][name];raw=bytearray(mem.read(d['address'],d['bytes']))
    for row in range(d['rows']):
        for slot in range(8):
            offset=row*68+slot*4
            if struct.unpack_from('<I',raw,offset)[0]==795:struct.pack_into('<I',raw,offset,796)
    return bytes(raw)


def verify_elf(path,boot,linked):
    from elftools.elf.elffile import ELFFile
    from verify_arm64_kernel_link import check_vmlinux
    if path.is_symlink() or not path.is_file() or path.stat().st_size>1024**3:raise ValueError('Expected bounded regular ELF')
    p=profile();_,_,mem=stock_authority(boot);recover(mem,p)
    with path.open('rb') as stream:
        elf=ELFFile(stream)
        if elf.elfclass!=64 or not elf.little_endian or elf['e_machine']!='EM_AARCH64':raise ValueError('Not little-endian ELF64 AArch64')
        if linked:check_vmlinux(elf,True)
        elif elf['e_type']!='ET_REL':raise ValueError('Expected actual clock driver object')
        symbols=elf.get_section_by_name('.symtab')
        if symbols is None:raise ValueError('Missing symbols')
        for name in ORDER:
            found=symbols.get_symbol_by_name('gxlx2_'+name)
            if not found or len(found)!=1:raise ValueError('Clock table missing/ambiguous')
            symbol=found[0];raw=expected_bytes(mem,p,name)
            if symbol['st_size']!=len(raw) or not isinstance(symbol['st_shndx'],int):raise ValueError('Clock table ABI/size differs')
            section=elf.get_section(symbol['st_shndx']);offset=symbol['st_value']-(section['sh_addr'] if linked else 0)
            if offset<0 or section.data()[offset:offset+len(raw)]!=raw:raise ValueError('Compiled clock row differs from translated stock: '+name)
        if linked:
            found=symbols.get_symbol_by_name('hdmitx_set_clk')
            if not found or not any(isinstance(s['st_shndx'],int) and s['st_size']>0 for s in found):raise ValueError('Clock consumer missing from linked kernel')
    return {'scope':'Real HDMI clock driver vmlinux numeric-table verification' if linked else 'Real HDMI hw_clk.o numeric-table verification',
            'elf_sha256':sha(path.read_bytes()),'machine':'EM_AARCH64','row_bytes':68,'tables_checked':4,'rows_checked':55,
            'translated_stock_table_bytes_match':True,'kernel_linked':linked,'full_hdmi_clock_path_verified':False,
            'hardware_tested':False,'boot_image_created':False,'flash_approved':False}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--stock-boot',type=Path,required=True)
    parser.add_argument('--kernel',type=Path);parser.add_argument('--object',type=Path);parser.add_argument('--vmlinux',type=Path);parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.output.exists():raise FileExistsError('Verification report must be new')
    if args.kernel is not None:
        if args.object or args.vmlinux:parser.error('Choose host source regression or ELF verification, not both')
        report=verify_host(args.stock_boot,args.kernel)
    else:
        if not args.object or not args.vmlinux:parser.error('Both real object and vmlinux required')
        report={'object':verify_elf(args.object,args.stock_boot,False),'linked_kernel':verify_elf(args.vmlinux,args.stock_boot,True)}
    args.output.parent.mkdir(parents=True,exist_ok=True);args.output.write_text(json.dumps(report,indent=2)+'\n')
    print('::notice title=GXLX2 mode tables '+('host consumer regression' if args.kernel else 'actual ARM64 link')+'::'+json.dumps(report,separators=(',',':')))
