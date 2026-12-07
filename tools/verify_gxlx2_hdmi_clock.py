#!/usr/bin/env python3
"""Compare transformed native C helpers to bounded, intercepted stock ARM traces.

Operates on pinned post-pinio inputs, transforming in memory before the source
stage writes them. It checks simulated register calls, not real PLL lock/timing.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile

from audit_stock_first_arm64 import PORT,stock_authority
from port_gxlx2_hdmi_clock import HW,CLK,PREFIX,profile,inputs,transform,sha
from stock_hdmi_clock_trace import TraceMachine


def function(text,name):
    match=re.search(r'\n(?:static )?void '+re.escape(name)+r'\([^;]*?\)\n\{',text)
    if not match:raise ValueError('Expected void function: '+name)
    at=match.end();depth=1
    while at<len(text) and depth:
        if text[at]=='{':depth+=1
        if text[at]=='}':depth-=1
        at+=1
    if depth:raise ValueError('Unterminated function')
    return text[match.start()+1:at]+'\n'


def harness(texts):
    module=texts['include/linux/amlogic/media/vout/hdmi_tx/hdmi_tx_module.h']
    common=texts['include/linux/amlogic/media/vout/hdmi_tx/hdmi_common.h']
    enums='\n'.join(re.search(r'enum '+name+r' \{.*?\n\};',common,re.S)[0] for name in ('hdmi_vic','hdmi_phy_para'))
    offsets='\n'.join(re.findall(r'^#define HDMITX_(?:VIC420_OFFSET|VIC420_FAKE_OFFSET|VESA_OFFSET)\s+[^\n]+',common,re.M))
    overrides=texts[PREFIX+'hw/hw_gxl.c'].split('#ifdef P_HHI_HDMI_PLL_CNTL2',1)[1].split('int hdmitx_hpd_hw_op_gxl',1)[0]
    overrides='#ifdef P_HHI_HDMI_PLL_CNTL2'+overrides
    defines='\n'.join(re.findall(r'^#define MESON_CPU_ID_\w+\s+\d+\s*$',module,re.M))
    policy=re.search(r'static inline bool hdmitx_is_sc2_class\(.*?\n\}',module,re.S)[0]
    mach=texts[PREFIX+'hw/mach_reg.h'].replace('#include <linux/delay.h>','')
    restore=''.join('#undef P_HHI_HDMI_PLL_CNTL'+str(i)+'\n'+''.join(re.findall(r'^#define P_HHI_HDMI_PLL_CNTL'+str(i)+r'\s+[^\n]+',mach,re.M))+'\n' for i in range(1,7))
    sc2=texts[PREFIX+'hw/reg_sc2.h'].replace('#include "reg_ops.h"','')
    gxl='\n'.join(function(texts[PREFIX+'hw/hw_gxl.c'],name) for name in ('set_gxl_hpll_clk_out','set_hpll_sspll_gxl','set_hpll_od1_gxl','set_hpll_od2_gxl','set_hpll_od3_gxl','set_phy_by_mode_gxl'))
    wrappers='\n'.join(function(texts[CLK],name) for name in ('set_hpll_clk_out','set_hpll_sspll','set_hpll_od1','set_hpll_od2','set_hpll_od3','set_hdmitx_fe_clk'))
    phy=function(texts[HW],'set_phy_by_mode')+function(texts[HW],'hdmi_phy_suspend')
    prefix=function(texts[HW],'hdmitx_set_phy').split('\tswitch (hdev->cur_VIC) {',1)
    if len(prefix)!=2:raise ValueError('PHY prefix delimiter changed')
    phy+=prefix[0]+'}\n'
    stubs=''
    for n in ('set_gxb_hpll_clk_out','set_gxtvbb_hpll_clk_out','set_g12a_hpll_clk_out','set_sc2_hpll_clk_out'):
        stubs+=f'static void {n}(unsigned int a,unsigned int b) {{ stub("{n}",a,b); }}\n'
    for n in ['set_hpll_sspll_g12a','set_hpll_sspll_sc2']+[f'set_hpll_od{i}_{s}' for i in (1,2,3) for s in ('g12a','sc2')]+['set_phy_by_mode_'+s for s in ('g12','sm1','sc2','tm2','gxbb')]:
        arg='enum hdmi_vic a' if 'sspll' in n else 'unsigned int a'
        stubs+=f'static void {n}({arg}) {{ stub("{n}",a,0); }}\n'
    return '#include <stdbool.h>\n#include <stdio.h>\n#include <stdlib.h>\n#include <stdint.h>\n#include <stdarg.h>\n'+offsets+'\n'+enums+'\n'+defines+'\n'+policy+'\n'+mach+'\n'+sc2+r'''
static int events,reads,lock_after;
static void comma(void) { if(events++) printf(","); }
static void ignore(const char *fmt,...) { (void)fmt; }
#define pr_info ignore
#define HW ""
static void stub(const char *name,unsigned int a,unsigned int b) { comma();printf("[\"stub\",\"%s\",%u,%u]",name,a,b); }
void hd_write_reg(unsigned int a,unsigned int v) { comma();printf("[\"write\",%u,%u]",a,v); }
void hd_set_reg_bits(unsigned int a,unsigned int v,unsigned int o,unsigned int n) { comma();printf("[\"bits\",%u,%u,%u,%u]",a,v,o,n); }
unsigned int hd_read_reg(unsigned int a) { comma();printf("[\"read\",%u]",a);return reads++<lock_after?0:0x80000000U; }
static void udelay(unsigned int n) { (void)n;comma();printf("[\"busy_delay\"]"); }
static void mdelay(unsigned int n) { udelay(n); }
static void msleep(unsigned int n) { comma();printf("[\"msleep\",%u]",n); }
struct hdmitx_dev { unsigned int chip_type; enum hdmi_vic cur_VIC; };
static struct hdmitx_dev device;
static struct hdmitx_dev *get_hdmitx_device(void) {return &device;}
static uint32_t frac_rate;
'''+stubs+overrides+gxl+restore+wrappers+phy+r'''
int main(int argc,char **argv) {
 if(argc!=6) return 2;
 int op=atoi(argv[1]); unsigned int val=(unsigned int)strtoul(argv[2],NULL,0);
 frac_rate=(unsigned int)strtoul(argv[3],NULL,0);lock_after=atoi(argv[4]);device.chip_type=(unsigned int)strtoul(argv[5],NULL,0);device.cur_VIC=val;
 printf("[");
 switch(op) {
 case 0: set_hpll_clk_out(val);break;
 case 1: set_hpll_sspll(val);break;
 case 2: set_hpll_od1(val);break;
 case 3: set_hpll_od2(val);break;
 case 4: set_hpll_od3(val);break;
 case 5: set_phy_by_mode(val);break;
 case 6: hdmi_phy_suspend();break;
 case 7: hdmitx_set_phy(&device);break;
 case 8: set_hdmitx_fe_clk(&device);break;
 default: return 3;
 }
 printf("]\n");return 0;
}
'''


def cases(texts):
    hpll=function(texts[PREFIX+'hw/hw_gxl.c'],'set_gxl_hpll_clk_out')
    rates=sorted(set(int(n) for n in re.findall(r'case (\d+):',hpll)))+[12345]
    for rate in rates:
        for frac in (0,1,2):
            for lock in (0,2,100):yield (0,rate,frac,lock)
    for vic in range(128):yield (1,vic,0,0)
    for op in (2,3,4):
        for div in (0,1,2,3,4,8,16,0xffffffff):yield (op,div,0,0)
    for mode in range(10):yield (5,mode,0,0)
    yield (6,0,0,0)
    yield (7,0,0,0)
    for vic in (0,6,7,21,22,16,97):yield (8,vic,0,0)


def verify(boot,source,compiler='gcc'):
    p=profile();original=inputs(source,p);ported=transform(original)
    _,_,mem=stock_authority(boot);machine=TraceMachine(mem,p)
    names=('set_gxl_hpll_clk_out','set_hpll_sspll_gxl','set_hpll_od1_gxl','set_hpll_od2_gxl','set_hpll_od3_gxl','set_phy_by_mode','hdmi_phy_suspend','hdmitx_set_phy')
    corpus=[];old_failures=[];legacy=0
    with tempfile.TemporaryDirectory() as tmp:
        programs=[]
        for index,texts in enumerate((original,ported)):
            exe=Path(tmp)/str(index);program=harness(texts)
            subprocess.run([compiler,'-std=c11','-Wall','-Wextra','-Werror','-x','c','-','-o',str(exe)],input=program,text=True,check=True,capture_output=True)
            programs.append(exe)
        def host(exe,case,chip=16):
            return json.loads(subprocess.run([str(exe),*map(str,case),str(chip)],check=True,capture_output=True,text=True).stdout)
        for case in cases(ported):
            op,val,frac,lock=case
            if op==8:
                # Direct stock FE instruction block, independently pinned in profile.
                expected=[['bits',0x4000194,1,9,1],['bits',0x40001cc,0,20,4]]
            else:
                args=[frac,val] if op==0 else [0x300000] if op==7 else [] if op==6 else [val]
                expected=machine.run(names[op],args,lock_after=lock,stop=p['stock_phy_init_stop'] if op==7 else None)
            actual=host(programs[1],case)
            if actual!=expected:raise ValueError('Native C vs stock ARM trace differs: '+str((case,actual,expected)))
            if host(programs[0],case)!=expected:old_failures.append(case)
            corpus.append({'case':case,'trace':expected})
        # Differential regression for old IDs. The real helpers are retained;
        # unrelated generation-specific helpers are named recording stubs.
        for chip in range(16):
            for op in range(9):
                case=(op,5940000 if op==0 else 4,0,0)
                if host(programs[0],case,chip)!=host(programs[1],case,chip):raise ValueError('Legacy ID source behavior changed')
                legacy+=1
    if not old_failures:raise ValueError('Regression must expose a real pre-port mismatch')
    return {'scope':'Bounded stock ARM helper emulation vs transformed native C register-call traces; NOT hardware PLL/PHY validation',
            'profile_sha256':sha((PORT/'clock-port.json').read_bytes()),'stock_corpus_sha256':sha(json.dumps(corpus,sort_keys=True).encode()),
            'stock_comparison_cases':len(corpus),'pre_port_mismatch_cases':len(old_failures),
            'pre_port_mismatch_operations':sorted(set(c[0] for c in old_failures)),
            'old_id_differential_cases':legacy,'simulated_lock_policies':['immediate','after_two_reads','never_within_ten_polls'],
            'all_stock_register_call_traces_match':True,'delays_counted_not_timed':True,
            'stock_functions_emulated_in_bounded_interpreter_only':True,'stock_arm32_code_installed_in_arm64_kernel':False,
            'phy_mode_selection_from_vic_and_full_clock_mode_tables_verified':False,
            'hardware_tested':False,'full_hdmi_port_complete':False,'boot_image_created':False,'flash_approved':False}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock-boot',type=Path,required=True)
    parser.add_argument('--kernel',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.output.exists():raise FileExistsError('Verification output must be new')
    result=verify(args.stock_boot,args.kernel)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(result,indent=2)+'\n')
    print('::notice title=GXLX2 clock PHY stock trace comparison::'+json.dumps(result,separators=(',',':')))
