#!/usr/bin/env python3
"""Execute pinned C dispatch/GPIO helpers with recording stubs, never real MMIO.

This is host control-flow/operand regression testing against reviewed stock
traces; NOT a test of voltages, hotplug timing, EDID, or physical I2C behavior.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile

from port_gxlx2_hdmi_pinio import HW, PREFIX, profile, sha, transform


def function(text,name):
    match=re.search(r'\nint '+re.escape(name)+r'\([^;]*?\)\n\{',text)
    if not match:raise ValueError('Expected function definition: '+name)
    start=match.start()+1;pos=match.end();depth=1
    while pos<len(text) and depth:
        if text[pos]=='{':depth+=1
        if text[pos]=='}':depth-=1
        pos+=1
    if depth:raise ValueError('Unterminated source function')
    return text[start:pos]+'\n'


def pinned_inputs(source,p):
    texts={}
    for name,digest in p['input_files_sha256'].items():
        path=source/name
        if path.is_symlink() or not path.resolve().is_relative_to(source.resolve()):raise ValueError('Source path escapes tree')
        text=path.read_text()
        if name==HW:
            prior=text
            for fn,args in [('hdmitx_hpd_hw_op_gxl','cmd'),('read_hpd_gpio_gxl',''),('hdmitx_ddc_hw_op_gxl','cmd')]:
                new='\tcase MESON_CPU_ID_GXM:\n\tcase MESON_CPU_ID_GXLX2:\n\t\treturn '+fn+'('+args+');'
                old=new.replace('\tcase MESON_CPU_ID_GXLX2:\n','')
                if prior.count(new)!=1:raise ValueError('Expected integrated pin-IO selector')
                prior=prior.replace(new,old)
            if sha(prior.encode())!=digest or transform(prior)!=text:raise ValueError('Post-port HDMI source differs')
        elif sha(text.encode())!=digest:raise ValueError('Pinned GPIO source/header differs: '+name)
        texts[name]=text
    return texts


def harness(texts):
    header=texts['include/linux/amlogic/media/vout/hdmi_tx/hdmi_tx_module.h']
    enums='\n'.join(re.search(r'enum '+n+r' \{.*?\n\};',header,re.S)[0] for n in ('hpd_op','ddc_op'))
    ids='\n'.join(re.findall(r'^#define MESON_CPU_ID_\w+\s+\d+\s*$',header,re.M))
    # Actual pinned register macros, not copies of the expected numeric oracle.
    mach=texts[PREFIX+'hw/mach_reg.h'].replace('#include <linux/delay.h>','')
    regs=texts[PREFIX+'hw/hdmi_tx_reg.h']
    helpers='\n'.join(function(texts[PREFIX+'hw/hw_gxl.c'],n) for n in ('hdmitx_hpd_hw_op_gxl','read_hpd_gpio_gxl','hdmitx_ddc_hw_op_gxl'))
    dispatch='\n'.join(function(texts[HW],n) for n in ('hdmitx_hpd_hw_op','read_hpd_gpio','hdmitx_ddc_hw_op'))
    return '#include <stdbool.h>\n#include <stdio.h>\n#include <stdlib.h>\n'+enums+'\n'+ids+'\n'+mach+'\n'+regs+r'''
#define pr_info(...) ((void)0)
static unsigned int read_value;
static int trace_count;
static void comma(void) { if (trace_count++) printf(","); }
unsigned int hd_read_reg(unsigned int address) {
    comma(); printf("[\"read\",%u]",address); return read_value;
}
void hd_set_reg_bits(unsigned int a,unsigned int v,unsigned int o,unsigned int n) {
    comma(); printf("[\"bits\",%u,%u,%u,%u]",a,v,o,n);
}
void hdmitx_wr_reg(unsigned int a,unsigned int v) {
    comma(); printf("[\"txwrite\",%u,%u]",a,v);
}
struct hdmitx_dev { unsigned int chip_type; };
static struct hdmitx_dev device;
static struct hdmitx_dev *get_hdmitx_device(void) { return &device; }
#define HPD_STUB(suffix,tag) static int hdmitx_hpd_hw_op_##suffix(enum hpd_op cmd) {return tag+(int)cmd;}
#define DDC_STUB(suffix,tag) static int hdmitx_ddc_hw_op_##suffix(enum ddc_op cmd) {return tag+(int)cmd;}
#define READ_STUB(suffix,tag) static int read_hpd_gpio_##suffix(void) {return tag;}
HPD_STUB(gxbb,100) HPD_STUB(gxtvbb,200) HPD_STUB(txlx,600) HPD_STUB(g12a,1000)
DDC_STUB(gxbb,100) DDC_STUB(gxtvbb,200) DDC_STUB(txlx,600)
READ_STUB(gxbb,100) READ_STUB(gxtvbb,200) READ_STUB(txlx,600)
'''+helpers+dispatch+r'''
int main(int argc,char **argv) {
    if (argc!=5) return 2;
    device.chip_type=(unsigned int)strtoul(argv[1],NULL,0);
    int op=atoi(argv[2]), cmd=atoi(argv[3]), result;
    read_value=(unsigned int)strtoul(argv[4],NULL,0);
    printf("{\"trace\":[");
    if (op==0) result=hdmitx_hpd_hw_op(cmd);
    else if (op==1) result=hdmitx_ddc_hw_op(cmd);
    else result=read_hpd_gpio();
    printf("],\"result\":%d}\n",result);
    return 0;
}
'''


def verify(source,compiler='gcc'):
    p=profile();texts=pinned_inputs(source,p);program=harness(texts)
    cases=0
    with tempfile.TemporaryDirectory() as tmp:
        exe=Path(tmp)/'gpio-regression'
        subprocess.run([compiler,'-std=c11','-Wall','-Wextra','-Werror','-x','c','-','-o',str(exe)],input=program,text=True,check=True,capture_output=True)
        # Cover every command plus unknown commands, and both signal levels.
        for chip in list(range(32))+[0xffffffff]:
            for op in range(3):
                for cmd in (range(-1,8) if op!=2 else [0]):
                    for signal in (0,1<<20,1<<31,0xffffffff):
                        result=json.loads(subprocess.run([str(exe),str(chip),str(op),str(cmd),str(signal)],capture_output=True,text=True,check=True).stdout)
                        trace=[];value=0
                        if chip in (3,4,16):
                            if op==2:trace=p['stock_trace_review']['gpio'];value=(signal>>20)&1
                            else:
                                trace=p['stock_trace_review']['hpd' if op==0 else 'ddc'].get(str(cmd),[])
                                if op==0 and cmd in (2,5):value=(signal>>(31 if cmd==2 else 20))&1
                        elif chip==1:value=100+(cmd if op!=2 else 0)
                        elif chip==2:value=200+(cmd if op!=2 else 0)
                        elif chip in (6,10,11,12,13,15):
                            value=(1000 if op==0 and chip in (10,11,12,15) else 600)+(cmd if op!=2 else 0)
                        expected={'trace':trace,'result':value}
                        if result!=expected:raise ValueError('C GPIO regression differs: '+str((chip,op,cmd,signal,result,expected)))
                        cases+=1
    return {'scope':'Host execution of actual pinned C dispatch/GXL GPIO helpers with recording stubs; NOT physical HPD/DDC test',
            'source_profile_sha256':sha((Path(__file__).resolve().parents[1]/'ports/android10-arm64/stock-first/pinio-port.json').read_bytes()),
            'host_c_harness_sha256':sha(program.encode()),'cases_checked':cases,
            'stock_gxlx2_gpio_operand_traces_match':True,'other_reference_dispatch_ids_preserved':True,
            'unknown_commands_and_both_signal_levels_checked':True,'hardware_tested':False,'full_hdmi_port_complete':False,'boot_image_created':False,'flash_approved':False}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.output.exists():raise FileExistsError('Verification report must be new')
    report=verify(args.kernel)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(report,indent=2)+'\n')
    print('::notice title=GXLX2 HPD DDC host C traces::'+json.dumps(report,separators=(',',':')))
