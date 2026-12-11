#!/usr/bin/env python3
"""Stock-first ARM32 configuration comparison and private boot fit verification.
No device access or flash. Raw boot/DT/ramdisk are never public deliverables.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import zlib
from stock_boot_audit import audit, inflate

ROOT=Path(__file__).resolve().parents[1]
LIMIT=16777216
SAFE_STRINGS={'CONFIG_ANDROID_BINDER_DEVICES','CONFIG_LOCALVERSION','CONFIG_DEFAULT_HOSTNAME','CONFIG_DEFAULT_IOSCHED','CONFIG_DEFAULT_TCP_CONG'}


def sha(data):return hashlib.sha256(data).hexdigest()


def values(text):
    result={}
    for line in text.splitlines():
        m=re.fullmatch(r'(CONFIG_[A-Za-z0-9_]+)=(.*)',line)
        off=re.fullmatch(r'# (CONFIG_[A-Za-z0-9_]+) is not set',line)
        if m:
            if m[1] in result:raise ValueError('Duplicate Kconfig symbol')
            result[m[1]]=m[2]
        elif off:
            if off[1] in result:raise ValueError('Duplicate Kconfig symbol')
            result[off[1]]='n'
    return result


def safe(key,value):
    if value is not None and value.startswith('"') and key not in SAFE_STRINGS:
        return {'redacted_string_sha256':sha(value.encode())}
    return value


def compare(old,new):
    shared=set(old)&set(new)
    changes=[{'symbol':k,'stock':safe(k,old.get(k)),'source':safe(k,new.get(k))} for k in sorted(shared) if old[k]!=new[k]]
    return {'stock_symbols':len(old),'source_symbols':len(new),'shared_symbols':len(shared),
        'equal_shared_symbols':sum(old[k]==new[k] for k in shared),'changed_shared_symbols':len(changes),
        'stock_symbols_absent_from_source':len(set(old)-set(new)),
        'source_symbols_absent_from_stock':len(set(new)-set(old)),
        'equal_shared_percent':round(100*sum(old[k]==new[k] for k in shared)/len(shared),3) if shared else 0,
        'changes':changes,'stock_only':[{'symbol':k,'value':safe(k,old[k])} for k in sorted(set(old)-set(new))],
        'source_only':[{'symbol':k,'value':safe(k,new[k])} for k in sorted(set(new)-set(old))],
        'config_similarity_is_not_source_or_hardware_equivalence':True}


def extract(boot,private_config,public_config):
    expected=json.loads((ROOT/'config/stock-boot-profile.json').read_text())
    checked=audit(boot)
    if checked['boot_sha256']!=expected['boot_sha256']:raise ValueError('Wrong original boot authority')
    data=boot.read_bytes();ks=struct.unpack_from('<I',data,8)[0];page=struct.unpack_from('<I',data,36)[0]
    payload=data[page+64:page+ks];raw=inflate(payload[payload.find(b'\x1f\x8b\x08'):],128*1024**2)
    start=raw.find(b'IKCFG_ST');config=inflate(raw[start+8:],4*1024**2)
    if sha(config)!=expected['kernel']['embedded_config_sha256']:raise ValueError('Stock extracted config hash differs')
    decoded=config.decode('ascii');parsed=values(decoded)
    if parsed.get('CONFIG_ARM')!='y' or parsed.get('CONFIG_ARM64','n')!='n':raise ValueError('Stock is not native ARM32')
    private_config.write_bytes(config)
    lines=['# Stock embedded config; arbitrary string values redacted. NOT the build input.']
    for key,value in sorted(parsed.items()):
        if isinstance(safe(key,value),dict):lines.append('# '+key+'=<redacted string; see original boot extraction>')
        else:lines.append('# '+key+' is not set' if value=='n' else key+'='+value)
    public_config.write_text('\n'.join(lines)+'\n')
    return {'stock_boot_sha256':checked['boot_sha256'],'stock_kernel_version':checked['kernel']['version'],
            'stock_embedded_config_sha256':sha(config),'stock_config_symbols':len(parsed),'architecture':'ARM32',
            'stock_boot_partition_bytes':expected['boot_bytes'],'raw_boot_and_dt_not_published':True}


def assemble(stock,zimage):
    if len(stock)!=LIMIT or stock[:8]!=b'ANDROID!':raise ValueError('Expected 16MiB Android boot partition')
    ks,ka,rs,ra,ss,sa,tags,page,version=struct.unpack_from('<9I',stock,8)
    if page!=2048 or version!=1 or struct.unpack_from('<IQI',stock,1632)!=(0,0,1648):raise ValueError('Unsupported stock boot v1 header/recovery DTBO')
    align=lambda n:(n+page-1)//page*page
    ro=page+align(ks);so=ro+align(rs)
    if not ks or not rs or not ss or so+align(ss)>LIMIT or any(stock[so+align(ss):]):raise ValueError('Unknown stock bounds or signature trailer')
    rd=stock[ro:ro+rs];dt=stock[so:so+ss]
    if len(zimage)<48 or zimage[36:40]!=bytes.fromhex('18286f01'):raise ValueError('Replacement is not ARM32 zImage')
    old=stock[page:page+ks]
    fields=list(struct.unpack('>7I4B32s',old[:64]))
    original_header=bytearray(old[:64]);original_header[4:8]=bytes(4)
    if fields[0]!=0x27051956 or fields[8:11]!=[2,2,0] or zlib.crc32(original_header)!=fields[1] or fields[3]!=ks-64 or zlib.crc32(old[64:])!=fields[6]:raise ValueError('Unknown/corrupt ARM32 stock uImage wrapper')
    fields[1]=0;fields[3]=len(zimage);fields[6]=zlib.crc32(zimage)
    fields[11]=b'ARM32 stock-derived EXPERIMENTAL'.ljust(32,b'\0')
    wrapper=bytearray(struct.pack('>7I4B32s',*fields));struct.pack_into('>I',wrapper,4,zlib.crc32(wrapper));kernel=bytes(wrapper)+zimage
    used=page+align(len(kernel))+align(rs)+align(ss)
    if used>LIMIT:raise ValueError('Whole boot image exceeds 16MiB partition; nothing truncated')
    header=bytearray(stock[:page]);struct.pack_into('<I',header,8,len(kernel))
    digest=hashlib.sha1()
    for part in (kernel,rd,dt):digest.update(part);digest.update(struct.pack('<I',len(part)))
    digest.update(struct.pack('<I',0));header[576:608]=digest.digest()+bytes(12)
    result=bytearray(header)
    for part in (kernel,rd,dt):result.extend(part);result.extend(bytes(align(len(part))-len(part)))
    result.extend(bytes(LIMIT-len(result)))
    cro=page+align(len(kernel));cso=cro+align(rs)
    if result[cro:cro+rs]!=rd or result[cso:cso+ss]!=dt:raise ValueError('Stock ramdisk or DT changed')
    wh=bytearray(result[page:page+64]);crc=struct.unpack_from('>I',wh,4)[0];wh[4:8]=bytes(4)
    if zlib.crc32(wh)!=crc or result[page+64:page+len(kernel)]!=zimage:raise ValueError('Wrapper readback failed')
    report={'kernel_zimage_bytes':len(zimage),'kernel_wrapped_bytes':len(kernel),'ramdisk_bytes':rs,'multidtb_bytes':ss,
        'boot_partition_bytes':LIMIT,'boot_used_padded_bytes':used,'boot_spare_bytes':LIMIT-used,
        'fits_whole_boot_partition':True,'stock_ramdisk_preserved':True,'stock_multidtb_preserved':True,
        'stock_load_addresses_preserved':True,'kernel_payload_readback_verified':True,'boot_sha256':sha(result),
        'board_boot_tested':False,'module_compatibility_verified':False,'droidspaces_runtime_tested':False,'ready_for_flash':False}
    return bytes(result),report


def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='mode',required=True)
    e=sub.add_parser('extract');e.add_argument('--boot',type=Path,required=True);e.add_argument('--private-config',type=Path,required=True);e.add_argument('--public-config',type=Path,required=True);e.add_argument('--report',type=Path,required=True)
    c=sub.add_parser('compare');c.add_argument('--stock',type=Path,required=True);c.add_argument('--source',type=Path,required=True);c.add_argument('--report',type=Path,required=True)
    b=sub.add_parser('pack');b.add_argument('--boot',type=Path,required=True);b.add_argument('--zimage',type=Path,required=True);b.add_argument('--vmlinux',type=Path,required=True);b.add_argument('--private-output',type=Path,required=True);b.add_argument('--report',type=Path,required=True)
    a=p.parse_args()
    if a.mode=='extract':r=extract(a.boot,a.private_config,a.public_config)
    elif a.mode=='compare':r=compare(values(a.stock.read_text()),values(a.source.read_text()))
    else:
        expected=json.loads((ROOT/'config/stock-boot-profile.json').read_text())
        if sha(a.boot.read_bytes())!=expected['boot_sha256']:raise ValueError('Wrong stock boot authority')
        with a.vmlinux.open('rb') as f:elf=f.read(52)
        if len(elf)!=52 or elf[:6]!=b'\x7fELF\x01\x01' or struct.unpack_from('<H',elf,18)[0]!=40:raise ValueError('Built vmlinux is NOT ELF32 EM_ARM')
        result,r=assemble(a.boot.read_bytes(),a.zimage.read_bytes())
        with a.private_output.open('xb') as f:f.write(result)
        r['vmlinux_architecture']='ELF32 EM_ARM'
    a.report.write_text(json.dumps(r,indent=2)+'\n')

if __name__=='__main__':main()
