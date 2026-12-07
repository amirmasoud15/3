#!/usr/bin/env python3
"""Experimental Android10 slimming on a NEW regular-file copy, never a device.

Inventory and a real ext4 minimization are measured before approving removals.
Upstream AVB cannot authenticate changed content: only the disposable copy loses
its trailer, explicitly producing UNSIGNED ext4, with no verification bypass.
"""
import argparse
import json
from pathlib import Path
import re
import shutil
import stat
import subprocess

from inspect_aosp_alternatives import acquire,identity
from prepare_lineage17 import ext_info,avb_footer,file_hashes,run_tool

ROOT=Path(__file__).resolve().parents[1]
POLICY=ROOT/'ports/android10-arm64/userspace/slim-policy.json'
SAFE=re.compile(r'/[A-Za-z0-9_./@+${}\[\],=-]{0,240}\Z')


def safe(path):
    if not SAFE.fullmatch(path) or any(p in ('.','..') for p in path.split('/')[1:]):raise ValueError('Unsafe internal filesystem path')
    return path


def listing(image,path):
    result=subprocess.run(['debugfs','-R','ls -p '+safe(path),str(image)],check=True,capture_output=True,timeout=60)
    if len(result.stdout)>8*1024**2:raise ValueError('Directory exceeds inspection limit')
    entries=[]
    for line in result.stdout.decode().splitlines():
        if not line:continue
        fields=line.split('/')
        if len(fields)<7:raise ValueError('Unknown debugfs listing format')
        inode,mode,uid,gid,name,size=fields[1:7]
        if name in ('.','..') or inode=='0':continue
        internal=(path.rstrip('/')+'/'+name);safe(internal)
        entries.append({'path':internal,'inode':int(inode),'mode':int(mode,8),'uid':int(uid),'gid':int(gid),'size':int(size or 0)})
    return entries


def inventory(image):
    queue=['/'];visited=set();entries=[]
    while queue:
        directory=queue.pop()
        for entry in listing(image,directory):
            entries.append(entry)
            if len(entries)>100000:raise ValueError('Filesystem inventory exceeds limit')
            if stat.S_ISDIR(entry['mode']):
                if entry['inode'] in visited:raise ValueError('Directory cycle/hardlink in filesystem')
                visited.add(entry['inode']);queue.append(entry['path'])
    return sorted(entries,key=lambda e:e['path'])


def command(args,log,allowed=(0,)):
    result=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,check=False,timeout=300,env={**__import__('os').environ,'LC_ALL':'C'})
    with log.open('ab') as stream:stream.write(('COMMAND '+repr(args)+'\n').encode()+result.stdout+b'\n')
    if result.returncode not in allowed:raise ValueError('Filesystem tool failed: '+args[0]+' status '+str(result.returncode))


def copy_filesystem(source,target):
    if target.exists() or target.is_symlink():raise FileExistsError('Working-copy destination must be NEW')
    filesystem=ext_info(source);footer=avb_footer(source)
    if filesystem['shared_blocks']:raise ValueError('Shared-block source not supported by this working-copy transform')
    if footer and footer['original_image_size']!=filesystem['filesystem_bytes']:raise ValueError('Unreviewed AVB original filesystem size')
    with source.open('rb') as inp,target.open('xb') as out:
        remaining=filesystem['filesystem_bytes']
        while remaining:
            data=inp.read(min(8*1024**2,remaining))
            if not data:raise ValueError('Truncated source filesystem')
            out.write(data);remaining-=len(data)
    return {'original_avb_footer':footer,'bytes_not_copied_after_filesystem':source.stat().st_size-filesystem['filesystem_bytes'],
            'upstream_avb_metadata_not_preserved_on_working_copy':footer is not None,
            'candidate_is_unsigned':True,'bootloader_or_runtime_verification_policy_modified':False}


def measure(work,reports):
    policy=json.loads(POLICY.read_text())
    if policy['phase']!='inventory':raise ValueError('Unsupported phase until a removal plan is reviewed')
    if work.exists() or reports.exists():raise FileExistsError('Work/report directories must be new')
    work.mkdir(parents=True);reports.mkdir(parents=True)
    acquisition=acquire(policy['candidate'],work/'upstream',reports/'upstream')
    source=work/'upstream/system.img';before=file_hashes(source)
    records=inventory(source)
    (reports/'inventory.json').write_text(json.dumps(records,indent=2)+'\n')
    totals={}
    for e in records:
        if not stat.S_ISREG(e['mode']):continue
        for depth in (1,2):
            key='/'.join(e['path'].split('/')[:depth+1]);totals[key]=totals.get(key,0)+e['size']
    largest=sorted([e for e in records if stat.S_ISREG(e['mode'])],key=lambda e:e['size'],reverse=True)[:40]
    overview={'top_directories':sorted(totals.items(),key=lambda p:p[1],reverse=True)[:45],
              'largest_regular_files':[{'path':e['path'],'size':e['size']} for e in largest]}
    (reports/'inventory-overview.json').write_text(json.dumps(overview,indent=2)+'\n')
    for title,value in [('Android10 slim largest files',overview['largest_regular_files'][:22]),('Android10 slim directory sizes',overview['top_directories'])]:
        print('::notice title='+title+'::'+json.dumps(value,separators=(',',':')),flush=True)
    target=work/'baseline-UNSIGNED-ext4.img';envelope=copy_filesystem(source,target)
    log=reports/'baseline-tools.log'
    command(['e2fsck','-fy',str(target)],log,(0,1))
    command(['resize2fs','-M',str(target)],log)
    after=ext_info(target)
    with target.open('r+b') as stream:stream.truncate(after['filesystem_bytes'])
    command(['e2fsck','-fn',str(target)],log)
    if identity(target,acquisition['source'])!=acquisition['android']:raise ValueError('Android identity changed during minimization')
    if file_hashes(source)!=before:raise ValueError('Original source changed')
    result={'scope':'NEW unsigned ext4 working-copy baseline, no content removal or device changes',
            'source':before,'baseline_minimized':file_hashes(target),'filesystem':after,'envelope':envelope,
            'fits_partition':target.stat().st_size<=policy['partition_budget_bytes'],
            'content_removals':[],'source_image_unchanged':True,'read_only_final_e2fsck_passed':True,
            'hardware_tested':False,'boot_image_created':False,'dump_created':False,'ready_for_flash':False}
    (reports/'baseline-result.json').write_text(json.dumps(result,indent=2)+'\n')
    print('::notice title=Android10 slim actual baseline::'+json.dumps(result,separators=(',',':')),flush=True)
    return result


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--work',type=Path,required=True);parser.add_argument('--reports',type=Path,required=True)
    args=parser.parse_args();measure(args.work,args.reports)
