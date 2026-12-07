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
import hashlib
import lzma
import tempfile
import zipfile
import os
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
    if result.returncode not in allowed:raise ValueError('Filesystem tool failed: '+args[0]+' status '+str(result.returncode)+' '+result.stdout[-700:].decode(errors='replace'))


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


def dump_file(image,internal,target,size):
    safe(internal)
    if target.exists() or any(c in str(target) for c in ('"','\n','\r')):raise ValueError('Dump destination must be new and quotable')
    subprocess.run(['debugfs','-R','dump '+internal+' "'+str(target)+'"',str(image)],check=True,capture_output=True,timeout=60)
    if not target.is_file() or target.is_symlink() or target.stat().st_size!=size:raise ValueError('Filesystem file dump failed: '+internal)


def framework_cache_proof(source,records,work):
    lookup={e['path']:e for e in records};jars={}
    caches=[e for e in records if e['path'].startswith('/framework/oat/') and stat.S_ISREG(e['mode'])]
    if not caches:return []
    for e in caches:
        base=e['path'].rsplit('/',1)[-1];module,ext=base.rsplit('.',1)
        if ext not in ('odex','vdex','art') or module.startswith('boot'):raise ValueError('Unreviewed framework cache layout')
        jar='/framework/'+module+'.jar'
        if jar not in lookup or not stat.S_ISREG(lookup[jar]['mode']):raise ValueError('No source JAR for framework cache')
        jars[jar]=lookup[jar]
    proof=[]
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        for i,(jar,e) in enumerate(sorted(jars.items())):
            target=Path(tmp)/(str(i)+'.jar');dump_file(source,jar,target,e['size'])
            with zipfile.ZipFile(target) as z:
                dex=[info for info in z.infolist() if re.fullmatch(r'classes[0-9]*\.dex',info.filename)]
                if not dex or sum(info.file_size for info in dex)>256*1024**2:raise ValueError('No bounded embedded DEX in '+jar)
                for info in dex:
                    code=z.read(info)
                    if not code.startswith(b'dex\n'):raise ValueError('Embedded code is not DEX in '+jar)
            proof.append({'jar':jar,'sha256':file_hashes(target)['sha256'],'embedded_dex_entries':[v.filename for v in dex]})
    return proof


def removal_plan(policy,records):
    lookup={e['path']:e for e in records};roots=[];missing=[]
    for item in policy['remove_directories']:
        path=safe(item['path'])
        if not (re.fullmatch(r'/(?:app|priv-app|product/app|product/priv-app)/[A-Za-z0-9_.-]+',path) or path=='/framework/oat'):
            raise ValueError('Removal outside reviewed optional app/cache roots')
        if path.rsplit('/',1)[-1] in {'webview','WebView','Settings','SystemUI','LatinIME','Launcher3','TrebleApp','TeleService','Telecom','PermissionController','PackageInstaller','ContactsProvider','MediaProvider','DownloadProvider'}:raise ValueError('Core app is protected from this slimming policy')
        if any(path==r['path'] or path.startswith(r['path']+'/') or r['path'].startswith(path+'/') for r in roots):raise ValueError('Overlapping removal roots')
        if path not in lookup:missing.append(path);continue
        if not stat.S_ISDIR(lookup[path]['mode']):raise ValueError('Removal root is not a real directory')
        roots.append(item)
    removed=[e for e in records if any(e['path']==r['path'] or e['path'].startswith(r['path']+'/') for r in roots)]
    for e in removed:
        if not (stat.S_ISREG(e['mode']) or stat.S_ISDIR(e['mode']) or stat.S_ISLNK(e['mode'])):raise ValueError('Special filesystem node in removal plan')
    return roots,missing,removed


def retained_hashes(image,records,work):
    hashes={}
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        for i,e in enumerate(records):
            if stat.S_ISREG(e['mode']):
                target=Path(tmp)/str(i);dump_file(image,e['path'],target,e['size'])
                hashes[e['path']]=file_hashes(target)['sha256'];target.unlink()
            elif stat.S_ISLNK(e['mode']):
                result=subprocess.run(['debugfs','-R','stat '+safe(e['path']),str(image)],check=True,capture_output=True,timeout=30)
                fast=re.search(rb'^Fast link dest: "(.*)"$',result.stdout,re.M)
                if fast:
                    data=fast[1]
                    if len(data)!=e['size']:raise ValueError('Escaped or invalid fast symlink target')
                    hashes[e['path']]=hashlib.sha256(data).hexdigest()
                elif e['size']:
                    target=Path(tmp)/str(i);dump_file(image,e['path'],target,e['size'])
                    hashes[e['path']]=file_hashes(target)['sha256'];target.unlink()
                else:raise ValueError('Symlink listing lacks target size')
    return hashes


def xattr_digest(image,records,work):
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        script=Path(tmp)/'ea-commands';script.write_text('ea_list /\n'+''.join('ea_list '+safe(e['path'])+'\n' for e in records))
        result=subprocess.run(['debugfs','-f',str(script),str(image)],capture_output=True,check=True,timeout=300)
        errors=[line for line in result.stderr.decode(errors='replace').splitlines() if line and not line.startswith('debugfs ')]
        if errors:raise ValueError('Extended attribute read failed: '+str(errors[:2]))
        if len(result.stdout)>32*1024**2:raise ValueError('Extended attribute output exceeds limit')
        return hashlib.sha256(result.stdout).hexdigest()


def rebuild_ext4(source,kept,work,budget,log):
    """Re-layout inodes in a NEW ext4; replay source uid/gid/mode and every EA.

    Files are staged before symlinks, so no extraction can write through a link.
    Original ROM binaries are data only; no mount or root privileges are needed.
    """
    stage=work/'rebuild-tree';stage.mkdir(exist_ok=False)
    inode_files={}
    for e in sorted(kept,key=lambda e:(e['path'].count('/'),e['path'])):
        safe(e['path']);dest=stage/e['path'].lstrip('/')
        if not dest.resolve().is_relative_to(stage.resolve()):raise ValueError('Staging path escapes tree')
        if stat.S_ISDIR(e['mode']):dest.mkdir(parents=True,exist_ok=True)
        elif stat.S_ISREG(e['mode']):
            dest.parent.mkdir(parents=True,exist_ok=True)
            if e['inode'] in inode_files:os.link(inode_files[e['inode']],dest)
            else:dump_file(source,e['path'],dest,e['size']);inode_files[e['inode']]=dest
        elif not stat.S_ISLNK(e['mode']):raise ValueError('Unreviewed node type in rebuild')
    # Links are created LAST and are never traversed by host extraction.
    for e in kept:
        if not stat.S_ISLNK(e['mode']):continue
        result=subprocess.run(['debugfs','-R','stat '+safe(e['path']),str(source)],check=True,capture_output=True,timeout=30)
        fast=re.search(rb'^Fast link dest: "(.*)"$',result.stdout,re.M)
        if fast:data=fast[1]
        else:
            target=work/'long-link-target';dump_file(source,e['path'],target,e['size']);data=target.read_bytes();target.unlink()
        if len(data)!=e['size'] or b'\0' in data:raise ValueError('Invalid link target')
        dest=stage/e['path'].lstrip('/');dest.parent.mkdir(parents=True,exist_ok=True);dest.symlink_to(data.decode())
    target=work/'rebuilt-UNSIGNED-ext4.img'
    with target.open('xb') as out:out.truncate(budget)
    # Explicit old-kernel-compatible features; never inherit newer host defaults
    # such as orphan_file or metadata_csum_seed. UUID/label are copied below.
    superblock=subprocess.run(['dumpe2fs','-h',str(source)],check=True,capture_output=True,timeout=30).stdout
    uuid=re.search(rb'^Filesystem UUID:\s*([0-9a-f-]{36})$',superblock,re.M)
    label=re.search(rb'^Filesystem volume name:\s*(.*?)$',superblock,re.M)
    if not uuid or not label or not re.fullmatch(rb'[A-Za-z0-9_-]{1,16}',label[1]):raise ValueError('Unreviewed source UUID/label')
    features='none,has_journal,ext_attr,resize_inode,dir_index,filetype,extent,sparse_super,large_file,huge_file,uninit_bg,dir_nlink,extra_isize'
    journal=['-J','size=8'] if budget>=64*1024**2 else []
    command(['mke2fs','-t','ext4','-F','-b','4096','-I','256','-N','32768','-m','0','-O',features,
             '-L',label[1].decode(),'-U',uuid[1].decode(),*journal,'-d',str(stage),str(target)],log)
    # Importing a directory tree preserves link/file data, but host ownership and
    # EAs are NOT authoritative. Replay exact inode metadata directly into ext4.
    ea_dir=work/'source-ea-values';ea_dir.mkdir();commands=[];ea_count=0
    roots=[{'path':'/','mode':0o40755,'uid':0,'gid':0}]+kept
    for index,e in enumerate(roots):
        path=safe(e['path'])
        original_stat=subprocess.run(['debugfs','-R','stat '+path,str(source)],check=True,capture_output=True,timeout=30).stdout
        mode=re.search(rb'Type:.*?Mode:\s*([0-7]+)',original_stat)
        owners=re.search(rb'User:\s*(\d+)\s+Group:\s*(\d+)',original_stat)
        if not mode or not owners:raise ValueError('Source stat not readable during metadata replay')
        filetype=stat.S_IFMT(e['mode'])
        commands.extend(['set_inode_field '+path+' mode 0'+format(filetype|int(mode[1],8),'o'),
                         'set_inode_field '+path+' uid '+owners[1].decode(),
                         'set_inode_field '+path+' gid '+owners[2].decode()])
        # Keep source timestamp integer/extra fields as well as byte contents.
        for key in ('atime','mtime','ctime','crtime'):
            stamp=re.search(rb'^\s*'+key.encode()+rb': 0x([0-9a-f]+):([0-9a-f]+)',original_stat,re.M)
            if stamp:
                commands.append('set_inode_field '+path+' '+key+' 0x'+stamp[1].decode())
                commands.append('set_inode_field '+path+' '+key+'_extra 0x'+stamp[2].decode())
        attributes=subprocess.run(['debugfs','-R','ea_list '+path,str(source)],check=True,capture_output=True,timeout=30).stdout
        for key in re.findall(rb'^\s+([A-Za-z0-9_.-]+) \(\d+\)',attributes,re.M):
            key=key.decode();value=ea_dir/(str(ea_count)+'.bin');ea_count+=1
            subprocess.run(['debugfs','-R','ea_get -f '+str(value)+' '+path+' '+key,str(source)],check=True,capture_output=True,timeout=30)
            if not value.is_file() or value.stat().st_size>65536:raise ValueError('Source extended attribute export failed')
            commands.append('ea_set -f '+str(value)+' '+path+' '+key)
    script=work/'restore-metadata-commands';script.write_text('\n'.join(commands)+'\n')
    command(['debugfs','-w','-f',str(script),str(target)],log)
    command(['e2fsck','-fy',str(target)],log,(0,1))
    command(['e2fsck','-fn',str(target)],log)
    return target,{'filesystem_rebuilt_not_forced_shrink':True,'inode_budget':32768,'journal_mib':8 if journal else 'host default for small test fixture','source_extended_attributes_replayed':ea_count,
                   'source_uuid_and_volume_label_preserved':True,'explicit_features':features,
                   'source_metadata_replay_requires_final_content_and_xattr_verification':True}


def pack_xz(target,archive):
    """Publish only a verified XZ; hidden temporary files are not deliverables."""
    if archive.exists() or archive.is_symlink():raise FileExistsError('Final XZ must be new')
    pending=archive.with_name('.pending-'+archive.name)
    original=file_hashes(target);created=False
    try:
        with target.open('rb') as inp,lzma.open(pending,'xb',preset=3) as out:
            created=True;shutil.copyfileobj(inp,out,8*1024**2)
        digest=hashlib.sha256();size=0
        with lzma.open(pending,'rb') as inp:
            for data in iter(lambda:inp.read(8*1024**2),b''):digest.update(data);size+=len(data)
        if size!=original['size'] or digest.hexdigest()!=original['sha256']:raise ValueError('Repacked XZ round-trip differs')
        os.link(pending,archive)  # same directory/filesystem; atomic no-overwrite
        return original,file_hashes(archive)
    finally:
        if created:pending.unlink(missing_ok=True)


def slim_copy(source,target,source_records,policy,work,reports,android_spec):
    roots,missing,removed=removal_plan(policy,source_records)
    removed_paths={e['path'] for e in removed};kept=[e for e in source_records if e['path'] not in removed_paths]
    proof=framework_cache_proof(source,source_records,work) if any(r['path']=='/framework/oat' for r in roots) else []
    before_hashes=retained_hashes(source,kept,work);before_ea=xattr_digest(source,kept,work)
    script=work/'remove-optional-commands'
    commands=['rm '+e['path'] for e in removed if not stat.S_ISDIR(e['mode'])]
    commands+=['rmdir '+e['path'] for e in sorted(removed,key=lambda e:e['path'].count('/'),reverse=True) if stat.S_ISDIR(e['mode'])]
    script.write_text('\n'.join(commands)+'\n')
    log=reports/'slim-tools.log'
    command(['debugfs','-w','-f',str(script),str(target)],log)
    command(['e2fsck','-fy',str(target)],log,(0,1))
    command(['resize2fs','-M',str(target)],log)
    minimum=ext_info(target)
    with target.open('r+b') as stream:stream.truncate(minimum['filesystem_bytes'])
    command(['e2fsck','-fn',str(target)],log)
    after_records=inventory(target)
    if {e['path'] for e in after_records}!={e['path'] for e in kept}:raise ValueError('Unexpected added/missing path after optional removals')
    by_path={e['path']:e for e in after_records}
    for e in kept:
        keys=('mode','uid','gid') if stat.S_ISDIR(e['mode']) else ('mode','uid','gid','size')
        if any(e[k]!=by_path[e['path']][k] for k in keys):raise ValueError('Retained inode attributes differ: '+e['path'])
    after_hashes=retained_hashes(target,after_records,work);after_ea=xattr_digest(target,after_records,work)
    if before_hashes!=after_hashes or before_ea!=after_ea:raise ValueError('Retained file/link bytes or xattrs changed')
    (reports/'retained-file-hashes.json').write_text(json.dumps(after_hashes,indent=2)+'\n')
    report={'selected_removal_roots':roots,'absent_optional_roots_not_removed':missing,'removed_entries':len(removed),
            'removed_logical_regular_file_bytes':sum(e['size'] for e in removed if stat.S_ISREG(e['mode'])),
            'embedded_dex_proof_for_non_boot_framework_cache':proof,'retained_file_and_symlink_hash_count':len(after_hashes),
            'retained_content_modes_uid_gid_and_all_xattrs_match':True,'retained_xattr_digest':after_ea,
            'minimum_filesystem':minimum,'fits_partition':minimum['filesystem_bytes']<=policy['partition_budget_bytes'],
            'candidate_is_unsigned':True,'avb_footer':avb_footer(target),'system_only_not_boot_or_dump':True,
            'dex_cache_regeneration_and_runtime_not_tested':True,'hardware_tested':False,'ready_for_flash':False}
    (reports/'slim-result.json').write_text(json.dumps(report,indent=2)+'\n')
    print('::notice title=Android10 slim deletion and preservation::'+json.dumps({k:v for k,v in report.items() if k not in ('selected_removal_roots','embedded_dex_proof_for_non_boot_framework_cache')},separators=(',',':')),flush=True)
    budget=policy['partition_budget_bytes']
    if not report['fits_partition']:
        # -M is a heuristic, not a proof of the smallest possible target.
        # Ask NORMAL resize2fs for the exact stock size; never use -f or bypass
        # its own checks. Every retained byte/xattr is checked again afterward.
        report['automatic_minimization_above_budget']=minimum
        (reports/'slim-result.json').write_text(json.dumps(report,indent=2)+'\n')
        # Normal non-forced resize already refused this source layout at
        # 393295 blocks. Rebuild into a fresh filesystem rather than bypass it.
        target,rebuild=rebuild_ext4(source,kept,work,budget,log)
        rebuilt_records=inventory(target)
        if {e['path'] for e in rebuilt_records}!={e['path'] for e in kept}:raise ValueError('Rebuild changed retained path set')
        previous={e['path']:e for e in kept}
        for e in rebuilt_records:
            keys=('mode','uid','gid') if stat.S_ISDIR(e['mode']) else ('mode','uid','gid','size')
            if any(e[k]!=previous[e['path']][k] for k in keys):raise ValueError('Rebuilt metadata mismatch: '+e['path'])
        if retained_hashes(target,rebuilt_records,work)!=before_hashes or xattr_digest(target,rebuilt_records,work)!=before_ea:
            raise ValueError('Rebuilt file/link bytes or extended attributes differ')
        report['rebuild']=rebuild
        report['fits_partition']=True
        report['minimum_filesystem']=ext_info(target)
    if budget%minimum['block_size']:raise ValueError('Partition size not block aligned')
    command(['resize2fs',str(target),str(budget//minimum['block_size'])],log)
    command(['e2fsck','-fn',str(target)],log)
    command(['zerofree',str(target)],log)
    command(['e2fsck','-fn',str(target)],log)
    if target.stat().st_size!=budget or ext_info(target)['filesystem_bytes']!=budget:raise ValueError('Final partition sizing mismatch')
    if identity(target,android_spec)!=identity(source,android_spec):raise ValueError('Core Android identity differs')
    # Recheck after final grow/zero-free as well, not only after minimization.
    if retained_hashes(target,inventory(target),work)!=before_hashes or xattr_digest(target,inventory(target),work)!=before_ea:
        raise ValueError('Final repacking changed preserved contents/xattrs')
    archive=reports/'system-aosp10-arm64-slim-UNSIGNED-UNTESTED.img.xz'
    final_hash,archive_hash=pack_xz(target,archive)
    report.update(final_image=final_hash,archive=archive_hash,xz_round_trip_verified=True,
                  final_read_only_e2fsck_passed=True,final_ext4=ext_info(target),boot_image_created=False,dump_created=False)
    (reports/'slim-result.json').write_text(json.dumps(report,indent=2)+'\n')
    (reports/'SHA256SUMS').write_text(report['archive']['sha256']+'  '+archive.name+'\n')
    print('::notice title=Android10 slim candidate packed::'+json.dumps({k:report[k] for k in ('minimum_filesystem','final_image','archive','xz_round_trip_verified','candidate_is_unsigned','hardware_tested','ready_for_flash')},separators=(',',':')),flush=True)
    return report


def measure(work,reports):
    policy=json.loads(POLICY.read_text())
    if policy['candidate']!='aosp10-v222' or policy['partition_budget_bytes']!=1610612736:raise ValueError('Wrong pinned candidate or stock partition budget')
    if policy['phase'] not in ('inventory','slim'):raise ValueError('Unknown slimming phase')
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
    if policy['phase']=='slim':
        try:
            result['slimming']=slim_copy(source,target,records,policy,work,reports,acquisition['source'])
        finally:
            source_after=file_hashes(source)
            preserved=source_after==before
            (reports/'source-preservation.json').write_text(json.dumps({'source_before':before,'source_after':source_after,'source_image_unchanged':preserved,'device_written':False},indent=2)+'\n')
            if not preserved:raise ValueError('Original source changed during slimming')
            print('::notice title=Android10 slim source preserved::'+json.dumps({'source_sha256':before['sha256'],'source_image_unchanged':True,'device_written':False},separators=(',',':')),flush=True)
    return result


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--work',type=Path,required=True);parser.add_argument('--reports',type=Path,required=True)
    args=parser.parse_args()
    reports_was_new=not (args.reports.exists() or args.reports.is_symlink())
    try:measure(args.work,args.reports)
    except Exception as exc:
        failure={'state':'slimming-experiment-failed-no-install-approval','exception_type':type(exc).__name__,
                 'reason':str(exc)[:1024] if isinstance(exc,ValueError) else 'Host stage failed; see tool logs',
                 'hardware_tested':False,'boot_image_created':False,'dump_created':False,'ready_for_flash':False}
        if reports_was_new and args.reports.is_dir():
            with (args.reports/'failure.json').open('x') as stream:stream.write(json.dumps(failure,indent=2)+'\n')
        print('::error title=Android10 slimming failure::'+json.dumps(failure,separators=(',',':')),flush=True)
        raise
