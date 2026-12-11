#!/usr/bin/env python3
"""Patch an exact stock BACKUP FILE into a NEW experimental Android10 TV gzip.

Python 3.9+, Linux e2fsprogs. Accept gzip/raw regular files, never a device.
No full raw dump intermediate; compressed original remains unchanged. Default
is preflight only. Building requires BOTH explicit experimental and reset flags.
No flash/restore operation exists. Result remains NOT DEVICE VALIDATED.
"""
import argparse
import contextlib
import gzip
import hashlib
import json
import lzma
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import tempfile
import urllib.request
from urllib.parse import urlparse

from make_lineage_dump import open_regular, digest_range, data_policy, fresh_ext4, tool, preserved_ranges
from vendor_adb_hardening import harden_vendor_adb, review_system_integration

CONFIG=None
CHUNK=4*1024**2
VERSION='android10-tv-rc1-streaming'


def config():
    if CONFIG is not None:return CONFIG
    root=Path(__file__).resolve().parents[1]/'config'
    return json.loads((root/'android10-tv-release.json').read_text())


def sha_file(path):
    with open_regular(path) as stream:return digest_range(stream,0,os.fstat(stream.fileno()).st_size)


@contextlib.contextmanager
def decoded(source):
    source.seek(0);magic=source.read(2);source.seek(0)
    if magic==b'\x1f\x8b':
        with gzip.GzipFile(fileobj=source,mode='rb') as stream:yield stream
    else:yield source


def mpt_check(data,layout,total):
    if total!=layout['backup_bytes'] or len(data)<24 or data[:4]!=b'MPT\0':raise ValueError('Wrong stock dump length or MPT magic')
    version=data[4:16].split(b'\0',1)[0].decode('ascii')
    count,checksum=struct.unpack_from('<II',data,16)
    if version!=layout['mpt_version'] or count!=len(layout['partitions']) or not 1<=count<=32 or len(data)!=24+count*40:raise ValueError('Wrong MPT version/count')
    raw=data[24:];words=struct.unpack('<'+'I'*(len(raw)//4),raw)
    actual=(sum(words[:10])*count if version=='01.00.00' else sum(words))&0xffffffff
    if actual!=checksum:raise ValueError('MPT checksum mismatch')
    entries=[]
    for i in range(count):
        name,size,offset,flags=struct.unpack_from('<16sQQI',raw,i*40)
        entries.append({'name':name.split(b'\0',1)[0].decode('ascii'),'offset_bytes':offset,'size_bytes':size,'flags':flags})
    if entries!=layout['partitions']:raise ValueError('Partition layout differs; repartitioning is NOT supported')
    return {p['name']:p for p in entries}


def update_ranges(chunk,offset,ranges,hashes):
    for i,(start,size) in enumerate(ranges):
        lo=max(start,offset);hi=min(start+size,offset+len(chunk))
        if lo<hi:hashes[i].update(chunk[lo-offset:hi-offset])


def planned_regions(cfg):
    p={v['name']:v for v in cfg['layout']['partitions']}
    changed=[(p[n]['offset_bytes'],p[n]['size_bytes']) for n in ('system','vendor','cache','metadata','data')]
    changed.append((p['misc']['offset_bytes'],2048))
    return sorted(changed),preserved_ranges(cfg['layout']['backup_bytes'],changed)


def inspect_input(source,cfg,vendor):
    layout=cfg['layout'];parts={p['name']:p for p in layout['partitions']}
    expected=cfg['stock_partition_fingerprints'];keys=sorted(expected)
    ranges=[(parts[k]['offset_bytes'],parts[k]['size_bytes']) for k in keys]
    hashes=[hashlib.md5() for _ in keys]
    _,kept=planned_regions(cfg);preserved=[hashlib.sha256() for _ in kept]
    mpt=b'';mpt_start=layout['mpt_offset'];mpt_size=24+len(parts)*40
    vd=parts['vendor'];total=0;whole=hashlib.sha256()
    with decoded(source) as stream,vendor.open('xb') as output:
        while True:
            chunk=stream.read(CHUNK)
            if not chunk:break
            if total+len(chunk)>layout['backup_bytes']:raise ValueError('Decoded input exceeds exact backup size')
            whole.update(chunk);update_ranges(chunk,total,ranges,hashes);update_ranges(chunk,total,kept,preserved)
            for start,size,kind in ((mpt_start,mpt_size,'mpt'),(vd['offset_bytes'],vd['size_bytes'],'vendor')):
                lo=max(start,total);hi=min(start+size,total+len(chunk))
                if lo<hi:
                    data=chunk[lo-total:hi-total]
                    if kind=='mpt':mpt+=data
                    else:output.write(data)
            total+=len(chunk)
    mpt_check(mpt,layout,total)
    for key,h in zip(keys,hashes):
        if expected[key]['size']!=parts[key]['size_bytes'] or h.hexdigest()!=expected[key]['md5']:raise ValueError('Not the pinned original stock partition: '+key)
    return {'raw_bytes':total,'raw_sha256':whole.hexdigest(),
        'preserved_ranges':[{'offset_bytes':o,'size_bytes':n,'sha256':h.hexdigest()} for (o,n),h in zip(kept,preserved)]}


def unpack_system(source,target,spec):
    with open_regular(source) as inp:
        magic=inp.read(6);inp.seek(0)
        if magic==b'\xfd7zXZ\0':
            if digest_range(inp,0,os.fstat(inp.fileno()).st_size)!=spec['archive_sha256']:raise ValueError('Wrong system XZ hash')
            inp.seek(0);d=lzma.LZMADecompressor(memlimit=512*1024**2);count=0
            with target.open('xb') as out:
                while not d.eof:
                    b=inp.read(1024**2) if d.needs_input else b''
                    if not b and d.needs_input:raise ValueError('Truncated XZ')
                    while True:
                        data=d.decompress(b,max_length=CHUNK);b=b'';count+=len(data)
                        if count>spec['image_bytes']:raise ValueError('System expansion exceeds exact budget')
                        out.write(data)
                        if d.eof or d.needs_input:break
                if d.unused_data or inp.read(1):raise ValueError('Trailing XZ data rejected')
        else:
            with target.open('xb') as out:
                if os.fstat(inp.fileno()).st_size!=spec['image_bytes']:raise ValueError('Wrong raw system size')
                shutil.copyfileobj(inp,out,CHUNK)
    if target.stat().st_size!=spec['image_bytes'] or sha_file(target)!=spec['image_sha256']:raise ValueError('Expanded system hash mismatch')


def download_system(target,spec):
    url=spec['download_url']
    if not url.startswith('https://github.com/amirmasoud15/3/releases/download/'):raise ValueError('Untrusted release URL')
    req=urllib.request.Request(url,headers={'User-Agent':'Android10TVLocalFilePatcher/1.0'})
    with urllib.request.urlopen(req,timeout=120) as response,target.open('xb') as out:
        if urlparse(response.geturl()).hostname not in ('github.com','release-assets.githubusercontent.com','objects.githubusercontent.com'):raise ValueError('Unexpected asset redirect')
        count=0;h=hashlib.sha256()
        for b in iter(lambda:response.read(CHUNK),b''):
            count+=len(b)
            if count>spec['archive_bytes']:raise ValueError('Download exceeds exact asset size')
            out.write(b);h.update(b)
    if count!=spec['archive_bytes'] or h.hexdigest()!=spec['archive_sha256']:raise ValueError('System release download hash mismatch')


def segments(total,replacements):
    position=0;result=[]
    for start,size,path in sorted(replacements,key=lambda x:x[0]):
        if start<position or size<=0 or start+size>total:raise ValueError('Overlapping/out-of-range replacement')
        if start>position:result.append((position,start-position,'keep',None))
        result.append((start,size,'zero' if path is None else 'file',path));position=start+size
    if position<total:result.append((position,total-position,'keep',None))
    return result


def stream_build(source,output,plan,expected_input_sha):
    input_hash=hashlib.sha256();output_hash=hashlib.sha256();region_hashes=[];count=0
    with decoded(source) as inp,output.open('xb') as f,gzip.GzipFile(filename='',fileobj=f,mode='wb',compresslevel=1,mtime=0) as out:
        for offset,size,kind,path in plan:
            h=hashlib.sha256();left=size
            with (open_regular(path) if kind=='file' else contextlib.nullcontext()) as replacement:
                if kind=='file' and os.fstat(replacement.fileno()).st_size!=size:raise ValueError('Replacement partition length mismatch')
                while left:
                    n=min(CHUNK,left);old=inp.read(n)
                    if len(old)!=n:raise ValueError('Input truncated during construction')
                    input_hash.update(old)
                    data=old if kind=='keep' else (bytes(n) if kind=='zero' else replacement.read(n))
                    if len(data)!=n:raise ValueError('Truncated replacement')
                    out.write(data);h.update(data);output_hash.update(data);left-=n;count+=n
            region_hashes.append({'offset_bytes':offset,'size_bytes':size,'kind':kind,'sha256':h.hexdigest()})
        if inp.read(1):raise ValueError('Input has unexpected trailing decoded bytes')
        if input_hash.hexdigest()!=expected_input_sha:raise ValueError('Input changed after preflight; no output may be published')
    return {'raw_sha256':output_hash.hexdigest(),'raw_bytes':count,'regions':region_hashes}


def verify_output(path,report,preserved):
    total=0;whole=hashlib.sha256();ranges=[(r['offset_bytes'],r['size_bytes']) for r in preserved]
    keep_hashes=[hashlib.sha256() for _ in ranges]
    with gzip.open(path,'rb') as f:
        for region in report['regions']:
            h=hashlib.sha256();left=region['size_bytes']
            while left:
                b=f.read(min(CHUNK,left))
                if not b:raise ValueError('Output is truncated')
                update_ranges(b,total,ranges,keep_hashes);whole.update(b);h.update(b);total+=len(b);left-=len(b)
            if h.hexdigest()!=region['sha256']:raise ValueError('Output region roundtrip mismatch')
        if f.read(1) or total!=report['raw_bytes'] or whole.hexdigest()!=report['raw_sha256']:raise ValueError('Output whole-dump verification failed')
    if any(h.hexdigest()!=r['sha256'] for h,r in zip(keep_hashes,preserved)):raise ValueError('Original protected dump regions changed')


def run(args,cfg):
    for name in ('debugfs','mke2fs','tune2fs','e2fsck'):
        if not shutil.which(name):raise ValueError('Install Linux e2fsprogs; missing '+name)
    if args.build_untested and not args.reset_data_and_cache:raise ValueError('Android9 -> 10 build requires explicit --reset-data-and-cache together with --build-untested')
    with open_regular(args.input) as source:
        initial=os.fstat(source.fileno());args.output.mkdir(parents=False,exist_ok=False)
        report={'version':VERSION,'status':'preflight-started','ready_for_flash':False,'device_tested':False,
            'source_backup_modified':False,'input_userdata_streamed_for_gzip_integrity_but_not_retained':True,
            'full_raw_dump_intermediate_created':False,'release':cfg['release_tag'],'boot_kernel_drivers_unchanged':True,
            'warning':'PRIVATE device-specific dump. Not a full-chip backup, not a boot-verified firmware. NO flashing implemented.'}
        report_path=args.output/'REPORT.json';pending=args.output/'android10-tv-UNTESTED.img.gz.partial'
        try:
            with tempfile.TemporaryDirectory(prefix='work-',dir=args.output) as tmp:
                work=Path(tmp);vendor=work/'vendor.img'
                print('Checking original compressed/raw stock backup, exact partitions and MPT...',flush=True)
                report['input']=inspect_input(source,cfg,vendor)
                now=os.fstat(source.fileno())
                if (now.st_size,now.st_mtime_ns,now.st_ctime_ns)!=(initial.st_size,initial.st_mtime_ns,initial.st_ctime_ns):raise ValueError('Original backup changed during preflight')
                p={v['name']:v for v in cfg['layout']['partitions']}
                report['filesystem_policy']=data_policy(tool(['debugfs','-R','cat /etc/fstab.amlogic',str(vendor)]))
                if shutil.disk_usage(work).free<8*1024**3:raise ValueError('At least 8 GiB free OUTPUT space on a sparse-file-capable Linux filesystem required')
                supplied=args.system
                if supplied is None:
                    supplied=work/'release-system.img.xz';print('Downloading exact public release system; no backup data is uploaded.',flush=True);download_system(supplied,cfg['system'])
                system=work/'system.img';unpack_system(supplied,system,cfg['system']);tool(['e2fsck','-fn',str(system)])
                report['static_integration_checks']=review_system_integration(system,cfg['integration'],tool)
                if not args.build_untested:
                    report['status']='preflight-passed-no-dump-created';return report
                print('Checks passed. Building experimental FILE; resetting data AND cache together.',flush=True)
                report['vendor_ADB_default_hardening']=harden_vendor_adb(vendor,tool)
                images={'system':system,'vendor':vendor};report['fresh_filesystems']={}
                for name in ('data','cache'):
                    images[name]=work/(name+'.img');policy=report['filesystem_policy']['/'+name]
                    report['fresh_filesystems'][name]=fresh_ext4(images[name],p[name]['size_bytes'],policy['optional_crypto_footer_bytes'],name,reserved_bytes=policy['reserved_size_bytes'])
                    used=images[name].stat().st_blocks*512
                    if used>512*1024**2:raise ValueError('Output filesystem did not preserve sparse empty-partition files')
                replacements=[(p[n]['offset_bytes'],p[n]['size_bytes'],path) for n,path in images.items()]
                replacements += [(p['metadata']['offset_bytes'],p['metadata']['size_bytes'],None),(p['misc']['offset_bytes'],2048,None)]
                plan=segments(cfg['layout']['backup_bytes'],replacements)
                made=stream_build(source,pending,plan,report['input']['raw_sha256']);verify_output(pending,made,report['input']['preserved_ranges'])
                now=os.fstat(source.fileno())
                if (now.st_ino,now.st_size,now.st_mtime_ns,now.st_ctime_ns)!=(initial.st_ino,initial.st_size,initial.st_mtime_ns,initial.st_ctime_ns):raise ValueError('Original backup metadata changed during construction')
                final=args.output/'android10-tv-UNTESTED.img.gz';compressed=sha_file(pending)
                report.update(status='experimental-private-dump-created-NOT-FLASH-VALIDATED',output=made,gzip_sha256=compressed,
                    unchanged_regions_verified=True,full_gzip_roundtrip_verified=True,
                    changed=['system replaced with exact released TV/GApps/Settings image','vendor explicit numeric TCP ADB defaults disabled, inode/labels preserved','data AND cache freshly initialized','metadata cleared; misc first 2048 bytes cleared'],
                    preserved=['boot/kernel','bootloader','recovery','DTB/DTBO','partition layout','all other regions except listed changes'],
                    remaining_gates=cfg['remaining_gates'])
                (args.output/'SHA256SUMS').write_text(compressed+'  '+final.name+'\n');pending.rename(final)
                print('Created '+str(final)+'; do NOT restore before reviewing REPORT.json and recovery/boot gates.',flush=True)
                return report
        except Exception as e:
            pending.unlink(missing_ok=True);report.update(status='FAILED-no-published-dump',error_type=type(e).__name__,reason=str(e)[:1200] if isinstance(e,ValueError) else 'Host/decompression/network error; original backup untouched')
            raise
        finally:report_path.write_text(json.dumps(report,indent=2)+'\n')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input',type=Path,required=True,help='Original /ddbr/BACKUP-arm-64-emmc.img.gz or original raw file, NEVER /dev/...')
    p.add_argument('--output',type=Path,required=True,help='NEW private output directory; never overwrite input')
    p.add_argument('--system',type=Path,help='Optional exact released system XZ/raw file; otherwise download pinned Release asset')
    p.add_argument('--build-untested',action='store_true');p.add_argument('--reset-data-and-cache',action='store_true')
    args=p.parse_args()
    try:run(args,config())
    except (ValueError,OSError,EOFError,lzma.LZMAError,subprocess.SubprocessError) as e:p.exit(1,'Stopped: '+str(e)+'\nNo flash operation exists.\n')

if __name__=='__main__':main()
