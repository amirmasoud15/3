#!/usr/bin/env python3
"""Measure real XZ-expanded/raw/ext4 sizes of two observed AOSP9/10 assets.

Read-only intake: no resize, truncation, AVB edits, boot/dump or disk access.
First downloads are identified by observed release/asset ID/name/size and their
hashes recorded, NOT authenticated by a publisher signature. No ROM is executed.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import urllib.request

from prepare_lineage17 import decompress_xz,ext_info,avb_footer,file_hashes
from intake_lineage17_arm64 import minimum_size_estimate
from make_lineage_dump import expand_sparse
from firmware_intake import read_metadata
from audit_android10_compat import elf

ROOT=Path(__file__).resolve().parents[1]
MANIFEST=ROOT/'ports/android10-arm64/userspace/aosp-alternatives.json'


def observed_asset(release,spec):
    if release.get('tag_name')!=spec['release_tag']:raise ValueError('Release tag changed')
    found=[a for a in release.get('assets',[]) if a.get('id')==spec['asset_id']]
    if len(found)!=1:raise ValueError('Expected exactly one pinned release asset')
    asset=found[0]
    if any(asset.get(k)!=spec[v] for k,v in (('name','filename'),('size','archive_bytes'),('browser_download_url','download_url'))):
        raise ValueError('Observed release asset name/size/URL changed')
    return {k:asset.get(k) for k in ('id','name','size','browser_download_url','digest')}


def identity(image,spec):
    props={}
    for line in read_metadata(image,'/build.prop').decode(errors='replace').splitlines():
        key,sep,value=line.partition('=')
        if sep and key in ('ro.build.version.sdk','ro.build.version.release','ro.product.cpu.abilist','ro.product.cpu.abilist64','ro.build.system_root_image','ro.build.flavor'):
            if len(value)<=256 and all(ord(c)>=32 for c in value):props[key]=value
    if props.get('ro.build.version.sdk')!=spec['expected_api'] or props.get('ro.build.version.release')!=spec['expected_release']:
        raise ValueError('Actual Android release/API differs or non-SAR build.prop is absent')
    if props.get('ro.build.system_root_image')=='true':raise ValueError('Unexpected system-as-root image')
    if 'arm64-v8a' not in (props.get('ro.product.cpu.abilist','')+','+props.get('ro.product.cpu.abilist64','')).split(','):
        raise ValueError('Actual ARM64 declaration absent')
    data=read_metadata(image,'/bin/app_process64');facts=elf(data)
    if not facts or facts['bits']!=64 or facts['machine']!='EM_AARCH64':raise ValueError('Actual AArch64 app_process64 missing')
    return {'properties':props,'app_process64':{'sha256':hashlib.sha256(data).hexdigest(),**facts},'rom_binaries_executed':False}


def fits(system,filesystem,estimate,budget):
    return {'stock_system_partition_bytes':budget,'raw_image_fits':system['size']<=budget,
            'filesystem_fits':filesystem['filesystem_bytes']<=budget,
            'estimated_minimum_fits':(estimate['estimated_bytes']<=budget if estimate.get('available') else None),
            'minimum_estimate_is_not_proof_of_safe_compaction':True,
            'system_image_modified':False,'system_candidate_created':False,'boot_image_created':False,
            'dump_created':False,'hardware_tested':False,'ready_for_flash':False}


def notice(title,value):
    payload=json.dumps(value,separators=(',',':'))
    if len(payload)>3800:raise ValueError('Notice too large; full report retained')
    print('::notice title='+title+'::'+payload.replace('%','%25'),flush=True)


def acquire(candidate,work,reports):
    manifest=json.loads(MANIFEST.read_text());spec=manifest['candidates'][candidate]
    if work.exists() or work.is_symlink():raise FileExistsError('Intake workspace must be new')
    work.mkdir(parents=True);reports.mkdir(parents=True,exist_ok=True)
    headers={'User-Agent':'ReadOnlyAospSizeAudit/1.0'}
    if os.environ.get('GH_TOKEN'):headers['Authorization']='Bearer '+os.environ['GH_TOKEN']
    request=urllib.request.Request('https://api.github.com/repos/'+spec['repository']+'/releases/tags/'+spec['release_tag'],headers=headers)
    with urllib.request.urlopen(request,timeout=60) as response:
        data=response.read(2*1024**2+1)
        if len(data)>2*1024**2:raise ValueError('Release metadata exceeds budget')
        asset=observed_asset(json.loads(data),spec)
    (reports/'observed-asset.json').write_text(json.dumps(asset,indent=2)+'\n')
    archive=work/'source.img.xz';size=0
    # No API authorization header is sent to a download/redirect endpoint.
    request=urllib.request.Request(spec['download_url'],headers={'User-Agent':'ReadOnlyAospSizeAudit/1.0'})
    with urllib.request.urlopen(request,timeout=120) as response,archive.open('xb') as output:
        if 'text/html' in response.headers.get('Content-Type',''):raise ValueError('Received HTML instead of archive')
        while True:
            chunk=response.read(8*1024**2)
            if not chunk:break
            size+=len(chunk)
            if size>spec['archive_bytes']:raise ValueError('Downloaded archive exceeds observed size')
            output.write(chunk)
    if size!=spec['archive_bytes']:raise ValueError('Truncated archive')
    hashes=file_hashes(archive)
    for digest in (spec['expected_archive_sha256'],asset.get('digest')):
        if digest and digest.removeprefix('sha256:')!=hashes['sha256']:raise ValueError('Archive SHA256 changed')
    (reports/'archive.json').write_text(json.dumps(hashes,indent=2)+'\n');notice('AOSP alternative acquisition',{'candidate':candidate,'archive':hashes})
    decoded=work/'decoded.img';decompress_xz(archive,decoded)
    decoded_facts=file_hashes(decoded);image=decoded
    with decoded.open('rb') as stream:head=stream.read(28)
    sparse=head[:4]==b'\x3a\xff\x26\xed'
    if sparse:
        _,_,_,_,_,block,blocks,_,_=struct.unpack('<I4H4I',head);raw_size=block*blocks
        if not 0<raw_size<=8*1024**3:raise ValueError('Sparse expansion exceeds size budget')
        image=work/'system.img'
        with decoded.open('rb') as source,image.open('xb') as output:expand_sparse(source,output,raw_size)
    system=file_hashes(image) if sparse else decoded_facts
    if spec['expected_system_sha256'] and spec['expected_system_sha256']!=system['sha256']:raise ValueError('Pinned raw system SHA256 changed')
    filesystem=ext_info(image);footer=avb_footer(image)
    estimate=minimum_size_estimate(image,filesystem['block_size'],system['sha256'])
    result={'candidate':candidate,'source':spec,'observed_asset':asset,'archive':hashes,
            'xz_decoded_image':decoded_facts,'xz_decoded_is_sparse':sparse,'raw_system_image':system,
            'filesystem':filesystem,'avb_footer':footer,'minimum_size_estimate':estimate,
            'sizing':fits(system,filesystem,estimate,manifest['stock_system_partition_bytes']),
            'publisher_signature_verified':False}
    (reports/'size-report.json').write_text(json.dumps(result,indent=2)+'\n')
    notice('AOSP alternative actual sizes',{k:result[k] for k in ('candidate','xz_decoded_image','xz_decoded_is_sparse','raw_system_image','filesystem','minimum_size_estimate','avb_footer','sizing')})
    result['android']=identity(image,spec)
    (reports/'intake.json').write_text(json.dumps(result,indent=2)+'\n')
    notice('AOSP alternative actual Android identity',{'candidate':candidate,**result['android']})
    return result


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--candidate',choices=tuple(json.loads(MANIFEST.read_text())['candidates']),required=True)
    parser.add_argument('--work',type=Path,required=True);parser.add_argument('--reports',type=Path,required=True)
    args=parser.parse_args()
    try:acquire(args.candidate,args.work,args.reports)
    except Exception as exc:
        args.reports.mkdir(parents=True,exist_ok=True)
        failure={'candidate':args.candidate,'exception_type':type(exc).__name__,'http_status':getattr(exc,'code',None),
                 'reason':str(exc)[:1024] if isinstance(exc,ValueError) else 'Network/host stage failed',
                 'system_image_modified':False,'boot_image_created':False,'dump_created':False,'ready_for_flash':False}
        (args.reports/'failure.json').write_text(json.dumps(failure,indent=2)+'\n');notice('AOSP alternative inspection failed',failure)
        raise
