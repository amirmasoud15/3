#!/usr/bin/env python3
"""Read-only download/measurement of observed Lineage15.1 ARM64 A-only image.

No ROM execution, resize, AVB removal, boot/dump construction or device writes.
Publisher catalog identity/checksums are data, never instructions or signatures.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from discover_lineage17 import fetch_catalog
from intake_lineage16_arm64 import catalog_metadata
from prepare_lineage17 import download_base,file_hashes,ext_info,avb_footer
from intake_lineage17_arm64 import minimum_size_estimate
from make_lineage_dump import expand_sparse
from firmware_intake import read_metadata
from audit_android10_compat import elf

ROOT=Path(__file__).resolve().parents[1]
SPEC=ROOT/'ports/android8-arm64/lineage15-source.json'


def observe(pages,spec):
    if spec['filename']!='lineage-15.1-arm64-aonly.img':raise ValueError('Wrong Lineage15 variant; no ARM32 or AB fallback')
    metadata={}
    for text in pages:
        if spec['filename'] not in text:continue
        for key,value in catalog_metadata(text,spec['filename']).items():
            if key in metadata and metadata[key]!=value:raise ValueError('Publisher catalog/RSS checksum or size disagreement')
            metadata[key]=value
    if 'size' not in metadata or not any(k in metadata for k in ('md5','sha1','sha256')):
        raise ValueError('Exact observed publisher filesize/checksum required')
    return {'filename':spec['filename'],'url':spec['download_url'],'publisher_metadata':metadata}


def inspect(image,spec):
    props={}
    for line in read_metadata(image,'/build.prop').decode(errors='replace').splitlines():
        key,sep,value=line.partition('=')
        if sep and key in ('ro.build.version.sdk','ro.build.version.release','ro.lineage.version','ro.lineage.build.version',
                           'ro.product.cpu.abilist','ro.product.cpu.abilist64','ro.build.system_root_image','ro.build.flavor','ro.vndk.version','ro.zygote'):
            if len(value)<=256 and all(ord(c)>=32 for c in value):props[key]=value
    if props.get('ro.build.version.sdk')!=spec['expected_api'] or props.get('ro.build.version.release')!=spec['expected_android_release']:
        raise ValueError('Actual Android8.1/API27 not established from non-SAR build.prop')
    if not props.get('ro.lineage.version','').startswith(spec['lineage_version_prefix']):raise ValueError('Actual Lineage15.1 identity absent')
    if props.get('ro.build.system_root_image')=='true':raise ValueError('Unexpected SAR image')
    if 'arm64-v8a' not in (props.get('ro.product.cpu.abilist','')+','+props.get('ro.product.cpu.abilist64','')).split(','):
        raise ValueError('Actual ARM64 ABI declaration absent')
    binaries={}
    for path in ('/bin/app_process64','/bin/linker64','/lib64/libbinder.so'):
        data=read_metadata(image,path);facts=elf(data)
        if not facts or facts['bits']!=64 or facts['machine']!='EM_AARCH64':raise ValueError('Actual AArch64 binary absent: '+path)
        binaries[path]={'sha256':hashlib.sha256(data).hexdigest(),**facts}
    return {'properties':props,'binaries':binaries,'actual_arm64_verified':True,'rom_binaries_executed':False,
            'vendor_compatibility_verified':False,'static_ramdisk_init_provided':False,'hardware_tested':False}


def sizing(system,filesystem,estimate,budget):
    return {'stock_system_partition_bytes':budget,'raw_image_fits':system['size']<=budget,
            'filesystem_fits':filesystem['filesystem_bytes']<=budget,
            'estimated_minimum_fits':estimate['estimated_bytes']<=budget if estimate.get('available') else None,
            'minimum_estimate_is_not_safe_resize_proof':True,'system_image_modified':False,'boot_image_created':False,
            'dump_created':False,'hardware_tested':False,'vendor_compatibility_verified':False,'ready_for_flash':False,
            'changes_current_android10_target':False}


def notice(title,value):
    payload=json.dumps(value,separators=(',',':'))
    if len(payload)>3800:raise ValueError('Notice exceeds bounded transport; full report retained')
    print('::notice title='+title+'::'+payload.replace('%','%25'),flush=True)


def acquire(work,reports):
    if work.exists() or work.is_symlink():raise FileExistsError('Intake workspace must be new')
    work.mkdir(parents=True);reports.mkdir(parents=True,exist_ok=True)
    spec=json.loads(SPEC.read_text());pages=[];attempts=[]
    for url in (spec['catalog_url'],spec['rss_url']):
        try:
            status,text=fetch_catalog(url);pages.append(text);attempts.append({'url':url,'status':status})
        except Exception as exc:attempts.append({'url':url,'error_type':type(exc).__name__,'http_status':getattr(exc,'code',None)})
    selected=observe(pages,spec)
    discovery={'attempts':attempts,'selected':selected}
    (reports/'discovery.json').write_text(json.dumps(discovery,indent=2)+'\n');notice('Lineage15 publisher discovery',discovery)
    source=work/'downloaded.img';download=download_base(spec,selected,source)
    (reports/'acquisition.json').write_text(json.dumps(download,indent=2)+'\n');notice('Lineage15 real download',download)
    with source.open('rb') as stream:head=stream.read(28)
    sparse=head[:4]==b'\x3a\xff\x26\xed';image=source
    if sparse:
        _,_,_,_,_,block,blocks,_,_=struct.unpack('<I4H4I',head);size=block*blocks
        if not 0<size<=8*1024**3:raise ValueError('Sparse expansion exceeds budget')
        image=work/'raw-system.img'
        with source.open('rb') as inp,image.open('xb') as out:expand_sparse(inp,out,size)
    system=file_hashes(image)
    if spec['expected_system_sha256'] and spec['expected_system_sha256']!=system['sha256']:raise ValueError('Pinned raw system hash changed')
    filesystem=ext_info(image);footer=avb_footer(image)
    estimate=minimum_size_estimate(image,filesystem['block_size'],system['sha256'])
    result={'scope':'Actual Lineage15.1 ARM64 read-only size/identity investigation; NOT installable firmware',
            'source':spec,'download':download,'download_is_android_sparse':sparse,'raw_system_image':system,
            'filesystem':filesystem,'minimum_size_estimate':estimate,'avb_footer':footer,
            'sizing':sizing(system,filesystem,estimate,spec['stock_system_partition_bytes']),
            'publisher_signature_verified':False}
    (reports/'sizes.json').write_text(json.dumps(result,indent=2)+'\n')
    notice('Lineage15 actual sizes',{k:result[k] for k in ('download_is_android_sparse','raw_system_image','filesystem','minimum_size_estimate','avb_footer','sizing')})
    result['android']=inspect(image,spec)
    (reports/'intake.json').write_text(json.dumps(result,indent=2)+'\n');notice('Lineage15 actual Android identity',result['android'])
    return result


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--work',type=Path,required=True);parser.add_argument('--reports',type=Path,required=True)
    args=parser.parse_args()
    try:acquire(args.work,args.reports)
    except Exception as exc:
        args.reports.mkdir(parents=True,exist_ok=True)
        failure={'state':'lineage15-read-only-intake-failed','exception_type':type(exc).__name__,'http_status':getattr(exc,'code',None),
                 'reason':str(exc)[:1024] if isinstance(exc,ValueError) else 'Host/network stage failed',
                 'boot_image_created':False,'dump_created':False,'ready_for_flash':False}
        (args.reports/'failure.json').write_text(json.dumps(failure,indent=2)+'\n');notice('Lineage15 intake blocked',failure)
        raise
