#!/usr/bin/env python3
"""Read-only Pie acquisition; optional offline-copy minimization, no AVB surgery."""
import argparse
import hashlib
import json
import os
import struct
from pathlib import Path
import urllib.request

from prepare_lineage17 import decompress_xz, ext_info, avb_footer, file_hashes, make_candidate, run_tool
from firmware_intake import read_metadata
from audit_android10_compat import elf, fs, rc_facts
from intake_lineage17_arm64 import minimum_size_estimate
from make_lineage_dump import expand_sparse

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'ports/android9-arm64/system-source.json'


def inspect(image):
    raw=read_metadata(image,'/build.prop')
    props={}
    allowed={'ro.build.version.sdk','ro.build.version.release','ro.product.cpu.abilist',
             'ro.product.cpu.abilist64','ro.vndk.version','ro.zygote','ro.build.system_root_image'}
    for line in raw.decode(errors='replace').splitlines():
        key,sep,value=line.partition('=')
        if sep and key in allowed and len(value)<=256 and all(ord(c)>=32 for c in value):props[key]=value
    if props.get('ro.build.version.sdk')!='28' or props.get('ro.build.version.release')!='9':
        raise ValueError('Not Android9/API28 non-SAR build.prop')
    if 'arm64-v8a' not in (props.get('ro.product.cpu.abilist','')+','+props.get('ro.product.cpu.abilist64','')).split(','):
        raise ValueError('ARM64 ABI declaration absent')
    binaries={}
    for path,bits,machine in (('/bin/app_process64',64,'EM_AARCH64'),('/bin/linker64',64,'EM_AARCH64'),('/lib64/libbinder.so',64,'EM_AARCH64'),('/bin/app_process32',32,'EM_ARM')):
        data=read_metadata(image,path);facts=elf(data)
        if not facts or facts['bits']!=bits or facts['machine']!=machine:
            raise ValueError('Wrong or absent dual-ABI binary: '+path)
        binaries[path]={'sha256':hashlib.sha256(data).hexdigest(),**facts}
    rcs={}
    for path in ('/etc/init/zygote/init.zygote64_32.rc','/etc/init/init.treble-environ.rc','/etc/init/init.legacy-gsi.rc'):
        data=fs(image,path)
        if data:rcs[path]=rc_facts(data)
    return {'properties':props,'binaries':binaries,'rc_files':rcs,
            'actual_arm64_verified':True,'static_ramdisk_init_provided':False,
            'linker_namespace_resolution_verified':False,'hardware_tested':False}


def compact_working_copy(work,image,spec,android):
    """No feature deletion, source writes, AVB stripping or partition changes."""
    before=file_hashes(image)
    compaction={'attempted':False,'system_candidate_created':False,'ready_for_flash':False}
    compaction['attempted']=True
    try:
        policy=json.loads((ROOT/'config/stock-system-mount-policy.json').read_text())
        if policy['source_boot_sha256']!='90e23cfff387d53c78fde95276c24d87a0b6baef3de97cc2241ca37336c13a47' or any(e['verification_requested'] for e in policy['system_entries']):
            raise ValueError('Stock static mount verification policy not established')
        if avb_footer(image) is not None:raise ValueError('Will not strip upstream AVB')
        # Refuse to automatically repair a damaged source just to get a fit.
        run_tool(['e2fsck','-fn',str(image)])
        candidate=work/'compact-system.img'
        transformation=make_candidate(image,candidate,spec['system_partition_budget_bytes'],None,
                                      {'system_fstab':{'verification_requested':False}})
        if inspect(candidate)!=android:raise ValueError('System ABI/RC changed during compaction')
        compaction.update({'system_candidate_created':True,'candidate':file_hashes(candidate),
                           'transformation':transformation,'abi_and_inspected_rc_preserved':True,
                           'ci_candidate_deleted_before_upload':True,'runtime_verification_policy_proven':False})
    except ValueError as exc:
        compaction.update({'failure':str(exc)[:1024],'image_is_installable':False})
    if file_hashes(image)['sha256']!=before['sha256']:
        raise ValueError('Compaction unexpectedly modified source image')
    return compaction


def acquire(work,reports,try_compact=False):
    if work.exists():raise FileExistsError('Intake workspace must be new')
    work.mkdir(parents=True);reports.mkdir(parents=True,exist_ok=True)
    spec=json.loads(SOURCE.read_text())
    headers={'User-Agent':'BoardFirmwareAudit/1.0'}
    if os.environ.get('GH_TOKEN'):headers['Authorization']='Bearer '+os.environ['GH_TOKEN']
    (reports/'progress.json').write_text(json.dumps({'stage':'observe-pinned-release-asset'})+'\n')
    request=urllib.request.Request('https://api.github.com/repos/'+spec['repository']+'/releases/tags/'+spec['release_tag'],headers=headers)
    with urllib.request.urlopen(request,timeout=60) as response:
        release=json.loads(response.read(2*1024**2))
    asset=next((a for a in release['assets'] if a['id']==spec['asset_id'] and a['name']==spec['filename']),None)
    if not asset or asset['browser_download_url']!=spec['download_url'] or asset['size']!=spec['archive_bytes']:
        raise ValueError('Observed upstream release asset changed')
    (reports/'progress.json').write_text(json.dumps({'stage':'download-observed-archive'})+'\n')
    archive=work/'system.img.xz'
    with urllib.request.urlopen(spec['download_url'],timeout=120) as response,archive.open('xb') as output:
        size=0
        while True:
            chunk=response.read(8*1024**2)
            if not chunk:break
            size+=len(chunk)
            if size>spec['archive_bytes']:raise ValueError('Archive exceeds pinned asset size')
            output.write(chunk)
    if size!=spec['archive_bytes']:raise ValueError('Truncated upstream asset')
    hashes=file_hashes(archive)
    if spec['expected_archive_sha256'] and hashes['sha256']!=spec['expected_archive_sha256']:
        raise ValueError('Pinned Pie archive hash changed')
    (reports/'acquisition.json').write_text(json.dumps(hashes,indent=2)+'\n')
    print('::notice title=Pie archive acquisition::'+json.dumps(hashes,separators=(',',':')))
    (reports/'progress.json').write_text(json.dumps({'stage':'decompress-and-inspect'})+'\n')
    image=work/'decoded.img';decompress_xz(archive,image)
    with image.open('rb') as source:head=source.read(28)
    if head[:4]==b'\x3a\xff\x26\xed':
        _,_,_,_,_,block_size,blocks,_,_=struct.unpack('<I4H4I',head)
        size=block_size*blocks
        if not 0<size<=8*1024**3:raise ValueError('Sparse image exceeds raw size budget')
        with image.open('rb') as source,(work/'system.img').open('xb') as target:
            expand_sparse(source,target,size)
        image=work/'system.img'
    system=file_hashes(image)
    if spec['expected_system_sha256'] and system['sha256']!=spec['expected_system_sha256']:
        raise ValueError('Pinned Pie system hash changed')
    filesystem=ext_info(image)
    with image.open('rb') as source:
        source.seek(1024);sb=source.read(1024)
    free=struct.unpack_from('<I',sb,12)[0]
    if struct.unpack_from('<I',sb,96)[0]&0x80:free|=struct.unpack_from('<I',sb,344)[0]<<32
    if free>filesystem['blocks']:raise ValueError('Invalid ext4 free block count')
    filesystem.update({'free_blocks':free,'used_block_bytes':(filesystem['blocks']-free)*filesystem['block_size']})
    estimate=minimum_size_estimate(image,filesystem['block_size'],system['sha256'])
    android=inspect(image)
    compaction=(compact_working_copy(work,image,spec,android) if try_compact else
                {'attempted':False,'system_candidate_created':False,'ready_for_flash':False})
    report={'scope':'Read-only ARM64 Pie intake, NOT a prepared/boot-tested system',
            'source':spec,'archive':hashes,'system_image':system,'filesystem':filesystem,
            'avb_footer':avb_footer(image),'minimum_size_estimate':estimate,'android':android,
            'raw_image_fits_system_partition':system['size']<=spec['system_partition_budget_bytes'],
            'source_signature_verified':False,'system_image_modified':False,'compaction':compaction,
            'system_candidate_created':compaction['system_candidate_created'],
            'boot_pairing_tested':False,'hardware_tested':False,'ready_for_flash':False}
    (reports/'android9-intake.json').write_text(json.dumps(report,indent=2)+'\n')
    # Keep annotations short enough to survive GitHub's transport limits.
    for title,value in (('Pie acquisition',{'archive':hashes,'system_image':system}),('Pie filesystem',{'filesystem':filesystem,'avb_footer':report['avb_footer'],'minimum_size_estimate':estimate,'raw_image_fits_system_partition':report['raw_image_fits_system_partition']}),('Pie ARM64 ABI',{'properties':android['properties'],'binaries':android['binaries']})):
        print('::notice title='+title+'::'+json.dumps(value,separators=(',',':')))
    print('::notice title=Pie working-copy compaction::'+json.dumps(compaction,separators=(',',':')))
    return report


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work',type=Path,required=True)
    parser.add_argument('--reports',type=Path,required=True)
    parser.add_argument('--try-compact',action='store_true',help='Minimize a NEW offline working copy only if source is clean and has no AVB footer')
    args=parser.parse_args()
    try:
        acquire(args.work,args.reports,args.try_compact)
    except Exception as exc:
        args.reports.mkdir(parents=True,exist_ok=True)
        facts={'state':'pie-system-intake-failed','exception_type':type(exc).__name__,
               'reason':str(exc)[:1024] if isinstance(exc,ValueError) else 'Host/network acquisition failed',
               'http_status':getattr(exc,'code',None),'system_candidate_created':False,'ready_for_flash':False}
        (args.reports/'failure.json').write_text(json.dumps(facts,indent=2)+'\n')
        print('::error title=Pie intake blocked::'+json.dumps(facts,separators=(',',':')).replace('%','%25'))
        raise
