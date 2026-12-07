#!/usr/bin/env python3
"""Discover/inspect a genuine ARM64 Lineage17 base. No boot/dump construction.

The old a64 base is ARM32/Binder64 and is deliberately NOT reused here.
Publisher files and firmware binaries are data only, never executed.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import urllib.request

from discover_lineage17 import BASE, FOLDER, CATALOGS, Links, fetch_catalog, publisher_metadata
from prepare_lineage17 import download_base, decompress_xz, ext_info, avb_footer, file_hashes
from firmware_intake import read_metadata
from audit_android10_compat import elf, fs, names, rc_facts
from make_lineage_dump import expand_sparse

PATTERN = re.compile(r'lineage-17\.1-(\d{8})-UNOFFICIAL-treble_arm64_av([NS])\.img\.xz\Z')
BUDGET = 1610612736
MAX_RAW = 8*1024**3


def candidates(text):
    # Only names observed in the publisher catalog; never substitute a64 or
    # A/B/system-as-root names, and never fabricate a download path fallback.
    names = sorted(set(re.findall(r'lineage-17\.1-\d{8}-UNOFFICIAL-treble_arm64_av[NS]\.img\.xz',text)))
    result = []
    for name in names:
        match = PATTERN.fullmatch(name)
        result.append({'filename':name,'date':match[1],'variant':match[2],
                       'url':BASE+FOLDER+'/'+name+'/download',
                       'publisher_metadata':publisher_metadata(text,name),
                       'filename_family':'arm64; must still verify actual ELF and layout'})
    return result


def discover():
    found, attempts = {}, []
    for url in CATALOGS:
        try:
            status,text = fetch_catalog(url)
            items = candidates(text)
            attempts.append({'catalog':url,'http_status':status,'matches':len(items)})
            for item in items:
                previous = found.get(item['filename'])
                if previous:
                    item['publisher_metadata'] = {**previous['publisher_metadata'],**item['publisher_metadata']}
                found[item['filename']] = item
        except Exception as exc:
            attempts.append({'catalog':url,'error_type':type(exc).__name__,'http_status':getattr(exc,'code',None)})
    ordered = sorted(found.values(),key=lambda x:(x['date'],x['variant']=='N'),reverse=True)
    return {'candidates':ordered,'selected':ordered[0] if ordered else None,'attempts':attempts,
            'publisher_signature_verified':False,'arm32_a64_fallback_allowed':False}


def inspect(image):
    props = {}
    for path in ('/build.prop','/etc/prop.default'):
        for line in read_metadata(image,path).decode('utf-8',errors='replace').splitlines():
            key,sep,value = line.partition('=')
            if sep and key in ('ro.build.version.sdk','ro.build.version.release','ro.lineage.version',
                                'ro.product.cpu.abilist','ro.product.cpu.abilist64','ro.build.system_root_image',
                                'ro.zygote','ro.vndk.version','ro.treble.enabled','ro.apex.updatable'):
                if len(value) <= 256 and all(ord(c)>=32 for c in value):props[key] = value
    if not read_metadata(image,'/build.prop'):
        raise ValueError('Non-SAR system root layout was not established')
    if props.get('ro.build.version.sdk') != '29' or props.get('ro.build.version.release') != '10' or not props.get('ro.lineage.version','').startswith('17.1-'):
        raise ValueError('Not Android10/Lineage17.1')
    if 'arm64-v8a' not in (props.get('ro.product.cpu.abilist','')+','+props.get('ro.product.cpu.abilist64','')).split(','):
        raise ValueError('Actual ARM64 ABI declaration absent')
    binaries = {}
    for path in ('/bin/init','/bin/app_process64','/lib64/libbinder.so'):
        data = read_metadata(image,path)
        info = elf(data)
        if not info or info['bits'] != 64 or info['machine'] != 'EM_AARCH64':
            raise ValueError('Actual ARM64 binary missing: '+path)
        binaries[path] = {'sha256':hashlib.sha256(data).hexdigest(),'size_bytes':len(data),**info}
    interpreter = binaries['/bin/init'].get('interpreter')
    if interpreter:
        if interpreter not in ('/system/bin/bootstrap/linker64','/system/bin/linker64'):
            raise ValueError('Unexpected second-stage init interpreter')
        path = interpreter.removeprefix('/system')
        data = read_metadata(image,path)
        info = elf(data)
        if not info or info['bits'] != 64 or info['machine'] != 'EM_AARCH64':
            raise ValueError('Actual ARM64 init interpreter missing: '+path)
        binaries[path] = {'sha256':hashlib.sha256(data).hexdigest(),'size_bytes':len(data),**info}
    # Android10 /bin/linker64 can be a symlink into the runtime APEX. A
    # symlink is not an ELF and must NOT be called missing or accepted as an
    # executable. Inspect the actual flattened payload, without executing it.
    runtime_linker = None
    for path in ('/bin/linker64','/apex/com.android.runtime.release/bin/linker64',
                 '/apex/com.android.runtime/bin/linker64'):
        data = read_metadata(image,path)
        info = elf(data)
        if info and info['bits'] == 64 and info['machine'] == 'EM_AARCH64':
            runtime_linker = path
            binaries[path] = {'sha256':hashlib.sha256(data).hexdigest(),'size_bytes':len(data),**info}
            break
    if runtime_linker is None:
        raise ValueError('Actual ARM64 runtime linker payload not established')
    return {'properties':props,'layout':'non-SAR A-only system filesystem (static inspection)',
            'init_interpreter_verified':bool(interpreter),'runtime_linker_payload':runtime_linker,
            'binaries':binaries,'second_stage_init_is_dynamic':bool(binaries['/bin/init'].get('interpreter')),
            'first_stage_init_provided_by_this_audit':False,'ramdisk_init_replacement_approved':False,
            'android_runtime_tested':False,'full_linker_namespace_resolution_verified':False}


def bootstrap_files(image):
    """Inventory actual system-side RC/environment inputs; never synthesize ramdisk."""
    inventory={directory:names(image,directory) for directory in ('/','/etc/init','/etc/init/hw','/etc/init/zygote','/phh')}
    selected={'/init.rc','/init.environ.rc','/etc/init/hw/init.rc','/etc/init/hw/init.environ.rc',
              '/etc/init/init.treble-environ.rc','/etc/init/init.legacy-gsi.rc',
              '/etc/init/init.gsi.rc','/etc/init/apex-setup.rc','/etc/init/apexd.rc'}
    for directory in ('/','/etc/init/hw','/etc/init/zygote','/phh'):
        selected.update(directory.rstrip('/')+'/'+name for name in inventory[directory] if name.endswith('.rc'))
    facts={}
    for path in sorted(selected):
        data=fs(image,path)
        if data:facts[path]=rc_facts(data)
    dual_abi={}
    for path in ('/bin/app_process32','/bin/apexd'):
        data=read_metadata(image,path)
        info=elf(data)
        dual_abi[path]={'elf':info,'sha256':hashlib.sha256(data).hexdigest() if data else None}
    return {'inventory':inventory,'rc_files':facts,'support_binaries':dual_abi,
            'ramdisk_created':False,'rc_import_resolution_complete':False,
            'zygote_property_selection_verified':False,'apex_runtime_verified':False}


def bootstrap_notices(facts):
    """Fit both GitHub's 4KiB message and ten-notices-per-step limits.

    Four notices are reserved for acquisition/ABI/filesystem facts; at most
    six remain. Full facts also live in the workflow report artifact.
    """
    raw=json.dumps(facts,separators=(',',':')).encode()
    chunks=[raw[i:i+2800] for i in range(0,len(raw),2800)]
    if len(chunks)>6:raise ValueError('Bootstrap notices exceed per-step annotation budget')
    digest=hashlib.sha256(raw).hexdigest()
    notices=[]
    for index,chunk in enumerate(chunks):
        payload={'index':index,'count':len(chunks),'sha256':digest,
                 'encoding':'base64-json-utf8','data':base64.b64encode(chunk).decode()}
        notices.append('::notice title=ARM64 bootstrap chunk::'+json.dumps(payload,separators=(',',':')))
    return notices


def minimum_size_estimate(image,block_size,expected_sha256):
    """Read-only ext estimate, never permission to truncate or strip AVB."""
    estimate={'available':False,'exact_minimum_proven':False,'image_modified':False}
    try:
        result=subprocess.run(['resize2fs','-P',str(image)],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,check=False,timeout=120,env={**os.environ,'LC_ALL':'C'})
        match=re.search(rb'Estimated minimum size of the filesystem:\s*([0-9]+)',result.stdout[:65536])
        if result.returncode==0 and match:
            estimate.update({'available':True,'estimated_blocks':int(match[1]),'estimated_bytes':int(match[1])*block_size})
    except (OSError,subprocess.TimeoutExpired) as exc:
        estimate['error_type']=type(exc).__name__
    if file_hashes(image)['sha256']!=expected_sha256:
        raise ValueError('Read-only size probe unexpectedly changed source')
    return estimate


def acquire(work, reports):
    if work.exists():raise FileExistsError('Intake workspace must be new')
    work.mkdir(parents=True)
    reports.mkdir(parents=True,exist_ok=True)
    discovery = discover()
    (reports/'discovery.json').write_text(json.dumps(discovery,indent=2)+'\n')
    selected = discovery['selected']
    if not selected:raise ValueError('No observed publisher ARM64 A-only candidate; refusing ARM32 fallback')
    spec = json.loads((Path(__file__).resolve().parents[1]/'ports/android10-arm64/userspace/base.json').read_text())
    selected = next((c for c in discovery['candidates'] if c['filename']==spec['filename']),None)
    if selected is None:raise ValueError('Pinned ARM64 source no longer present in observed catalog')
    acquisition = download_base(spec,selected,work/'source.img.xz')
    # Persist acquisition hashes even when later layout/size gates fail.
    (reports/'acquisition.json').write_text(json.dumps(acquisition,indent=2)+'\n')
    print('::notice title=ARM64 base acquisition::'+json.dumps({'filename':selected['filename'],**acquisition},separators=(',',':')))
    decompress_xz(work/'source.img.xz',work/'decoded.img')
    image = work/'decoded.img'
    with image.open('rb') as f:
        head=f.read(28)
    if head[:4] == b'\x3a\xff\x26\xed':
        magic,major,minor,fh,ch,bs,blocks,chunks,crc=struct.unpack('<I4H4I',head)
        size=bs*blocks
        if not 0<size<=MAX_RAW:raise ValueError('Sparse expansion exceeds budget')
        with image.open('rb') as source,(work/'system.img').open('xb') as target:
            expand_sparse(source,target,size)
        image=work/'system.img'
    filesystem=ext_info(image)
    system_hashes=file_hashes(image)
    if system_hashes['sha256']!=spec['expected_system_sha256']:
        raise ValueError('Expanded ARM64 system changed from the pinned intake')
    estimate=minimum_size_estimate(image,filesystem['block_size'],system_hashes['sha256'])
    report={'scope':'ARM64 system/init static intake only, NOT an Android boot or dump release',
            'selected':selected,'acquisition':acquisition,'system_image':system_hashes,'read_only_minimum_size_estimate':estimate,
            'filesystem':filesystem,'avb_footer':avb_footer(image),'android':inspect(image),
            'bootstrap_files':bootstrap_files(image),
            'stock_system_budget_bytes':BUDGET,'raw_image_fits_system_partition':image.stat().st_size<=BUDGET,
            'filesystem_fits_system_partition':filesystem['filesystem_bytes']<=BUDGET,
            'system_candidate_created':False,'boot_image_created':False,'dump_created':False,
            'hardware_tested':False,'ready_for_flash':False}
    (reports/'intake.json').write_text(json.dumps(report,indent=2)+'\n')
    summary={'filename':selected['filename'],'archive_sha256':acquisition['sha256'],
             'system_sha256':report['system_image']['sha256'],'system_bytes':report['system_image']['size'],
             'filesystem_bytes':filesystem['filesystem_bytes'],'raw_image_fits_system_partition':report['raw_image_fits_system_partition'],
             'actual_arm64_binaries_verified':True,'second_stage_init_is_dynamic':report['android']['second_stage_init_is_dynamic'],
             'first_stage_init_provided':False,'boot_image_created':False,'dump_created':False,'ready_for_flash':False}
    print('::notice title=ARM64 system and init intake::'+json.dumps(summary,separators=(',',':')))
    print('::notice title=ARM64 init and loader facts::'+json.dumps(report['android'],separators=(',',':')))
    print('::notice title=ARM64 filesystem size facts::'+json.dumps({'filesystem':filesystem,'avb_footer':report['avb_footer'],'read_only_minimum_size_estimate':estimate,'raw_image_fits_system_partition':report['raw_image_fits_system_partition'],'candidate_names_observed':[c['filename'] for c in discovery['candidates']]},separators=(',',':')))
    for notice in bootstrap_notices(report['bootstrap_files']):
        print(notice)
    return report


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work',type=Path,required=True)
    parser.add_argument('--reports',type=Path,required=True)
    args=parser.parse_args()
    try:acquire(args.work,args.reports)
    except Exception as exc:
        args.reports.mkdir(parents=True,exist_ok=True)
        result={'state':'arm64-intake-blocked','exception_type':type(exc).__name__,
                'reason':str(exc) if isinstance(exc,ValueError) else 'See bounded stage report; no binary executed',
                'ready_for_flash':False,'dump_created':False}
        (args.reports/'failure.json').write_text(json.dumps(result,indent=2)+'\n')
        print('::error title=ARM64 intake blocked::'+json.dumps(result,separators=(',',':')).replace('%','%25'))
        raise
