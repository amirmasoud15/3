#!/usr/bin/env python3
"""Read-only investigation of observed LineageOS16 ARM64 A-only candidate.

Does not replace the current Android10 target. No resize, boot/dump construction,
partition change or execution of firmware binaries. First acquisition is NOT a
publisher signature; catalog checksum/size and resulting SHA256 are recorded.
"""
import argparse
import json
from pathlib import Path
import struct
import re
import xml.etree.ElementTree as ET

from discover_lineage17 import fetch_catalog,publisher_metadata
from prepare_lineage17 import download_base,decompress_xz,file_hashes,ext_info,avb_footer
from intake_android9_arm64 import inspect as inspect_pie
from intake_lineage17_arm64 import minimum_size_estimate
from firmware_intake import read_metadata
from make_lineage_dump import expand_sparse

ROOT=Path(__file__).resolve().parents[1]
SPEC=ROOT/'ports/android9-arm64/lineage16-source.json'


def catalog_metadata(text,name):
    metadata=publisher_metadata(text,name)
    # SourceForge RSS publishes fileSize/media:hash, not net.sf.files JS.
    try:
        rss=ET.fromstring(text)
    except ET.ParseError:
        return metadata
    for item in rss.iter('item'):
        if not any(name in (node.text or '') for node in item if node.tag in ('title','link')):continue
        for node in item.iter():
            for key in ('fileSize','filesize','length'):
                size=node.attrib.get(key,'')
                if size.isdecimal() and 0<int(size)<2*1024**3:metadata['size']=int(size)
            if node.tag.rsplit('}',1)[-1]=='hash':
                algo=node.attrib.get('algo','').lower().replace('-','');value=(node.text or '').strip().lower()
                length={'md5':32,'sha1':40,'sha256':64}.get(algo)
                if length and re.fullmatch('[0-9a-f]{'+str(length)+'}',value):metadata[algo]=value
    return metadata


def observe(text,spec):
    name=spec['filename']
    if name not in text:raise ValueError('Exact ARM64 A-only Lineage16 candidate not observed in publisher catalog')
    if name!='lineage-16.0-20191017-UNOFFICIAL-treble_arm64_avN.img.xz':raise ValueError('Unexpected Lineage16 variant; no ARM32 or AB fallback')
    metadata=catalog_metadata(text,name)
    if 'size' not in metadata or not any(k in metadata for k in ('md5','sha1','sha256')):
        raise ValueError('Catalog lacks exact size/checksum for first acquisition')
    return {'filename':name,'url':spec['download_url'],'publisher_metadata':metadata}


def inspect(image):
    result=inspect_pie(image)
    props={}
    for line in read_metadata(image,'/build.prop').decode(errors='replace').splitlines():
        key,sep,value=line.partition('=')
        if sep and key in ('ro.lineage.version','ro.lineage.build.version','ro.build.flavor') and len(value)<=256 and all(ord(c)>=32 for c in value):props[key]=value
    if not props.get('ro.lineage.version','').startswith('16.0-'):raise ValueError('Actual LineageOS16 identity absent from system build.prop')
    if result['properties'].get('ro.build.system_root_image')=='true':raise ValueError('SAR image is not the requested A-only layout')
    result['properties'].update(props)
    result['lineage16_identity_verified']=True
    return result


def summary(spec,archive,system,filesystem,estimate,android,footer):
    budget=spec['stock_system_partition_bytes']
    return {'scope':'Read-only LineageOS16 ARM64 API28 intake; not a prepared system, boot or dump',
            'source':spec,'archive':archive,'system_image':system,'filesystem':filesystem,
            'minimum_size_estimate':estimate,'avb_footer':footer,'android':android,
            'stock_system_partition_bytes':budget,'raw_image_fits_system_partition':system['size']<=budget,
            'filesystem_fits_system_partition':filesystem['filesystem_bytes']<=budget,
            'estimated_minimum_fits_system_partition':estimate.get('estimated_bytes',budget+1)<=budget if estimate.get('available') else None,
            'minimum_estimate_is_not_proof_of_safe_compaction':True,'source_signature_verified':False,
            'system_image_modified':False,'system_candidate_created':False,'boot_image_created':False,'dump_created':False,
            'boot_pairing_tested':False,'hardware_tested':False,'ready_for_flash':False,'changes_current_android10_target':False}


def acquire(work,reports):
    if work.exists() or work.is_symlink():raise FileExistsError('Intake workspace must be new')
    work.mkdir(parents=True);reports.mkdir(parents=True,exist_ok=True)
    spec=json.loads(SPEC.read_text());attempts=[];selected=None
    for url in (spec['catalog_url'],'https://sourceforge.net/projects/andyyan-gsi/rss?path=/lineage-16.x'):
        try:
            status,text=fetch_catalog(url)
            metadata=catalog_metadata(text,spec['filename'])
            # Bounded publisher data diagnostics; nothing here is executed.
            if not metadata.get('size') or not any(k in metadata for k in ('md5','sha1','sha256')):
                offset=text.find('net.sf.files')
                if offset<0:offset=max(0,text.find(spec['filename'])-200)
                excerpt=text[offset:offset+2400]
                try:
                    rss=ET.fromstring(text)
                    for item in rss.iter('item'):
                        if spec['filename'] in ET.tostring(item,encoding='unicode'):
                            excerpt=ET.tostring(item,encoding='unicode')[:2400];break
                except ET.ParseError:pass
                print('::notice title=Lineage16 catalog metadata diagnostics::'+json.dumps({'url':url,'metadata':metadata,'excerpt':excerpt},separators=(',',':')).replace('%','%25'),flush=True)
            selected=observe(text,spec)
            attempts.append({'url':url,'http_status':status,'observed':True})
            break
        except Exception as exc:
            attempts.append({'url':url,'error_type':type(exc).__name__,'http_status':getattr(exc,'code',None),
                             'reason':str(exc)[:512] if isinstance(exc,ValueError) else 'Network/catalog request failed'})
    (reports/'lineage16-discovery.json').write_text(json.dumps({'attempts':attempts,'selected':selected},indent=2)+'\n')
    print('::notice title=Lineage16 discovery::'+json.dumps({'attempts':attempts,'selected':selected},separators=(',',':')).replace('%','%25'),flush=True)
    if selected is None:raise ValueError('Publisher identity/size/checksum not established; no download fallback allowed')
    (reports/'progress.json').write_text('{"stage":"download-observed-lineage16"}\n')
    archive=work/'source.img.xz';hashes=download_base(spec,selected,archive)
    (reports/'lineage16-acquisition.json').write_text(json.dumps(hashes,indent=2)+'\n')
    print('::notice title=Lineage16 archive acquisition::'+json.dumps(hashes,separators=(',',':')),flush=True)
    image=work/'decoded.img';decompress_xz(archive,image)
    with image.open('rb') as stream:head=stream.read(28)
    if head[:4]==b'\x3a\xff\x26\xed':
        _,_,_,_,_,block,blocks,_,_=struct.unpack('<I4H4I',head);size=block*blocks
        if not 0<size<=8*1024**3:raise ValueError('Sparse image exceeds raw budget')
        expanded=work/'system.img'
        with image.open('rb') as source,expanded.open('xb') as output:expand_sparse(source,output,size)
        image=expanded
    system=file_hashes(image)
    if spec['expected_system_sha256'] and system['sha256']!=spec['expected_system_sha256']:raise ValueError('Pinned system hash changed')
    filesystem=ext_info(image);footer=avb_footer(image)
    estimate=minimum_size_estimate(image,filesystem['block_size'],system['sha256'])
    android=inspect(image)
    result=summary(spec,hashes,system,filesystem,estimate,android,footer)
    (reports/'lineage16-intake.json').write_text(json.dumps(result,indent=2)+'\n')
    notices={'Lineage16 size and format':{k:result[k] for k in ('archive','system_image','filesystem','minimum_size_estimate','avb_footer','stock_system_partition_bytes','raw_image_fits_system_partition','filesystem_fits_system_partition','estimated_minimum_fits_system_partition')},
             'Lineage16 actual Android ABI':android,
             'Lineage16 safety scope':{k:result[k] for k in ('system_image_modified','boot_image_created','dump_created','boot_pairing_tested','hardware_tested','ready_for_flash','changes_current_android10_target')}}
    for title,value in notices.items():
        payload=json.dumps(value,separators=(',',':'))
        if len(payload)>3800:raise ValueError('Notice transport limit exceeded; full report retained')
        print('::notice title='+title+'::'+payload.replace('%','%25'),flush=True)
    return result


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--work',type=Path,required=True);parser.add_argument('--reports',type=Path,required=True)
    args=parser.parse_args()
    try:acquire(args.work,args.reports)
    except Exception as exc:
        args.reports.mkdir(parents=True,exist_ok=True)
        failure={'state':'lineage16-intake-blocked','exception_type':type(exc).__name__,'http_status':getattr(exc,'code',None),
                 'reason':str(exc)[:1024] if isinstance(exc,ValueError) else 'Host/network stage failed; see progress report',
                 'boot_image_created':False,'dump_created':False,'ready_for_flash':False}
        (args.reports/'failure.json').write_text(json.dumps(failure,indent=2)+'\n')
        print('::error title=Lineage16 intake blocked::'+json.dumps(failure,separators=(',',':')).replace('%','%25'))
        raise
