#!/usr/bin/env python3
"""Read-only assessment of explicit Q ARM32/Binder64 GApps donors and TV Settings.

No Android binary is executed; no images are written or mounted by this module.
Only identifiers and dependency/size facts, never arbitrary property strings, are exported.
"""
import argparse
import io
import json
from pathlib import Path
import re
import tempfile
import zipfile

from audit_stock_settings_port import inspect, fs, digest, dex_types
from archive_stock_ui_base import apk_facts
from hardware_probe import parse_listing
from prepare_lineage17 import ext_info

CORE={'com.google.android.gms','com.google.android.gsf','com.android.vending'}


def dex_inventory(data):
    refs=set();defs=set()
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for item in z.infolist():
            if re.fullmatch(r'classes[0-9]*\.dex',item.filename):
                if item.file_size>128*1024**2:raise ValueError('Oversized DEX member')
                r,d=dex_types(z.read(item));refs.update(t.lstrip('[') for t in r);defs.update(d)
    return refs,defs


def list_paths(image,root):
    return [root+'/'+n for n in parse_listing(fs(image,root,'ls -p'))]


def apk_paths(image):
    result=[]
    for root in ('/app','/priv-app','/product/app','/product/priv-app'):
        for directory in list_paths(image,root):
            if directory.endswith('.apk'):result.append(directory)
            else:result.extend(p for p in list_paths(image,directory) if p.endswith('.apk'))
    return sorted(result)


def framework_paths(image):
    paths=[p for p in list_paths(image,'/framework') if p.endswith('.jar')]
    for apex in list_paths(image,'/apex'):
        if not apex.endswith('.apex'):
            paths.extend(p for p in list_paths(image,apex+'/javalib') if p.endswith('.jar'))
    return sorted(set(paths))


def inspect_gapps(stock,donor,output,apksigner):
    from audit_stock_settings_port import run
    report=inspect(stock,donor,output,apksigner)
    before=digest(donor)
    apks=[]
    with tempfile.TemporaryDirectory() as tmp:
        apk=Path(tmp)/'app.apk'
        for path in apk_paths(donor):
            # stat before reading bounded APKs, including large Play services.
            sizes=re.findall(rb'\bSize:\s*([0-9]+)',fs(donor,path,'stat'))
            if not sizes or int(sizes[0])>320*1024**2:raise ValueError('APK too large for bounded inspection: '+path)
            data=fs(donor,path);apk.write_bytes(data)
            row={'path':path,'bytes':len(data),'sha256':digest(apk)}
            row.update(apk_facts(run(['aapt','dump','badging',str(apk)]).decode(errors='replace')))
            apks.append(row)
    report['apks']=apks
    packages={a.get('package') for a in apks}
    report['google_core_packages']={p:p in packages for p in sorted(CORE)}
    report['google_core_present']=CORE<=packages
    report['gapps_added']=False
    report['gapps_already_in_donor']=report['google_core_present']
    report['gapps_operation_device_tested']=False
    if not report['google_core_present']:report['blockers'].append('Missing required Google core packages')
    refs,own=dex_inventory(fs(stock,'/priv-app/TvSettings/TvSettings.apk'))
    available=set();containers=[]
    for path in framework_paths(donor):
        data=fs(donor,path)
        if len(data)>256*1024**2:raise ValueError('Oversized framework JAR')
        if not zipfile.is_zipfile(io.BytesIO(data)):
            containers.append({'path':path,'defined_class_count':0,'not_directly_readable_zip':True})
            continue
        _,defs=dex_inventory(data)
        available.update(defs)
        containers.append({'path':path,'defined_class_count':len(defs)})
    unresolved=sorted(t for t in refs-own-available if t.startswith('L'))
    report['settings_framework_class_check']={'inspected_containers':containers,
        'referenced_external_classes':len(refs-own),'available_donor_classes':len(available),
        'unresolved_class_descriptors':unresolved,'member_signatures_checked':False,
        'reflection_resources_and_vendor_services_checked':False,
        'missing_class_list_is_conservative_including_compile_only_annotations':True}
    # Surface the Q runtime layout, without blindly following filesystem symlinks.
    report['runtime_apex_linker_candidates']=[]
    from hardware_probe import elf_probe
    for apex in list_paths(donor,'/apex'):
        if apex.endswith('.apex'):continue
        path=apex+'/bin/linker';data=fs(donor,path)
        if elf_probe(data):report['runtime_apex_linker_candidates'].append({'path':path,'elf':elf_probe(data)})
    info=run(['dumpe2fs','-h',str(donor)]).decode(errors='replace')
    count=re.search(r'^Free blocks:\s*(\d+)$',info,re.M)
    report['donor_free_filesystem_bytes']=int(count[1])*ext_info(donor)['block_size'] if count else None
    report['donor_unchanged_during_audit']=digest(donor)==before
    if not report['donor_unchanged_during_audit']:raise ValueError('Source mutated')
    output.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({'image_bytes':report['donor_raw_bytes'],'fits':report['donor_fits_partition_as_is'],
        'google_core':report['google_core_packages'],'unresolved_classes':len(unresolved)}))
    return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('stock','donor','output','apksigner'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args();inspect_gapps(a.stock,a.donor,a.output,a.apksigner)
