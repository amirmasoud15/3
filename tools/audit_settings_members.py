#!/usr/bin/env python3
"""Audit original TV Settings against the exact lean GApps base, read-only."""
import argparse
import io
import json
from pathlib import Path
import re
import tempfile
import zipfile

from audit_stock_settings_port import fs,digest,STOCK_SHA,SETTINGS_SHA,run
from inspect_android10_gapps32 import framework_paths
from settings_dex_api import read_dex_zip,compare


def boot_jars(image):
    exports=[]
    for path in ('/etc/init/init.treble-environ.rc','/etc/init/hw/init.environ.rc','/etc/init/init.environ.rc'):
        data=fs(image,path).decode(errors='replace')
        for line in data.splitlines():
            m=re.fullmatch(r'\s*export\s+BOOTCLASSPATH\s+([A-Za-z0-9_./:+-]+)\s*',line)
            if m:exports.append((path,m[1].split(':')))
    if not exports or any(paths!=exports[0][1] for _,paths in exports):raise ValueError('Absent or contradictory bootclasspath exports')
    available=framework_paths(image);selected=[]
    for path in exports[0][1]:
        normalized=path[len('/system'):] if path.startswith('/system/') else path
        matches=[p for p in available if p==normalized]
        if not matches and normalized.startswith('/apex/'):
            parts=normalized.split('/');apex=parts[2];suffix='/'.join(parts[3:])
            matches=[p for p in available if p in ('/apex/'+apex+'.debug/'+suffix,'/apex/'+apex+'.release/'+suffix)]
        if len(matches)!=1:raise ValueError('Bootclasspath JAR has no unique physical path: '+normalized)
        selected.append({'declared_path':path,'physical_path':matches[0]})
    return {'export_sources':[p for p,_ in exports],'jars':selected}


def resource_names(text):
    names={}
    for number,name in re.findall(r'\b(?:spec )?resource (0x01[0-9a-fA-F]{6}) (android:[A-Za-z0-9_.]+/[A-Za-z0-9_.]+):',text):
        names[int(number,16)]=name
    if not names:raise ValueError('No Android framework resource names parsed')
    return names


def resource_id_check(stock,base,apk):
    with tempfile.TemporaryDirectory() as tmp:
        tables=[]
        for image,label in ((stock,'stock'),(base,'base')):
            framework=Path(tmp)/(label+'-res.apk');framework.write_bytes(fs(image,'/framework/framework-res.apk'))
            tables.append(resource_names(run(['aapt','dump','resources',str(framework)]).decode(errors='replace')))
        text=run(['aapt','dump','--values','resources',str(apk)]).decode(errors='replace')
        ids={int(n,16) for n in re.findall(r'\b0x01[0-9a-fA-F]{6}\b',text)}
        with zipfile.ZipFile(apk) as z:
            paths=[i.filename for i in z.infolist() if re.fullmatch(r'(?:AndroidManifest|res/[A-Za-z0-9_./+-]+)\.xml',i.filename)]
            if len(paths)>2000:raise ValueError('Too many XML entries')
        for path in paths:
            text=run(['aapt','dump','xmltree',str(apk),path]).decode(errors='replace')
            ids.update(int(n,16) for n in re.findall(r'\b0x01[0-9a-fA-F]{6}\b',text))
        differences=[{'id':f'0x{i:08x}','stock_name':tables[0][i],'donor_name':tables[1].get(i)} for i in sorted(ids) if i in tables[0] and tables[0][i]!=tables[1].get(i)]
        return {'xml_files_scanned':len(paths),'possible_framework_IDs_observed':len(ids),
                'stock_named_IDs_observed':sum(i in tables[0] for i in ids),
                'name_mismatches_at_same_ID':differences,'scope':'Static named-ID comparison only; no runtime inflation/resource overlay test',
                'numeric_literals_can_be_conservative_false_positives':True}


def audit(stock,base,output):
    if digest(stock)!=STOCK_SHA:raise ValueError('Incorrect stock reference')
    evidence=json.loads(Path('config/android10-gapps32-base-evidence.json').read_text())
    base_hash=digest(base)
    if base_hash!=evidence['final_image']['sha256']:raise ValueError('Incorrect intermediate GApps base')
    apk_data=fs(stock,'/priv-app/TvSettings/TvSettings.apk')
    import hashlib
    if hashlib.sha256(apk_data).hexdigest()!=SETTINGS_SHA:raise ValueError('Original TvSettings changed')
    selected=boot_jars(base);models={};containers=[]
    for entry in selected['jars']:
        classes={}
        for dex in read_dex_zip(fs(base,entry['physical_path'])):classes.update(dex.classes)
        if not classes:raise ValueError('No embedded DEX in selected bootclasspath jar')
        overlap=set(classes)&set(models)
        if overlap:raise ValueError('Duplicate bootclasspath classes; lookup precedence needs review')
        models.update(classes);containers.append({**entry,'classes':len(classes)})
    result=compare(list(read_dex_zip(apk_data)),models)
    result.update(stock_apk_sha256=SETTINGS_SHA,base_sha256=base_hash,bootclasspath=selected,
                  inspected_containers=containers,system_server_only_jars_counted_as_app_accessible=False,
                  original_apk_modified=False,compatibility_implemented=False,ready_for_flash=False)
    with tempfile.TemporaryDirectory() as tmp:
        apk=Path(tmp)/'TvSettings.apk';apk.write_bytes(apk_data)
        result['framework_resource_ids']=resource_id_check(stock,base,apk)
    output.parent.mkdir(parents=True,exist_ok=True);output.write_text(json.dumps(result,indent=2)+'\n')
    import os
    if os.environ.get('GITHUB_ACTIONS')=='true':
        for kind in ('missing_classes','missing_methods','missing_fields'):
            entries=result[kind]
            for i in range(0,len(entries),4):print('::notice title=Settings '+kind+'::'+json.dumps(entries[i:i+4]).replace('%','%25'),flush=True)
        print('::notice title=Settings framework resource ID differences::'+str(len(result['framework_resource_ids']['name_mismatches_at_same_ID'])),flush=True)
    return result

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('stock','base','output'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args();audit(a.stock,a.base,a.output)
