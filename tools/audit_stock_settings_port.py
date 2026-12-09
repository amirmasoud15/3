#!/usr/bin/env python3
"""Static stock TvSettings -> Android10 ARM32 donor assessment. Never modifies images."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import zipfile

from hardware_probe import binder_abi_probe, elf_probe, parse_listing
from prepare_lineage17 import ext_info, avb_footer

BUDGET=1610612736
STOCK_SHA='b35290109fc577760f1f7f812145b67a2c57d981ffa8c066bdc4a584e06c374d'
SETTINGS_SHA='a7f45098886eefd2fadd7d233b8a7a2064872be3619a0ee40962116c370e818c'


def digest(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for b in iter(lambda:f.read(4*1024**2),b''):h.update(b)
    return h.hexdigest()


def run(args):
    p=subprocess.run(args,capture_output=True,timeout=180,check=True)
    return p.stdout


def fs(image,path,command='cat'):
    if not re.fullmatch(r'/[A-Za-z0-9_./+-]*',path) or '..' in path.split('/'):
        raise ValueError('Unsafe metadata path')
    return run(['debugfs','-R',command+' '+path,str(image)])


def dex_types(data,component_identifiers=None):
    if not data.startswith(b'dex\n') or len(data)<112:raise ValueError('Not a standard DEX')
    if struct.unpack_from('<I',data,32)[0]!=len(data):raise ValueError('DEX length mismatch')
    sn,so=struct.unpack_from('<II',data,56);tn,to=struct.unpack_from('<II',data,64);cn,co=struct.unpack_from('<II',data,96)
    for n,o,size in ((sn,so,4),(tn,to,4),(cn,co,32)):
        if n>2000000 or o+n*size>len(data):raise ValueError('Bad DEX table')
    strings=[]
    for i in range(sn):
        pos=struct.unpack_from('<I',data,so+i*4)[0]
        for k in range(5):
            if pos>=len(data):raise ValueError('Bad DEX string')
            b=data[pos];pos+=1
            if not b&128:break
        else:raise ValueError('Invalid DEX ULEB')
        end=data.find(b'\0',pos)
        if end<0:raise ValueError('Unterminated DEX string')
        strings.append(data[pos:end].decode('utf-8',errors='replace'))
    if component_identifiers is not None:
        component_identifiers.update(v for v in strings if re.fullmatch(r'(?:com\.droidlogic|com\.amlogic|android\.intent\.action|com\.android\.tv\.settings)(?:[./][A-Za-z_$][A-Za-z0-9_$]*)+',v))
    indices=[struct.unpack_from('<I',data,to+i*4)[0] for i in range(tn)]
    if any(i>=sn for i in indices):raise ValueError('Invalid DEX type string index')
    types=[strings[i] for i in indices]
    definitions=[]
    for i in range(cn):
        idx=struct.unpack_from('<I',data,co+i*32)[0]
        if idx>=tn:raise ValueError('Invalid DEX class index')
        definitions.append(types[idx])
    return set(types),set(definitions)


def apk_dex_facts(apk):
    types=set();own=set();native=[];identifiers=set()
    with zipfile.ZipFile(apk) as z:
        for item in z.infolist():
            if item.file_size>64*1024**2:raise ValueError('Oversized APK member')
            if re.fullmatch(r'classes[0-9]*\.dex',item.filename):
                refs,defs=dex_types(z.read(item),identifiers);types.update(refs);own.update(defs)
            elif re.fullmatch(r'lib/[A-Za-z0-9_-]+/[A-Za-z0-9_.+-]+\.so',item.filename):
                native.append({'path':item.filename,'elf':elf_probe(z.read(item))})
    external=sorted(t for t in {v.lstrip('[') for v in types}-own if t.startswith('L'))
    # Descriptors only, never arbitrary DEX strings/credentials/URLs.
    vendor=[t for t in external if any(s in t.lower() for s in ('droidlogic','amlogic','systemcontrol','outputmode','hdmicec','rockchip'))]
    return {'defined_class_count':len(own),'external_type_count':len(external),
            'vendor_external_class_references':vendor,'native_libraries':native,
            'dex_component_action_identifiers':sorted(identifiers),
            'reflection_and_runtime_dependencies_fully_resolved':False}


def manifest_facts(tree):
    result={'shared_user_id':None,'uses_libraries':[],'permissions':[]}
    element=None
    for line in tree.splitlines():
        m=re.search(r'E: ([A-Za-z0-9_-]+)',line)
        if m:element=m[1]
        a=re.search(r'A: (?:android:)?([A-Za-z0-9_]+)(?:\([^)]*\))?="([^"]*)"',line)
        if not a:continue
        key,value=a.groups()
        if element=='manifest' and key=='sharedUserId':result['shared_user_id']=value
        if key=='name' and element=='uses-library':result['uses_libraries'].append(value)
        if key=='name' and element=='uses-permission':result['permissions'].append(value)
    return result


def cert(apk,apksigner):
    text=run([str(apksigner),'verify','--print-certs',str(apk)]).decode(errors='replace')
    return re.findall(r'Signer #[0-9]+ certificate SHA-256 digest: ([0-9a-fA-F]+)',text)


def inspect(stock,donor,output,apksigner):
    if digest(stock)!=STOCK_SHA:raise ValueError('Wrong stock reference image')
    report={'scope':'Static feasibility and Settings dependency audit, NOT a ported/boot-tested image',
            'stock_system_sha256':STOCK_SHA,'donor_sha256':digest(donor),'system_budget_bytes':BUDGET,
            'donor_raw_bytes':donor.stat().st_size,'donor_filesystem':ext_info(donor),
            'donor_avb_footer':avb_footer(donor),'donor_fits_partition_as_is':donor.stat().st_size<=BUDGET,
            'gapps_added':False,'stock_settings_transplanted':False,'kernel_vendor_modified':False,
            'ready_for_flash':False,'device_tested':False,'blockers':[]}
    prop={}
    roots=[]
    for prefix in ('','/system'):
        data=fs(donor,prefix+'/build.prop')
        for line in data.decode(errors='replace').splitlines():
            k,sep,v=line.partition('=')
            if sep and k in ('ro.build.version.sdk','ro.build.version.release','ro.product.cpu.abilist','ro.product.cpu.abilist32','ro.product.cpu.abilist64'):
                prop[k]=v.strip()
        if b'ro.build.version.sdk=' in data:roots.append(prefix)
    if len(roots)!=1:raise ValueError('Ambiguous donor system root')
    prefix=roots[0]
    report['donor_properties']=prop;report['donor_system_prefix']=prefix
    linker=None;linker_path=None
    # Android10 /bin/linker may be a symlink into a flattened runtime APEX.
    # Do not interpret arbitrary symlink contents as host paths or ELF failure.
    for path in (prefix+'/bin/linker',prefix+'/apex/com.android.runtime/bin/linker',prefix+'/apex/com.android.runtime.release/bin/linker'):
        data=fs(donor,path)
        if elf_probe(data):
            linker=data;linker_path=path;break
    binder=fs(donor,prefix+'/lib/libbinder.so')
    report['donor_linker_path']=linker_path
    report['donor_linker_elf']=elf_probe(linker) if linker else None
    report['donor_libbinder_elf']=elf_probe(binder)
    report['donor_app_process32_elf']=elf_probe(fs(donor,prefix+'/bin/app_process32'))
    report['donor_apex_entries']=parse_listing(fs(donor,prefix+'/apex','ls -p'))
    report['donor_binder_abi']=binder_abi_probe(binder)
    if prop.get('ro.build.version.sdk')!='29':report['blockers'].append('Donor API is not 29')
    if not report['donor_app_process32_elf'] or (report['donor_app_process32_elf']['bits'],report['donor_app_process32_elf']['machine'])!=(32,40):report['blockers'].append('Donor is not confirmed ARM32')
    if report['donor_binder_abi'].get('binder_struct_bits')!=[64]:report['blockers'].append('Donor Binder64 structures not statically confirmed')
    if not report['donor_fits_partition_as_is']:report['blockers'].append('Donor raw image exceeds system budget; no truncation allowed')
    if prefix:report['blockers'].append('Donor has SAR-style nesting; stock boot contract needs review')
    with tempfile.TemporaryDirectory() as tmp:
        apk=Path(tmp)/'TvSettings.apk';apk.write_bytes(fs(stock,'/priv-app/TvSettings/TvSettings.apk'))
        if digest(apk)!=SETTINGS_SHA:raise ValueError('Unexpected stock Settings APK')
        tree=run(['aapt','dump','xmltree',str(apk),'AndroidManifest.xml']).decode(errors='replace')
        facts=manifest_facts(tree);facts.update(apk_dex_facts(apk));
        # Resource-based intents can open separate vendor settings even when DEX
        # contains no direct vendor class references. Export identifiers only.
        resource_text=run(['aapt','dump','--values','resources',str(apk)]).decode(errors='replace')
        identifiers=set(re.findall(r'(?<![A-Za-z0-9_])(?:com\.droidlogic|com\.amlogic|com\.android\.tv\.settings)(?:[./][A-Za-z_$][A-Za-z0-9_$]*)+',resource_text+tree))
        facts['resource_manifest_component_identifiers']=sorted(identifiers)
        facts['apk_sha256']=SETTINGS_SHA;facts['signer_sha256']=cert(apk,apksigner)
        report['stock_settings']=facts
        stock_framework=Path(tmp)/'stock-framework.apk';stock_framework.write_bytes(fs(stock,'/framework/framework-res.apk'))
        donor_framework=Path(tmp)/'donor-framework.apk';donor_framework.write_bytes(fs(donor,prefix+'/framework/framework-res.apk'))
        report['stock_framework_signer_sha256']=cert(stock_framework,apksigner)
        report['donor_framework_signer_sha256']=cert(donor_framework,apksigner)
        report['settings_signer_matches_donor_framework']=bool(facts['signer_sha256']) and facts['signer_sha256']==report['donor_framework_signer_sha256']
        if facts['shared_user_id'] and not report['settings_signer_matches_donor_framework']:
            report['blockers'].append('Stock Settings shared UID signer differs from donor platform; APK copy alone is not a valid port')
    report['stock_framework_jars']=parse_listing(fs(stock,'/framework','ls -p'))
    report['donor_framework_jars']=parse_listing(fs(donor,prefix+'/framework','ls -p'))
    report['blockers'].extend(['Stock Settings device-specific API/JNI/service dependencies need implementation review',
        'Android10 init/APEX/SELinux/VINTF integration with stock boot/vendor not verified',
        'ARM32 kernel Binder version requires runtime confirmation; static evidence is not a boot test',
        'TV remote, display/audio/video/HDMI/CEC and hotspot acceptance tests not performed'])
    output.parent.mkdir(parents=True,exist_ok=True);output.write_text(json.dumps(report,indent=2)+'\n')
    if __import__('os').environ.get('GITHUB_ACTIONS')=='true':
        for title,record in [('Android10 ARM32 size and ABI',{k:report[k] for k in ('donor_raw_bytes','system_budget_bytes','donor_fits_partition_as_is','donor_properties','donor_linker_elf','donor_binder_abi')}),('Stock Settings port dependencies',report['stock_settings']),('Settings port blockers',report['blockers'])]:
            print('::notice title='+title+'::'+json.dumps(record).replace('%','%25').replace('\n','%0A'))
    return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--stock',type=Path,required=True);p.add_argument('--donor',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--apksigner',type=Path,required=True)
    a=p.parse_args();inspect(a.stock,a.donor,a.output,a.apksigner)
