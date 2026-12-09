#!/usr/bin/env python3
"""Sign the recorded TV Settings APK using the donor's PUBLIC AOSP TEST key,
then add it + a minimal privileged-permission allowlist to a NEW system copy.

Experimental system-only candidate, NOT boot/device approval. No kernel, vendor,
bootloader, partition table, verification policy or original source is modified.
The existing donor already uses this publicly known development certificate;
using it does NOT create production security or Google certification.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import stat
import tempfile
import zipfile
import xml.etree.ElementTree as ET

from audit_stock_settings_port import digest,fs,run,cert,BUDGET,manifest_facts
from prepare_lineage17 import ext_info
from slim_android10_arm64 import inventory,retained_hashes,xattr_digest,command,pack_xz

ROOT=Path(__file__).resolve().parents[1]
PUBLIC_TEST_CERT='c8a2e9bccf597c2fb6dc66bee293fc13f2fc47ec77bc6b2b0d52c11f51192ab8'
APK_PATH='/priv-app/TvSettings/TvSettings.apk'
PERMISSIONS_PATH='/etc/permissions/privapp-permissions-arena-tvsettings.xml'


def permission_definitions(tree):
    definitions={};name=None;permission=False
    for line in tree.splitlines():
        element=re.search(r'E: ([A-Za-z0-9_-]+)',line)
        if element:
            permission=element[1]=='permission';name=None
        if not permission:continue
        m=re.search(r'A: android:name(?:\([^)]*\))?="([A-Za-z0-9_.]+)"',line)
        if m:name=m[1];definitions[name]=0
        m=re.search(r'A: android:protectionLevel(?:\([^)]*\))?=\(type 0x[0-9a-fA-F]+\)0x([0-9a-fA-F]+)',line)
        if m:
            if name is None:raise ValueError('Permission protectionLevel precedes name; review XML parser')
            definitions[name]=int(m[1],16)
    if len(definitions)<100:raise ValueError('Incomplete platform permission inventory')
    return definitions


def allowlist(requested,definitions):
    names=sorted({p for p in requested if definitions.get(p,0)&0x10})
    root=ET.Element('permissions');app=ET.SubElement(root,'privapp-permissions',{'package':'com.android.tv.settings'})
    for name in names:ET.SubElement(app,'permission',{'name':name})
    ET.indent(root)
    return ET.tostring(root,encoding='utf-8',xml_declaration=True)+b'\n',names


def payload_hashes(apk):
    result={}
    with zipfile.ZipFile(apk) as z:
        for entry in z.infolist():
            if entry.is_dir() or entry.filename.upper().startswith('META-INF/'):continue
            if entry.filename in result:raise ValueError('Duplicate APK entry')
            if entry.file_size>128*1024**2:raise ValueError('Oversized APK entry')
            result[entry.filename]=hashlib.sha256(z.read(entry)).hexdigest()
    return result


def legacy_usage(decoded):
    """Export code identifiers + branches, NOT arbitrary firmware strings.
    The report is evidence for review, not a proof of runtime reachability.
    """
    result=[]
    for path in sorted(decoded.glob('smali*/**/*.smali')):
        text=path.read_text()
        for method in re.finditer(r'(?ms)^\.method[^\n]*\n.*?^\.end method',text):
            body=method[0]
            if 'scopedAccess' not in body and 'ScopedAccessContract;' not in body:continue
            calls=re.findall(r'(?m)^\s*invoke-[^\n]*?,\s*(L[^\s]+)',body)
            # Preserve full instruction structure with string literals redacted,
            # so a reviewer can inspect null-cursor and exception paths.
            safe=re.sub(r'(?m)^(\s*const-string(?:/jumbo)?\s+[^,]+,\s*)"(?:[^"\\]|\\.)*"',r'\1"[literal redacted]"',body)
            total_lines=len(safe.splitlines());excerpt=False;ranges=[]
            if len(safe)>24000:
                lines=safe.splitlines();windows=[]
                for i,line in enumerate(lines):
                    if any(marker in line for marker in ('ScopedAccessContract;','scopedAccess','Landroid/content/ContentResolver;->query')):
                        windows.append((max(0,i-28),min(len(lines),i+50)))
                for start,end in windows:
                    if ranges and start<=ranges[-1][1]:ranges[-1][1]=max(ranges[-1][1],end)
                    else:ranges.append([start,end])
                chunks=[];used=0
                for start,end in ranges:
                    chunk='\n'.join(lines[start:end])
                    if used+len(chunk)>23500:break
                    chunks.append('# METHOD LINES '+str(start+1)+'..'+str(end)+'\n'+chunk);used+=len(chunk)
                safe='\n'.join(chunks);excerpt=True
                if not chunks:raise ValueError('No bounded legacy query window available')
            result.append({'class_file':str(path.relative_to(decoded)),
                'method':body.splitlines()[0],'method_body_sha256':hashlib.sha256(body.encode()).hexdigest(),'method_total_lines':total_lines,
                'calls':calls[:256],'total_invoke_count':len(calls),'redacted_smali_is_excerpt':excerpt,'redacted_smali':safe})
    if not result:raise ValueError('Legacy provider dependency not found; no silent assumption of removal')
    return {'scope':'Callsite code review only; reflection/dynamic reachability not established',
        'authority':'com.android.documentsui.scopedAccess','methods':result,
        'missing_provider_semantics_resolved':False}


def integrate(base,prototype,key,certificate,apktool,sdk,work,output):
    for path in (base,prototype,key,certificate,apktool):
        if not path.is_file() or path.is_symlink():raise ValueError('Regular input files required')
    for path in (work,output):
        if path.exists() or path.is_symlink():raise FileExistsError('New work/output directories required')
    base_spec=json.loads((ROOT/'config/android10-gapps32-base-evidence.json').read_text())
    proto_spec=json.loads((ROOT/'config/stock-settings-q-run.json').read_text())
    proto_report=json.loads((ROOT/'config/stock-settings-q-prototype.json').read_text())
    if digest(base)!=base_spec['final_image']['sha256'] or base.stat().st_size!=BUDGET:raise ValueError('Incorrect exact GApps base')
    if digest(prototype)!=proto_spec['prototype_sha256']:raise ValueError('Incorrect exact compiled Settings prototype')
    if any(proto_report[k] for k in ('missing_classes','missing_methods','missing_fields')):raise ValueError('Unresolved prototype API references')
    if not all(t['exists'] for t in proto_report['reflection_targets']+proto_report['reflection_fields']):raise ValueError('Reflected API targets unconfirmed')
    if digest(apktool)!=proto_report['apktool_sha256']:raise ValueError('Wrong pinned Apktool')
    work.mkdir(parents=True);output.mkdir(parents=True);log=output/'host-tools.log'
    tools=sdk/'build-tools/35.0.0';apksigner=tools/'apksigner'
    framework=work/'framework-res.apk';framework.write_bytes(fs(base,'/framework/framework-res.apk'))
    if cert(framework,apksigner)!=[PUBLIC_TEST_CERT]:raise ValueError('Donor signer differs; do NOT rekey an unknown production platform')
    pem_digest=run(['openssl','x509','-in',str(certificate),'-noout','-fingerprint','-sha256']).decode().strip().split('=')[-1].replace(':','').lower()
    if pem_digest!=PUBLIC_TEST_CERT:raise ValueError('Not the exact public AOSP development certificate')
    aligned=work/'aligned.apk';signed=output/'TvSettings-API29-PLATFORM-TEST-SIGNED-UNTESTED.apk'
    command([str(tools/'zipalign'),'-p','-f','4',str(prototype),str(aligned)],log)
    command([str(apksigner),'sign','--key',str(key),'--cert',str(certificate),'--out',str(signed),str(aligned)],log)
    command([str(apksigner),'verify','--verbose',str(signed)],log)
    command([str(tools/'zipalign'),'-c','-p','4',str(signed)],log)
    if cert(signed,apksigner)!=[PUBLIC_TEST_CERT]:raise ValueError('Signed APK certificate differs from platform')
    if payload_hashes(signed)!=payload_hashes(prototype):raise ValueError('Signing changed DEX/resources/manifest payload')
    tree=run(['aapt','dump','xmltree',str(signed),'AndroidManifest.xml']).decode(errors='replace')
    facts=manifest_facts(tree)
    if facts['shared_user_id']!='android.uid.system':raise ValueError('Original system shared UID changed')
    definitions=permission_definitions(run(['aapt','dump','xmltree',str(framework),'AndroidManifest.xml']).decode(errors='replace'))
    xml,granted=allowlist(facts['permissions'],definitions)
    whitelist=work/'privapp-permissions-tvsettings.xml';whitelist.write_bytes(xml)
    # Audit the already-built APK, do not modify its code a second time.
    decoded=work/'decoded-prototype'
    command(['java','-jar',str(apktool),'d','-r','-f','-o',str(decoded),str(prototype)],log)
    usage=legacy_usage(decoded)
    (output/'LEGACY-SCOPED-ACCESS-REVIEW.json').write_text(json.dumps(usage,indent=2)+'\n')
    # Preserve complete source content/metadata; compare excluding ONLY new paths.
    print('::notice title=Settings integration stage::Record base content and xattrs',flush=True)
    records=inventory(base)
    if not any(e['path']=='/product/priv-app/Settings/Settings.apk' for e in records):raise ValueError('Fallback Settings missing from exact donor')
    new_roots=('/priv-app/TvSettings',PERMISSIONS_PATH)
    if any(any(e['path']==p or e['path'].startswith(p+'/') for p in new_roots) for e in records):raise ValueError('New package/allowlist path already exists')
    original=digest(base);before=retained_hashes(base,records,work);before_ea=xattr_digest(base,records,work)
    target=work/'system-android10-tvsettings-UNTESTED.img'
    with base.open('rb') as inp,target.open('xb') as out:shutil.copyfileobj(inp,out,8*1024**2)
    label=work/'system-file.selinux'
    command(['debugfs','-R','ea_get -f '+str(label)+' /priv-app/DocumentsUI/DocumentsUI.apk security.selinux',str(base)],log)
    if not label.is_file() or label.read_bytes().rstrip(b'\0')!=b'u:object_r:system_file:s0':raise ValueError('Unreviewed donor system APK label')
    script=work/'add-tvsettings.commands'
    commands=['mkdir /priv-app/TvSettings','write '+str(signed)+' '+APK_PATH,'write '+str(whitelist)+' '+PERMISSIONS_PATH]
    for path,mode in (('/priv-app/TvSettings','040755'),(APK_PATH,'0100644'),(PERMISSIONS_PATH,'0100644')):
        commands+=['set_inode_field '+path+' mode '+mode,'set_inode_field '+path+' uid 0','set_inode_field '+path+' gid 0',
            'ea_set -f '+str(label)+' '+path+' security.selinux']
    script.write_text('\n'.join(commands)+'\n')
    print('::notice title=Settings integration stage::Write only new package and allowlist on new copy',flush=True)
    command(['debugfs','-w','-f',str(script),str(target)],log)
    command(['e2fsck','-fn',str(target)],log)
    if hashlib.sha256(fs(target,APK_PATH)).hexdigest()!=digest(signed) or fs(target,PERMISSIONS_PATH)!=xml:raise ValueError('Inserted payload readback mismatch')
    after=inventory(target);expected={APK_PATH,PERMISSIONS_PATH,'/priv-app/TvSettings'}
    original_by_path={e['path']:e for e in records}
    if {e['path'] for e in after}!=set(original_by_path)|expected:raise ValueError('Unexpected added/removed path during integration')
    kept=[e for e in after if e['path'] in original_by_path]
    for e in kept:
        keys=('mode','uid','gid') if stat.S_ISDIR(e['mode']) else ('mode','uid','gid','size')
        if any(e[k]!=original_by_path[e['path']][k] for k in keys):raise ValueError('Existing inode metadata changed: '+e['path'])
    if retained_hashes(target,kept,work)!=before or xattr_digest(target,kept,work)!=before_ea:raise ValueError('Existing content or SELinux/capability attributes changed')
    for e in after:
        if e['path'] in expected:
            required_mode=0o40755 if e['path']=='/priv-app/TvSettings' else 0o100644
            if (e['uid'],e['gid'],e['mode'])!=(0,0,required_mode):raise ValueError('New inode metadata incorrect')
            check=work/'label-check'
            check.unlink(missing_ok=True)
            command(['debugfs','-R','ea_get -f '+str(check)+' '+e['path']+' security.selinux',str(target)],log)
            if not check.is_file() or check.read_bytes()!=label.read_bytes():raise ValueError('Inserted SELinux label mismatch')
    if target.stat().st_size!=BUDGET or ext_info(target)['filesystem_bytes']!=BUDGET:raise ValueError('Final image exceeds or differs from exact partition budget')
    if digest(base)!=original:raise ValueError('Source base changed')
    superblock=run(['dumpe2fs','-h',str(target)]).decode(errors='replace')
    free=re.search(r'^Free blocks:\s*(\d+)$',superblock,re.M)
    if not free:raise ValueError('Free block measurement missing')
    free_bytes=int(free[1])*ext_info(target)['block_size']
    if free_bytes<64*1024**2:raise ValueError('Less than 64 MiB working headroom remains')
    print('::notice title=Settings integration stage::Compress and roundtrip verify system candidate',flush=True)
    archive=output/'system-android10-arm32-gapps-tvsettings-TESTKEY-UNTESTED.img.xz'
    raw_hashes,archive_hashes=pack_xz(target,archive)
    report={'scope':'Experimental system-only candidate with adapted original Settings integrated. NOT a complete boot/vendor/device port.',
        'base_sha256':original,'prototype_sha256':proto_spec['prototype_sha256'],'signed_apk_sha256':digest(signed),
        'signed_apk_bytes':signed.stat().st_size,'APK_payload_unchanged_by_signing':True,'signer_sha256':PUBLIC_TEST_CERT,
        'public_AOSP_test_key_used_not_production_security':True,'platform_rekeyed':False,
        'required_package':'com.android.tv.settings','required_activity':'com.android.tv.settings.MainSettings',
        'apk_path':APK_PATH,'allowlist_path':PERMISSIONS_PATH,'allowlisted_signature_privileged_permissions':granted,
        'runtime_dangerous_permissions_auto_granted':False,'all_original_base_files_links_modes_owners_xattrs_preserved':True,
        'preserved_file_symlink_count':len(before),'existing_phone_Settings_retained_as_fallback':True,
        'original_base_unchanged':True,'final_image':raw_hashes,'archive':archive_hashes,
        'system_partition_budget_bytes':BUDGET,'final_free_filesystem_bytes':free_bytes,
        'xz_roundtrip_verified':True,'read_only_e2fsck_passed':True,'new_APK_and_allowlist_readback_verified':True,
        'new_inodes_owner_mode_and_SELinux_labels_verified':True,'legacy_scoped_access_review':'LEGACY-SCOPED-ACCESS-REVIEW.json',
        'legacy_scoped_access_runtime_semantics_resolved':False,'device_tested':False,'hidden_API_access_runtime_tested':False,
        'kernel_vendor_boot_bootloader_partition_table_modified':False,'boot_image_created':False,
        'full_device_dump_created':False,'TV_home_integrated':False,'Google_sign_in_store_tested':False,'ready_for_flash':False,
        'remaining_blockers':['Legacy scoped-access runtime behavior needs review/migration; no fake provider supplied',
            'Android10 boot/init/APEX/VINTF/SELinux integration with stock boot/vendor unverified',
            'No ART/resource/UI/hardware acceptance tests on target','Public development key/legacy OS is not production security or Google certification']}
    (output/'SYSTEM-CANDIDATE-REPORT.json').write_text(json.dumps(report,indent=2)+'\n')
    (output/'SHA256SUMS').write_text(archive_hashes['sha256']+'  '+archive.name+'\n'+digest(signed)+'  '+signed.name+'\n')
    (output/'DO-NOT-FLASH.txt').write_text('UNTESTED SYSTEM-ONLY CANDIDATE. Boot/vendor integration missing. Legacy scoped-access semantics unresolved. Uses PUBLIC AOSP TEST KEY, NOT production security. NOT device validated. DO NOT FLASH or replace stock Settings.\n')
    return report

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('base','prototype','key','certificate','apktool','sdk','work','output'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args();integrate(a.base,a.prototype,a.key,a.certificate,a.apktool,a.sdk,a.work,a.output)
