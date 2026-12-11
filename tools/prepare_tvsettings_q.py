#!/usr/bin/env python3
"""Compile an UNSIGNED app-local Android10 adaptation of the exact stock APK.

Prototype only: package/activity/resources are retained; no system integration
or signing/flash claim. Binary output is an Actions artifact, never a Git blob.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile

from audit_stock_settings_port import fs,digest,run,STOCK_SHA,SETTINGS_SHA
from audit_settings_members import boot_jars,resource_names
from settings_dex_api import DexIndex,read_dex_zip,compare,resolves
from port_settings_smali import patch_tree,absent_resource_constants

ROOT=Path(__file__).resolve().parents[1]
# Every reflected call is explicitly checked in the donor, not assumed from a
# Java compilation against public SDK stubs.
REFLECTION_TARGETS=[
 ('Landroid/bluetooth/BluetoothAdapter;','getSupportedProfiles','()Ljava/util/List;'),
 ('Landroid/app/AppOpsManager$OpEntry;','getDuration','()J'),
 ('Landroid/content/pm/IPackageManager;','installExistingPackageAsUser','(Ljava/lang/String;IIILjava/util/List;)I'),
 ('Landroid/os/ServiceManager;','getService','(Ljava/lang/String;)Landroid/os/IBinder;'),
 ('Landroid/debug/IAdbManager$Stub;','asInterface','(Landroid/os/IBinder;)Landroid/debug/IAdbManager;'),
 ('Landroid/debug/IAdbManager;','clearDebuggingKeys','()V'),
 ('Landroid/net/ConnectivityManager;','setAlwaysOnVpnPackageForUser','(ILjava/lang/String;ZLjava/util/List;)Z'),
 ('Lcom/android/internal/widget/ILockSettings;','checkCredential','([BIILcom/android/internal/widget/ICheckCredentialProgressCallback;)Lcom/android/internal/widget/VerifyCredentialResponse;'),
 ('Lcom/android/internal/widget/LockPatternUtils;','clearLock','([BI)Z'),
 ('Lcom/android/internal/widget/LockPatternUtils;','saveLockPassword','(Ljava/lang/String;Ljava/lang/String;II)Z'),
 ('Landroid/provider/Settings$Secure;','getStringForUser','(Landroid/content/ContentResolver;Ljava/lang/String;I)Ljava/lang/String;'),
 ('Landroid/view/inputmethod/InputMethodInfo;','isVrOnly','()Z'),
 ('Landroid/view/inputmethod/InputMethodInfo;','isDefault','(Landroid/content/Context;)Z'),
 ('Landroid/view/inputmethod/InputMethodSubtype;','getLocaleObject','()Ljava/util/Locale;'),
]


def host(args,log):
    p=subprocess.run([str(a) for a in args],capture_output=True,timeout=420)
    with log.open('ab') as f:f.write(('COMMAND '+str(args[0])+'\n').encode()+p.stdout+p.stderr+b'\n')
    if p.returncode:raise ValueError('Host build tool failed: '+Path(str(args[0])).name+'; see build log')


def prepare(stock,base,apktool,work,output,sdk):
    for p in (work,output):
        if p.exists() or p.is_symlink():raise FileExistsError('New work/output directories required')
    if any(not p.is_file() or p.is_symlink() for p in (stock,base,apktool)):raise ValueError('Only regular input files allowed')
    if digest(stock)!=STOCK_SHA:raise ValueError('Incorrect stock reference')
    evidence=json.loads((ROOT/'config/android10-gapps32-base-evidence.json').read_text())
    if digest(base)!=evidence['final_image']['sha256']:raise ValueError('Incorrect GApps base')
    work.mkdir(parents=True);output.mkdir(parents=True);log=output/'build-tools.log'
    original=work/'original.apk';original.write_bytes(fs(stock,'/priv-app/TvSettings/TvSettings.apk'))
    if digest(original)!=SETTINGS_SHA:raise ValueError('Wrong stock Settings APK')
    frames=[];maps=[]
    for image,label in ((stock,'p'),(base,'q')):
        frame=work/('framework-'+label+'.apk');frame.write_bytes(fs(image,'/framework/framework-res.apk'))
        frame_dir=work/('frames-'+label)
        host(['java','-jar',apktool,'if','-p',frame_dir,frame],log)
        frames.append(frame_dir)
        maps.append(resource_names(run(['aapt','dump','resources',str(frame)]).decode(errors='replace')))
    donor_by_name={v:k for k,v in maps[1].items()}
    resource_map={k:donor_by_name.get(v) for k,v in maps[0].items()}
    decoded=work/'decoded'
    host(['java','-jar',apktool,'d','-f','-p',frames[0],'-o',decoded,original],log)
    absent=absent_resource_constants(decoded,resource_map)
    diagnostics=[{'id':hex(value),'stock_name':maps[0][value],'classes':sorted(paths)} for value,paths in sorted(absent.items())]
    (output/'PREPATCH-RESOURCE-REPORT.json').write_text(json.dumps(diagnostics,indent=2)+'\n')
    for start in range(0,len(diagnostics),3):
        print('::notice title=Settings absent resource identifiers::'+json.dumps(diagnostics[start:start+3]).replace('%','%25'),flush=True)
    changes=patch_tree(decoded,resource_map)
    rebuilt=work/'rebuilt-unsigned.apk'
    host(['java','-jar',apktool,'b','-p',frames[1],'-o',rebuilt,decoded],log)
    classes=work/'classes';stubs=work/'stubs';dex=work/'compat-dex'
    for p in (classes,stubs,dex):p.mkdir()
    android=sdk/'platforms/android-29/android.jar';tools=sdk/'build-tools/35.0.0'
    stub_sources=sorted((ROOT/'apps/tvsettings-compat/stubs').rglob('*.java'))
    sources=sorted((ROOT/'apps/tvsettings-compat/src').rglob('*.java'))
    host(['javac','--release','8','-encoding','UTF-8','-classpath',android,'-d',stubs,*stub_sources],log)
    host(['javac','--release','8','-encoding','UTF-8','-classpath',str(android)+os.pathsep+str(stubs),'-d',classes,*sources],log)
    jar=work/'compat.jar';stubjar=work/'compile-only-stubs.jar'
    host(['jar','cf',jar,'-C',classes,'.'],log);host(['jar','cf',stubjar,'-C',stubs,'.'],log)
    host([tools/'d8','--lib',android,'--classpath',stubjar,'--min-api','28','--output',dex,jar],log)
    prototype=output/'TvSettings-API29-UNSIGNED-UNTESTED.apk'
    with zipfile.ZipFile(rebuilt) as inp,zipfile.ZipFile(prototype,'x',zipfile.ZIP_DEFLATED) as out:
        names=set(inp.namelist())
        for entry in inp.infolist():
            if entry.filename.upper().startswith('META-INF/'):continue
            out.writestr(entry,inp.read(entry))
        n=2
        for path in sorted(dex.glob('classes*.dex')):
            while 'classes'+str(n)+'.dex' in names:n+=1
            name='classes'+str(n)+'.dex';out.writestr(name,path.read_bytes());names.add(name)
    selected=boot_jars(base);models={}
    for entry in selected['jars']:
        for d in read_dex_zip(fs(base,entry['physical_path'])):models.update(d.classes)
    indexes=list(read_dex_zip(prototype.read_bytes()))
    for path in dex.glob('classes*.dex'):
        if any(not name.startswith('Lorg/arena/tvsettings/compat/') for name in DexIndex(path.read_bytes()).classes):
            raise ValueError('Compile-only stub unexpectedly packaged')
    report=compare(indexes,models)
    reflection_fields=[{'class':'Landroid/bluetooth/BluetoothProfile;','name':name,'descriptor':'I','exists':resolves(models,'Landroid/bluetooth/BluetoothProfile;','fields',(name,'I'))} for name in ('PBAP_CLIENT','MAP_CLIENT')]
    targets=[{'class':c,'name':n,'descriptor':s,'exists':resolves(models,c,'methods',(n,s))} for c,n,s in REFLECTION_TARGETS]
    doc=work/'DocumentsUI.apk';doc.write_bytes(fs(base,'/priv-app/DocumentsUI/DocumentsUI.apk'))
    manifest=run(['aapt','dump','xmltree',str(doc),'AndroidManifest.xml']).decode(errors='replace')
    provider_present='"com.android.documentsui.scopedAccess"' in manifest
    badging=run(['aapt','dump','badging',str(prototype)]).decode(errors='replace')
    if "package: name='com.android.tv.settings'" not in badging:raise ValueError('Required Settings package changed')
    tree=run(['aapt','dump','xmltree',str(prototype),'AndroidManifest.xml']).decode(errors='replace')
    if not re.search(r'A: android:name(?:\([^)]*\))?="(?:\.MainSettings|com\.android\.tv\.settings\.MainSettings)"',tree):raise ValueError('Required Settings entry activity changed')
    report.update(scope='UNSIGNED adapted Settings APK prototype; NOT integrated into system or device-tested',
        stock_apk_sha256=SETTINGS_SHA,prototype_sha256=digest(prototype),prototype_bytes=prototype.stat().st_size,
        apktool_sha256=digest(apktool),patch_summary=changes,reflection_targets=targets,reflection_fields=reflection_fields,
        legacy_scoped_access_provider_declared=provider_present,
        compile_only_stubs_packaged=False,original_system_and_base_modified=False,
        required_package='com.android.tv.settings',required_activity='com.android.tv.settings.MainSettings',
        signed=False,shared_UID_installation_verified=False,ready_for_flash=False,hardware_tested=False,
        private_framework_resources_rebuilt_against_API29=True,
        resource_inflation_runtime_tested=False,hidden_API_access_runtime_tested=False,
        blockers=['Device boot/vendor/APEX/SELinux integration not tested','Unsigned prototype cannot be installed as shared system UID app','Resources, hardware options and Google sign-in not runtime tested'])
    if not provider_present:report['blockers'].append('Legacy scoped storage permission provider removed in Q; legacy menu path needs semantic migration or proven unreachability')
    if report['missing_classes'] or report['missing_methods'] or report['missing_fields']:report['blockers'].append('Remaining static member references need review')
    if not all(t['exists'] for t in targets+reflection_fields):report['blockers'].append('Reflected API29 target signature missing')
    (output/'SETTINGS-PORT-REPORT.json').write_text(json.dumps(report,indent=2)+'\n')
    (output/'SHA256SUMS').write_text(report['prototype_sha256']+'  '+prototype.name+'\n')
    (output/'README-NOT-FOR-INSTALL.txt').write_text('UNSIGNED prototype only. Cannot be installed with android.uid.system. Not a finished Settings or firmware port. No device operation/flash performed. See SETTINGS-PORT-REPORT.json for known blockers.\n')
    return report

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('stock','base','apktool','work','output','sdk'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args();prepare(a.stock,a.base,a.apktool,a.work,a.output,a.sdk)
