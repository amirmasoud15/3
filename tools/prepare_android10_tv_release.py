#!/usr/bin/env python3
"""Add native remote Home to exact integrated system and package an experimental
Release + standalone private-dump patcher. Never claim device/boot validation.
"""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import re
import shutil
import stat

from audit_stock_settings_port import digest,run,BUDGET
from hardware_probe import parse_listing
from slim_android10_arm64 import inventory,retained_hashes,xattr_digest,command,pack_xz
from vendor_adb_hardening import tcp_edits,reject_remote_defaults

ROOT=Path(__file__).resolve().parents[1]


def fs(image,path,command='cat'):
    # HAL init names contain @ (e.g. android.hardware.*@1.0-service.rc).
    # Pass a single validated debugfs command, never a shell expression.
    if not re.fullmatch(r'/[A-Za-z0-9_./+@-]*',path) or '..' in path.split('/') or command not in ('cat','ls -p'):
        raise ValueError('Unsafe metadata path or operation')
    return run(['debugfs','-R',command+' '+path,str(image)])


def integration_profile(image,run_url):
    required_rc={p:hashlib.sha256(fs(image,p)).hexdigest() for p in ('/etc/init/apex-setup.rc','/etc/init/init.treble-environ.rc','/etc/init/vndk.rc')}
    if any(not fs(image,p) for p in required_rc):raise ValueError('Required non-SAR legacy-init/APEX compatibility shim missing')
    required=['/etc/selinux/mapping/28.0.cil','/etc/vintf/compatibility_matrix.3.xml','/apex/com.android.runtime.debug/apex_manifest.json','/apex/com.android.conscrypt/apex_manifest.json','/apex/com.android.media/apex_manifest.json']
    for p in required:
        if not fs(image,p):raise ValueError('Required stock-vendor compatibility resource missing: '+p)
    paths=['/etc/init/'+n for n in parse_listing(fs(image,'/etc/init','ls -p')) if n.endswith('.rc')]
    optional={}
    for p in ['/etc/prop.default','/build.prop',*paths]:
        data=fs(image,p);reject_remote_defaults(data,rc=p.endswith('.rc'))
        found=tcp_edits(data,rc=p.endswith('.rc'))
        if found:
            if p!='/etc/init/phh-remotectl.rc' or any(f['action']!='on property:persist.sys.phh.remote=true' for f in found):raise ValueError('Unreviewed positive system TCP ADB default: '+p)
            optional[p]={'sha256':hashlib.sha256(data).hexdigest(),'action':'on property:persist.sys.phh.remote=true'}
    return {'audit_run_url':run_url,'required_rc_sha256':required_rc,'required_system_paths':required,
        'candidate_rc_paths':paths,'opt_in_tcp_actions':optional,'formal_checkvintf_passed':False,
        'full_linker_compatibility_proven':False,'boot_tested':False,'ready_for_flash':False}


def package_patcher(cfg,output):
    source=(ROOT/'tools/patch_android10_tv_dump.py').read_text()
    old_import='from make_lineage_dump import open_regular, digest_range, data_policy, fresh_ext4, tool, preserved_ranges'
    names={'open_regular','digest_range','parse_reserved_size','reserved_block_count','data_policy','fresh_ext4','tool','preserved_ranges'}
    utilities=(ROOT/'tools/make_lineage_dump.py').read_text();tree=ast.parse(utilities)
    pieces=[ast.get_source_segment(utilities,node) for node in tree.body if isinstance(node,(ast.Import,ast.ImportFrom)) and not (isinstance(node,ast.ImportFrom) and node.module=='vendor_adb_hardening')]
    pieces += [ast.get_source_segment(utilities,node) for node in tree.body if isinstance(node,ast.FunctionDef) and node.name in names]
    if len([n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names])!=len(names):raise ValueError('Patcher utility set changed')
    source=source.replace(old_import,'\n\n'.join(pieces))
    helper='from vendor_adb_hardening import harden_vendor_adb, review_system_integration'
    if source.count(helper)!=1 or source.count('CONFIG=None')!=1:raise ValueError('Standalone packaging marker changed')
    source=source.replace(helper,(ROOT/'tools/vendor_adb_hardening.py').read_text()).replace('CONFIG=None','CONFIG=json.loads('+repr(json.dumps(cfg,separators=(',',':'),sort_keys=True))+')')
    compile(source,str(output),'exec')
    with output.open('x',encoding='utf-8') as f:f.write(source)


def prepare(base,home,sdk,work,output,tag,run_url):
    if any(p.exists() or p.is_symlink() for p in (work,output)):raise FileExistsError('New work/output required')
    evidence=json.loads((ROOT/'config/android10-tvsettings-system-evidence.json').read_text())
    if digest(base)!=evidence['final_image']['sha256'] or base.stat().st_size!=BUDGET:raise ValueError('Incorrect integrated Settings input system')
    work.mkdir(parents=True);output.mkdir(parents=True);log=work/'fs-tools.log'
    manifest=run(['aapt','dump','xmltree',str(home),'AndroidManifest.xml']).decode(errors='replace')
    if 'uses-permission' in manifest or 'android.uid.system' in manifest:raise ValueError('TV Home must remain permission-free and non-shared-UID')
    if "package: name='org.arena.tvhome'" not in run(['aapt','dump','badging',str(home)]).decode():raise ValueError('Wrong TV Home APK')
    command([str(sdk/'build-tools/35.0.0/apksigner'),'verify','--verbose',str(home)],log)
    records=inventory(base);old={e['path']:e for e in records}
    before=retained_hashes(base,records,work);before_ea=xattr_digest(base,records,work)
    apk='/app/ArenaTVHome/ArenaTVHome.apk';preferred='/etc/preferred-apps/arena-tv-home.xml'
    added={'/app/ArenaTVHome',apk,preferred}
    if '/etc/preferred-apps' not in old:added.add('/etc/preferred-apps')
    if any(p in old for p in added):raise ValueError('New UI path already exists')
    target=work/'system-android10-tv-rc1.img'
    with base.open('rb') as inp,target.open('xb') as out:shutil.copyfileobj(inp,out,8*1024**2)
    label=work/'label';command(['debugfs','-R','ea_get -f '+str(label)+' /priv-app/DocumentsUI/DocumentsUI.apk security.selinux',str(base)],log)
    if label.read_bytes().rstrip(b'\0')!=b'u:object_r:system_file:s0':raise ValueError('Unexpected system file label')
    script=work/'add-home.commands';lines=[]
    for directory in sorted(p for p in added if p in ('/app/ArenaTVHome','/etc/preferred-apps')):lines.append('mkdir '+directory)
    lines+=['write '+str(home)+' '+apk,'write '+str(ROOT/'ports/android10-arm32/preferred-tv-home.xml')+' '+preferred]
    for p in sorted(added):
        mode='040755' if p in ('/app/ArenaTVHome','/etc/preferred-apps') else '0100644'
        lines+=['set_inode_field '+p+' mode '+mode,'set_inode_field '+p+' uid 0','set_inode_field '+p+' gid 0','ea_set -f '+str(label)+' '+p+' security.selinux']
    script.write_text('\n'.join(lines)+'\n');command(['debugfs','-w','-f',str(script),str(target)],log);command(['e2fsck','-fn',str(target)],log)
    after=inventory(target);kept=[e for e in after if e['path'] in old]
    if {e['path'] for e in after}!=set(old)|added:raise ValueError('Unexpected file set changed')
    for e in kept:
        keys=('mode','uid','gid') if stat.S_ISDIR(e['mode']) else ('mode','uid','gid','size')
        if any(e[k]!=old[e['path']][k] for k in keys):raise ValueError('Existing metadata changed')
    if retained_hashes(target,kept,work)!=before or xattr_digest(target,kept,work)!=before_ea:raise ValueError('Existing content/xattr changed')
    if hashlib.sha256(fs(target,apk)).hexdigest()!=digest(home) or fs(target,preferred)!=(ROOT/'ports/android10-arm32/preferred-tv-home.xml').read_bytes():raise ValueError('New Home payload readback differs')
    for e in after:
        if e['path'] in added:
            expected=0o40755 if e['path'] in ('/app/ArenaTVHome','/etc/preferred-apps') else 0o100644
            if (e['uid'],e['gid'],e['mode'])!=(0,0,expected):raise ValueError('New UI inode metadata differs')
            check=work/'label-check';check.unlink(missing_ok=True)
            command(['debugfs','-R','ea_get -f '+str(check)+' '+e['path']+' security.selinux',str(target)],log)
            if not check.is_file() or check.read_bytes()!=label.read_bytes():raise ValueError('New UI SELinux label differs')
    if digest(base)!=evidence['final_image']['sha256']:raise ValueError('Source system changed')
    profile=integration_profile(target,run_url)
    from vendor_adb_hardening import review_system_integration
    review_system_integration(target,profile,lambda args,timeout=600:run(args))
    archive=output/'system-android10-tv-rc1-UNTESTED.img.xz';raw,packed=pack_xz(target,archive)
    if raw['size']!=BUDGET:raise ValueError('Final system size exceeds exact budget')
    sb=run(['dumpe2fs','-h',str(target)]).decode();free=re.search(r'^Free blocks:\s*(\d+)$',sb,re.M)
    free_bytes=int(free[1])*4096 if free else None
    if free_bytes is None or free_bytes<64*1024**2:raise ValueError('Measured filesystem headroom too small')
    firmware=json.loads((ROOT/'config/stock-firmware.json').read_text())
    fingerprints={k[:-4]:v for k,v in firmware.items()}
    fingerprints.update({k:{'size':s,'md5':h} for k,s,h in (
        ('bootloader',4194304,'d2eb57658e48cf68ec822723c8f162ec'),('boot',16777216,'4f2fd038869da8005d0869c9388a2aac'),
        ('logo',8388608,'a762f17eee3e55b07919e4e6d5fe2748'),('dtbo',8388608,'40e234792c60859200f85ac1b3e72c6e'),
        ('recovery',25165824,'c7578649bed1ff44f7111e25ff54358d'),('vbmeta',2097152,'b2d1236c286a3c0704224fe4105eca49'))})
    cfg={'release_tag':tag,'layout':json.loads((ROOT/'config/stock-emmc-layout.json').read_text()),'stock_partition_fingerprints':fingerprints,
        'system':{'image_bytes':raw['size'],'image_sha256':raw['sha256'],'archive_bytes':packed['size'],'archive_sha256':packed['sha256'],
            'download_url':'https://github.com/amirmasoud15/3/releases/download/'+tag+'/'+archive.name},'integration':profile,
        'remaining_gates':['Device boot/recovery path and hardware acceptance untested','Formal VINTF/full linker and AVB acceptance unverified','Legacy directory access semantics not migrated','Google certification/sign-in/Store and third-party D-pad usability unverified','Legacy OS/public development keys are NOT production security']}
    (output/'RELEASE-MANIFEST.json').write_text(json.dumps(cfg,indent=2)+'\n');package_patcher(cfg,output/'patch-android10-tv-dump.py')
    shutil.copyfile(home,output/'TV-Home-remote-rc1.apk')
    report={'scope':'Experimental system Release RC with remote Home, adapted original TV Settings, GApps and file-only dump patcher; NOT device-tested firmware',
        'release_tag':tag,'run_url':run_url,'system':raw,'archive':packed,'free_filesystem_bytes':free_bytes,
        'TV_Home_APK_bytes':home.stat().st_size,'TV_Home_APK_sha256':digest(home),'TV_Home_requests_permissions':False,
        'navigation_model_host_checks':111456,'hardware_remote_tested':False,'default_home_policy':'Q default-preferred-apps XML, real matches queried at package scan; runtime selection untested',
        'existing_files_and_xattrs_preserved':True,'new_inodes_and_SELinux_labels_verified':True,'original_integrated_system_unchanged':True,
        'stock_Settings_and_Google_core_preserved':True,'boot_modified':False,'system_partition_bytes':BUDGET,
        'dump_patcher_default':'preflight only; explicit experimental and data/cache reset flags required',
        'ready_for_flash':False,'device_tested':False,'remaining_gates':cfg['remaining_gates']}
    (output/'BUILD-REPORT.json').write_text(json.dumps(report,indent=2)+'\n')
    return report

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('base','home','sdk','work','output'):p.add_argument('--'+k,type=Path,required=True)
    p.add_argument('--tag',required=True);p.add_argument('--run-url',required=True)
    a=p.parse_args();prepare(a.base,a.home,a.sdk,a.work,a.output,a.tag,a.run_url)
