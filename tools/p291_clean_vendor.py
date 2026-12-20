#!/usr/bin/env python3
"""Replace stale P291 vendor kernel modules and disable only optional missing-lib init services."""
import argparse, hashlib, json, os, re, shutil, subprocess, sys, tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import audit_p291_android10_release as audit
import prepare_p291_usb_boot as prep

def debugfs_write(image, command, context):
    tool=shutil.which('debugfs') or '/usr/sbin/debugfs'
    proc=subprocess.run([tool,'-w','-R',command,str(image)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120)
    text=(proc.stdout+proc.stderr).decode('utf-8','replace')
    if proc.returncode or 'error' in text.lower() or 'not found' in text.lower():
        raise RuntimeError(f'debugfs {context} failed: {text[-500:]}')

def module_release(data):
    m=re.search(rb'(?:^|\0)vermagic=([^\0]+)',data)
    return m.group(1).decode('utf-8','replace').split(' ',1)[0] if m else None

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--vendor',type=Path,required=True); ap.add_argument('--system',type=Path,required=True)
    ap.add_argument('--modules',type=Path,required=True); ap.add_argument('--kernel-release',required=True)
    ap.add_argument('--audit',type=Path,required=True); a=ap.parse_args()
    if a.kernel_release!='4.9.337': raise SystemExit('Unexpected kernel release: '+a.kernel_release)
    mods=sorted(a.modules.glob('*.ko'))
    if len(mods)!=11: raise SystemExit(f'Expected 11 module files, found {len(mods)}')
    required={'mali.ko','wlan_mt76x8_sdio.ko','btmtksdio.ko'}
    if not required.issubset({p.name for p in mods}): raise SystemExit('Required module missing: '+str(sorted(required-{p.name for p in mods})))
    new={}
    for p in mods:
        data=p.read_bytes(); rel=module_release(data)
        if not data.startswith(b'\x7fELF\x02\x01') or rel!=a.kernel_release:
            raise SystemExit(f'{p.name}: expected ARM64 ELF and vermagic {a.kernel_release}, got {rel}')
        new[p.name]=data
    before=prep.audit._vendor_module_facts(a.vendor,a.kernel_release)
    rows=before.get('modules',[])
    paths=[r['path'] for r in rows if r.get('path')]
    removed=[]
    for row in rows:
        path=row['path']; rel=(row.get('vermagic') or '').split(' ',1)[0]
        # Remove every pre-existing module so the finished vendor contains only this exact matched set.
        debugfs_write(a.vendor,'rm '+audit._validate_img_path(path),'remove stale '+path)
        if rel and rel.startswith('4.9.y'):
            removed.append({'path':path,'vermagic':row.get('vermagic')})
    # All fresh modules are installed together in the conventional lib/modules directory.
    try: audit._ls(a.vendor,'/lib/modules')
    except Exception: debugfs_write(a.vendor,'mkdir /lib/modules','create /lib/modules')
    with tempfile.TemporaryDirectory(prefix='p291-vendor-modules-') as td:
        for name,data in new.items():
            local=Path(td)/name; local.write_bytes(data)
            dest='/lib/modules/'+name
            debugfs_write(a.vendor,f'write {local} {dest}','install '+name)
            for field,value in (('uid','0'),('gid','0'),('mode','100644')):
                debugfs_write(a.vendor,f'set_inode_field {dest} {field} {value}','set metadata '+name)
            if audit._cat(a.vendor,dest)!=data:
                raise RuntimeError('installed module readback mismatch: '+name)
    installed=audit._vendor_module_facts(a.vendor,a.kernel_release)
    if installed.get('module_count')!=11 or installed.get('modules_with_mismatched_release'):
        raise RuntimeError('final vendor module inventory is not exactly 11 matching modules: '+json.dumps(installed))
    for row in installed['modules']:
        if row.get('vermagic_release_matches_expected') is not True:
            raise RuntimeError('module vermagic failed: '+row.get('path','?'))
        stat=prep._debugfs_metadata(a.vendor,row['path'])
        if int(stat['mode'],8)&0o777 != 0o644:
            raise RuntimeError('module mode is not 0644: '+row['path'])
    deps_before=audit.elf_dependency_audit(a.system,a.vendor)
    service=prep._disable_optional_missing_services(a.vendor,{'elf_dependency_audit':deps_before})
    deps_after=audit.elf_dependency_audit(a.system,a.vendor)
    missing=sorted({lib for r in deps_after.get('target_elfs',[]) for lib in r.get('direct_needed_names_missing_from_scanned_images',[])})
    facts={'kernel_release':a.kernel_release,'modules_removed':removed,'preexisting_module_paths_removed':paths,
           'modules_installed':[{'name':n,'path':'/lib/modules/'+n,'bytes':len(d),'sha256':hashlib.sha256(d).hexdigest(),'vermagic':module_release(d),'mode':'0644'} for n,d in sorted(new.items())],
           'installed_module_count':installed['module_count'],'all_installed_modules_match_release':True,
           'disabled_init_services':service,'missing_optional_services_unmatched':service.get('unmatched_targets',[]),
           'elf_dependencies_before':deps_before,'elf_dependencies_after':deps_after,
           'remaining_missing_libraries':missing,'vendor_image_sha256_before_fsck':hashlib.sha256(a.vendor.read_bytes()).hexdigest(),
           'system_image_sha256':hashlib.sha256(a.system.read_bytes()).hexdigest(),
           'preservation':'Existing ext4 filesystem modified in place with debugfs; non-replaced inode metadata, symlinks, and xattrs are retained. Rewritten init rc metadata/xattrs are readback-verified.'}
    a.audit.parent.mkdir(parents=True,exist_ok=True); a.audit.write_text(json.dumps(facts,indent=2)+'\n')
    print(json.dumps({'kernel_release':facts['kernel_release'],'modules_installed':facts['installed_module_count'],'removed_stale_4_9_y':len(removed),'services_disabled':len(service.get('disabled_services',[])),'remaining_missing_libraries':len(missing)},indent=2))
if __name__=='__main__': main()
