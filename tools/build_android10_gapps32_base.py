#!/usr/bin/env python3
"""Make an intermediate GApps base on a NEW ext4 copy; NOT the Settings port.

All retained bytes, ownership/modes and xattrs are compared. Never touches a
block device, bootloader, kernel, vendor or verification policy. Modified system
cannot retain upstream AVB authentication and is explicitly UNSIGNED/UNTESTED.
"""
import argparse
import json
from pathlib import Path
import re
import stat

from audit_stock_settings_port import BUDGET, digest
from prepare_lineage17 import ext_info
from slim_android10_arm64 import (inventory, copy_filesystem, command,
    removal_plan, retained_hashes, xattr_digest, pack_xz, rebuild_ext4)

# Exact package-verified optional apps; providers, dialer/telephony, WebView,
# keyboard, Play/account/setup components and hardware components are retained.
OPTIONAL={
    'com.google.android.googlequicksearchbox':'/product/priv-app/Velvet',
    'com.google.android.apps.messaging':'/product/app/Messages',
}


def reviewed_policy(assessment):
    roots=[]
    for package,path in OPTIONAL.items():
        matches=[a for a in assessment['apks'] if a.get('package')==package]
        if len(matches)!=1 or matches[0]['path']!=path+'/'+path.rsplit('/',1)[1]+'.apk':
            raise ValueError('Optional package/path differs from reviewed donor')
        roots.append({'path':path,'package':package,'reason':'Optional Google search/Assistant or SMS client; not required for Play Store/account sign-in'})
    if not assessment['google_core_present']:raise ValueError('Google core missing')
    return {'remove_directories':roots,'partition_budget_bytes':BUDGET}


def build(source,assessment_path,acquisition_path,work,output):
    if not source.is_file() or source.is_symlink():raise ValueError('Source must be a regular image file')
    for p in (work,output):
        if p.exists() or p.is_symlink():raise FileExistsError('Use new work and output directories')
    assessment=json.loads(assessment_path.read_text())
    acquired=json.loads(acquisition_path.read_text())['gapps']
    original=digest(source)
    if original!=acquired['raw_sha256'] or original!=assessment['donor_sha256']:
        raise ValueError('Exact acquired and assessed GApps source required')
    if assessment['donor_properties'].get('ro.build.version.sdk')!='29' or assessment['donor_binder_abi'].get('binder_struct_bits')!=[64] or assessment['donor_app_process32_elf']!={'bits':32,'machine':40,'binder_write_read_ioctl_literals':[]}:
        raise ValueError('Unexpected Android API/architecture/Binder ABI')
    policy=reviewed_policy(assessment)
    work.mkdir(parents=True);output.mkdir(parents=True)
    print('::notice title=GApps base stage::Inventory and reviewed removal plan',flush=True)
    records=inventory(source);roots,absent,removed=removal_plan(policy,records)
    if absent:raise ValueError('Reviewed optional root missing')
    removed_paths={e['path'] for e in removed};kept=[e for e in records if e['path'] not in removed_paths]
    print('::notice title=GApps base stage::Record retained hashes and extended attributes',flush=True)
    before=retained_hashes(source,kept,work);before_ea=xattr_digest(source,kept,work)
    target=work/'system-UNSIGNED.img';envelope=copy_filesystem(source,target)
    script=work/'remove-reviewed-apps'
    lines=['rm '+e['path'] for e in removed if not stat.S_ISDIR(e['mode'])]
    lines+=['rmdir '+e['path'] for e in sorted(removed,key=lambda e:e['path'].count('/'),reverse=True) if stat.S_ISDIR(e['mode'])]
    script.write_text('\n'.join(lines)+'\n')
    log=work/'ext4-tools.log'
    command(['debugfs','-w','-f',str(script),str(target)],log)
    command(['e2fsck','-fy',str(target)],log,(0,1))
    print('::notice title=GApps base stage::Minimize actual ext4 copy',flush=True)
    command(['resize2fs','-M',str(target)],log)
    minimum=ext_info(target)
    rebuild=None
    if minimum['filesystem_bytes']>BUDGET:
        # resize2fs -M can retain high block groups because of inode placement.
        # Never force/truncate it to fit. Relayout a NEW filesystem, then check
        # every retained byte, mode, owner and xattr against the source below.
        print('::notice title=GApps base stage::Rebuild into exact partition size with explicit old-kernel-compatible ext4 features',flush=True)
        target,rebuild=rebuild_ext4(source,kept,work,BUDGET,log)
    else:
        with target.open('r+b') as f:f.truncate(minimum['filesystem_bytes'])
    command(['resize2fs',str(target),str(BUDGET//minimum['block_size'])],log)
    command(['e2fsck','-fn',str(target)],log)
    print('::notice title=GApps base stage::Verify complete retained content and metadata',flush=True)
    after=inventory(target)
    previous={e['path']:e for e in kept}
    if set(previous)!={e['path'] for e in after}:raise ValueError('Unexpected added or removed files')
    for entry in after:
        keys=('mode','uid','gid') if stat.S_ISDIR(entry['mode']) else ('mode','uid','gid','size')
        if any(entry[k]!=previous[entry['path']][k] for k in keys):raise ValueError('Retained metadata changed: '+entry['path'])
    if retained_hashes(target,after,work)!=before or xattr_digest(target,after,work)!=before_ea:
        raise ValueError('Retained bytes/symlinks/xattrs changed')
    if target.stat().st_size!=BUDGET or ext_info(target)['filesystem_bytes']!=BUDGET:raise ValueError('Partition size mismatch')
    if digest(source)!=original:raise ValueError('Original source changed')
    archive=output/'system-android10-arm32-gapps-minimal-BASE-UNSIGNED-UNTESTED.img.xz'
    print('::notice title=GApps base stage::Compress and roundtrip verify intermediate base',flush=True)
    image_hashes,archive_hashes=pack_xz(target,archive)
    from audit_stock_settings_port import run
    info=run(['dumpe2fs','-h',str(target)]).decode(errors='replace')
    count=re.search(r'^Free blocks:\s*(\d+)$',info,re.M)
    free=int(count[1])*minimum['block_size'] if count else None
    report={'scope':'Intermediate lean GApps system-only base. NOT the completed TV/Settings/device port.',
        'source_sha256':original,'source_unchanged':True,'removed_optional_app_roots':roots,
        'removed_regular_file_bytes':sum(e['size'] for e in removed if stat.S_ISREG(e['mode'])),
        'retained_file_and_symlink_count':len(before),'retained_bytes_modes_uid_gid_all_xattrs_match':True,
        'source_envelope_transformation':envelope,'automatic_minimized_filesystem':minimum,'exact_size_rebuild':rebuild,
        'final_image':image_hashes,'archive':archive_hashes,'final_free_filesystem_bytes':free,
        'partition_budget_bytes':BUDGET,'final_filesystem':ext_info(target),
        'xz_roundtrip_verified':True,'read_only_e2fsck_passed':True,
        'google_core_preserved':[a for a in assessment['apks'] if a.get('package') in assessment['google_core_packages']],
        'webview_and_trichrome_preserved':[a['package'] for a in assessment['apks'] if a.get('package') in ('com.google.android.webview','com.google.android.trichromelibrary','com.android.webview')],
        'stock_settings_integrated':False,'known_Settings_missing_framework_classes':assessment['settings_framework_class_check']['unresolved_class_descriptors'],
        'kernel_vendor_boot_and_partition_table_modified':False,'candidate_unsigned':True,
        'boot_image_created':False,'complete_device_dump_created':False,'google_sign_in_play_store_tested':False,
        'google_certification_verified':False,'TV_UI_integrated':False,'hardware_tested':False,'ready_for_flash':False}
    (output/'BASE-REPORT.json').write_text(json.dumps(report,indent=2)+'\n')
    (output/'SHA256SUMS').write_text(archive_hashes['sha256']+'  '+archive.name+'\n')
    (output/'README-NOT-FOR-FLASH.txt').write_text('INTERMEDIATE BASE ONLY. Not a bootable/complete device port. Original TV Settings not integrated: four missing internal API classes require porting. No boot/vendor image supplied. UNSIGNED and NOT device tested. DO NOT FLASH.\n')
    return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('source','assessment','acquisition','work','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();build(a.source,a.assessment,a.acquisition,a.work,a.output)
