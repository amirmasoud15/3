#!/usr/bin/env python3
"""Audit exact stock ramdisk/DT against a pinned Android10 init source contract."""
import argparse
import hashlib
import json
from pathlib import Path

from audit_android10_compat import ramdisk_entries, rc_facts, elf
from audit_stock_arm64_board import stock_components, parse_fdt, strings

ROOT=Path(__file__).resolve().parents[1]
CONTRACT=ROOT/'ports/android10-arm64/bootstrap/source-contract.json'


def source_contract(source):
    spec=json.loads(CONTRACT.read_text())
    texts={}
    for name,expected in spec['files'].items():
        p=source/name.replace('/','__')
        if p.is_symlink() or not p.is_file() or p.stat().st_size>1024**2:
            raise ValueError('Expected bounded init source file')
        data=p.read_bytes()
        if hashlib.sha256(data).hexdigest()!=expected:
            raise ValueError('Pinned init source changed: '+name)
        texts[name]=data.decode()
    checks=(
        ('init/Android.mk', 'LOCAL_MODULE := init_first_stage'),
        ('init/Android.mk', 'LOCAL_FORCE_STATIC_EXECUTABLE := true'),
        ('init/Android.mk', 'LOCAL_MODULE_PATH := $(TARGET_RAMDISK_OUT)'),
        ('init/Android.bp', 'name: "init_second_stage"'),
        ('init/first_stage_init.cpp', 'const char* path = "/system/bin/init";'),
        ('init/first_stage_init.cpp', 'const char* args[] = {path, "selinux_setup", nullptr};'),
        ('init/first_stage_mount.cpp', 'if (!ReadFstabFromDt(&fstab)) {'),
        ('init/first_stage_mount.cpp', 'return !entry.fs_mgr_flags.first_stage_mount;'),
    )
    for name,needle in checks:
        if needle not in texts[name]:
            raise ValueError('Pinned first-stage source contract not established: '+name)
    return spec


def audit(boot,source):
    contract=source_contract(source)
    expected=json.loads((ROOT/'config/stock-boot-profile.json').read_text())
    _,dtbs,_=stock_components(boot,expected)
    entries=ramdisk_entries(boot.read_bytes())
    init=entries.get('init',{}).get('data',b'')
    facts=elf(init)
    if not facts:raise ValueError('Stock init ELF not established')
    mounts=[]
    for reference,raw in dtbs:
        nodes=parse_fdt(raw)
        root_compatible=strings(nodes['/firmware/android'].get('compatible',b''))==['android,firmware']
        fstab_compatible=strings(nodes['/firmware/android/fstab'].get('compatible',b''))==['android,fstab']
        records=[]
        for partition in ('system','vendor','odm','product'):
            props=nodes.get('/firmware/android/fstab/'+partition,{})
            required=('dev','type','mnt_flags','fsmgr_flags')
            fields={name:strings(props.get(name,b'')) for name in required}
            shape=all(len(fields[name])==1 for name in required) and fields['type']==['ext4']
            records.append({'partition':partition,'android10_dt_fstab_field_shape_valid':shape,
                            'has_explicit_first_stage_mount_flag':'first_stage_mount' in ','.join(fields['fsmgr_flags']).split(','),
                            'wait_flag_present':'wait' in ','.join(fields['fsmgr_flags']).split(',')})
        mounts.append({'identifiers':reference['identifiers'],'sha256':reference['sha256'],
                       'android_firmware_compatible':root_compatible,'android_fstab_compatible':fstab_compatible,
                       'mount_entries':records,'device_paths_available_at_runtime_verified':False})
    blockers=[
        'No built, provenance-checked Android10 static ARM64 init_first_stage is available for /init.',
        'Stock ramdisk contains init.zygote32.rc but no integrated init.zygote64_32.rc and property selection.',
        'Stock root init.rc and legacy BOOTCLASSPATH must be reconciled with the actual ARM64 system/APEX, not copied blindly.',
        'DT parser shape is not proof that the selected board DT, block nodes or early mounts work.',
        'The existing dump builder preserves stock boot; it is not an ARM64 boot replacement composer.'
    ]
    return {'scope':'Pinned Android10 source contract + exact stock boot audit, NOT an assembled ramdisk',
            'source_repository':contract['repository'],'source_commit':contract['commit'],
            'stock_boot_sha256':expected['boot_sha256'],
            'stock_init':{'sha256':hashlib.sha256(init).hexdigest(),**facts},
            'stock_ramdisk_entry_count':len(entries),
            'stock_has_zygote32_rc':'init.zygote32.rc' in entries,
            'stock_has_zygote64_32_rc':'init.zygote64_32.rc' in entries,
            'stock_init_rc':rc_facts(entries['init.rc']['data']),
            'stock_environment_rc':rc_facts(entries['init.environ.rc']['data']),
            'dt_first_mount_shape':mounts,'blockers':blockers,
            'q_first_stage_dt_does_not_require_adding_text_fstab_flags':True,
            'first_stage_init_built':False,'ramdisk_created':False,'boot_image_created':False,
            'dump_created':False,'hardware_tested':False,'ready_for_dump_installation':False}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock-boot',type=Path,required=True)
    parser.add_argument('--source',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.output.exists():raise FileExistsError('Audit report must be new')
    report=audit(args.stock_boot,args.source)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(report,indent=2)+'\n')
