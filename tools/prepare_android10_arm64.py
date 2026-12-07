#!/usr/bin/env python3
"""Pinned Android10 ARM64 downloads/reference-kernel build, NOT a ready dump builder.

Default: offline readiness report, exit 2 while blocked. Optional research actions
can download the known oversized GSI and build the reference kernel. No disk,
backup, boot.img, partition resizing, flashing or final dump writing is supported.
Run from a complete checkout of this repository. See docs/android10-arm64-builder.fa.md.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import posixpath
import subprocess
import sys
import tarfile
import urllib.parse
import urllib.request

ROOT=Path(__file__).resolve().parents[1]
CHUNK=1024*1024
KERNEL_COMMIT='f90a00481e81b9ac4ebeabb8e706a87e25249890'
KERNEL_SHA='eb2e344d533892434a0f6571d494856083d11a6f0da83bdd4294699dde7cf3c0'
STOCK_COMMIT='3b1b60e3a8e3cc755685208c300b38e57d9bd5f2'
STOCK_SHA='90e23cfff387d53c78fde95276c24d87a0b6baef3de97cc2241ca37336c13a47'
RELEASE='4.9.337-arena-gxlx-modes'


def load(relative):
    return json.loads((ROOT/relative).read_text())


def readiness():
    base=load('ports/android10-arm64/userspace/base.json')
    intake=load('ports/android10-arm64/userspace/intake-evidence.json')
    target=load('ports/android10-arm64/stock-first/target.json')
    minimum=intake['read_only_minimum_size_estimate']['estimated_bytes']
    budget=base['stock_system_partition_bytes']
    # No editable ready=true flag can bypass these unresolved engineering gates.
    blockers=[
        {'id':'system-size','detail':'Pinned Lineage17.1 ARM64 system exceeds the stock system partition; no truncation or AVB removal is authorized.',
         'raw_bytes':base['system_bytes'],'filesystem_bytes':base['filesystem_bytes'],
         'estimated_minimum_bytes':minimum,'budget_bytes':budget,'estimated_excess_bytes':minimum-budget,
         'minimum_is_an_estimate_not_a_proven_resize_target':True},
        {'id':'android10-init-ramdisk','detail':'Static ARM64 Android10 first-stage init and matching rc/SELinux/APEX/zygote ramdisk are not assembled and boot-validated.'},
        {'id':'board-kernel','detail':'Reference g12a_defconfig is NOT the final board config. CPU/DT variant, VPU/media, HALs, firmware/power and other stock hardware still need completion and runtime checks.'},
        {'id':'loader-packaging','detail':'Board loader support for the ARM64 boot envelope, addresses and DT policy is not proven.'},
        {'id':'dump-integration','detail':'ARM64 Android10 preservation/integration path for the previous dump installation method is not implemented. The old ARM32 builder must NOT be reused.'},
    ]
    return {'state':'blocked-NOT-A-DUMP','android_release':'10','lineage_family':'17.1','userspace_abi':'arm64-v8a',
            'kernel_release_for_research':RELEASE,'base_filename':base['filename'],
            'publisher_signature_verified':False,'base_has_upstream_superuser':base['upstream_superuser_variant'],
            'blockers':blockers,'reference_kernel_link_status_file':'ports/android10-arm64/stock-first/target.json',
            'mode_table_link_recorded':target['hdmi_mode_tables_integrated_kernel_link_verified'],
            'boot_image_created':False,'dump_created':False,'device_written':False,'hardware_tested':False,'flash_approved':False}


class AllowedRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self,allowed):super().__init__();self.allowed=allowed
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        validate_url(newurl,self.allowed)
        return super().redirect_request(req,fp,code,msg,headers,newurl)


def validate_url(url,allowed):
    value=urllib.parse.urlsplit(url)
    host=value.hostname or ''
    if (value.scheme!='https' or value.username or value.password or value.port not in (None,443)
            or not any(host==h or (h=='sourceforge.net' and host.endswith('.sourceforge.net')) for h in allowed)):
        raise ValueError('Unapproved download URL/redirect host')


def download(url,destination,sha256,limit,allowed,headers=None):
    validate_url(url,allowed)
    if destination.exists() or destination.is_symlink():raise FileExistsError('Download destination must be new')
    partial=destination.with_name(destination.name+'.part')
    digest=hashlib.sha256();count=0
    request=urllib.request.Request(url,headers={'User-Agent':'Android10Arm64Research/1.0',**(headers or {})})
    opener=urllib.request.build_opener(AllowedRedirect(allowed))
    try:
        with opener.open(request,timeout=120) as response, partial.open('xb') as output:
            validate_url(response.geturl(),allowed)
            if 'text/html' in response.headers.get('Content-Type',''):raise ValueError('Received HTML instead of pinned binary')
            while True:
                chunk=response.read(CHUNK)
                if not chunk:break
                count+=len(chunk)
                if count>limit:raise ValueError('Download exceeds bounded size')
                digest.update(chunk);output.write(chunk)
        if digest.hexdigest()!=sha256:raise ValueError('Download checksum mismatch; source was not accepted')
        # Hard link is an atomic no-overwrite publication, unlike replace()/rename().
        os.link(partial,destination);partial.unlink()
    except BaseException:
        # Only remove a partial created by this invocation, never an existing file.
        if 'output' in locals():partial.unlink(missing_ok=True)
        raise
    return {'file':destination.name,'size':count,'sha256':digest.hexdigest(),'url':url}


def extract_kernel(archive,destination):
    """Bounded extraction; validated internal symlinks are created LAST."""
    if destination.exists() or destination.is_symlink():raise FileExistsError('Kernel source destination must be new')
    total=0;names=set();prefix=None;members=[];links={}
    with tarfile.open(archive,'r:gz') as tar:
        for member in tar:
            path=PurePosixPath(member.name)
            if not path.parts or path.is_absolute() or '..' in path.parts or '\\' in member.name:
                raise ValueError('Unsafe archive path')
            if prefix is None:prefix=path.parts[0]
            if path.parts[0]!=prefix or not (member.isdir() or member.isfile() or member.issym()):raise ValueError('Unexpected archive root/type; hardlinks/devices are forbidden')
            relative=PurePosixPath(*path.parts[1:])
            if not path.parts[1:]:
                if not member.isdir():raise ValueError('Archive root must be directory')
                continue
            if str(relative) in names:raise ValueError('Duplicate archive path')
            names.add(str(relative));total+=member.size
            if len(names)>200000 or total>3*1024**3 or member.size>128*1024**2:raise ValueError('Archive exceeds extraction budget')
            members.append((member,relative))
            if member.issym():
                target=member.linkname
                resolved=posixpath.normpath(str(relative.parent)+'/'+target)
                if (not target or target.startswith('/') or '\\' in target or resolved=='..' or resolved.startswith('../')):
                    raise ValueError('Symlink target escapes kernel tree')
                links[str(relative)]=resolved
        # No archive entry is allowed beneath a symlink, even one pointing inward.
        for name in names:
            if any(str(parent) in links for parent in PurePosixPath(name).parents):raise ValueError('Archive member traverses a symlink')
        for name in links:
            seen={name};target=links[name]
            while target in links:
                if target in seen:raise ValueError('Cyclic archive symlink')
                seen.add(target);target=links[target]
            if target not in names or any(str(parent) in links for parent in PurePosixPath(target).parents):
                raise ValueError('Archive link target is missing or traverses a symlink')
        destination.mkdir()
        for member,relative in members:
            path=destination/str(relative)
            if member.issym():continue
            if member.isdir():path.mkdir(parents=True,exist_ok=True);continue
            path.parent.mkdir(parents=True,exist_ok=True)
            with tar.extractfile(member) as source,path.open('xb') as output:shutil.copyfileobj(source,output,CHUNK)
            path.chmod(0o755 if member.mode&0o111 else 0o644)
        for member,relative in members:
            if member.issym():
                path=destination/str(relative);path.parent.mkdir(parents=True,exist_ok=True);path.symlink_to(member.linkname)
    return {'archive_entries':len(names),'expanded_bytes':total,'validated_internal_symlinks':len(links)}


def fingerprint(path):
    digest=hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda:stream.read(CHUNK),b''):digest.update(chunk)
    return {'size':path.stat().st_size,'sha256':digest.hexdigest()}


def tool(name,*args):
    subprocess.run([sys.executable,str(ROOT/'tools'/name),*map(str,args)],cwd=ROOT,check=True)


def build_reference(work,jobs):
    """Same pinned transformations as CI; generic reference ONLY, not final board."""
    for program in ('make','aarch64-linux-gnu-gcc','arm-linux-gnueabi-gcc','bc','bison','flex'):
        if not shutil.which(program):raise ValueError('Missing build dependency: '+program)
    kernel=work/'kernel';out=work/'kout';reports=work/'reports'
    extract_kernel(work/'kernel.tar.gz',kernel)
    boot=work/'stock-boot.img'
    tool('gxlx_pinctrl_port.py','--stock-boot',boot,'--kernel',kernel,'--output',reports/'gxlx-preparation.json')
    tool('apply_arm64_kernel_edits.py','--source',kernel)
    for stage in ('mmio','pinio','clock','modes'):
        if stage in ('clock','modes'):
            tool('verify_gxlx2_hdmi_'+stage+'.py','--stock-boot',boot,'--kernel',kernel,'--output',reports/(stage+'-host.json'))
        tool('port_gxlx2_hdmi_'+stage+'.py','--stock-boot',boot,'--kernel',kernel,'--output',reports/(stage+'-preparation.json'))
    env={**os.environ,'CROSS_COMPILE_ARM32':'arm-linux-gnueabi-','LOCALVERSION':'','KBUILD_BUILD_USER':'arena',
         'KBUILD_BUILD_HOST':'reference','KBUILD_BUILD_TIMESTAMP':'Sun Dec 6 00:00:00 UTC 2026','KBUILD_BUILD_VERSION':'1',
         'KCFLAGS':'-Wno-error -Werror=implicit-function-declaration -Werror=incompatible-pointer-types -Werror=pointer-to-int-cast -Werror=int-to-pointer-cast -Werror=int-conversion'}
    command=['make','-C',str(kernel),'O='+str(out),'ARCH=arm64','CROSS_COMPILE=aarch64-linux-gnu-']
    with (reports/'reference-kernel-build.log').open('x') as log:
        def run(args):subprocess.run(args,env=env,stdout=log,stderr=subprocess.STDOUT,check=True)
        run(command+['g12a_defconfig'])
        settings=[str(kernel/'scripts/config'),'--file',str(out/'.config')]
        for name in ('AMLOGIC_GXLX2_HDMI_MMIO_PORT','AMLOGIC_PINCTRL_MESON_GXLX','COMPAT','MODULES','MODVERSIONS',
                     'BT','BT_LE','RFKILL','AMLOGIC_BT_DEVICE','CFG80211','CFG80211_WEXT','WEXT_PRIV','ANDROID_BINDER_IPC'):
            settings+=['-e',name]
        settings+=['-d','ANDROID_BINDER_IPC_32BIT','-d','LOCALVERSION_AUTO','--set-str','LOCALVERSION','-arena-gxlx-modes',
                   '--set-str','ANDROID_BINDER_DEVICES','binder,hwbinder,vndbinder']
        run(settings);run(command+['olddefconfig']);run(command+['-j'+str(jobs),'Image','modules'])
    config=set((out/'.config').read_text().splitlines())
    required={'CONFIG_ARM64=y','CONFIG_64BIT=y','CONFIG_COMPAT=y','CONFIG_MODVERSIONS=y',
              'CONFIG_AMLOGIC_PINCTRL_MESON_GXLX=y','CONFIG_AMLOGIC_GXLX2_HDMI_MMIO_PORT=y','CONFIG_ANDROID_BINDER_IPC=y'}
    if not required<=config or 'CONFIG_ANDROID_BINDER_IPC_32BIT=y' in config:raise ValueError('Reference config contract failed')
    if (out/'include/config/kernel.release').read_text().strip()!=RELEASE:raise ValueError('Unexpected kernel release')
    tool('verify_gxlx2_hdmi_modes.py','--stock-boot',boot,'--object',out/'drivers/amlogic/media/vout/hdmitx/hdmi_tx_20/hw/hw_clk.o',
         '--vmlinux',out/'vmlinux','--output',reports/'mode-tables-arm64.json')
    image=out/'arch/arm64/boot/Image'
    with image.open('rb') as stream:
        stream.seek(56)
        if stream.read(4)!=b'ARMd':raise ValueError('Missing ARM64 Image header')
    return {'scope':'Locally built reference Image/vmlinux only; NOT board boot.img or a dump',
            'release':RELEASE,'Image':fingerprint(image),'vmlinux':fingerprint(out/'vmlinux'),
            'external_wifi_bt_mali_modules_built_by_this_script':False,'final_board_config':False,
            'boot_image_created':False,'dump_created':False,'flash_approved':False}


def acquire(work,build,jobs):
    base=load('ports/android10-arm64/userspace/base.json')
    reports=work/'reports';reports.mkdir()
    specs=[('kernel.tar.gz','https://codeload.github.com/LineageOS/android_kernel_amlogic_linux-4.9/tar.gz/'+KERNEL_COMMIT,KERNEL_SHA,256*1024**2,('codeload.github.com',),None),
           ('stock-boot.img','https://api.github.com/repos/amirmasoud15/2/contents/boot.img?ref='+STOCK_COMMIT,STOCK_SHA,16*1024**2,('api.github.com','raw.githubusercontent.com','objects.githubusercontent.com'),{'Accept':'application/vnd.github.raw'}),
           ('lineage17-arm64.img.xz',base['download_url'],base['expected_download_sha256'],1024**3,('sourceforge.net',),None)]
    for name,url,digest,limit,hosts,headers in specs:
        print('Downloading pinned input:',name,flush=True)
        result=download(url,work/name,digest,limit,hosts,headers)
        (reports/(name+'.json')).write_text(json.dumps(result,indent=2)+'\n')
    from prepare_lineage17 import decompress_xz,ext_info,avb_footer
    from intake_lineage17_arm64 import inspect,minimum_size_estimate
    system=work/'lineage17-arm64-system.img';decompress_xz(work/'lineage17-arm64.img.xz',system)
    facts=fingerprint(system)
    if facts['sha256']!=base['expected_system_sha256']:raise ValueError('Decoded system hash mismatch')
    filesystem=ext_info(system)
    facts.update(filesystem=filesystem,avb_footer=avb_footer(system),android=inspect(system),
                 read_only_minimum_size_estimate=minimum_size_estimate(system,filesystem['block_size'],facts['sha256']),
                 fits_partition=system.stat().st_size<=base['stock_system_partition_bytes'],image_modified=False)
    (reports/'system-inspection.json').write_text(json.dumps(facts,indent=2)+'\n')
    if build:
        result=build_reference(work,jobs)
        (reports/'reference-kernel.json').write_text(json.dumps(result,indent=2)+'\n')


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--download-for-research',action='store_true',help='Explicitly download known-blocked inputs; DOES NOT build a dump')
    parser.add_argument('--build-reference-kernel',action='store_true',help='Also compile generic reference Image/modules locally; NOT final board firmware')
    parser.add_argument('--work-dir',type=Path,help='NEW workspace for optional downloads/build; never a disk or existing backup')
    parser.add_argument('--jobs',type=int,default=4)
    args=parser.parse_args(argv)
    if not 1<=args.jobs<=64:parser.error('--jobs must be 1..64')
    if args.build_reference_kernel and not args.download_for_research:parser.error('--build-reference-kernel requires --download-for-research')
    if args.download_for_research and args.work_dir is None:parser.error('--work-dir is required for research downloads')
    report=readiness();print(json.dumps(report,indent=2),flush=True)
    if not args.download_for_research:
        if args.work_dir is not None:parser.error('--work-dir is only used with explicit research downloads')
        print('BLOCKED: no downloads, boot.img, dump or device writes were performed.',file=sys.stderr);return 2
    work=args.work_dir.expanduser().absolute()
    # Reject symlinks before resolve(), including non-leaf components.
    if any(p.is_symlink() for p in (work,*work.parents)):raise ValueError('Symlinked workspace path is forbidden')
    work=work.resolve()
    if any(work.is_relative_to(Path(p)) for p in ('/dev','/proc','/sys','/ddbr')):raise ValueError('Protected/device path is forbidden')
    if work.is_relative_to(ROOT) and not work.is_relative_to(ROOT/'.cache'):raise ValueError('Use .cache or an external NEW workspace, not tracked source directories')
    work.mkdir(parents=True,exist_ok=False)
    (work/'readiness.json').write_text(json.dumps(report,indent=2)+'\n')
    try:acquire(work,args.build_reference_kernel,args.jobs)
    except Exception as exc:
        (work/'failure.json').write_text(json.dumps({'state':'research-stage-failed','exception':type(exc).__name__,
                                                   'detail':str(exc),'boot_image_created':False,'dump_created':False,'device_written':False},indent=2)+'\n')
        print('Research stage failed; inputs/logs retained. No dump was created.',file=sys.stderr);return 1
    print('Research artifacts prepared, but dump construction remains BLOCKED. See readiness.json.',file=sys.stderr)
    return 2


if __name__=='__main__':sys.exit(main())
