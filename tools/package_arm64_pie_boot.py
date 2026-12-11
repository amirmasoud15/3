#!/usr/bin/env python3
"""Build an explicitly UNTESTED ARM64/Pie boot candidate, never flash a device.

Stock Android9 ARM32 static init/ramdisk is retained under CONFIG_COMPAT. This
is not an Android10 first-stage init port, a 64-bit PID1, or board boot proof.
The legacy ARM64/gzip uImage hypothesis must be validated against the loader.
"""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import shutil
import struct
import tempfile
import zlib

from audit_android10_compat import ramdisk_entries, elf
from audit_stock_arm64_board import stock_components
from verify_arm64_kernel_link import fingerprint, check_vmlinux

ROOT=Path(__file__).resolve().parents[1]
RELEASE='4.9.337-arena-gxlx-ref'
LOAD_BASE=0x01000000
RAMDISK_ADDRESS=0x08000000
LIMIT=16*1024**2


def sha(data):
    return hashlib.sha256(data).hexdigest()


def stock_parts(data):
    if len(data)!=LIMIT or data[:8]!=b'ANDROID!':
        raise ValueError('Expected fixed-size stock Android boot partition')
    ks,ka,rs,ra,ss,sa,tags,page,version=struct.unpack_from('<9I',data,8)
    if page!=2048 or version!=1 or struct.unpack_from('<IQI',data,1632)!=(0,0,1648):
        raise ValueError('Unsupported boot header or recovery DTBO')
    align=lambda n:(n+page-1)//page*page
    ro=page+align(ks)
    so=ro+align(rs)
    if not ks or not rs or not ss or so+align(ss)>len(data):
        raise ValueError('Invalid stock component bounds')
    if any(data[so+align(ss):]):
        raise ValueError('Unrecognized stock trailer; refusing signature surgery')
    return page,data[ro:ro+rs],data[so:so+ss]


def image_layout(image):
    if not 64<=len(image)<=128*1024**2 or image[56:60]!=b'ARMd':
        raise ValueError('Not a bounded raw ARM64 Image')
    text_offset,memory_size,flags=struct.unpack_from('<QQQ',image,8)
    if text_offset not in (0x80000,0x1080000) or flags&1 or memory_size<len(image):
        raise ValueError('Unsupported ARM64 load layout or endianness')
    # This pinned Amlogic tree uses TEXT_OFFSET=0x01080000, unlike
    # upstream's 0x80000. Both supported layouts place Image at 0x1080000.
    physical_base=LOAD_BASE if text_offset==0x80000 else 0
    load=physical_base+text_offset
    if load+memory_size+2*1024**2>RAMDISK_ADDRESS:
        raise ValueError('Kernel memory overlaps proposed ramdisk load region')
    return {'text_offset':text_offset,'physical_load_base':physical_base,'image_memory_size':memory_size,'flags':flags,
            'load_address':load,'entry_address':load,'ramdisk_address':RAMDISK_ADDRESS,
            'kernel_ramdisk_regions_overlap':False,'loader_honors_addresses_verified':False}


def legacy_kernel(image,release=RELEASE):
    layout=image_layout(image)
    stream=io.BytesIO()
    with gzip.GzipFile(filename='',mode='wb',fileobj=stream,compresslevel=9,mtime=0) as output:
        output.write(image)
    payload=stream.getvalue()
    # U-Boot legacy image constants: Linux=5, ARM64=22, kernel=2, gzip=1.
    header=bytearray(struct.pack('>7I4B32s',0x27051956,0,0,len(payload),
                                layout['load_address'],layout['entry_address'],
                                zlib.crc32(payload),5,22,2,1,release.encode()[:32]))
    struct.pack_into('>I',header,4,zlib.crc32(header))
    return bytes(header)+payload,layout


def assemble(stock,image):
    page,ramdisk,second=stock_parts(stock)
    kernel,layout=legacy_kernel(image)
    align=lambda n:(n+page-1)//page*page
    used=page+align(len(kernel))+align(len(ramdisk))+align(len(second))
    if used>LIMIT:raise ValueError('Compressed boot candidate exceeds boot partition')
    header=bytearray(stock[:page])
    struct.pack_into('<I',header,8,len(kernel))
    struct.pack_into('<I',header,12,layout['load_address'])
    struct.pack_into('<I',header,20,RAMDISK_ADDRESS)
    digest=hashlib.sha1()
    for data in (kernel,ramdisk,second):
        digest.update(data)
        digest.update(struct.pack('<I',len(data)))
    digest.update(struct.pack('<I',0))  # v1 recovery_dtbo_size=0
    header[576:608]=digest.digest()+b'\0'*12
    result=bytearray(header)
    for data in (kernel,ramdisk,second):
        result.extend(data)
        result.extend(b'\0'*(align(len(data))-len(data)))
    result.extend(b'\0'*(LIMIT-len(result)))
    return bytes(result),layout


def verify_packaged(candidate,stock,image):
    _,rd,dt=stock_parts(stock)
    _,crd,cdt=stock_parts(candidate)
    ks,ka=struct.unpack_from('<II',candidate,8)
    wrapped=candidate[2048:2048+ks]
    magic,hcrc,timestamp,size,load,entry,dcrc,osid,arch,kind,compression,name=struct.unpack('>7I4B32s',wrapped[:64])
    check=bytearray(wrapped[:64]);check[4:8]=b'\0'*4
    payload=wrapped[64:]
    if (magic,osid,arch,kind,compression)!=(0x27051956,5,22,2,1) or size!=len(payload):
        raise ValueError('Invalid ARM64 legacy kernel wrapper')
    if zlib.crc32(check)!=hcrc or zlib.crc32(payload)!=dcrc:
        raise ValueError('Legacy wrapper CRC mismatch')
    if gzip.decompress(payload)!=image:raise ValueError('Kernel gzip round-trip mismatch')
    if crd!=rd or cdt!=dt:raise ValueError('Stock ramdisk or DT changed')
    expected,layout=assemble(stock,image)
    if candidate!=expected:raise ValueError('Noncanonical header/ID/addresses/padding')
    if ka!=load or entry!=load:raise ValueError('Kernel address mismatch')
    return {'boot_bytes':len(candidate),'boot_sha256':sha(candidate),
            'compressed_kernel_bytes':ks,'raw_kernel_bytes':len(image),
            'stock_ramdisk_preserved':True,'stock_multidtb_preserved':True,
            'android_v1_sha1_id_verified':True,'uimage_header_and_payload_crc_verified':True,
            'kernel_gzip_roundtrip_verified':True,'fits_boot_partition':True,
            'layout':layout}


def build(stock_boot,kout,module_report,output):
    if output.exists():raise FileExistsError('Output directory must be new')
    profile=json.loads((ROOT/'config/stock-boot-profile.json').read_text())
    stock_components(stock_boot,profile)  # exact stock size/hash/DT/config gates
    stock=stock_boot.read_bytes()
    init=elf(ramdisk_entries(stock)['init']['data'])
    if not init or init['bits']!=32 or init['machine']!='EM_ARM' or init.get('interpreter') or init['needed']:
        raise ValueError('Expected static stock ARM32 Android9 init')
    config=set((kout/'.config').read_text().splitlines())
    required={'CONFIG_ARM64=y','CONFIG_64BIT=y','CONFIG_COMPAT=y','CONFIG_BLK_DEV_INITRD=y',
              'CONFIG_RD_GZIP=y','CONFIG_EXT4_FS=y','CONFIG_AMLOGIC_PINCTRL_MESON_GXLX=y',
              'CONFIG_ANDROID_BINDER_IPC=y','CONFIG_MODVERSIONS=y',
              'CONFIG_ANDROID_BINDER_DEVICES="binder,hwbinder,vndbinder"'}
    if not required.issubset(config) or 'CONFIG_ANDROID_BINDER_IPC_32BIT=y' in config:
        raise ValueError('Required ARM64/COMPAT/boot configuration absent')
    if (kout/'include/config/kernel.release').read_text().strip()!=RELEASE:
        raise ValueError('Unexpected kernel release')
    from elftools.elf.elffile import ELFFile
    with (kout/'vmlinux').open('rb') as source:
        kernel=check_vmlinux(ELFFile(source),'CONFIG_RELOCATABLE=y' in config)
    modules=json.loads(module_report.read_text())
    for path,key in ((kout/'.config','kernel_config'),(kout/'arch/arm64/boot/Image','Image'),(kout/'vmlinux','vmlinux'),(kout/'Module.symvers','Module.symvers')):
        if fingerprint(path)['sha256']!=modules[key]['sha256']:
            raise ValueError('Stale kernel/module verification evidence: '+key)
    if modules['kernel_release']!=RELEASE:raise ValueError('Stale module kernel release')
    for key in ('P01','P02','P06-gpu'):
        m=modules['modules'][key]
        if m['elf_bits']!=64 or m['machine']!='EM_AARCH64' or m['kernel_symbol_crcs_match'] is not True or not m['vermagic'].startswith(RELEASE+' '):
            raise ValueError('Native ARM64 module gate failed: '+key)
    image=(kout/'arch/arm64/boot/Image').read_bytes()
    packaged,_=assemble(stock,image)
    facts=verify_packaged(packaged,stock,image)
    report={'state':'EXPERIMENTAL-ARM64-PIE-BOOT-NOT-DEVICE-TESTED',**facts,
            'kernel_release':RELEASE,'kernel_elf':kernel,'stock_boot_sha256':profile['boot_sha256'],
            'ramdisk_init':init,'ramdisk_mode':'Unmodified Android9 stock ARM32 static init via ARM64 CONFIG_COMPAT',
            'ramdisk_init_is_arm64':False,'android10_first_stage_init_provided':False,
            'android9_system_bundled':False,'system_image_modified':False,'dump_created':False,
            'native_module_link_checks_passed':True,'stock_arm32_modules_compatible':False,
            'active_dtb_identified':False,'hardware_tested':False,'loader_format_verified_on_device':False,
            'flash_approved':False,'full_stock_parity_verified':False,
            'security':'Preserves stock userdebug/permissive boot arguments; NOT a security-approved release',
            'warning':'Do NOT flash as a verified working image. Loader ARM64/gzip support, board media/clocks/HAL, native module installation and Android boot remain untested.'}
    output.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.pie-boot-',dir=output.parent) as tmp:
        stage=Path(tmp)/'bundle';stage.mkdir()
        (stage/'boot.img').write_bytes(packaged)
        (stage/'boot-report.json').write_text(json.dumps(report,indent=2)+'\n')
        shutil.copyfile(kout/'.config',stage/'kernel.config')
        (stage/'SHA256SUMS').write_text(sha(packaged)+'  boot.img\n')
        stage.rename(output)
    return report


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock-boot',type=Path,required=True)
    parser.add_argument('--kernel-output',type=Path,required=True)
    parser.add_argument('--module-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    report=build(args.stock_boot,args.kernel_output,args.module_report,args.output)
    print('::notice title=Experimental ARM64 Pie boot packaging::'+json.dumps(report,separators=(',',':')))
