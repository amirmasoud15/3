#!/usr/bin/env python3
"""Wrap the decompressed ARM64 Image in a no-compression legacy uImage and repack Android boot v1."""
import argparse, gzip, hashlib, json, os, shutil, struct, subprocess, tempfile, zlib
from pathlib import Path

PAGE=2048
UIMAGE_MAGIC=0x27051956
UIMAGE_ARCH_ARM64=22
UIMAGE_COMP_NONE=0
LOAD=0x01080000


def sha(data): return hashlib.sha256(data).hexdigest()

def sections(image):
    if len(image)<PAGE or image[:8]!=b'ANDROID!': raise ValueError('invalid Android boot magic/length')
    fields=struct.unpack_from('<9I',image,8)
    ks,ka,rs,ra,ss,sa,tags,page,version=fields
    if page!=PAGE or version!=1 or not all((ks,rs,ss)):
        raise ValueError('expected Android boot v1 with 2048-byte pages and non-empty components')
    align=lambda n:(n+page-1)//page*page
    ko=page; ro=ko+align(ks); so=ro+align(rs); end=so+ss
    if end>len(image): raise ValueError('Android boot component exceeds input bounds')
    return {'header':image[:page],'kernel':image[ko:ko+ks],'ramdisk':image[ro:ro+rs],
            'second':image[so:so+ss],'fields':fields,'kernel_offset':ko,'ramdisk_offset':ro,
            'second_offset':so,'used_end':end,'page':page}

def verify_uimage(data, expected_payload):
    if len(data)<64: raise ValueError('uImage is shorter than its 64-byte header')
    values=struct.unpack('>7I4B32s',data[:64])
    magic,hcrc,timestamp,size,load,entry,dcrc,osid,arch,typ,comp,name=values
    payload=data[64:]
    zeroed=bytearray(data[:64]); zeroed[4:8]=b'\0'*4
    if magic!=UIMAGE_MAGIC: raise ValueError(f'uImage magic mismatch: {magic:#x}')
    if arch!=UIMAGE_ARCH_ARM64 or comp!=UIMAGE_COMP_NONE: raise ValueError(f'uImage arch/comp mismatch: {arch}/{comp}')
    if load!=LOAD or entry!=LOAD: raise ValueError(f'uImage load/entry mismatch: {load:#x}/{entry:#x}')
    if size!=len(payload) or payload!=expected_payload: raise ValueError('uImage payload length/readback mismatch')
    if zlib.crc32(payload)&0xffffffff != dcrc: raise ValueError('uImage data CRC mismatch')
    if zlib.crc32(zeroed)&0xffffffff != hcrc: raise ValueError('uImage header CRC mismatch')
    if name.split(b'\0',1)[0]!=b'Linux-4.9.337': raise ValueError('uImage name mismatch')
    return {'magic':f'0x{magic:08x}','arch':arch,'comp':comp,'load':f'0x{load:08x}',
            'entry':f'0x{entry:08x}','payload_bytes':size,'payload_sha256':sha(payload),
            'header_crc_verified':True,'data_crc_verified':True,'name':'Linux-4.9.337'}

def repack(original,uimage):
    part=sections(original); header=bytearray(part['header'])
    struct.pack_into('<I',header,8,len(uimage))
    # Android v0/v1 ID is SHA-1 over the exact unpadded components and LE sizes.
    ident=hashlib.sha1()
    for component in (uimage,part['ramdisk'],part['second']):
        ident.update(component); ident.update(struct.pack('<I',len(component)))
    header[576:608]=ident.digest().ljust(32,b'\0')
    out=bytearray(header)
    for component in (uimage,part['ramdisk'],part['second']):
        out.extend(component); out.extend(b'\0'*((-len(component))%PAGE))
    used=len(out)
    if used>len(original): raise ValueError(f'uImage-repacked boot exceeds source partition: {used} > {len(original)}')
    out.extend(b'\0'*(len(original)-used))
    result=bytes(out); check=sections(result)
    for key,expected in [('kernel',uimage),('ramdisk',part['ramdisk']),('second',part['second'])]:
        actual=check[key]
        if actual!=expected: raise ValueError(f'{key} readback mismatch: expected {len(expected)}/{sha(expected)}, actual {len(actual)}/{sha(actual)}')
    if check['fields'][1:]!=part['fields'][1:]:
        raise ValueError('Android boot header parameters changed beyond kernel size')
    return result,part,used

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--boot',type=Path,required=True); p.add_argument('--output-dir',type=Path,required=True)
    a=p.parse_args(); stock=a.boot.read_bytes(); parts=sections(stock)
    if not parts['kernel'].startswith(b'\x1f\x8b'): raise SystemExit('Phase 1 kernel payload is not gzip Image.gz')
    image_payload=gzip.decompress(parts['kernel'])
    if len(image_payload)<64 or image_payload[56:60]!=b'ARM\x64': raise SystemExit('decompressed payload is not an ARM64 Linux Image')
    a.output_dir.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='p291-uimage-') as td:
        src=Path(td)/'Image'; target=Path(td)/'uImage'; src.write_bytes(image_payload)
        tool=shutil.which('mkimage')
        if not tool: raise SystemExit('mkimage from u-boot-tools is required')
        subprocess.run([tool,'-A','arm64','-O','linux','-T','kernel','-C','none','-a',hex(LOAD),'-e',hex(LOAD),'-n','Linux-4.9.337','-d',str(src),str(target)],check=True,timeout=120)
        uimage=target.read_bytes()
    ufacts=verify_uimage(uimage,image_payload)
    preflight={'source_boot_bytes':len(stock),'source_gzip_kernel_bytes':len(parts['kernel']),
               'raw_Image_bytes':len(image_payload),'uimage_bytes':len(uimage),
               'ramdisk_bytes':len(parts['ramdisk']),'second_dtb_bytes':len(parts['second']),
               'uimage_header':ufacts}
    (a.output_dir/'uimage-preflight.json').write_text(json.dumps(preflight,indent=2)+'\\n')
    print('uImage preflight: '+json.dumps(preflight),flush=True)
    try:
        image,old,used=repack(stock,uimage)
    except Exception as exc:
        preflight['repack_error']=str(exc)
        (a.output_dir/'uimage-preflight.json').write_text(json.dumps(preflight,indent=2)+'\\n')
        raise
    output=a.output_dir/'boot-uimage.img'; output.write_bytes(image)
    meta={'android_boot_version':1,'page_size':PAGE,'partition_bytes':len(stock),'used_padded_bytes':used,
          'preserved_header_parameters':{'kernel_addr':old['fields'][1],'ramdisk_size':old['fields'][2],
          'ramdisk_addr':old['fields'][3],'second_size':old['fields'][4],'second_addr':old['fields'][5],
          'tags_addr':old['fields'][6],'page_size':old['fields'][7],'version':old['fields'][8],
          'cmdline':old['header'][64:608].split(b'\0',1)[0].decode('ascii','replace')},
          'kernel_payload_format':'uncompressed ARM64 Image inside uImage','uimage':ufacts,'ramdisk_bytes':len(old['ramdisk']),'ramdisk_sha256':sha(old['ramdisk']),
          'second_dtb_bytes':len(old['second']),'second_dtb_sha256':sha(old['second']),
          'readback_verified':True,'boot_bytes':len(image),'boot_sha256':sha(image)}
    (a.output_dir/'uimage-report.json').write_text(json.dumps(meta,indent=2)+'\n')
    sums=a.output_dir/'SHA256SUMS'; sums.write_text(f"{sha(image)}  boot-uimage.img\n")
    print(json.dumps(meta,indent=2))
if __name__=='__main__': main()
