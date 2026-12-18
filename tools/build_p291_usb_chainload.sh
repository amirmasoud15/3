#!/usr/bin/env bash
# Build a USB-only Amlogic reset-button chainload package. Never opens block devices.
set -Eeuo pipefail
IFS=$'\n\t'

REPO=${GITHUB_REPOSITORY:-amirmasoud15/3}
SOURCE_TAG=p291-lineage17.1-arm64-boot-4.9.337-36
RELEASE_TAG=p291-arm64-usb-chainload-4.9.337-r4
PACKAGE_NAME=p291-arm64-usb-chainload-4.9.337-r4
WORK=${WORK_DIR:-.cache/p291-usb-chainload}
INPUT=${INPUT_DIR:-$WORK/input}
DIST=${DIST_DIR:-$WORK/dist}
PKG=$WORK/package
UNPACK=$WORK/unpacked
HELPER_SRC=$WORK/helpers

# Pinned upstream revisions and GitHub blob IDs. Helpers are fetched as raw files
# through api.github.com so the workflow does not depend on raw.githubusercontent.com.
MKBOOTIMG_REPO=LineageOS/android_system_tools_mkbootimg
MKBOOTIMG_COMMIT=808ecd09666ffe0ff5800f02af693abce56eb395
UBOOT_REPO=ophub/u-boot
UBOOT_COMMIT=8bd482373bbcb28b5b663277bb228bbcd6867597
UBOOT_PATH=u-boot/amlogic/overload/u-boot-s905x-s912.bin
UBOOT_BLOB=a8cecaab64af337816daff24d35c2c54c7baef5a
ARMBIAN_REPO=ophub/amlogic-s9xxx-armbian
ARMBIAN_COMMIT=39ddbaef0d21087ed8efed95205db1b8b67fe9d6
AML_PATH=build-armbian/armbian-files/platform-files/amlogic/bootfs/aml_autoscript
AML_BLOB=1a8ae1f7f0bc7b68ff035ff6b2a09eac5a364c70
S905_PATH=build-armbian/armbian-files/platform-files/amlogic/bootfs/s905_autoscript
S905_BLOB=12cbc879afd31a16d53dcbf2c9c5c2fafff80d58
UBOOT_SHA256=207cdbe16145bea4602d62cde4c5e1083f30c5742beef714bec259d15c94545c
AML_SHA256=8410022cf2f8c6a64df490d1f489915bbd019dad99730d8b09852661ce7e6e91
S905_SHA256=61fd96c0eb9913b3eb376c3805a2cda58e55fba69fae9bb8ff794b96daebc7c1

fail() { echo "ERROR: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || fail "missing required command: $1"; }
for cmd in gh git python3 gzip sha256sum mkimage dtc tar; do need "$cmd"; done
[[ ${GITHUB_REF:-refs/heads/arena/fdde1362-3} == refs/heads/arena/fdde1362-3 ]] || fail "run only on arena/fdde1362-3"

mkdir -p "$INPUT" "$DIST" "$HELPER_SRC"
rm -rf "$PKG" "$UNPACK"
mkdir -p "$PKG/extlinux" "$PKG/logs" "$UNPACK"
: > "$PKG/logs/.keep"

if [[ -n ${INPUT_DIR:-} ]]; then
  BOOT="$INPUT/boot.img"
  DTB="$INPUT/gxlx2_p291_2g.dtb"
  [[ -s $BOOT && -s $DTB ]] || fail "INPUT_DIR must contain boot.img and gxlx2_p291_2g.dtb"
else
  rm -f "$INPUT/boot.img" "$INPUT/gxlx2_p291_2g.dtb"
  gh release download "$SOURCE_TAG" --repo "$REPO" --dir "$INPUT" \
    --pattern boot.img --pattern gxlx2_p291_2g.dtb
  BOOT="$INPUT/boot.img"
  DTB="$INPUT/gxlx2_p291_2g.dtb"
fi
[[ -s $BOOT && -s $DTB ]] || fail "source release assets missing"

# Fetch the upstream unpack_bootimg helper at a fixed commit.
if [[ ! -f $HELPER_SRC/unpack_bootimg.py ]]; then
  git -C "$HELPER_SRC" init -q
  git -C "$HELPER_SRC" remote add origin "https://github.com/$MKBOOTIMG_REPO.git" 2>/dev/null || true
  git -C "$HELPER_SRC" fetch -q --depth=1 origin "$MKBOOTIMG_COMMIT"
  git -C "$HELPER_SRC" checkout -q --detach FETCH_HEAD
fi
[[ $(git -C "$HELPER_SRC" rev-parse HEAD) == "$MKBOOTIMG_COMMIT" ]] || fail "unpack_bootimg helper revision mismatch"
python3 "$HELPER_SRC/unpack_bootimg.py" --boot_img "$BOOT" --out "$UNPACK" --format info > "$WORK/unpack-bootimg.txt"
[[ -s $UNPACK/kernel && -f $UNPACK/ramdisk && -f $UNPACK/second ]] || fail "unpack_bootimg did not produce kernel, ramdisk, and second components"
cat > "$WORK/usb_logger.sh" <<'EOF_USB_LOGGER'
#!/system/bin/sh
# Best-effort logger only: never formats, deletes, or writes to eMMC.
PATH=/system/bin:/system/xbin:/sbin:/bin
export PATH
LOGROOT=/mnt/usb_log/logs
DEV=
tries=0
while [ "$tries" -lt 8 ]; do
  for candidate in /dev/block/sd*1; do
    [ -b "$candidate" ] || continue
    DEV=$candidate
    break
  done
  [ -n "$DEV" ] && break
  sleep 1
  tries=$((tries + 1))
done
[ -n "$DEV" ] || { command -v log >/dev/null 2>&1 && log -t usb_logger "USB partition not found within 8 seconds; continuing boot without USB logs"; exit 0; }
mkdir -p /mnt/usb_log || exit 0
mount -t vfat -o rw,utf8,uid=0,gid=0,fmask=0000,dmask=0000 "$DEV" /mnt/usb_log >/dev/null 2>&1 || {
  command -v log >/dev/null 2>&1 && log -t usb_logger "Could not mount $DEV; continuing boot without USB logs"
  exit 0
}
mkdir -p "$LOGROOT" || exit 0
: > "$LOGROOT/pstore-dump.txt"
for item in /sys/fs/pstore/*; do
  [ -f "$item" ] || continue
  { printf '\n===== %s =====\n' "$item"; cat "$item"; } >> "$LOGROOT/pstore-dump.txt" 2>/dev/null
 done
cat /proc/cmdline > "$LOGROOT/cmdline.txt" 2>/dev/null
cat /proc/partitions > "$LOGROOT/partitions.txt" 2>/dev/null
dmesg > "$LOGROOT/dmesg-boot.txt" 2>/dev/null
# Follow the kernel ring buffer where supported, and sync all log data every 2 seconds.
(
  while :; do dmesg -w >> "$LOGROOT/dmesg-boot.txt" 2>/dev/null; sleep 2; done
) &
(
  while :; do
    if [ -x /system/bin/logcat ]; then /system/bin/logcat -v time >> "$LOGROOT/logcat-boot.txt" 2>/dev/null
    elif command -v logcat >/dev/null 2>&1; then logcat -v time >> "$LOGROOT/logcat-boot.txt" 2>/dev/null
    else sleep 2; fi
    sleep 2
  done
) &
while :; do
  sync
  sleep 2
done
EOF_USB_LOGGER
chmod 0755 "$WORK/usb_logger.sh"
python3 - "$UNPACK/ramdisk" "$WORK/usb_logger.sh" "$WORK/ramdisk-augmented.gz" "$WORK/usb-logger-audit.json" <<'PY_INJECT_LOGGER'
import gzip, json, pathlib, stat, sys
src, script_path, out_path, audit_path = map(pathlib.Path, sys.argv[1:])
raw=gzip.decompress(src.read_bytes()) if src.read_bytes().startswith(b'\x1f\x8b') else src.read_bytes()
def align4(n): return (n+3)&~3
def parse(data):
    entries=[]; pos=0
    while pos+110<=len(data):
        magic=data[pos:pos+6]
        if magic not in (b'070701',b'070702'): raise SystemExit('ramdisk is not a supported newc cpio archive')
        fields=[int(data[pos+6+i*8:pos+14+i*8],16) for i in range(13)]
        namesize=fields[11]; size=fields[6]; name_start=pos+110
        name=data[name_start:name_start+namesize-1].decode('utf-8','surrogateescape')
        body_start=align4(name_start+namesize); body=data[body_start:body_start+size]
        if len(body)!=size: raise SystemExit('truncated newc ramdisk member '+name)
        entries.append({'name':name,'fields':fields,'data':body,'magic':magic})
        pos=align4(body_start+size)
        if name=='TRAILER!!!': break
    if not entries or entries[-1]['name']!='TRAILER!!!': raise SystemExit('newc ramdisk trailer missing')
    return entries
entries=parse(raw)
def clean(name): return name.lstrip('./')
byname={clean(e['name']):e for e in entries if clean(e['name'])!='TRAILER!!!'}
init=byname.get('init.rc')
if init is None: raise SystemExit('ramdisk lacks init.rc; cannot install fail-open logger hook')
old=init['data'].decode('utf-8','replace')
import_line='import /init.usb_logger.rc'
if import_line not in old: init['data']=(import_line+'\n'+old).encode()
rc=b'''on post-fs\n    start usb_logger\n\nservice usb_logger /system/bin/sh /sbin/usb_logger.sh\n    class core\n    user root\n    group root\n    disabled\n    oneshot\n'''
if 'init.usb_logger.rc' in byname or 'sbin/usb_logger.sh' in byname:
    raise SystemExit('logger paths already exist in source ramdisk; refusing ambiguous overwrite')
def new_entry(name, mode, data, ino):
    # newc fields: ino, mode, uid, gid, nlink, mtime, filesize, dev/rdev pairs, namesize, check
    fields=[ino,mode,0,0,1,int(init['fields'][5]),len(data),0,0,0,0,len(name.encode())+1,0]
    return {'name':name,'fields':fields,'data':data,'magic':b'070701'}
if 'sbin' not in byname:
    entries.insert(-1,new_entry('sbin',stat.S_IFDIR|0o755,b'',max(e['fields'][0] for e in entries)+1))
next_ino=max(e['fields'][0] for e in entries)+1
entries.insert(-1,new_entry('init.usb_logger.rc',stat.S_IFREG|0o644,rc,next_ino))
entries.insert(-1,new_entry('sbin/usb_logger.sh',stat.S_IFREG|0o755,script_path.read_bytes(),next_ino+1))
def emit(es):
    out=bytearray()
    for e in es:
        name=e['name'].encode('utf-8','surrogateescape')+b'\0'; data=e['data']; f=list(e['fields']); f[6]=len(data); f[11]=len(name)
        out.extend(b'070701'+b''.join(f'{v:08x}'.encode() for v in f)); out.extend(name); out.extend(b'\0'*((-len(out))&3)); out.extend(data); out.extend(b'\0'*((-len(out))&3))
    return bytes(out)
packed=gzip.compress(emit(entries),compresslevel=9,mtime=0); out_path.write_bytes(packed)
runtime=[n for n in ('bin/busybox','sbin/busybox','system/bin/busybox','system/xbin/busybox','bin/toybox','sbin/toybox','system/bin/toybox','system/xbin/toybox') if n in byname and byname[n]['fields'][1]&0o111]
audit_path.write_text(json.dumps({'injected':True,'hook':'init.usb_logger.rc','script':'sbin/usb_logger.sh','init_rc_import_added':import_line in init['data'].decode('utf-8','replace'),'ramdisk_input_bytes':len(raw),'ramdisk_output_gzip_bytes':len(packed),'busybox_or_toybox_in_ramdisk':bool(runtime),'runtime_candidates':runtime,'runtime_note':('No executable busybox/toybox in source initrd; hook uses Android /system/bin/sh and system toolbox after post-fs.' if not runtime else 'Executable helper found in source initrd.'),'mount_wait_seconds':8,'mount_type':'vfat','mount_options':'rw,utf8,uid=0,gid=0,fmask=0000,dmask=0000','log_paths':['/logs/pstore-dump.txt','/logs/cmdline.txt','/logs/partitions.txt','/logs/dmesg-boot.txt','/logs/logcat-boot.txt'],'pstore_empty_is_nonfatal':True,'usb_missing_or_mount_failure_is_nonfatal':True,'sync_interval_seconds':2},indent=2)+'\n')
PY_INJECT_LOGGER
python3 - "$WORK/ramdisk-augmented.gz" "$WORK/usb-logger-audit.json" <<'PY_VERIFY_LOGGER'
import gzip,json,pathlib,sys
raw=gzip.decompress(pathlib.Path(sys.argv[1]).read_bytes()); audit=json.loads(pathlib.Path(sys.argv[2]).read_text())
for wanted in (b'init.usb_logger.rc',b'sbin/usb_logger.sh',b'import /init.usb_logger.rc',b'/sys/fs/pstore',b'logcat -v time'):
    if wanted not in raw: raise SystemExit('logger content missing from augmented ramdisk: '+repr(wanted))
audit['ramdisk_members_verified']=['init.usb_logger.rc','sbin/usb_logger.sh']
pathlib.Path(sys.argv[2]).write_text(json.dumps(audit,indent=2)+'\n')
PY_VERIFY_LOGGER
python3 - "$UNPACK/second" "$DTB" "$WORK/embedded-dtb-check.json" <<'PY_EMBEDDED_DTB'
import hashlib, json, pathlib, struct, sys
second, dtb, output = map(pathlib.Path, sys.argv[1:])
raw=second.read_bytes(); wanted=dtb.read_bytes()
def sha(x): return hashlib.sha256(x).hexdigest()
match=None; selector=None
if raw[:4] == b'AML_':
    if len(raw)<12: raise SystemExit('truncated AML multi-DTB component')
    version,count=struct.unpack_from('<II',raw,4)
    if version!=2 or not 1<=count<=32 or 12+count*56>len(raw): raise SystemExit('unsupported AML multi-DTB table')
    for i in range(count):
        off=12+i*56; rec=raw[off:off+56]
        ids=tuple(b''.join(rec[j+k:j+k+4][::-1] for k in range(0,16,4)).decode('ascii').strip(' '+chr(0)) for j in (0,16,32))
        pos,size=struct.unpack_from('<II',rec,48)
        if size<40 or pos<12+count*56 or pos+size>len(raw): raise SystemExit('multi-DTB entry out of bounds')
        blob=raw[pos:pos+size]
        if blob[:4]!=b'\xd0\x0d\xfe\xed': raise SystemExit('multi-DTB entry is not FDT')
        fsize=struct.unpack_from('>I',blob,4)[0]
        if fsize<40 or fsize>size: raise SystemExit('invalid embedded FDT size')
        if ids==('gxlx2','p291','2g'):
            selector=list(ids); match=blob[:fsize]==wanted
elif raw[:4]==b'\xd0\x0d\xfe\xed':
    fsize=struct.unpack_from('>I',raw,4)[0]
    match=raw[:fsize]==wanted
    selector=['single-DTB']
else:
    raise SystemExit('Android boot second component contains no recognized DTB container')
if match is not True: raise SystemExit('standalone P291/2G DTB does not byte-match the DTB embedded in clean boot.img')
pathlib.Path(output).write_text(json.dumps({'second_component_bytes':len(raw),'second_component_sha256':sha(raw),
  'selector':selector,'matches_source_dtb':True,'matched_dtb_sha256':sha(wanted)},indent=2)+'\n')
PY_EMBEDDED_DTB

# Extract an optional legacy ARM64 uImage payload; otherwise accept gzip Image or raw Image.
python3 - "$UNPACK/kernel" "$WORK/Image.gz" "$WORK/kernel-extract.json" <<'PY_KERNEL'
import gzip, hashlib, json, pathlib, struct, sys, zlib
src, dst, facts_path = map(pathlib.Path, sys.argv[1:])
data = src.read_bytes()
def sha(b): return hashlib.sha256(b).hexdigest()
kind = 'unknown'
if data.startswith(b'\x1f\x8b'):
    gzip.decompress(data)
    gz = data
    kind = 'gzip-compressed-kernel'
elif len(data) >= 64 and struct.unpack_from('>I', data)[0] == 0x27051956:
    vals = struct.unpack('>7I4B32s', data[:64])
    _, hcrc, _, size, _, _, dcrc, _, arch, typ, comp, name = vals
    header = bytearray(data[:64]); header[4:8] = b'\0'*4
    payload = data[64:]
    if arch != 22 or typ != 2 or comp != 1 or size != len(payload):
        raise SystemExit('embedded uImage is not ARM64 Linux gzip kernel')
    if zlib.crc32(header) & 0xffffffff != hcrc or zlib.crc32(payload) & 0xffffffff != dcrc:
        raise SystemExit('embedded uImage CRC validation failed')
    gzip.decompress(payload)
    gz = payload
    kind = 'uImage-wrapped-gzip-kernel'
elif len(data) > 64 and data[56:60] == b'ARMd':
    gz = gzip.compress(data, compresslevel=9, mtime=0)
    kind = 'raw-ARM64-Image-compressed-by-builder'
else:
    raise SystemExit('unrecognized kernel component; expected gzip ARM64 Image, ARM64 uImage, or raw ARM64 Image')
raw = gzip.decompress(gz)
if len(raw) < 64 or raw[56:60] != b'ARMd':
    raise SystemExit('decompressed kernel is not an ARM64 Image (ARMd magic missing)')
dst.write_bytes(gz)
facts_path.write_text(json.dumps({'source_kernel_bytes':len(data),'source_kernel_sha256':sha(data),
    'source_kernel_type':kind,'Image_gz_bytes':len(gz),'Image_gz_sha256':sha(gz),
    'Image_bytes':len(raw),'Image_sha256':sha(raw),'Image_magic':'ARMd','gzip_roundtrip_verified':True}, indent=2)+'\n')
PY_KERNEL
gzip -t "$WORK/Image.gz"
gzip -dc "$WORK/Image.gz" > "$PKG/Image"
[[ $(stat -c %s "$PKG/Image") -gt 0 ]] || fail "empty uncompressed Image"
cp "$PKG/Image" "$PKG/zImage"
python3 - "$PKG/Image" "$PKG/zImage" "$WORK/kernel-magic-audit.json" <<'PY_KERNEL_MAGIC'
import hashlib,json,pathlib,sys
image,zimage,out=map(pathlib.Path,sys.argv[1:])
def record(p):
 b=p.read_bytes()
 if len(b)<60 or b[56:60]!=b'ARMd': raise SystemExit(f'{p.name} is not uncompressed ARM64 Image (ARMd magic missing)')
 return {'path':p.name,'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'magic_ascii':b[56:60].decode('ascii')}
a=record(image); z=record(zimage)
if image.read_bytes()!=zimage.read_bytes(): raise SystemExit('zImage is not an exact copy of Image')
out.write_text(json.dumps({'Image':a,'zImage':z,'zImage_exact_copy_of_Image':True},indent=2)+'\n')
PY_KERNEL_MAGIC
mkimage -A arm64 -O linux -T kernel -C gzip -a 0x01080000 -e 0x01080000 -n "Linux-4.9.337" -d "$WORK/Image.gz" "$PKG/uImage" >/dev/null
mkimage -A arm64 -O linux -T kernel -C none -a 0x01080000 -e 0x01080000 -n "Linux-4.9.337" -d "$PKG/Image" "$PKG/uImage-raw" >/dev/null
mkimage -l "$PKG/uImage" > "$WORK/mkimage-uImage.txt"
mkimage -l "$PKG/uImage-raw" > "$WORK/mkimage-uImage-raw.txt"
grep -Eiq 'AArch64|ARM64' "$WORK/mkimage-uImage.txt" || fail "uImage is not identified as ARM64"
grep -Eiq 'AArch64|ARM64' "$WORK/mkimage-uImage-raw.txt" || fail "uImage-raw is not identified as ARM64"
grep -Eiq 'kernel' "$WORK/mkimage-uImage.txt" || fail "uImage header is not a kernel image"
grep -Eiq 'kernel' "$WORK/mkimage-uImage-raw.txt" || fail "uImage-raw header is not a kernel image"
grep -Eiq 'gzip|compressed' "$WORK/mkimage-uImage.txt" || fail "uImage is not identified as gzip-compressed"
grep -Eiq 'uncompressed|none' "$WORK/mkimage-uImage-raw.txt" || fail "uImage-raw is not identified as uncompressed"

# Normalize a gzip or raw newc ramdisk for legacy uInitrd. Empty input is represented
# safely as an empty gzip stream and explicitly marked non-bootable in the audit.
python3 - "$WORK/ramdisk-augmented.gz" "$WORK/ramdisk-for-uinitrd.gz" "$WORK/ramdisk-audit.json" <<'PY_RAMDISK'
import gzip, hashlib, json, pathlib, sys
src, dst, facts_path = map(pathlib.Path, sys.argv[1:])
data = src.read_bytes()
def sha(b): return hashlib.sha256(b).hexdigest()
if not data:
    packed = gzip.compress(b'', mtime=0)
    source_type = 'empty'
    effective_type = 'empty-gzip-stream'
    init_present = False
    bootable = False
elif data.startswith(b'\x1f\x8b'):
    raw = gzip.decompress(data)
    packed = data
    source_type = 'gzip'
    effective_type = 'gzip-cpio-newc' if raw.startswith((b'070701', b'070702')) else 'gzip-opaque'
    init_present = b'init\0' in raw
    bootable = effective_type == 'gzip-cpio-newc' and init_present
elif data.startswith((b'070701', b'070702')):
    packed = gzip.compress(data, compresslevel=9, mtime=0)
    source_type = 'raw-cpio'
    effective_type = 'gzip-cpio-newc'
    init_present = b'init\0' in data
    bootable = init_present
else:
    packed = gzip.compress(data, compresslevel=9, mtime=0)
    source_type = 'raw-opaque'
    effective_type = 'gzip-opaque'
    init_present = b'init\0' in data
    bootable = False
dst.write_bytes(packed)
facts_path.write_text(json.dumps({'source_bytes':len(data),'source_sha256':sha(data),
    'source_type':source_type,'effective_payload_type':effective_type,
    'uInitrd_gzip_payload_bytes':len(packed),'uInitrd_gzip_payload_sha256':sha(packed),
    'init_marker_present':init_present,'ramdisk_looks_bootable':bootable,
    'empty_input_handled_without_failure':not data}, indent=2)+'\n')
PY_RAMDISK
mkimage -A arm64 -O linux -T ramdisk -C gzip -n "uInitrd" -d "$WORK/ramdisk-for-uinitrd.gz" "$PKG/uInitrd" >/dev/null
mkimage -l "$PKG/uInitrd" > "$WORK/mkimage-uInitrd.txt"
grep -Eiq 'AArch64|ARM64' "$WORK/mkimage-uInitrd.txt" || fail "uInitrd header is not AArch64"
grep -Eiq 'ramdisk' "$WORK/mkimage-uInitrd.txt" || fail "uInitrd header is not a ramdisk"
grep -Eiq 'gzip' "$WORK/mkimage-uInitrd.txt" || fail "uInitrd header is not gzip"

cp "$DTB" "$PKG/gxlx2_p291_2g.dtb"
# Decompile source DTB, audit every /partitions child, and apply only the requested legacy sizes.
dtc -I dtb -O dts -o "$WORK/gxlx2_p291_2g.dts" "$PKG/gxlx2_p291_2g.dtb" 2> "$WORK/dtc.stderr"
python3 - "$WORK/gxlx2_p291_2g.dts" "$WORK/partition-audit.json" <<'PY_PARTITIONS'
import json, pathlib, re, sys
path, audit_path = map(pathlib.Path, sys.argv[1:])
text=path.read_text(errors='replace')
match_node=re.search(r'(?m)^\s*partitions\s*\{',text)
start=match_node.start() if match_node else -1
if start < 0:
    result={'node_present':False,'partitions':[],'changes':[]}
    audit_path.write_text(json.dumps(result,indent=2)+'\n'); raise SystemExit(0)
# Isolate the node by counting braces, then parse child blocks by name.
open_at=text.find('{',start); depth=0; end=None
for i in range(open_at,len(text)):
    if text[i]=='{': depth+=1
    elif text[i]=='}':
        depth-=1
        if depth==0: end=i+1; break
if end is None: raise SystemExit('malformed /partitions node')
block=text[start:end]
children=[]; changes=[]
child_re=re.compile(r'(?m)^\s*([A-Za-z0-9_,.-]+)\s*\{')
for m in list(child_re.finditer(block)):
    name=m.group(1)
    if name == 'partitions': continue
    brace=block.find('{',m.start()); d=0; close=None
    for j in range(brace,len(block)):
        if block[j]=='{': d+=1
        elif block[j]=='}':
            d-=1
            if d==0: close=j+1; break
    if close is None: continue
    child=block[brace:close]
    pname=re.search(r'(?m)^\s*pname\s*=\s*"([^"]+)"',child)
    size=re.search(r'(?m)^\s*size\s*=\s*<([^>]+)>',child)
    if not pname or not size: continue
    cells=[int(x,16) for x in re.findall(r'0x([0-9a-fA-F]+)',size.group(1))]
    value=0
    for cell in cells: value=(value<<32)|cell
    row={'node':name,'name':pname.group(1),'size_hex':f'0x{value:x}','size_bytes':value,'size_MiB':value/(1024*1024),'size_MB':value/1e6}
    children.append(row)
    target={'boot':0x1e00000,'system':0xc0000000}.get(pname.group(1))
    should_change=(pname.group(1)=='boot' and value==0x1000000) or (pname.group(1)=='system' and value==0x60000000)
    if target and should_change:
        hi=(target>>32)&0xffffffff; lo=target&0xffffffff
        newcells=f'<0x{hi:08x} 0x{lo:08x}>'
        newchild=re.sub(r'(?m)(size\s*=\s*)<[^>]+>',lambda x:x.group(1)+newcells,child,count=1)
        block=block[:brace]+newchild+block[close:]
        changes.append({'name':pname.group(1),'before_hex':f'0x{value:x}','before_bytes':value,'after_hex':f'0x{target:x}','after_bytes':target,'after_MiB':target/(1024*1024),'after_MB':target/1e6})
text=text[:start]+block+text[end:]
path.write_text(text)
# sizes after patch recorded exactly from transformed source text
post=[]
for m in child_re.finditer(block):
    name=m.group(1)
    if name == 'partitions': continue
    brace=block.find('{',m.start()); d=0; close=None
    for j in range(brace,len(block)):
        if block[j]=='{': d+=1
        elif block[j]=='}':
            d-=1
            if d==0: close=j+1; break
    child=block[brace:close]
    pn=re.search(r'(?m)^\s*pname\s*=\s*"([^"]+)"',child); sm=re.search(r'(?m)^\s*size\s*=\s*<([^>]+)>',child)
    if pn and sm:
        cells=[int(x,16) for x in re.findall(r'0x([0-9a-fA-F]+)',sm.group(1))]; n=0
        for c in cells:n=(n<<32)|c
        post.append({'node':name,'name':pn.group(1),'size_hex':f'0x{n:x}','size_bytes':n,'size_MiB':n/(1024*1024),'size_MB':n/1e6})
audit_path.write_text(json.dumps({'node_present':True,'partitions_before':children,'partitions_after':post,'changes':changes},indent=2)+'\n')
PY_PARTITIONS
dtc -I dts -O dtb -o "$PKG/gxlx2_p291_2g.dtb" "$WORK/gxlx2_p291_2g.dts" 2> "$WORK/dtc-recompile.stderr"
# A successful dtc exit is authoritative; preserve non-fatal warnings for the audit.
# Re-decompile the generated DTB so all following audits describe shipped bytes.
dtc -I dtb -O dts -o "$WORK/gxlx2_p291_2g.dts" "$PKG/gxlx2_p291_2g.dtb" 2> "$WORK/dtc.stderr"
python3 - "$WORK/gxlx2_p291_2g.dts" "$WORK/dtb-audit.json" <<'PY_DTB'
import json, pathlib, re, sys
source, output = map(pathlib.Path, sys.argv[1:])
text=source.read_text(errors='replace')
stack=[]; nodes={}
node_re=re.compile(r'^\s*(.*?)\s*\{\s*$')
prop_re=re.compile(r'^\s*([^;=]+?)\s*=\s*(.*?)\s*;\s*$')
for line in text.splitlines():
    if re.match(r'^\s*};\s*$', line):
        if stack: stack.pop()
        continue
    m=node_re.match(line)
    if m:
        label=m.group(1).strip()
        if ':' in label and not label.startswith('/'):
            label=label.split(':',1)[1].strip()
        if label == '/': path='/'
        elif stack: path=stack[-1].rstrip('/')+'/'+label
        else: continue
        stack.append(path); nodes.setdefault(path,{})
        continue
    p=prop_re.match(line)
    if p and stack:
        nodes.setdefault(stack[-1],{})[p.group(1).strip()]=p.group(2).strip()
def prop_status(path):
    node=nodes.get(path)
    if node is None: return 'absent'
    value=node.get('status')
    if value is None: return 'unspecified'
    m=re.match(r'"([^"\\]*)"',value)
    return m.group(1) if m else value
watch=[]
for path, props in nodes.items():
    base=path.rsplit('/',1)[-1]
    if 'watchdog' not in base.lower(): continue
    reg=props.get('reg')
    cells=[]
    if reg:
        cells=[int(x,16) for x in re.findall(r'0x([0-9a-fA-F]+)',reg)]
    parent=path.rsplit('/',1)[0] or '/'
    ac=nodes.get(parent,{}).get('#address-cells','<0x00000002>')
    acm=re.search(r'0x([0-9a-fA-F]+)',ac)
    address_cells=int(acm.group(1),16) if acm else 2
    addr=None
    if len(cells)>=address_cells and address_cells>0:
        addr=0
        for cell in cells[:address_cells]: addr=(addr<<32)|cell
    watch.append({'node_name':base,'path':path,'reg_cells':[f'0x{x:x}' for x in cells],
                  'reg_address':None if addr is None else f'0x{addr:08x}',
                  'reg_matches_stock_32bit_baseline':addr==0xc11098d0})
root_id=nodes.get('/',{}).get('amlogic-dt-id','')
root_id_match=re.search(r'"([^"\\]*)"',root_id)
watchdog_name_matches=any(w['node_name'] in ('c11098d0.watchdog','watchdog@c11098d0','watchdog@0xc11098d0') for w in watch)
result={'dtc_decompile_read_only':True,'dtc_diagnostics':(source.parent/'dtc.stderr').read_text(errors='replace'),
 'root_amlogic_dt_id':root_id_match.group(1) if root_id_match else root_id,
 'linux_secos_status':prop_status('/reserved-memory/linux,secos'),
 'ramoops_0x07400000_status':prop_status('/reserved-memory/ramoops@0x07400000'),
 'watchdog_nodes':watch,'watchdog_exact_node_name':watch[0]['node_name'] if len(watch)==1 else None,
 'watchdog_reg_address':watch[0]['reg_address'] if len(watch)==1 else None,
 'stock_32bit_watchdog_node_baseline':'c11098d0.watchdog',
 'watchdog_node_name_differs_from_baseline':not watchdog_name_matches,
 'watchdog_or_reg_differs_from_stock_baseline':(not watchdog_name_matches) or not (len(watch)==1 and watch[0]['reg_matches_stock_32bit_baseline'])}
output.write_text(json.dumps(result,indent=2)+'\n')
if result['root_amlogic_dt_id'] != 'gxlx2_p291_2g':
    raise SystemExit('DTB selector mismatch')
PY_DTB

cat > "$PKG/extlinux/extlinux.conf" <<'EOF'
DEFAULT p291-zImage
TIMEOUT 10
LABEL p291-zImage
  LINUX /zImage
  INITRD /uInitrd
  FDT /gxlx2_p291_2g.dtb
  APPEND console=ttyS0,115200n8 console=tty0 earlycon=aml_uart,0xc81004c0 no_console_suspend ignore_loglevel loglevel=8 keep_bootcon panic=30 androidboot.hardware=amlogic androidboot.selinux=permissive androidboot.dtbo_idx=0 ramoops.pstore_en=1 ramoops.record_size=0x10000 ramoops.console_size=0x40000 logo=osd0,loaded,0x3d800000,720p50hz vout=720p50hz,enable hdmimode=720p50hz
LABEL p291-Image
  LINUX /Image
  INITRD /uInitrd
  FDT /gxlx2_p291_2g.dtb
  APPEND console=ttyS0,115200n8 console=tty0 earlycon=aml_uart,0xc81004c0 no_console_suspend ignore_loglevel loglevel=8 keep_bootcon panic=30 androidboot.hardware=amlogic androidboot.selinux=permissive androidboot.dtbo_idx=0 ramoops.pstore_en=1 ramoops.record_size=0x10000 ramoops.console_size=0x40000 logo=osd0,loaded,0x3d800000,720p50hz vout=720p50hz,enable hdmimode=720p50hz
LABEL p291-uImage-gz
  LINUX /uImage
  INITRD /uInitrd
  FDT /gxlx2_p291_2g.dtb
  APPEND console=ttyS0,115200n8 console=tty0 earlycon=aml_uart,0xc81004c0 no_console_suspend ignore_loglevel loglevel=8 keep_bootcon panic=30 androidboot.hardware=amlogic androidboot.selinux=permissive androidboot.dtbo_idx=0 ramoops.pstore_en=1 ramoops.record_size=0x10000 ramoops.console_size=0x40000 logo=osd0,loaded,0x3d800000,720p50hz vout=720p50hz,enable hdmimode=720p50hz
LABEL p291-uImage-raw
  LINUX /uImage-raw
  INITRD /uInitrd
  FDT /gxlx2_p291_2g.dtb
  APPEND console=ttyS0,115200n8 console=tty0 earlycon=aml_uart,0xc81004c0 no_console_suspend ignore_loglevel loglevel=8 keep_bootcon panic=30 androidboot.hardware=amlogic androidboot.selinux=permissive androidboot.dtbo_idx=0 ramoops.pstore_en=1 ramoops.record_size=0x10000 ramoops.console_size=0x40000 logo=osd0,loaded,0x3d800000,720p50hz vout=720p50hz,enable hdmimode=720p50hz
EOF
! grep -Eiq 'root=/dev/sda1' "$PKG/extlinux/extlinux.conf" || fail "forbidden root=/dev/sda1 present"

# Fetch and pin upstream U-Boot/Armbian chainload helpers. Both are bundled only
# as a complete set; on any fetch/integrity failure, README contains manual steps.
fetch_pinned_blob() {
  local repo=$1 path=$2 commit=$3 blob=$4 destination=$5 temporary="$5.part"
  if gh api -H 'Accept: application/vnd.github.raw' "repos/$repo/contents/$path?ref=$commit" > "$temporary" 2>/dev/null; then
    if [[ -s $temporary && $(git hash-object "$temporary") == "$blob" ]]; then
      mv "$temporary" "$destination"
      return 0
    fi
  fi
  rm -f "$temporary"
  return 1
}
helper_status=complete
if ! fetch_pinned_blob "$UBOOT_REPO" "$UBOOT_PATH" "$UBOOT_COMMIT" "$UBOOT_BLOB" "$PKG/u-boot.ext"; then helper_status=incomplete; fi
if ! fetch_pinned_blob "$ARMBIAN_REPO" "$AML_PATH" "$ARMBIAN_COMMIT" "$AML_BLOB" "$PKG/aml_autoscript"; then helper_status=incomplete; fi
if [[ $helper_status != complete ]]; then
  rm -f "$PKG/u-boot.ext" "$PKG/aml_autoscript"
fi
BOOTARGS='console=ttyS0,115200n8 console=tty0 earlycon=aml_uart,0xc81004c0 no_console_suspend ignore_loglevel loglevel=8 keep_bootcon panic=30 androidboot.hardware=amlogic androidboot.selinux=permissive androidboot.dtbo_idx=0 ramoops.pstore_en=1 ramoops.record_size=0x10000 ramoops.console_size=0x40000 logo=osd0,loaded,0x3d800000,720p50hz vout=720p50hz,enable hdmimode=720p50hz'
write_script_header() {
  cat <<EOF_SCRIPT_HEADER
setenv kernel_addr_r 0x01080000
setenv fdt_addr_r 0x04000000
setenv ramdisk_addr_r 0x05000000
setenv bootargs '$BOOTARGS'
setenv bootdev ''
if usb start; then
  if fatload usb 0 \${fdt_addr_r} gxlx2_p291_2g.dtb && fatload usb 0 \${ramdisk_addr_r} uInitrd; then
    setenv bootdev usb
  fi
fi
if test -z "\${bootdev}"; then
  if mmc dev 0 && fatload mmc 0 \${fdt_addr_r} gxlx2_p291_2g.dtb && fatload mmc 0 \${ramdisk_addr_r} uInitrd; then
    setenv bootdev mmc
  else
    echo 'No usable DTB and uInitrd on USB or mmc 0'
    exit
  fi
fi
EOF_SCRIPT_HEADER
}
compile_script() {
  local rel=$1 cmd=$2
  mkimage -A arm64 -O linux -T script -C none -d "$cmd" "$PKG/$rel" >/dev/null
  [[ -s "$PKG/$rel" ]] || fail "mkimage failed to create $rel"
  mkimage -l "$PKG/$rel" > "$WORK/$(basename "$rel").mkimage.txt"
  grep -Eiq 'script' "$WORK/$(basename "$rel").mkimage.txt" || fail "$rel is not a U-Boot script image"
}
write_mode_script() {
  local rel=$1 kernel=$2 method=$3 cmd="$PKG/$1.cmd"
  mkdir -p "$(dirname "$PKG/$rel")"
  { write_script_header; } > "$cmd"
  if [[ $method == bootm ]]; then
    cat >> "$cmd" <<EOF_MODE
if fatload \${bootdev} 0 \${kernel_addr_r} $kernel && iminfo \${kernel_addr_r}; then
  bootm \${kernel_addr_r} \${ramdisk_addr_r} \${fdt_addr_r}
fi
echo 'Selected kernel failed to load or validate'
EOF_MODE
  else
    cat >> "$cmd" <<EOF_MODE
if fatload \${bootdev} 0 \${kernel_addr_r} $kernel; then
  booti \${kernel_addr_r} \${ramdisk_addr_r} \${fdt_addr_r}
fi
echo 'Selected kernel failed to load or validate'
EOF_MODE
  fi
  compile_script "$rel" "$cmd"
}
mkdir -p "$PKG/boot_modes"
write_mode_script boot_modes/s905_autoscript_1_Image Image booti
write_mode_script boot_modes/s905_autoscript_2_zImage zImage booti
write_mode_script boot_modes/s905_autoscript_3_uImage_gz uImage bootm
write_mode_script boot_modes/s905_autoscript_4_uImage_raw uImage-raw bootm
cat > "$PKG/s905_autoscript.cmd" <<EOF_DEFAULT_SCRIPT
$(write_script_header)
# Try zImage, then Image, then the two legacy uImage containers.
if fatload \${bootdev} 0 \${kernel_addr_r} zImage; then
  booti \${kernel_addr_r} \${ramdisk_addr_r} \${fdt_addr_r}
fi
if fatload \${bootdev} 0 \${kernel_addr_r} Image; then
  booti \${kernel_addr_r} \${ramdisk_addr_r} \${fdt_addr_r}
fi
if fatload \${bootdev} 0 \${kernel_addr_r} uImage && iminfo \${kernel_addr_r}; then
  bootm \${kernel_addr_r} \${ramdisk_addr_r} \${fdt_addr_r}
fi
if fatload \${bootdev} 0 \${kernel_addr_r} uImage-raw && iminfo \${kernel_addr_r}; then
  bootm \${kernel_addr_r} \${ramdisk_addr_r} \${fdt_addr_r}
fi
echo 'All four kernel formats failed to load or validate'
EOF_DEFAULT_SCRIPT
compile_script s905_autoscript "$PKG/s905_autoscript.cmd"
EXPECTED_BOOTARGS=$BOOTARGS
grep -Fqx "  APPEND $EXPECTED_BOOTARGS" "$PKG/extlinux/extlinux.conf" || fail "extlinux bootargs differ from requested verbose command line"
grep -Fxq 'DEFAULT p291-zImage' "$PKG/extlinux/extlinux.conf" || fail "extlinux default is not p291-zImage"
[[ $(grep -c '^LABEL ' "$PKG/extlinux/extlinux.conf") == 4 ]] || fail "extlinux.conf must have exactly four kernel labels"
[[ $(grep -c '^  APPEND ' "$PKG/extlinux/extlinux.conf") == 4 ]] || fail "extlinux entries must all carry the verbose bootargs"
grep -Fqx "setenv bootargs '$EXPECTED_BOOTARGS'" "$PKG/s905_autoscript.cmd" || fail "U-Boot script bootargs differ from extlinux reference"
grep -Fq 'booti ${kernel_addr_r} ${ramdisk_addr_r} ${fdt_addr_r}' "$PKG/s905_autoscript.cmd" || fail "default script lacks booti fallback"
grep -Fq 'bootm ${kernel_addr_r} ${ramdisk_addr_r} ${fdt_addr_r}' "$PKG/s905_autoscript.cmd" || fail "default script lacks bootm fallback"
[[ $(grep -Fc 'fatload ${bootdev} 0 ${kernel_addr_r}' "$PKG/s905_autoscript.cmd") == 4 ]] || fail "default script does not try exactly four kernel files"

cat > "$PKG/USB_BOOT_README.txt" <<EOF
P291 USB ARM64 chainload package — experimental / not hardware-validated

Purpose
  Use Armbian's Amlogic reset-button multiboot chain to load this ARM64 kernel,
  Android ramdisk, and P291/2G DTB from a FAT32 USB drive. Android system/vendor/
  odm/product/data remain on their existing eMMC partitions. No eMMC image or
  Android partition-writing command is included in this package.

USB root layout (copy the CONTENTS of this package directory to the FAT32 root):
  /Image
  /zImage
  /uImage
  /uImage-raw
  /uInitrd
  /gxlx2_p291_2g.dtb
  /extlinux/extlinux.conf
  /boot_modes/<compiled script> and matching .cmd source
  /u-boot.ext                 (when present)
  /aml_autoscript             (when present)
  /s905_autoscript            (custom ARM64 boot script)
  /s905_autoscript.cmd        (readable source for the custom script)
  /logs/.keep                 (placeholder; logger creates files here)

Boot procedure
  1. Format one USB partition as FAT32 and copy the package contents to its root.
  2. Fully power off the TV box, insert the USB drive, press and hold the board's
     documented reset/recovery button (often inside the AV socket), then apply
     power. Keep the button held until the device shows the documented multiboot
     indication/reboot, then release it. Button location/timing is board-specific;
     do not probe unknown pins.
  3. Capture UART from power-on at 115200 8N1. u-boot.ext loads root
     s905_autoscript; by default it tries zImage/Image with booti, then uImage
     and uImage-raw with bootm. Shared DTB/uInitrd are loaded USB-first, with
     mmc 0 fallback if those files are unavailable. extlinux.conf is a reference.
  4. Android init is expected to mount existing eMMC partitions using its fstab.
     extlinux.conf intentionally has no root=/dev/sda1.

Kernel-format quick swap
  A kernel panic after boot starts cannot return to U-Boot for automatic fallback.
  Power off, then on a computer copy the selected compiled file from boot_modes/
  over the USB root's s905_autoscript (keep that exact destination name, no suffix).
  Matching .cmd files are readable source only. Reinsert and power on to test.

  Mode                         Compiled file to copy to root s905_autoscript
  Image, booti                 boot_modes/s905_autoscript_1_Image
  zImage, booti                boot_modes/s905_autoscript_2_zImage
  gzip uImage, bootm           boot_modes/s905_autoscript_3_uImage_gz
  raw uImage, bootm             boot_modes/s905_autoscript_4_uImage_raw

  Restore the automatic zImage -> Image -> uImage -> uImage-raw sequence by
  copying the package-root s905_autoscript back to the USB root.

USB log collection
  The initrd hook starts at post-fs and is best-effort: it waits up to 8 seconds
  for /dev/block/sd*1, mounts the FAT32 partition rw at /mnt/usb_log, and writes
  to the USB root's /logs/ folder. Expected files are pstore-dump.txt,
  cmdline.txt, partitions.txt, dmesg-boot.txt, and logcat-boot.txt. dmesg and
  logcat are followed in the background and synced about every 2 seconds. If the
  USB device, mount, or an Android logging utility is unavailable, boot continues;
  audit-usb-boot.json records whether busybox/toybox was found in the source initrd.
  Remove the USB drive after power-off and read /logs/ on a computer.
  The first 0–5 seconds before Android init cannot be written directly to USB;
  those early crash messages rely on ramoops/pstore being saved on the next
  successful boot, or on UART capture from power-on.

Important limits and eMMC behavior
  This package is static-only and not confirmed to boot this hardware. It does
  not write system/vendor/odm/product/data. However, Armbian aml_autoscript may
  save a U-Boot environment / multiboot setting in persistent bootloader storage;
  that is separate from Android data partitions but is still a persistent device
  change. Keep a recovery path and a backup of the current boot environment.
  Do not flash this tarball or its contents to eMMC.

Kernel/ramdisk formats
  Image is an uncompressed AArch64 Linux Image for booti. uInitrd is a legacy
  U-Boot ARM64 gzip RAMDisk image. audit-usb-boot.json records the exact source
  ramdisk type and sizes. The source initrd is augmented with an Android init
  logger hook; see the logger audit and /logs/ notes above.

Armbian helper fetch status for this build: $helper_status
Pinned helper sources and expected SHA-256 (use the GitHub file page's Raw download):
  u-boot.ext <- https://github.com/$UBOOT_REPO/blob/$UBOOT_COMMIT/$UBOOT_PATH
    SHA-256 $UBOOT_SHA256
  aml_autoscript <- https://github.com/$ARMBIAN_REPO/blob/$ARMBIAN_COMMIT/$AML_PATH
    SHA-256 $AML_SHA256
  s905_autoscript is a custom locally generated script; inspect s905_autoscript.cmd.
If helper fetch was incomplete, save u-boot-s905x-s912.bin as u-boot.ext and
aml_autoscript from its pinned source, verify the SHA-256 values above, and place
both at the USB root. Do not run any eMMC flashing command from an Armbian image.
EOF

# Build helper audit and source/output manifest after all data is staged.
python3 - "$PKG" "$WORK" "$BOOT" "$DTB" "$helper_status" <<'PY_AUDIT'
import hashlib, json, pathlib, subprocess, sys
pkg, work, boot, dtb = map(pathlib.Path, sys.argv[1:5])
helper_status = sys.argv[5]
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def rec(p): return {'path':p.relative_to(pkg).as_posix(),'bytes':p.stat().st_size,'sha256':sha(p)}
source={
 'release_tag':'p291-lineage17.1-arm64-boot-4.9.337-36',
 'release_url':'https://github.com/amirmasoud15/3/releases/tag/p291-lineage17.1-arm64-boot-4.9.337-36',
 'boot_img':{'name':boot.name,'bytes':boot.stat().st_size,'sha256':sha(boot)},
 'dtb_asset':{'name':dtb.name,'bytes':dtb.stat().st_size,'sha256':sha(dtb)},
 'unpack_bootimg_repo':'https://github.com/LineageOS/android_system_tools_mkbootimg',
 'unpack_bootimg_commit':'808ecd09666ffe0ff5800f02af693abce56eb395',
 'unpack_bootimg_command':(work/'unpack-bootimg.txt').read_text(errors='replace')
}
kernel=json.loads((work/'kernel-extract.json').read_text())
ramdisk=json.loads((work/'ramdisk-audit.json').read_text())
ramdisk['usb_logger_hook']=json.loads((work/'usb-logger-audit.json').read_text())
dtb_audit=json.loads((work/'dtb-audit.json').read_text())
embedded_dtb=json.loads((work/'embedded-dtb-check.json').read_text())
helpers=[]
def helper(name, repo, commit, path, blob, expected_sha256):
    local=pkg/name
    url=f'https://github.com/{repo}/blob/{commit}/{path}'
    row={'name':name,'source_url':url,'commit':commit,'path':path,'git_blob_sha1':blob,
         'sha256_expected':expected_sha256,'fetched_and_bundled':local.is_file()}
    if local.is_file():
        actual=sha(local)
        if actual != expected_sha256: raise SystemExit('upstream helper SHA-256 mismatch: '+name)
        row.update({'bytes':local.stat().st_size,'sha256':actual})
    else: row.update({'bytes':None,'sha256':None})
    helpers.append(row)
helper('u-boot.ext','ophub/u-boot','8bd482373bbcb28b5b663277bb228bbcd6867597','u-boot/amlogic/overload/u-boot-s905x-s912.bin','a8cecaab64af337816daff24d35c2c54c7baef5a','207cdbe16145bea4602d62cde4c5e1083f30c5742beef714bec259d15c94545c')
helper('aml_autoscript','ophub/amlogic-s9xxx-armbian','39ddbaef0d21087ed8efed95205db1b8b67fe9d6','build-armbian/armbian-files/platform-files/amlogic/bootfs/aml_autoscript','1a8ae1f7f0bc7b68ff035ff6b2a09eac5a364c70','8410022cf2f8c6a64df490d1f489915bbd019dad99730d8b09852661ce7e6e91')
kernel_magic=json.loads((work/'kernel-magic-audit.json').read_text())
image_end=0x01080000+(pkg/'Image').stat().st_size
if image_end > 0x04000000: raise SystemExit('uncompressed kernel overlaps the FDT load address')
kernel_formats={
 'Image':{'file':rec(pkg/'Image'),'boot_command':'booti','magic':kernel_magic['Image']['magic_ascii']},
 'zImage':{'file':rec(pkg/'zImage'),'boot_command':'booti','magic':kernel_magic['zImage']['magic_ascii'],'exact_copy_of':'Image'},
 'uImage':{'file':rec(pkg/'uImage'),'boot_command':'bootm','compression':'gzip','mkimage_l_output':(work/'mkimage-uImage.txt').read_text(errors='replace')},
 'uImage-raw':{'file':rec(pkg/'uImage-raw'),'boot_command':'bootm','compression':'none','mkimage_l_output':(work/'mkimage-uImage-raw.txt').read_text(errors='replace')}
}
mode_table=[('s905_autoscript_1_Image','Image','booti'),('s905_autoscript_2_zImage','zImage','booti'),('s905_autoscript_3_uImage_gz','uImage','bootm'),('s905_autoscript_4_uImage_raw','uImage-raw','bootm')]
boot_modes=[]
for name,kernel_name,method in mode_table:
    binary=pkg/'boot_modes'/name; source_cmd=pkg/'boot_modes'/(name+'.cmd')
    boot_modes.append({'name':name,'kernel':kernel_name,'method':method,'compiled':rec(binary),'source':rec(source_cmd),'mkimage_l_output':(work/(name+'.mkimage.txt')).read_text(errors='replace')})
custom_s905={'name':'s905_autoscript','generated_from':'s905_autoscript.cmd','generator':'mkimage -A arm64 -O linux -T script -C none','binary':rec(pkg/'s905_autoscript'),'source':rec(pkg/'s905_autoscript.cmd'),'kernel_addr':'0x01080000','fdt_addr':'0x04000000','ramdisk_addr':'0x05000000','usb_first_mmc0_fallback_for_common_files':True,'fallback_order':['zImage: booti','Image: booti','uImage: iminfo + bootm','uImage-raw: iminfo + bootm'],'bootargs':next(line.split('APPEND ',1)[1].strip() for line in (pkg/'extlinux/extlinux.conf').read_text().splitlines() if line.startswith('  APPEND ')),'mkimage_l_output':(work/'s905_autoscript.mkimage.txt').read_text(errors='replace')}
partition_audit=json.loads((work/'partition-audit.json').read_text())
partition_audit['dtc_recompile_diagnostics']=(work/'dtc-recompile.stderr').read_text(errors='replace')
if helper_status == 'complete' and not all(x['fetched_and_bundled'] for x in helpers):
    raise SystemExit('helper fetch status inconsistent with package contents')
mklog=(work/'mkimage-uInitrd.txt').read_text(errors='replace')
files=[]
for p in sorted(pkg.rglob('*')):
    if p.is_file() and p.name not in ('audit-usb-boot.json','SHA256SUMS'):
        files.append(rec(p))
audit={'schema_version':1,'package': 'p291-arm64-usb-chainload-4.9.337-r4','source':source,
       'outputs':{'Image':rec(pkg/'Image'),'zImage':rec(pkg/'zImage'),'uImage':rec(pkg/'uImage'),'uImage-raw':rec(pkg/'uImage-raw'),'Image_gz_source_facts':kernel,
                  'uInitrd':rec(pkg/'uInitrd'),'ramdisk':ramdisk,
                  'dtb':rec(pkg/'gxlx2_p291_2g.dtb'),'extlinux_conf':rec(pkg/'extlinux/extlinux.conf'),
                  'extlinux_root_sda1_present':False,'mkimage_l_uInitrd':mklog},
       'embedded_dtb_crosscheck':embedded_dtb,'dtb_audit':dtb_audit,'partitions':partition_audit,
       'kernel_formats':kernel_formats,'safe_load_addresses':{'kernel':'0x01080000','image_end_exclusive':hex(image_end),'fdt':'0x04000000','ramdisk':'0x05000000','kernel_fdt_non_overlap':True},
       'boot_modes':boot_modes,'default_boot_script':custom_s905,
       'armbian_helpers':{'fetch_status':helper_status,'items':helpers,
                          'manual_steps_included_in_readme':helper_status!='complete'},
       'package_files':files,'device_written':False,'hardware_tested':False,
       'eMMC_android_partitions_modified':False,
       'warning':'Static USB chainload package only. Reset-button aml_autoscript may persistently update the U-Boot environment; Android partitions are not written. Kernel/bootloader/DTB/runtime compatibility is untested.'}
(pkg/'audit-usb-boot.json').write_text(json.dumps(audit,indent=2)+'\n')
PY_AUDIT

# Internal sums include every payload except the manifest itself; external sums authenticate the release archive.
(
  cd "$PKG"
  find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS
)
mkdir -p "$DIST"
rm -f "$DIST/$PACKAGE_NAME.tar.gz" "$DIST/audit-usb-boot.json" "$DIST/SHA256SUMS"
mv "$WORK/package" "$WORK/$PACKAGE_NAME"
tar -C "$WORK" -czf "$DIST/$PACKAGE_NAME.tar.gz" "$PACKAGE_NAME"
cp "$WORK/$PACKAGE_NAME/audit-usb-boot.json" "$DIST/audit-usb-boot.json"
(
  cd "$DIST"
  sha256sum "$PACKAGE_NAME.tar.gz" audit-usb-boot.json > SHA256SUMS
)

[[ ${GITHUB_ACTIONS:-false} == true ]] || { echo "Built locally in $DIST (release publishing runs only in GitHub Actions)."; exit 0; }
command -v gh >/dev/null 2>&1 || fail "gh is required to publish"
if gh release view "$RELEASE_TAG" --repo "$REPO" >/dev/null 2>&1; then
  gh release upload "$RELEASE_TAG" --repo "$REPO" --clobber \
    "$DIST/$PACKAGE_NAME.tar.gz" "$DIST/audit-usb-boot.json" "$DIST/SHA256SUMS"
else
  gh release create "$RELEASE_TAG" --repo "$REPO" \
    "$DIST/$PACKAGE_NAME.tar.gz" "$DIST/audit-usb-boot.json" "$DIST/SHA256SUMS" \
    --title "P291 ARM64 USB chainload (4.9.337-r4)" \
    --notes "Experimental FAT32 USB chainload test package using Armbian Amlogic reset-button multiboot. Includes Image, zImage, gzip uImage, raw uImage, four ready-to-swap scripts, and automatic load/header fallback. Preserves best-effort boot/pstore/dmesg/logcat capture under /logs/. Android partitions stay on eMMC. Static audit only, not device-tested. Read USB_BOOT_README.txt before use."
fi
echo "Published release: https://github.com/$REPO/releases/tag/$RELEASE_TAG"
