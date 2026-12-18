#!/usr/bin/env bash
# Build a USB-only Amlogic reset-button chainload package. Never opens block devices.
set -Eeuo pipefail
IFS=$'\n\t'

REPO=${GITHUB_REPOSITORY:-amirmasoud15/3}
SOURCE_TAG=p291-lineage17.1-arm64-boot-4.9.337-36
RELEASE_TAG=p291-arm64-usb-chainload-4.9.337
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
mkdir -p "$PKG/extlinux" "$UNPACK"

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

# Normalize a gzip or raw newc ramdisk for legacy uInitrd. Empty input is represented
# safely as an empty gzip stream and explicitly marked non-bootable in the audit.
python3 - "$UNPACK/ramdisk" "$WORK/ramdisk-for-uinitrd.gz" "$WORK/ramdisk-audit.json" <<'PY_RAMDISK'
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
mkimage -A arm64 -O linux -T ramdisk -C gzip -n uInitrd -d "$WORK/ramdisk-for-uinitrd.gz" "$PKG/uInitrd" >/dev/null
mkimage -l "$PKG/uInitrd" > "$WORK/mkimage-uInitrd.txt"
grep -Eiq 'AArch64|ARM64' "$WORK/mkimage-uInitrd.txt" || fail "uInitrd header is not AArch64"
grep -Eiq 'ramdisk' "$WORK/mkimage-uInitrd.txt" || fail "uInitrd header is not a ramdisk"
grep -Eiq 'gzip' "$WORK/mkimage-uInitrd.txt" || fail "uInitrd header is not gzip"

cp "$DTB" "$PKG/gxlx2_p291_2g.dtb"
# Read-only FDT audit: decompile with dtc, then parse node paths/status/reg values.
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
DEFAULT p291-android-arm64
TIMEOUT 10
LABEL p291-android-arm64
  LINUX /Image
  INITRD /uInitrd
  FDT /gxlx2_p291_2g.dtb
  APPEND console=ttyS0,115200n8 earlycon=aml_uart,0xc81004c0 no_console_suspend androidboot.hardware=amlogic androidboot.selinux=permissive androidboot.dtbo_idx=0 ramoops.pstore_en=1 ramoops.record_size=0x8000 ramoops.console_size=0x4000 logo=osd0,loaded,0x3d800000,720p50hz vout=720p50hz,enable hdmimode=720p50hz
EOF
! grep -Eiq 'root=/dev/sda1' "$PKG/extlinux/extlinux.conf" || fail "forbidden root=/dev/sda1 present"

# Fetch and pin upstream Armbian Amlogic helpers. All three are bundled only as
# a complete set; on any fetch/integrity failure, README contains exact manual steps.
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
if ! fetch_pinned_blob "$ARMBIAN_REPO" "$S905_PATH" "$ARMBIAN_COMMIT" "$S905_BLOB" "$PKG/s905_autoscript"; then helper_status=incomplete; fi
if [[ $helper_status != complete ]]; then
  rm -f "$PKG/u-boot.ext" "$PKG/aml_autoscript" "$PKG/s905_autoscript"
fi

cat > "$PKG/USB_BOOT_README.txt" <<EOF
P291 USB ARM64 chainload package — experimental / not hardware-validated

Purpose
  Use Armbian's Amlogic reset-button multiboot chain to load this ARM64 kernel,
  Android ramdisk, and P291/2G DTB from a FAT32 USB drive. Android system/vendor/
  odm/product/data remain on their existing eMMC partitions. No eMMC image or
  Android partition-writing command is included in this package.

USB root layout (copy the CONTENTS of this package directory to the FAT32 root):
  /Image
  /uInitrd
  /gxlx2_p291_2g.dtb
  /extlinux/extlinux.conf
  /u-boot.ext                 (when present)
  /aml_autoscript             (when present)
  /s905_autoscript            (when present)

Boot procedure
  1. Format one USB partition as FAT32 and copy the package contents to its root.
  2. Fully power off the TV box, insert the USB drive, press and hold the board's
     documented reset/recovery button (often inside the AV socket), then apply
     power. Keep the button held until the device shows the documented multiboot
     indication/reboot, then release it. Button location/timing is board-specific;
     do not probe unknown pins.
  3. Capture UART from power-on at 115200 8N1. The USB chainloader should select
     u-boot.ext, then extlinux.conf should load Image, uInitrd, and the DTB.
  4. Android init is expected to mount the existing eMMC partitions using its
     fstab. extlinux.conf intentionally has no root=/dev/sda1.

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
  ramdisk type and sizes. An empty or non-cpio ramdisk is marked as non-bootable.

Armbian helper fetch status for this build: $helper_status
Pinned helper sources and expected SHA-256 (use the GitHub file page's Raw download):
  u-boot.ext <- https://github.com/$UBOOT_REPO/blob/$UBOOT_COMMIT/$UBOOT_PATH
    SHA-256 $UBOOT_SHA256
  aml_autoscript <- https://github.com/$ARMBIAN_REPO/blob/$ARMBIAN_COMMIT/$AML_PATH
    SHA-256 $AML_SHA256
  s905_autoscript <- https://github.com/$ARMBIAN_REPO/blob/$ARMBIAN_COMMIT/$S905_PATH
    SHA-256 $S905_SHA256
If helper fetch was incomplete, save u-boot-s905x-s912.bin as u-boot.ext, keep
both autoscript filenames unchanged, place all three at the USB root, and verify
these SHA-256 values before trying multiboot. Do not run or install any eMMC
flashing command from an Armbian image.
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
helper('s905_autoscript','ophub/amlogic-s9xxx-armbian','39ddbaef0d21087ed8efed95205db1b8b67fe9d6','build-armbian/armbian-files/platform-files/amlogic/bootfs/s905_autoscript','12cbc879afd31a16d53dcbf2c9c5c2fafff80d58','61fd96c0eb9913b3eb376c3805a2cda58e55fba69fae9bb8ff794b96daebc7c1')
if helper_status == 'complete' and not all(x['fetched_and_bundled'] for x in helpers):
    raise SystemExit('helper fetch status inconsistent with package contents')
mklog=(work/'mkimage-uInitrd.txt').read_text(errors='replace')
files=[]
for p in sorted(pkg.rglob('*')):
    if p.is_file() and p.name not in ('audit-usb-boot.json','SHA256SUMS'):
        files.append(rec(p))
audit={'schema_version':1,'package':'p291-arm64-usb-chainload-4.9.337','source':source,
       'outputs':{'Image':rec(pkg/'Image'),'Image_gz_source_facts':kernel,
                  'uInitrd':rec(pkg/'uInitrd'),'ramdisk':ramdisk,
                  'dtb':rec(pkg/'gxlx2_p291_2g.dtb'),'extlinux_conf':rec(pkg/'extlinux/extlinux.conf'),
                  'extlinux_root_sda1_present':False,'mkimage_l_uInitrd':mklog},
       'embedded_dtb_crosscheck':embedded_dtb,'dtb_audit':dtb_audit,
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
rm -f "$DIST/p291-arm64-usb-chainload-4.9.337.tar.gz" "$DIST/SHA256SUMS"
mv "$WORK/package" "$WORK/p291-arm64-usb-chainload-4.9.337"
tar -C "$WORK" -czf "$DIST/p291-arm64-usb-chainload-4.9.337.tar.gz" p291-arm64-usb-chainload-4.9.337
(
  cd "$DIST"
  sha256sum p291-arm64-usb-chainload-4.9.337.tar.gz > SHA256SUMS
)

[[ ${GITHUB_ACTIONS:-false} == true ]] || { echo "Built locally in $DIST (release publishing runs only in GitHub Actions)."; exit 0; }
command -v gh >/dev/null 2>&1 || fail "gh is required to publish"
if gh release view "$RELEASE_TAG" --repo "$REPO" >/dev/null 2>&1; then
  gh release upload "$RELEASE_TAG" --repo "$REPO" --clobber \
    "$DIST/p291-arm64-usb-chainload-4.9.337.tar.gz" "$DIST/SHA256SUMS"
else
  gh release create "$RELEASE_TAG" --repo "$REPO" \
    "$DIST/p291-arm64-usb-chainload-4.9.337.tar.gz" "$DIST/SHA256SUMS" \
    --title "P291 ARM64 USB chainload (4.9.337)" \
    --notes "Experimental FAT32 USB chainload package using Armbian Amlogic reset-button multiboot. Contains an uncompressed ARM64 Image, uInitrd, P291/2G DTB, and extlinux config; Android partitions stay on eMMC. Static audit only, not device-tested. aml_autoscript may persist a U-Boot environment change; see USB_BOOT_README.txt."
fi
echo "Published release: https://github.com/$REPO/releases/tag/$RELEASE_TAG"
