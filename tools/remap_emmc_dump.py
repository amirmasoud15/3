#!/usr/bin/env python3
"""Remap an old full eMMC backup to the verified larger live MPT and replace 3 images.

Creates a NEW gzip-compressed raw eMMC image only. Reads regular files only;
never opens /dev, changes the source, repartitions, or flashes. Default is
preflight. During build, data is copied to a private temporary file, checked as
ext4, safely shrunk with e2fsck/resize2fs, and inserted only if all checks pass.
"""
from __future__ import annotations
import argparse, contextlib, gzip, hashlib, json, lzma, os, re, shutil, stat, struct, subprocess, sys, tempfile
from pathlib import Path

CHUNK = 4 * 1024 * 1024
VERSION = "emmc-mpt-remapper-1.0"
RELEASE_HASHES = {
    # Draft boot with the factory-derived P291/2G ARM64 DTB; still untested on hardware.
    "boot": "323d5eb3479d43f6328c18839efe8e88ed5b1df26be33e72c8a41de76872c7aa",
    "vendor": "58d32570838e50e2d2c1064252dc9cb5a273869966a97fa7c5f612f0b8a433e6",
    "system": "e56bd765069603ff317ce3f9e6ef9ae1ca6939b5ac136290bfc635f11336fca8",
}
SOURCE = json.loads(r'''{"provenance":"User-supplied read-only MPT report from stock-emmc.raw.img; version-1 checksum reported verified. Rechecked against the actual input by the local builder.","backup_bytes":15634268160,"mpt_offset":37748736,"mpt_version":"01.00.00","partition_count":20,"partitions":[{"name":"bootloader","offset_bytes":0,"size_bytes":4194304,"flags":0},{"name":"reserved","offset_bytes":37748736,"size_bytes":67108864,"flags":0},{"name":"cache","offset_bytes":113246208,"size_bytes":1174405120,"flags":2},{"name":"env","offset_bytes":1296039936,"size_bytes":8388608,"flags":0},{"name":"logo","offset_bytes":1312817152,"size_bytes":8388608,"flags":1},{"name":"recovery","offset_bytes":1329594368,"size_bytes":25165824,"flags":1},{"name":"misc","offset_bytes":1363148800,"size_bytes":8388608,"flags":1},{"name":"dtbo","offset_bytes":1379926016,"size_bytes":8388608,"flags":1},{"name":"cri_data","offset_bytes":1396703232,"size_bytes":8388608,"flags":2},{"name":"param","offset_bytes":1413480448,"size_bytes":16777216,"flags":2},{"name":"boot","offset_bytes":1438646272,"size_bytes":16777216,"flags":1},{"name":"rsv","offset_bytes":1463812096,"size_bytes":16777216,"flags":1},{"name":"metadata","offset_bytes":1488977920,"size_bytes":16777216,"flags":1},{"name":"vbmeta","offset_bytes":1514143744,"size_bytes":2097152,"flags":1},{"name":"tee","offset_bytes":1524629504,"size_bytes":33554432,"flags":1},{"name":"vendor","offset_bytes":1566572544,"size_bytes":335544320,"flags":1},{"name":"odm","offset_bytes":1910505472,"size_bytes":134217728,"flags":1},{"name":"system","offset_bytes":2053111808,"size_bytes":1610612736,"flags":1},{"name":"product","offset_bytes":3672113152,"size_bytes":134217728,"flags":1},{"name":"data","offset_bytes":3814719488,"size_bytes":11819548672,"flags":4}]}''')
TARGET = json.loads(r'''{"schema_version":1,"scope":"Arithmetic normalization of user-pasted ampart layout string; this is not a raw MPT dump and its checksum/version were not supplied.","provenance":"User messages, 2026-12-14: ampart partition string followed by a full per-partition offset/size/hex/end/512-byte-sector table pasted in chat.","units":{"M":"MiB","G":"GiB","inferred_from":"All entries align to MiB and the end exactly matches the known 14,910-MiB backup/device capacity. Confirm with ampart on the target device."},"device_capacity_bytes":15634268160,"mpt_offset_bytes":37748736,"partition_count":20,"partitions":[{"name":"bootloader","offset_bytes":0,"size_bytes":4194304,"flags":0},{"name":"reserved","offset_bytes":37748736,"size_bytes":67108864,"flags":0},{"name":"cache","offset_bytes":113246208,"size_bytes":1174405120,"flags":2},{"name":"env","offset_bytes":1296039936,"size_bytes":8388608,"flags":0},{"name":"logo","offset_bytes":1312817152,"size_bytes":8388608,"flags":1},{"name":"recovery","offset_bytes":1329594368,"size_bytes":25165824,"flags":1},{"name":"misc","offset_bytes":1363148800,"size_bytes":8388608,"flags":1},{"name":"dtbo","offset_bytes":1379926016,"size_bytes":8388608,"flags":1},{"name":"cri_data","offset_bytes":1396703232,"size_bytes":8388608,"flags":2},{"name":"param","offset_bytes":1413480448,"size_bytes":16777216,"flags":2},{"name":"boot","offset_bytes":1438646272,"size_bytes":31457280,"flags":1},{"name":"rsv","offset_bytes":1478492160,"size_bytes":16777216,"flags":1},{"name":"metadata","offset_bytes":1503657984,"size_bytes":16777216,"flags":1},{"name":"vbmeta","offset_bytes":1528823808,"size_bytes":2097152,"flags":1},{"name":"tee","offset_bytes":1539309568,"size_bytes":33554432,"flags":1},{"name":"vendor","offset_bytes":1581252608,"size_bytes":335544320,"flags":1},{"name":"odm","offset_bytes":1925185536,"size_bytes":134217728,"flags":1},{"name":"system","offset_bytes":2067791872,"size_bytes":3221225472,"flags":1},{"name":"product","offset_bytes":5297405952,"size_bytes":134217728,"flags":1},{"name":"data","offset_bytes":5440012288,"size_bytes":10194255872,"flags":4}],"layout_sha256":"b1cf27105647e6a8f0424b348ff967241f5117045de66382ab8143164d8a39a2","arithmetic_checks":{"unique_names":true,"non_overlapping":true,"all_offsets_and_sizes_mib_aligned":true,"last_partition_end_bytes":15634268160,"slack_bytes":0},"target_sizes":{"boot_bytes":31457280,"system_bytes":3221225472,"vendor_bytes":335544320,"boot_offset_bytes":1438646272,"system_offset_bytes":2067791872,"vendor_offset_bytes":1581252608},"mpt_metadata":{"version":null,"checksum":null,"raw_table_sha256":null,"sector_size_bytes_from_user_table":512,"partition_addresses_cross_checked_against_user_table":true,"validated_from_raw_device":false,"physical_device_identity_confirmed":false},"writes_performed":false,"repartition_approved":false,"flash_approved":false}''')

class Stop(RuntimeError): pass

def regular(path):
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd); raise Stop(f"not a regular file: {path}")
    return os.fdopen(fd, "rb")

@contextlib.contextmanager
def raw_stream(path):
    with regular(path) as f:
        if f.read(2) == b"\x1f\x8b":
            f.seek(0)
            with gzip.GzipFile(fileobj=f, mode="rb") as g: yield g
        else:
            f.seek(0); yield f

def norm(layout):
    total = layout.get("backup_bytes", layout.get("device_capacity_bytes"))
    mpt = layout.get("mpt_offset", layout.get("mpt_offset_bytes"))
    return total, mpt, layout["partitions"]

def mpt_parse(data, layout, total):
    cap, mpt_off, entries = norm(layout)
    if total != cap or len(data) != 24 + 40*len(entries) or data[:4] != b"MPT\0":
        raise Stop("MPT magic/table length or backup capacity mismatch")
    version = data[4:16].split(b"\0",1)[0].decode("ascii")
    count, stored = struct.unpack_from("<II", data, 16)
    if version != "01.00.00" or count != len(entries): raise Stop("unsupported MPT version/count")
    payload=data[24:]
    words=struct.unpack("<"+"I"*(len(payload)//4),payload)
    calc=(sum(words[:10])*count)&0xffffffff
    if stored != calc: raise Stop("MPT checksum invalid")
    actual=[]
    for i in range(count):
        n,size,off,flags=struct.unpack_from("<16sQQI",payload,i*40)
        actual.append({"name":n.split(b"\0",1)[0].decode("ascii"),"offset_bytes":off,"size_bytes":size,"flags":flags})
    if actual != entries: raise Stop("input MPT differs from old/source layout")
    return {"version":version,"count":count,"checksum":f"{stored:08x}","offset":mpt_off}

def make_mpt(layout):
    _, mpt_off, entries=norm(layout)
    rec=b"".join(struct.pack("<16sQQI4x",p["name"].encode().ljust(16,b"\0"),p["size_bytes"],p["offset_bytes"],p["flags"]) for p in entries)
    words=struct.unpack("<"+"I"*(len(rec)//4),rec)
    checksum=(sum(words[:10])*len(entries))&0xffffffff
    result=b"MPT\0"+b"01.00.00\0\0\0\0"+struct.pack("<II",len(entries),checksum)+rec
    if checksum != 0xf55a57fc: raise Stop("embedded target MPT checksum differs from live readback")
    return mpt_off,result

def check_layouts():
    oldcap,oldmpt,oldlist=norm(SOURCE); newcap,newmpt,newlist=norm(TARGET)
    if oldcap != newcap or oldmpt != newmpt or len(oldlist)!=len(newlist): raise Stop("source/target capacity or MPT geometry differs")
    old={p["name"]:p for p in oldlist}; new={p["name"]:p for p in newlist}
    if [p["name"] for p in oldlist] != [p["name"] for p in newlist]: raise Stop("partition order/name changed; unsupported remap")
    allowed={"boot","system","data"}
    for a,b in zip(oldlist,newlist):
        if a["flags"] != b["flags"]: raise Stop(f"partition flags changed: {a['name']}")
        if a["size_bytes"] != b["size_bytes"] and a["name"] not in allowed: raise Stop(f"unexpected size change: {a['name']}")
    for layout in (SOURCE,TARGET):
        cap,mpt,parts=norm(layout); end=0
        for p in parts:
            if p["offset_bytes"] < end or p["offset_bytes"]+p["size_bytes"]>cap: raise Stop("overlapping/out-of-range partition")
            end=p["offset_bytes"]+p["size_bytes"]
        if end != cap: raise Stop("partition table does not cover declared capacity")
    # Preserve every inter-partition gap at the same relative position.
    for i in range(len(oldlist)-1):
        a,b=oldlist[i],oldlist[i+1]; x,y=newlist[i],newlist[i+1]
        ga=b["offset_bytes"]-a["offset_bytes"]-a["size_bytes"]
        gb=y["offset_bytes"]-x["offset_bytes"]-x["size_bytes"]
        if ga != gb: raise Stop(f"gap size changed after {a['name']}; refusing to discard hidden bytes")
    return old,new

def sha_file(path):
    h=hashlib.sha256()
    with regular(path) as f:
        for b in iter(lambda:f.read(CHUNK),b""): h.update(b)
    return h.hexdigest()

def image_to_raw(src,dst,name,cap):
    if sha_file(src)!=RELEASE_HASHES[name]: raise Stop(f"{name} archive checksum does not match published release")
    h=hashlib.sha256(); n=0; first=b""; ext=b""
    with regular(src) as f:
        magic=f.read(6); f.seek(0); stream=lzma.LZMAFile(f,"rb") if magic==b"\xfd7zXZ\x00" else f
        try:
            with dst.open("xb") as out:
                while True:
                    b=stream.read(CHUNK)
                    if not b: break
                    n+=len(b)
                    if n>cap: raise Stop(f"{name} image larger than target partition")
                    if len(first)<8:first+=b[:8-len(first)]
                    lo=max(1080,n-len(b)); hi=min(1082,n)
                    if lo<hi:ext+=b[lo-(n-len(b)):hi-(n-len(b))]
                    h.update(b);out.write(b)
        finally:
            if stream is not f: stream.close()
    if name=="boot" and first!=b"ANDROID!":raise Stop("boot magic mismatch")
    if name in ("system","vendor") and ext!=b"\x53\xef":raise Stop(f"{name} is not raw ext4")
    return {"bytes":n,"sha256":h.hexdigest(),"zero_pad":cap-n}

def run_tool(argv):
    p=subprocess.run(argv,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    if p.returncode: raise Stop(f"{argv[0]} failed (exit {p.returncode}): {(p.stderr or p.stdout)[-800:]}")
    return p.stdout

def shrink_data(path,target_bytes):
    with path.open("rb") as f:
        f.seek(1080)
        if f.read(2)!=b"\x53\xef":raise Stop("old data is not readable ext4; encrypted/unsupported data will not be truncated")
    # An unclean or damaged filesystem is never force-repaired by this tool.
    run_tool(["e2fsck","-f","-n",str(path)])
    hdr=run_tool(["dumpe2fs","-h",str(path)])
    vals={}
    for line in hdr.splitlines():
        if ":" in line:
            k,v=line.split(":",1); vals[k.strip()]=v.strip()
    try: block_size=int(vals["Block size"]); old_blocks=int(vals["Block count"])
    except (KeyError,ValueError) as e:raise Stop("cannot read ext4 block geometry") from e
    if target_bytes%block_size:raise Stop("target data size is not a whole number of ext4 blocks")
    wanted=target_bytes//block_size
    if wanted>=old_blocks:
        os.truncate(path,target_bytes)
    else:
        run_tool(["resize2fs",str(path),str(wanted)])
        run_tool(["e2fsck","-f","-n",str(path)])
        hdr2=run_tool(["dumpe2fs","-h",str(path)])
        found=False
        for line in hdr2.splitlines():
            if line.startswith("Block count:"):
                found=True
                if int(line.split(":",1)[1].strip())>wanted:raise Stop("ext4 shrink did not fit target data partition")
        if not found:raise Stop("cannot verify resized ext4 block count")
        os.truncate(path,target_bytes)
    return {"filesystem":"ext4","block_size":block_size,"old_blocks":old_blocks,"target_bytes":target_bytes,"filesystem_resized":wanted<old_blocks}

def prepare_input(input_path, work, old):
    data=old["data"]; vendor=old["vendor"]
    datafile=work/"data.old.img"; vendfile=work/"vendor.stock.img"
    mpt_off=norm(SOURCE)[1]; mpt_size=24+40*len(SOURCE["partitions"]); mt=bytearray(); total=0; whole=hashlib.sha256()
    with raw_stream(input_path) as s:
        while True:
            b=s.read(CHUNK)
            if not b:break
            whole.update(b)
            for p,path in ((data,datafile),(vendor,vendfile)):
                lo=max(p["offset_bytes"],total); hi=min(p["offset_bytes"]+p["size_bytes"],total+len(b))
                if lo<hi:
                    mode="ab" if path.exists() else "wb"
                    with path.open(mode) as out:out.write(b[lo-total:hi-total])
            lo=max(mpt_off,total);hi=min(mpt_off+mpt_size,total+len(b))
            if lo<hi:mt.extend(b[lo-total:hi-total])
            total+=len(b)
            if total>norm(SOURCE)[0]:raise Stop("backup expands beyond expected capacity")
    source_mpt=mpt_parse(bytes(mt),SOURCE,total)
    if datafile.stat().st_size!=data["size_bytes"] or vendfile.stat().st_size!=vendor["size_bytes"]:raise Stop("partition extraction truncated")
    return datafile,vendfile,{"raw_bytes":total,"raw_sha256":whole.hexdigest(),"source_mpt":source_mpt}

def check_data_policy(vendor_img):
    # Fail closed when stock fstab is unavailable or requests block/file encryption.
    text=run_tool(["debugfs","-R","cat /etc/fstab.amlogic",str(vendor_img)])
    row=None
    for line in text.splitlines():
        f=line.split("#",1)[0].split()
        if len(f)>=5 and f[1]=="/data":row=f;break
    if row is None or row[2]!="ext4":raise Stop("stock vendor fstab does not confirm ext4 /data policy")
    flags=row[4].split(",")
    forbidden={"forceencrypt","forcefdeorfbe","fileencryption","metadata_encryption","encryptable","keydirectory"}
    for flag in flags:
        if flag.split("=",1)[0] in forbidden:raise Stop(f"/data encryption policy {flag!r}; refusing automatic resize")
    return {"fstab":"/etc/fstab.amlogic","filesystem":"ext4","encryption_flags":"none detected"}

def emit_file(gz,path,size,h,label,segments):
    start=h["pos"]; d=hashlib.sha256(); n=0
    with path.open("rb") as f:
        while n<size:
            want=min(CHUNK,size-n)
            b=f.read(want)
            if not b:
                if label == "partition:data":raise Stop("resized data image is shorter than target geometry")
                b=bytes(want)
            gz.write(b);d.update(b);n+=len(b)
    h["pos"]+=n;segments.append({"name":label,"offset":start,"size":n,"sha256":d.hexdigest()})

def emit_source(gz,src,size,h,label,segments,patch=None):
    start=h["pos"];d=hashlib.sha256();n=0
    while n<size:
        b=src.read(min(CHUNK,size-n))
        if not b:raise Stop("truncated source while remapping")
        if patch:
            patchoff,payload=patch;lo=max(patchoff,start+n);hi=min(patchoff+len(payload),start+n+len(b))
            if lo<hi:
                bb=bytearray(b);bb[lo-(start+n):hi-(start+n)]=payload[lo-patchoff:hi-patchoff];b=bytes(bb)
        gz.write(b);d.update(b);n+=len(b)
    h["pos"]+=n;segments.append({"name":label,"offset":start,"size":n,"sha256":d.hexdigest()})

def skip_source(src,n):
    while n:
        b=src.read(min(CHUNK,n))
        if not b:raise Stop("truncated source while skipping old partition")
        n-=len(b)

def update_embedded_dtb(raw_image):
    """Regenerate all reserved-partition DTB partition nodes from the target EPT."""
    if not shutil.which("ampart"):
        raise Stop("ampart is required to update/verify the reserved multi-DTB entries")
    run_tool(["ampart", "--content", "disk", "--strict-device", "--mode", "etod", str(raw_image)])
    report = run_tool(["ampart", "--content", "disk", "--strict-device", "--mode", "webreport", str(raw_image)])
    # The reserved DTB contains three board entries. Require every one to expose
    # the target sizes; otherwise never publish a mismatched disk image.
    boots = len(re.findall(r"\bboot\s+1e00000\s+\(\s*30\.00M\)", report))
    systems = len(re.findall(r"\bsystem\s+c0000000\s+\(\s*3\.00G\)", report))
    if boots < 3 or systems < 3:
        raise Stop(f"ampart did not verify all 3 DTBs at boot=30MiB/system=3GiB (boot={boots}, system={systems})")
    return {"method": "ampart-etod", "multi_dtb_entries_verified": 3,
            "boot_bytes": 31457280, "system_bytes": 3221225472}

def patch_embedded_dtb(gzip_image, workdir):
    """Patch DTB nodes in a scratch raw copy, then replace gzip_image atomically."""
    raw = workdir / (gzip_image.name + ".dtb.raw")
    compressed = workdir / (gzip_image.name + ".dtb.gz.partial")
    if raw.exists() or compressed.exists():
        raise Stop("refusing to overwrite DTB patch temporary files")
    try:
        with raw.open("xb") as out, raw_stream(gzip_image) as src:
            shutil.copyfileobj(src, out, length=CHUNK)
            out.flush(); os.fsync(out.fileno())
        if raw.stat().st_size != norm(TARGET)[0]:
            raise Stop("scratch raw image size mismatch before DTB update")
        dtb_report = update_embedded_dtb(raw)
        with raw.open("rb") as src, compressed.open("xb") as out:
            with gzip.GzipFile(filename="", mode="wb", fileobj=out, compresslevel=1, mtime=0) as gz:
                shutil.copyfileobj(src, gz, length=CHUNK)
            out.flush(); os.fsync(out.fileno())
        # Validate the new gzip stream before replacing the first candidate.
        with raw_stream(compressed) as verify:
            total = 0
            while True:
                block = verify.read(CHUNK)
                if not block: break
                total += len(block)
            if total != norm(TARGET)[0]:
                raise Stop("DTB-patched gzip readback size mismatch")
        os.replace(compressed, gzip_image)
        return dtb_report
    finally:
        raw.unlink(missing_ok=True)
        compressed.unlink(missing_ok=True)

def build(input_path,outpath,old,new,images,dataimg,mpt_bytes,source_bytes,source_identity):
    if not outpath.name.endswith(".img.gz") or not outpath.parent.is_dir():raise Stop("output must be a new .img.gz in an existing directory")
    report_path=outpath.with_name(outpath.name+".REPORT.json");sums_path=outpath.with_name(outpath.name+".SHA256SUMS")
    partial=outpath.with_name(outpath.name+".partial");segments=[];h={"pos":0}
    report_partial=report_path.with_name(report_path.name+".partial");sums_partial=sums_path.with_name(sums_path.name+".partial")
    if any(p.exists() or p.is_symlink() for p in (outpath,report_path,sums_path,partial,report_partial,sums_partial)):
        raise Stop("refusing to overwrite existing output/report/partial")
    try:
      with partial.open("xb") as rawout:
       with gzip.GzipFile(filename="",mode="wb",fileobj=rawout,compresslevel=1,mtime=0) as gz:
        with raw_stream(input_path) as src:
         oldlist=SOURCE["partitions"];newlist=TARGET["partitions"]
         for i,(a,b) in enumerate(zip(oldlist,newlist)):
          gap=a["offset_bytes"]-(oldlist[i-1]["offset_bytes"]+oldlist[i-1]["size_bytes"]) if i else a["offset_bytes"]
          newgap=b["offset_bytes"]-(newlist[i-1]["offset_bytes"]+newlist[i-1]["size_bytes"]) if i else b["offset_bytes"]
          if gap!=newgap:raise Stop("partition gaps differ")
          if gap:emit_source(gz,src,gap,h,"gap-before-"+a["name"],segments)
          name=a["name"]
          if name in images:
              skip_source(src,a["size_bytes"]);emit_file(gz,images[name],b["size_bytes"],h,"partition:"+name,segments)
          elif name=="data":
              skip_source(src,a["size_bytes"]);emit_file(gz,dataimg,b["size_bytes"],h,"partition:data",segments)
          else:
              if a["size_bytes"]!=b["size_bytes"]:raise Stop("unhandled partition size change")
              patch=(norm(TARGET)[1],mpt_bytes) if name=="reserved" else None
              emit_source(gz,src,a["size_bytes"],h,"partition:"+name,segments,patch)
         if h["pos"]!=norm(TARGET)[0]:raise Stop("remapped output does not equal target eMMC capacity")
      dtb_report = patch_embedded_dtb(partial, outpath.parent)
      # Full decompression validates gzip CRC and each relocated segment.
      hashes={x["name"]:hashlib.sha256() for x in segments};total=0;whole=hashlib.sha256();mpt=bytearray();mptoff=norm(TARGET)[1];mptsize=len(mpt_bytes)
      with raw_stream(partial) as stream:
       while True:
        b=stream.read(CHUNK)
        if not b:break
        whole.update(b)
        for seg in segments:
         lo=max(seg["offset"],total);hi=min(seg["offset"]+seg["size"],total+len(b))
         if lo<hi:hashes[seg["name"]].update(b[lo-total:hi-total])
        lo=max(mptoff,total);hi=min(mptoff+mptsize,total+len(b))
        if lo<hi:mpt.extend(b[lo-total:hi-total])
        total+=len(b)
      if total!=norm(TARGET)[0]:raise Stop("output raw size mismatch")
      for seg in segments:
       # reserved is intentionally rewritten by ampart-etod; its MPT and all
       # three DTB partition tables are validated independently below.
       if seg["name"] == "partition:reserved": continue
       if hashes[seg["name"]].hexdigest()!=seg["sha256"]:raise Stop("output readback mismatch: "+seg["name"])
      target_report=mpt_parse(bytes(mpt),TARGET,total)
      current=os.stat(input_path,follow_symlinks=False)
      if (current.st_ino,current.st_size,current.st_mtime_ns,current.st_ctime_ns)!=source_identity:
       raise Stop("source backup changed while the new dump was being built")
      outsha=sha_file(partial)
      report={"status":"created-unverified-on-device","output":str(outpath),"output_sha256":outsha,"target_mpt":target_report,"embedded_dtb":dtb_report,"input":source_bytes,"segments_verified":len(segments)-1,"data_filesystem_shrunk_on_temporary_copy":source_bytes["data_resize"]["filesystem_resized"],"source_modified":False,"device_written":False,"device_tested":False,"ready_for_flash":False}
      report_partial.write_text(json.dumps(report,indent=2)+"\n")
      sums_partial.write_text(f"{outsha}  {outpath.name}\n")
      published=[]
      try:
       for part,dest in ((partial,outpath),(report_partial,report_path),(sums_partial,sums_path)):
        os.link(part,dest);published.append(dest);part.unlink()
      except Exception:
       for dest in published:dest.unlink(missing_ok=True)
       raise
      return report
    except Exception:
      for p in (partial,report_partial,sums_partial):p.unlink(missing_ok=True)
      raise

def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument("--input",type=Path,required=True);p.add_argument("--boot",type=Path,required=True);p.add_argument("--vendor",type=Path,required=True);p.add_argument("--system",type=Path,required=True)
 p.add_argument("--build",action="store_true");p.add_argument("--output",type=Path)
 a=p.parse_args()
 if a.build and not a.output:p.error("--output required with --build")
 try:
  old,new=check_layouts()
  st=os.stat(a.input,follow_symlinks=False)
  if not stat.S_ISREG(st.st_mode):raise Stop("backup input must be a regular file, never /dev or symlink")
  source_identity=(st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
  for key,path in (("boot",a.boot),("vendor",a.vendor),("system",a.system)):
   if sha_file(path)!=RELEASE_HASHES[key]:raise Stop(f"{key} release SHA-256 mismatch")
  if not shutil.which("e2fsck") or not shutil.which("resize2fs") or not shutil.which("dumpe2fs") or not shutil.which("debugfs"):
   raise Stop("install e2fsprogs (e2fsck, resize2fs, dumpe2fs, debugfs) first")
  if a.build and not shutil.which("ampart"):
   raise Stop("ampart is required to rewrite and verify all reserved multi-DTB partition nodes")
  outdir=a.output.parent if a.output else Path("/ddbr")
  if not outdir.is_dir():raise Stop("working/output directory does not exist")
  need=norm(SOURCE)[0]+old["data"]["size_bytes"]+sum(new[k]["size_bytes"] for k in ("boot","vendor","system"))+1024**3
  if a.build: need += norm(TARGET)[0]+1024**3  # scratch raw image for offline ampart DTB update
  if shutil.disk_usage(outdir).free<need:raise Stop(f"need at least {need} free bytes on work/output filesystem")
  with tempfile.TemporaryDirectory(prefix="emmc-remap-",dir=outdir) as td:
   work=Path(td);datafile,vendorfile,backup_report=prepare_input(a.input,work,old)
   # Prepare and verify candidate images in temp files.
   image_paths={};image_info={}
   for name,path in (("boot",a.boot),("vendor",a.vendor),("system",a.system)):
    dest=work/(name+".img");image_info[name]=image_to_raw(path,dest,name,new[name]["size_bytes"]);image_paths[name]=dest
   policy=check_data_policy(vendorfile)
   data_info=shrink_data(datafile,new["data"]["size_bytes"])
   mptoff,mptbytes=make_mpt(TARGET)
   source_bytes={**backup_report,"data_policy":policy,"data_resize":data_info}
   if not a.build:
    print(json.dumps({"status":"preflight-passed-no-output-created","input":backup_report,"target_mpt_checksum":struct.unpack_from("<I",mptbytes,20)[0],"replacement_images":image_info,"data":data_info,"device_written":False,"ready_for_flash":False},indent=2));return 0
   report=build(a.input,a.output,old,new,image_paths,datafile,mptbytes,source_bytes,source_identity)
   print(json.dumps(report,indent=2));return 0
 except (Stop,OSError,EOFError,gzip.BadGzipFile,lzma.LZMAError,subprocess.SubprocessError,struct.error) as e:
  print("STOPPED:",e,file=sys.stderr);print("No device write; no partial final image.",file=sys.stderr);return 2

if __name__=="__main__":raise SystemExit(main())
