#!/usr/bin/env python3
"""Repack a stock-compatible P291 boot image with the freshly built ARM64 kernel and DTB.

Preserves the stock ramdisk byte-for-byte and does not alter fstab, vendor, or device storage.
"""
import argparse, hashlib, json, struct, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
from prepare_p291_usb_boot import _boot_sections, _pack_boot, digest
from repack_android10_arm64_dtb import replace_multi_dtb, parse_fdt

def main():
 p=argparse.ArgumentParser(); p.add_argument('--template',type=Path,required=True); p.add_argument('--kernel',type=Path,required=True); p.add_argument('--dtb',type=Path,required=True); p.add_argument('--output',type=Path,required=True); p.add_argument('--report',type=Path,required=True); a=p.parse_args()
 stock=a.template.read_bytes(); parts=_boot_sections(stock); dtb=a.dtb.read_bytes(); tree=parse_fdt(dtb)
 root=tree.get('/')
 if root is None or root.get('amlogic-dt-id',b'').rstrip(b'\0') != b'gxlx2_p291_2g': raise SystemExit('DTB selector is not gxlx2_p291_2g')
 nodes={k:v for k,v in tree.items()}
 secos=nodes.get('/reserved-memory/linux,secos')
 if secos is not None and secos.get('status',b'').rstrip(b'\0') not in (b'disabled',b'disable'):
  raise SystemExit('linux,secos node is not disabled')
 wd=nodes.get('/watchdog@0xffd0f0d0')
 if wd is None or len(wd.get('reg',b'')) != 16: raise SystemExit('watchdog reg is not a 64-bit address/size pair')
 rp=nodes.get('/reserved-memory/ramoops@0x07400000')
 if rp is None or rp.get('status',b'').rstrip(b'\0') != b'okay': raise SystemExit('ramoops is not enabled')
 # Replace the selected selector's FDT while preserving all other multi-DTB entries.
 from repack_android10_arm64_dtb import _round_page, PAGE_SIZE
 _, recs=__import__('repack_android10_arm64_dtb').parse_multi_dtb(parts['second'])
 target=[r for r in recs if r['ids']==('gxlx2','p291','2g')][0]
 cursor=_round_page(12+len(recs)*56,PAGE_SIZE); out=bytearray(cursor); out[:12+len(recs)*56]=parts['second'][:12+len(recs)*56]
 for r in recs:
  block=(dtb+b'\0'*(_round_page(len(dtb),PAGE_SIZE)-len(dtb))) if r is target else r['blob']
  rr=bytearray(r['record']); struct.pack_into('<II',rr,48,cursor,len(block)); out[12+r['index']*56:12+(r['index']+1)*56]=rr; out.extend(block); cursor+=len(block)
 kernel=a.kernel.read_bytes()
 if not kernel.startswith(b'\x1f\x8b'): raise SystemExit('built Image.gz is not gzip compressed')
 result,used=_pack_boot(stock,kernel,parts['ramdisk'],bytes(out))
 a.output.parent.mkdir(parents=True,exist_ok=True); a.output.write_bytes(result)
 checked=_boot_sections(result)
 for key,expected in [('kernel',kernel),('ramdisk',parts['ramdisk']),('second',bytes(out))]:
  actual=checked[key]
  if actual!=expected: raise SystemExit(f'{key} readback failed: expected {len(expected)} {digest(expected)}, actual {len(actual)} {digest(actual)}')
 report={'format':'Android boot v1 ARM64; page_size=2048','kernel_release':'4.9.337','boot_bytes':len(result),'used_padded_bytes':used,'kernel':{'bytes':len(kernel),'sha256':digest(kernel)},'ramdisk':{'bytes':len(parts['ramdisk']),'sha256':digest(parts['ramdisk']),'preserved_stock':True},'dtb':{'bytes':len(dtb),'sha256':digest(dtb),'selector':['gxlx2','p291','2g']},'multi_dtb_other_entries_preserved':True,'readback_verified':True,'fstab_modified':False,'vendor_modified':False,'device_written':False}
 a.report.parent.mkdir(parents=True,exist_ok=True); a.report.write_text(json.dumps(report,indent=2)+'\n')
if __name__=='__main__': main()
