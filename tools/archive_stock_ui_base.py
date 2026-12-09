#!/usr/bin/env python3
"""Verify and inventory ONLY stock system; prepare public Release assets, never flash."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

SIZE = 1610612736
MD5 = '2823e2be84407dd6e48419cea1b2ad5e'


def hashes(path):
    a=hashlib.md5();b=hashlib.sha256();size=0
    with path.open('rb') as f:
        while True:
            block=f.read(4*1024**2)
            if not block:break
            a.update(block);b.update(block);size+=len(block)
    return size,a.hexdigest(),b.hexdigest()


def debug(image,command):
    r=subprocess.run(['debugfs','-R',command,str(image)],capture_output=True,timeout=120,check=True)
    return r.stdout


def entries(image,path):
    out=[]
    for line in debug(image,'ls -p '+path).decode(errors='replace').splitlines():
        f=line.split('/')
        if len(f)>5 and re.fullmatch(r'[A-Za-z0-9_.+-]+',f[5]) and f[5] not in ('.','..'):
            out.append(f[5])
    return out


def apk_facts(text):
    facts={}
    for name,pattern in (
        ('package',r"(?m)^package: name='([^']+)'"),
        ('version_name',r"(?m)^package: .*versionName='([^']*)'"),
        ('min_sdk',r"(?m)^(?:sdkVersion|minSdkVersion):'([0-9]+)'"),
        ('target_sdk',r"(?m)^targetSdkVersion:'([0-9]+)'"),
        ('launchable_activity',r"(?m)^launchable-activity: name='([^']+)'")):
        match=re.search(pattern,text)
        if match:facts[name]=match[1][:160]
    return facts


def archive(image,output):
    size,md5,sha=hashes(image)
    if (size,md5)!=(SIZE,MD5):raise ValueError('Not the expected original stock system')
    if output.exists():raise ValueError('Use a new asset directory')
    output.mkdir(parents=True)
    report={'scope':'Original stock system archival and bounded APK inventory. NOT a customized or flash-tested image.',
            'original_system_unchanged':True,'input_bytes':size,'input_md5':md5,'input_sha256':sha,
            'device_written':False,'stock_system_customized':False,'ready_for_flash':False,'apks':[]}
    with tempfile.TemporaryDirectory() as tmp:
        apk=Path(tmp)/'app.apk'
        for root in ('/app','/priv-app','/system/app','/system/priv-app'):
            for child in entries(image,root):
                base=root+'/'+child
                paths=[base] if child.endswith('.apk') else [base+'/'+n for n in entries(image,base) if n.endswith('.apk')]
                for path in paths:
                    info=debug(image,'stat '+path)
                    sizes=re.findall(rb'\bSize:\s*([0-9]+)',info)
                    if not sizes or int(sizes[0])>200*1024**2:
                        report['apks'].append({'path':path,'metadata_skipped':True});continue
                    apk.write_bytes(debug(image,'cat '+path))
                    r=subprocess.run(['aapt','dump','badging',str(apk)],capture_output=True,timeout=120)
                    row={'path':path,'bytes':apk.stat().st_size,'sha256':hashes(apk)[2]}
                    if r.returncode==0:row.update(apk_facts(r.stdout.decode(errors='replace')))
                    else:row['badging_failed']=True
                    report['apks'].append(row)
                    apk.unlink()
    target=output/'stock-system-original.img.gz'
    with image.open('rb') as source,target.open('xb') as f:
        with gzip.GzipFile(filename='',fileobj=f,mode='wb',compresslevel=6,mtime=0) as g:
            shutil.copyfileobj(source,g,4*1024**2)
    h=hashlib.sha256();count=0
    with gzip.open(target,'rb') as g:
        while True:
            b=g.read(4*1024**2)
            if not b:break
            count+=len(b);h.update(b)
    if (count,h.hexdigest())!=(size,sha):raise ValueError('Archive round-trip mismatch')
    if hashes(image)!=(size,md5,sha):raise ValueError('Source changed during inventory')
    compressed=hashes(target)
    report.update(gzip_sha256=compressed[2],gzip_bytes=compressed[0],apk_count=len(report['apks']))
    (output/'stock-ui-base-inventory.json').write_text(json.dumps(report,indent=2)+'\n')
    (output/'SHA256SUMS').write_text(compressed[2]+'  '+target.name+'\n')
    print(json.dumps({k:v for k,v in report.items() if k!='apks'}))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--image',required=True,type=Path);p.add_argument('--output',required=True,type=Path)
    a=p.parse_args();archive(a.image,a.output)
