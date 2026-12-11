#!/usr/bin/env python3
"""Bounded, non-executing DEX member index for a legacy Settings API comparison.

Export only class/member descriptors, not string literals from firmware.
This does not emulate ART, hidden API policy, resource loading or access checks.
"""
import io
import re
import struct
import zipfile

MAX_DEX=128*1024**2

class DexIndex:
    def __init__(self,data):
        self.data=data
        if len(data)<112 or len(data)>MAX_DEX or not re.fullmatch(rb'dex\n0(?:35|37|38|39)\x00',data[:8]):
            raise ValueError('Unsupported or oversized DEX')
        if self.u32(32)!=len(data) or self.u32(40)!=0x12345678:
            raise ValueError('Invalid DEX length or endianness')
        n,o=self.table(56,4)
        self.strings=[self.string(self.u32(o+i*4)) for i in range(n)]
        n,o=self.table(64,4)
        self.types=[self.item(self.strings,self.u32(o+i*4)) for i in range(n)]
        n,o=self.table(72,12)
        self.protos=[]
        for i in range(n):
            _,ret,args=struct.unpack_from('<III',data,o+12*i)
            self.protos.append('('+''.join(self.type_list(args))+')'+self.item(self.types,ret))
        n,o=self.table(80,8)
        self.fields=[]
        for i in range(n):
            ci,ti,ni=struct.unpack_from('<HHI',data,o+8*i)
            self.fields.append((self.item(self.types,ci),self.item(self.strings,ni),self.item(self.types,ti)))
        n,o=self.table(88,8)
        self.methods=[]
        for i in range(n):
            ci,pi,ni=struct.unpack_from('<HHI',data,o+8*i)
            self.methods.append((self.item(self.types,ci),self.item(self.strings,ni),self.item(self.protos,pi)))
        n,o=self.table(96,32)
        self.classes={}
        for i in range(n):
            ci,flags,super_idx,interfaces,_,_,class_data,_=struct.unpack_from('<8I',data,o+32*i)
            name=self.item(self.types,ci)
            if name in self.classes:raise ValueError('Duplicate class in one DEX')
            model={'parent':None if super_idx==0xffffffff else self.item(self.types,super_idx),
                   'interfaces':self.type_list(interfaces),'methods':set(),'fields':set(), 'flags':flags}
            if class_data:
                sizes=[];p=class_data
                for _ in range(4):
                    count,p=self.uleb(p)
                    if count>2000000:raise ValueError('Oversized class data table')
                    sizes.append(count)
                for section,count in enumerate(sizes):
                    idx=0
                    for _ in range(count):
                        diff,p=self.uleb(p);idx+=diff
                        access,p=self.uleb(p)
                        if section<2:
                            member=self.item(self.fields,idx);key='fields'
                        else:
                            member=self.item(self.methods,idx);key='methods'
                            _,p=self.uleb(p)  # code_off: do not execute or disassemble
                        if member[0]!=name:raise ValueError('Class data member owner mismatch')
                        model[key].add((member[1],member[2]))
            self.classes[name]=model

    @staticmethod
    def item(items,index):
        if not 0<=index<len(items):raise ValueError('DEX index outside table')
        return items[index]

    def u32(self,offset):
        if offset<0 or offset+4>len(self.data):raise ValueError('DEX word outside file')
        return struct.unpack_from('<I',self.data,offset)[0]

    def table(self,offset,width):
        count=self.u32(offset);start=self.u32(offset+4)
        if count>2000000 or start+count*width>len(self.data):raise ValueError('DEX table outside file')
        return count,start

    def uleb(self,offset):
        value=0
        for i in range(5):
            if offset>=len(self.data):raise ValueError('Truncated DEX ULEB')
            b=self.data[offset];offset+=1
            if i==4 and b>15:raise ValueError('Overflow DEX ULEB')
            value|=(b&127)<<(7*i)
            if not b&128:return value,offset
        raise ValueError('Overlong DEX ULEB')

    def string(self,offset):
        _,offset=self.uleb(offset)
        end=self.data.find(b'\x00',offset)
        if end<0:raise ValueError('Unterminated DEX string')
        return self.data[offset:end].decode('utf-8',errors='replace')

    def type_list(self,offset):
        if not offset:return []
        n=self.u32(offset)
        if n>65535 or offset+4+n*2>len(self.data):raise ValueError('Invalid DEX type list')
        return [self.item(self.types,struct.unpack_from('<H',self.data,offset+4+i*2)[0]) for i in range(n)]


def read_dex_zip(data):
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for entry in z.infolist():
            if re.fullmatch(r'classes[0-9]*\.dex',entry.filename):
                if entry.file_size>MAX_DEX:raise ValueError('Oversized ZIP DEX')
                yield DexIndex(z.read(entry))


def resolves(models,owner,kind,signature,seen=None):
    """Conservative hierarchy lookup; private/hidden access is a separate gate."""
    # ART arrays have implicit public clone plus Object methods; they are not
    # ordinary class_defs and must not be reported as absent framework classes.
    if owner.startswith('['):
        if kind=='methods' and signature==('clone','()Ljava/lang/Object;'):return True
        return resolves(models,'Ljava/lang/Object;',kind,signature,seen)
    if seen is None:seen=set()
    if owner in seen:return False
    seen.add(owner)
    model=models.get(owner)
    if model is None:return False
    if signature in model[kind]:return True
    if kind=='methods' and signature[0] in ('<init>','<clinit>'):return False
    for parent in ([model['parent']] if model['parent'] else [])+model['interfaces']:
        if resolves(models,parent,kind,signature,seen):return True
    return False


def compare(app_indexes,framework_models):
    own={};methods=set();fields=set();types=set()
    for dex in app_indexes:
        own.update(dex.classes);methods.update(dex.methods);fields.update(dex.fields)
        types.update(t.lstrip('[') for t in dex.types if t.lstrip('[').startswith('L'))
    models={**framework_models,**own}
    result={'app_class_count':len(own),'framework_class_count':len(framework_models),
            'missing_classes':sorted(types-models.keys()),'missing_methods':[],'missing_fields':[],
            'scope':'DEX ID references against selected bootclasspath definitions with superclass/interface lookup',
            'reference_existence_is_not_runtime_reachability':True,'access_flags_and_hidden_api_policy_checked':False,
            'member_resolution_is_not_runtime_test':True}
    for kind,refs in (('methods',methods),('fields',fields)):
        for owner,name,desc in sorted(refs):
            if not resolves(models,owner,kind,(name,desc)):
                result['missing_'+kind].append({'class':owner,'name':name,'descriptor':desc,'declaring_class_missing':owner not in models})
    return result
