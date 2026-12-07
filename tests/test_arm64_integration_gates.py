"""Offline source/DT/size safety checks; no GPU or device test."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import struct
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]

def load(name, filename):
    spec=importlib.util.spec_from_file_location(name, ROOT/'tools'/filename)
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    return m

gpu=load('gpu_prep','prepare_mali_arm64.py')
dt=load('dt_audit','audit_stock_arm64_board.py')
context=load('ref_context','prepare_arm64_reference_context.py')


def fdt(properties):
    names=b'';body=struct.pack('>I',1)+b'\0'*4
    for name,data in properties:
        offset=len(names);names+=name.encode()+b'\0'
        body+=struct.pack('>III',3,len(data),offset)+data+b'\0'*((-len(data))%4)
    body+=struct.pack('>II',2,9)
    offset=56
    return struct.pack('>10I',0xd00dfeed,offset+len(body)+len(names),offset,offset+len(body),40,17,16,0,len(names),len(body))+b'\0'*16+body+names


class IntegrationGateTests(unittest.TestCase):
    def test_fdt_values_preserved_without_assuming_cell_address_width(self):
        nodes=dt.parse_fdt(fdt([('compatible',b'arm,mali-450\0'),('reg',struct.pack('>4I',0,0xd00c0000,0,0x40000))]))
        self.assertEqual(dt.strings(nodes['/']['compatible']),['arm,mali-450'])
        self.assertEqual(len(nodes['/']['reg']),16)

    def test_fdt_malformed_and_duplicate_properties_rejected(self):
        for data in (b'bad',fdt([('compatible',b'x\0'),('compatible',b'y\0')]),fdt([])[:-2]):
            with self.assertRaises(ValueError):dt.parse_fdt(data)

    def test_published_stock_evidence_is_not_board_or_gpu_approval(self):
        e=json.loads((ROOT/'ports/android10-arm64/stock-board-evidence.json').read_text())
        self.assertEqual(len(e['dtbs']),3)
        self.assertFalse(e['active_dtb_identified'])
        self.assertFalse(e['board_install_approved'])
        self.assertFalse(e['raw_dtb_or_config_published'])
        for variant in e['dtbs']:
            gpu_nodes=[n for n in variant['hardware_nodes'] if 'gpu' in n['roles']]
            self.assertTrue(any('arm,mali-450' in n['compatible'] for n in gpu_nodes))
            for node in variant['hardware_nodes']:
                self.assertNotIn('serial-number',node)
                self.assertNotIn('mac-address',node)
                self.assertTrue(node['source_match_is_not_runtime_validation'])

    def test_gpu_prepare_checks_all_source_hashes_before_writing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);source=root/'src';source.mkdir()
            files={'mali/.version':b'r8p0-01rel0\n','mali/Kbuild':b'# source\nobj-m += mali.o\n# Get subversion revision number\nold metadata\n','mali/linux/license/gpl/mali_kernel_license.h':b'GPL fixture','utgard/platform/Kbuild.amlogic':b'# fixture'}
            hashes={}
            for name,data in files.items():
                p=source/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data)
                hashes[name]=hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()
            profile={'files_git_blob_sha1':hashes,'commit':'fixture'}
            report=gpu.prepare(source,root/'out',profile,[])
            self.assertFalse(report['hardware_tested'])
            self.assertIn('-Werror=pointer-to-int-cast',(root/'out/Kbuild').read_text())
            self.assertNotIn('old metadata',(root/'out/Kbuild').read_text())
            self.assertTrue((root/'out/linux/license/gpl/mali_kernel_license.h').exists())
            (source/'mali/.version').write_text('wrong')
            with self.assertRaisesRegex(ValueError,'blob mismatch'):gpu.prepare(source,root/'out2',profile,[])
            self.assertFalse((root/'out2').exists())

    def test_reference_extract_is_hash_pinned_and_never_extracts_unselected_members(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);p=root/'ref.tar.gz'
            files={'Image':b'fixture','Module.symvers':b'exports','kernel-config':b'config','../escape':b'no'}
            with tarfile.open(p,'w:gz') as t:
                for name,data in files.items():
                    m=tarfile.TarInfo('./'+name);m.size=len(data);t.addfile(m,io.BytesIO(data))
            fp=lambda n:{'size_bytes':len(files[n]),'sha256':hashlib.sha256(files[n]).hexdigest()}
            evidence={'verification':{'Image':fp('Image'),'Module.symvers':fp('Module.symvers'),'kernel_config':fp('kernel-config'),'kernel_release':'fixture'}}
            self.assertTrue(context.extract(p,root/'out',evidence)['all_reference_hashes_match'])
            self.assertFalse((root/'escape').exists())
            evidence['verification']['Image']['sha256']='0'*64
            with self.assertRaisesRegex(ValueError,'hash mismatch'):context.extract(p,root/'bad',evidence)
            self.assertFalse((root/'bad').exists())

    def test_compression_fit_is_explicitly_not_boot_compatibility(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);image=root/'Image';data=bytearray(1024*1024);data[56:60]=b'ARMd';image.write_bytes(data)
            result=context.compression_probe(image,root/'Image.gz',{'page_size':2048,'ramdisk_bytes':4096,'second_bytes':2048,'partition_bytes':16777216})
            self.assertTrue(result['roundtrip_verified'])
            self.assertTrue(result['size_model_fits'])
            self.assertFalse(result['loader_protocol_verified'])
            self.assertFalse(result['boot_image_created'])
            self.assertFalse(result['flash_approved'])

if __name__=='__main__':unittest.main()
