"""Offline source/DT/size safety checks; no GPU or device test."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import struct
import subprocess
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

    def test_stock_gpu_shape_and_clock_registration_are_not_lost(self):
        e=json.loads((ROOT/'ports/android10-arm64/stock-board-evidence.json').read_text())
        for variant in e['dtbs']:
            nodes=variant['hardware_nodes']
            gpu_node=next(n for n in nodes if 'gpu' in n['roles'])
            shape=gpu_node['utgard_platform_shape']
            self.assertEqual(shape['num_of_pp'],2)
            self.assertEqual(shape['stock_def_clock'],3)
            self.assertTrue(shape['def_clock_alias_patch_required'])
            self.assertEqual(len(shape['dvfs_entries']),6)
            self.assertTrue(all(n['phandle_resolved'] and n['required_dvfs_properties_present'] for n in shape['dvfs_entries']))
            clock=next(n for n in nodes if 'amlogic,gxl-clkc' in n['compatible'])
            self.assertTrue(clock['reference_compatible_registration_candidates']['amlogic,gxl-clkc'])
            for n in nodes:
                for compatible,paths in n['reference_compatible_registration_candidates'].items():
                    if 'meson-gxlx-' in compatible and 'pinctrl' in compatible:self.assertEqual(paths,[])

    def test_gpu_edits_have_bounded_preconditions_and_real_error_returns(self):
        edits=json.loads((ROOT/'ports/android10-arm64/gpu/source-edits.json').read_text())
        self.assertEqual(len(edits),5)
        self.assertTrue(all(e['count'] in (1,2) and e['old'] != e['new'] for e in edits))
        alias=next(e for e in edits if 'Older GX' in e['new'])
        self.assertIn('"def_clock"',alias['new'])
        self.assertIn('"def_clk"',alias['new'])
        for name in ('platform_gx.c','meson_main2.c'):
            patch=next(e for e in edits if e['file'].endswith(name))
            self.assertTrue('return ret;' in patch['new'] or 'return err;' in patch['new'])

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

    def test_gpu_final_evidence_is_crc_verified_but_never_runtime_approval(self):
        evidence=json.loads((ROOT/'ports/android10-arm64/gpu/evidence.json').read_text())
        self.assertEqual(evidence['conclusion'],'success')
        self.assertEqual(evidence['run_id'],47801703035)
        self.assertEqual(evidence['source_edits_sha256'],hashlib.sha256((ROOT/'ports/android10-arm64/gpu/source-edits.json').read_bytes()).hexdigest())
        result=evidence['verification']
        self.assertEqual((result['elf_bits'],result['machine']),(64,'EM_AARCH64'))
        self.assertTrue(result['kernel_symbol_crcs_match'])
        self.assertIn('of:N*T*Carm,mali-450',result['aliases'])
        self.assertEqual(result['versioned_symbol_count'],result['checked_kernel_import_count']+1)
        for flag in ('hardware_tested','board_install_approved','android10_graphics_verified','egl64_runtime_verified'):
            self.assertIs(result[flag],False)
        for flag in ('active_stock_dtb_verified','final_board_kernel_config_verified','boot_image_created','flash_approved','working_v1_3_modified'):
            self.assertIs(evidence[flag],False)
        self.assertFalse(evidence['warnings']['complete_security_review'])
        self.assertFalse(evidence['compression_probe']['loader_protocol_verified'])
        self.assertTrue(evidence['compression_probe']['roundtrip_verified'])

    def test_egl_candidate_is_not_misreported_as_android10_graphics(self):
        candidate=json.loads((ROOT/'ports/android10-arm64/gpu/userspace-candidate.json').read_text())
        self.assertEqual(candidate['elf_bits'],64)
        self.assertEqual(candidate['machine'],'EM_AARCH64')
        self.assertGreater(candidate['exported_gl_egl_symbol_count'],300)
        for flag in ('android10_vndk_symbol_resolution_checked','gralloc_hwc_ion_abi_verified','egl64_runtime_verified','hardware_tested','binary_published_in_git_or_artifact','redistribution_or_licence_clearance_claimed'):
            self.assertIs(candidate[flag],False)

    def test_read_only_collector_shell_parses_and_requests_no_privilege(self):
        p=ROOT/'tools/collect_board_parity.sh'
        subprocess.run(['sh','-n',str(p)],check=True)
        script=p.read_text()
        self.assertNotIn('adb root',script)
        self.assertNotIn('insmod ',script)
        self.assertNotIn('setprop ',script)
        self.assertNotIn('reboot',script)
        self.assertNotIn('/dev/block/',script)
        self.assertIn('Android property service unavailable',script)
        self.assertIn('amlogic-dt-id',script)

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
