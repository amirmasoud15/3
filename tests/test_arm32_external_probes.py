import json
import hashlib
import io
import tarfile
import shutil
import subprocess
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from probe_arm32_external_drivers import diagnostics, git_blob_sha, safe_path, prepare, unresolved_links, build_environment, distinct_compiler_errors, run_probe

ROOT = Path(__file__).resolve().parents[1]


class ExternalProbeTests(unittest.TestCase):
    def test_path_escape_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ('../escape', '/tmp/escape'):
                with self.assertRaises(ValueError):safe_path(root, name)
            self.assertEqual(safe_path(root, 'platform/Kbuild'), root / 'platform/Kbuild')

    def test_git_blob_hash_uses_git_object_framing(self):
        self.assertEqual(git_blob_sha(b''), 'e69de29bb2d1d6434b8b29ae775ad8c2e48c5391')

    def test_preserves_safe_dangling_upstream_config_link_and_rejects_escape(self):
        for target, allowed in [('missing-example.config', True), ('../../escape', False)]:
            with self.subTest(target=target), tempfile.TemporaryDirectory() as directory:
                stream = io.BytesIO()
                with tarfile.open(fileobj=stream, mode='w:gz') as archive:
                    info = tarfile.TarInfo('upstream/config/example.config')
                    info.type = tarfile.SYMTYPE;info.linkname = target
                    archive.addfile(info)
                data = stream.getvalue()
                source = {'id': 'wifi', 'repository': 'chewitt/MT7668',
                          'commit': '45794d38d1eb69fb5c120287c8fcf41c91731dbd',
                          'tar_sha256': hashlib.sha256(data).hexdigest()}
                root = Path(directory) / 'source'
                with patch('probe_arm32_external_drivers.urllib.request.urlopen', return_value=io.BytesIO(data)):
                    if allowed:
                        prepare(source, root)
                        self.assertTrue((root / 'config/example.config').is_symlink())
                    else:
                        with self.assertRaisesRegex(ValueError, 'Unsafe source symlink'):
                            prepare(source, root)

    def test_undefined_export_cannot_be_hidden_by_diagnostic_tail(self):
        missing = 'WARNING: "missing_export" [mali.ko] undefined!'
        errors = '\n'.join('x.c: error: compiler error' for _ in range(40))
        log = errors + '\n' + missing + '\n' + errors
        self.assertNotIn(missing, diagnostics(log))
        self.assertEqual(unresolved_links(log), [missing])
        self.assertEqual(unresolved_links('compiled module normally'), [])

    def test_wifi_indentation_fix_preserves_all_nonwhitespace_bytes(self):
        profile = json.loads((ROOT / 'ports/stock-arm32-droidspaces/external-probes.json').read_text())
        wifi = next(source for source in profile['sources'] if source['id'] == 'wifi')
        self.assertEqual(len(wifi['previous_probe']['source_edits']), 2)
        self.assertGreater(len(wifi['source_edits']), 4)
        for edit in wifi['previous_probe']['source_edits']:
            self.assertEqual(''.join(edit['old'].split()), ''.join(edit['new'].split()))
            self.assertEqual(edit['count'], 1)

    def test_android_wifi_selection_preserves_upstream_chip_and_sdio_settings(self):
        profile = json.loads((ROOT / 'ports/stock-arm32-droidspaces/external-probes.json').read_text())
        wifi = next(source for source in profile['sources'] if source['id'] == 'wifi')
        self.assertEqual(wifi['repository'], 'khadas/android_hardware_wifi_mtk_drivers_mt7668')
        self.assertEqual(wifi['module_subdir'], 'drv_wlan/MT6632/wlan')
        self.assertEqual(wifi['make_vars'], [])
        self.assertEqual(wifi['previous_probe']['repository'], 'chewitt/MT7668')

    def test_wifi_pointer_copy_fixes_compile_and_copy_caller_bytes(self):
        compiler = shutil.which('cc')
        if not compiler:
            self.skipTest('Host C compiler unavailable')
        profile = json.loads((ROOT / 'ports/stock-arm32-droidspaces/external-probes.json').read_text())
        edits = next(source for source in profile['sources'] if source['id'] == 'wifi')['source_edits']
        code = r'''#include <stdint.h>
#include <string.h>
#include <assert.h>
typedef uint16_t UINT_16;
#define MAC_ADDR_LEN 6
static void copy_pn(UINT_16 au2XSTS[12], unsigned char out[24]) {
    struct { struct { unsigned char ucBuf[24]; } rProfilePnWrite; } rTxBfActionInfo;
    PN_COPY
    memcpy(out, rTxBfActionInfo.rProfilePnWrite.ucBuf, 24);
}
static void copy_mac(unsigned char ucBssId[6], unsigned char out[6]) {
    struct { unsigned char aucBSSID[6]; } bss, *prBssInfo = &bss;
    MAC_COPY
    memcpy(out, prBssInfo->aucBSSID, 6);
}
int main(void) {
    UINT_16 pn[12]; unsigned char out[24];
    unsigned char mac[6] = {0x02,0x17,0x2a,0x81,0xd0,0xff}, copied[6];
    for (unsigned i=0; i<12; i++) pn[i] = (UINT_16)(0x1200 + i*17);
    copy_pn(pn, out); copy_mac(mac, copied);
    assert(memcmp(pn, out, 24) == 0);
    assert(memcmp(mac, copied, 6) == 0);
    return 0;
}
'''
        code = code.replace('PN_COPY', edits[0]['new']).replace('MAC_COPY', edits[1]['new'])
        with tempfile.TemporaryDirectory() as directory:
            source, binary = Path(directory) / 'copies.c', Path(directory) / 'copies'
            source.write_text(code)
            subprocess.run([compiler, '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', str(source), '-o', str(binary)], check=True, capture_output=True)
            subprocess.run([str(binary)], check=True, capture_output=True)

    def test_wifi_scan_adapter_preserves_abort_flag_and_zeroes_unknown_tsf(self):
        compiler = shutil.which('cc')
        if not compiler:
            self.skipTest('Host C compiler unavailable')
        profile = json.loads((ROOT / 'ports/stock-arm32-droidspaces/external-probes.json').read_text())
        wifi = next(source for source in profile['sources'] if source['id'] == 'wifi')
        adapter = next(edit['new'] for edit in wifi['source_edits'] if edit['file'].endswith('include/gl_os.h'))
        adapter = adapter.replace('#include <net/cfg80211.h>', '')
        harness = r'''#include <stdbool.h>
#include <stdint.h>
#include <assert.h>
#define KERNEL_VERSION(a,b,c) (((a)<<16)+((b)<<8)+(c))
struct cfg80211_scan_request { int completed; };
struct cfg80211_scan_info { uint64_t scan_start_tsf; uint8_t tsf_bssid[6]; bool aborted; };
static bool actual_aborted;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,8,0)
static void cfg80211_scan_done(struct cfg80211_scan_request *request, struct cfg80211_scan_info *info) {
    assert(info->scan_start_tsf == 0);
    for (unsigned i=0; i<6; i++) assert(info->tsf_bssid[i] == 0);
    actual_aborted = info->aborted; request->completed++;
}
#else
static void cfg80211_scan_done(struct cfg80211_scan_request *request, bool aborted) {
    actual_aborted = aborted; request->completed++;
}
#endif
ADAPTER
int main(void) {
    struct cfg80211_scan_request request = {0};
    mtk_cfg80211_scan_done(&request, false);
    assert(!actual_aborted && request.completed == 1);
    mtk_cfg80211_scan_done(&request, true);
    assert(actual_aborted && request.completed == 2);
    return 0;
}
'''.replace('ADAPTER', adapter)
        with tempfile.TemporaryDirectory() as directory:
            source, binary = Path(directory) / 'scan.c', Path(directory) / 'scan'
            source.write_text(harness)
            for version in [(4,4,0), (4,9,337)]:
                with self.subTest(version=version):
                    code = (version[0] << 16) + (version[1] << 8) + version[2]
                    subprocess.run([compiler, '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                                    '-DLINUX_VERSION_CODE=' + str(code), str(source), '-o', str(binary)], check=True, capture_output=True)
                    subprocess.run([str(binary)], check=True, capture_output=True)
        self.assertEqual(sum(edit['count'] for edit in wifi['source_edits'] if edit['old'] == 'cfg80211_scan_done('), 5)

    def test_vendor_make_does_not_inherit_fetch_credentials(self):
        env = {'PATH': '/usr/bin', 'KCFLAGS': '-Werror=int-conversion',
               'KBUILD_BUILD_TIMESTAMP': 'fixed', 'GH_TOKEN': 'fetch-secret',
               'GITHUB_TOKEN': 'other-secret', 'ACTIONS_RUNTIME_TOKEN': 'runtime-secret',
               'UNRELATED_SECRET': 'private'}
        self.assertEqual(build_environment(env), {'PATH': '/usr/bin',
                         'KCFLAGS': '-Werror=int-conversion', 'KBUILD_BUILD_TIMESTAMP': 'fixed'})

    def test_source_pins_and_destinations_are_explicit(self):
        profile = json.loads((ROOT / 'ports/stock-arm32-droidspaces/external-probes.json').read_text())
        self.assertEqual({x['id'] for x in profile['sources']}, {'bluetooth', 'media', 'mali', 'wifi'})
        for source in profile['sources']:
            self.assertRegex(source['commit'], r'^[0-9a-f]{40}$')
            if 'files' in source:
                self.assertEqual(len(source['files']), len({x['target'] for x in source['files']}))
                for row in source['files']:self.assertRegex(row['blob'], r'^[0-9a-f]{40}$')
            else:self.assertRegex(source['tar_sha256'], r'^[0-9a-f]{64}$')
        gpu = next(x for x in profile['sources'] if x['id'] == 'mali')
        self.assertIn('platform/Kbuild.amlogic', [x['target'] for x in gpu['files']])

    def test_wmm_indentation_fixes_preserve_existing_c_control_flow(self):
        profile = json.loads((ROOT / 'ports/stock-arm32-droidspaces/external-probes.json').read_text())
        wifi = next(source for source in profile['sources'] if source['id'] == 'wifi')
        edits = [e for e in wifi['source_edits'] if e['file'].endswith('/que_mgt.c')]
        self.assertEqual(len(edits), 2)
        for edit in edits:
            self.assertEqual(''.join(edit['old'].split()), ''.join(edit['new'].split()))
            self.assertEqual(edit['count'], 1)

    def test_distinct_compiler_errors_keep_other_causes_and_bound_output(self):
        log = '\n'.join(f'x.c:{n}: error: obsolete API' for n in range(70))
        result = distinct_compiler_errors(log + '\ny.c:8: error: unrelated type mismatch')
        self.assertEqual(result['distinct_compiler_error_count'], 2)
        self.assertTrue(result['distinct_compiler_errors'][1].endswith('unrelated type mismatch'))
        result = distinct_compiler_errors('\n'.join(f'x.c: error: cause {n}' for n in range(80)))
        self.assertEqual(len(result['distinct_compiler_errors']), 64)
        self.assertEqual(result['distinct_compiler_errors_omitted'], 16)

    def test_keep_going_does_not_turn_failed_compile_into_module_success(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = {'id': 'wifi', 'repository': 'test/repo', 'commit': 'a' * 40}
            failure = subprocess.CompletedProcess([], 2, b'x.c: error: real type mismatch')
            with patch('probe_arm32_external_drivers.prepare'), \
                 patch('probe_arm32_external_drivers.subprocess.run', return_value=failure) as make, \
                 patch('probe_arm32_external_drivers.collect') as collect:
                row = run_probe(source, root / 'driver', root / 'kernel', root / 'out')
            self.assertIn('--keep-going', make.call_args.args[0])
            self.assertEqual(row['build_exit_code'], 2)
            self.assertNotIn('compiled_ARM32_modules', row)
            self.assertNotIn('link_checks_pass', row)
            self.assertFalse(row['ready_for_flash'])
            collect.assert_not_called()

    def test_diagnostics_do_not_publish_normal_output(self):
        self.assertEqual(diagnostics('private normal output\nfoo.c:4: error: bad type\n'), ['foo.c:4: error: bad type'])

    def test_49113_probe_profile_pins_and_hashes_are_explicit(self):
        profile = json.loads((ROOT / 'ports/stock-arm32-droidspaces/external-probes-4.9.113.json').read_text())
        self.assertEqual({x['id'] for x in profile['sources']}, {'bluetooth', 'media', 'mali', 'wifi', 'tb_detect', 'hdr10_tmo_alg'})
        media = next(x for x in profile['sources'] if x['id'] == 'media')
        self.assertEqual(media['repository'], 'LineageOS/android_hardware_amlogic_kernel-modules_media-pie')
        self.assertEqual(media['commit'], '87c3bf3e7f9fc152d023c4b555874dd38a816c89')
        self.assertEqual(media['tar_sha256'], '9caf360c7275e3090a90cdd0dd406bdcbd4e46aa1d2be33bca6404b3f9e0e676')
        wifi = next(x for x in profile['sources'] if x['id'] == 'wifi')
        self.assertEqual(wifi['repository'], 'khadas/android_hardware_wifi_mtk_drivers_mt7668')
        self.assertEqual(wifi['commit'], 'fd76e10404b220c552fc7951f5a359b56d599e3b')
        self.assertEqual(wifi['tar_sha256'], '1fb62a608b9ce8ba8157a8025ba0d76ad1d085510b27982e4af33575d2841308')
        self.assertEqual(len(wifi['source_edits']), 8)
        self.assertEqual(sum(1 for e in wifi['source_edits'] if e['file'].endswith('gl_hook_api.c')), 2)
        tb = next(x for x in profile['sources'] if x['id'] == 'tb_detect')
        self.assertEqual(tb['repository'], 'khadas/android_hardware_amlogic_tb_modules')
        self.assertEqual(tb['commit'], '9ad840af069d3dbce694152a6993add95e37332a')
        self.assertEqual(tb['tar_sha256'], '98f2a74568390a1d837ef1a6009e037c0e19adcc71360cd8d762f2a11b015eb4')
        self.assertEqual(tb['make_vars'], ['CONFIG_TB_DETECT=m'])
        self.assertEqual(tb['prebuilt_objects'], ['32bit/tbff_fwalg_20190319.o_shipped'])
        mali = next(x for x in profile['sources'] if x['id'] == 'mali')
        self.assertIn('BUILD=release', mali['make_vars'])
        self.assertTrue(any(f['source'] == 'mali/linux/mali_sync.c' for f in mali['files']))
        self.assertTrue(any(f['source'] == 'mali/linux/mali_internal_sync.c' for f in mali['files']))
        self.assertTrue(media.get('extra_files'))
        self.assertTrue(any(e['file'].endswith('amstream.c') for e in media.get('source_edits', [])))
        hdr_real = next(x for x in profile['sources'] if x['id'] == 'hdr10_tmo_alg')
        self.assertFalse(hdr_real.get('noop_compat_stub', False))
        self.assertEqual(hdr_real['local_dir'], 'ports/stock-arm32-droidspaces/real-modules/hdr10_tmo_alg')
        for rel, expected_sha in hdr_real['local_files'].items():
            self.assertEqual(hashlib.sha256((ROOT / hdr_real['local_dir'] / rel).read_bytes()).hexdigest(), expected_sha)
        for source in profile['sources']:
            if 'local_dir' in source:
                self.assertTrue(source.get('local_files'))
                continue
            self.assertRegex(source['commit'], r'^[0-9a-f]{40}$')
            if 'files' in source:
                self.assertEqual(len(source['files']), len({x['target'] for x in source['files']}))
                for row in source['files']:
                    self.assertRegex(row['blob'], r'^[0-9a-f]{40}$')
            else:
                self.assertRegex(source['tar_sha256'], r'^[0-9a-f]{64}$')
            for row in source.get('extra_files', []):
                self.assertRegex(row['blob'], r'^[0-9a-f]{40}$')

    def test_local_noop_and_real_module_prepare_and_host_c_contracts(self):
        noop_dir = ROOT / 'ports/stock-arm32-droidspaces/noop-modules/hdr10_tmo_alg'
        noop_stub = {
            'id': 'hdr10_tmo_alg_noop',
            'local_dir': 'ports/stock-arm32-droidspaces/noop-modules/hdr10_tmo_alg',
            'noop_compat_stub': True,
            'local_files': {
                rel: hashlib.sha256((noop_dir / rel).read_bytes()).hexdigest()
                for rel in ('Makefile', 'hdr10_tmo_alg.c')
            },
        }
        profile = json.loads((ROOT / 'ports/stock-arm32-droidspaces/external-probes-4.9.113.json').read_text())
        hdr_real = next(x for x in profile['sources'] if x['id'] == 'hdr10_tmo_alg')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'prepared_noop'
            prepare(noop_stub, root)
            self.assertTrue((root / 'Makefile').is_file())
            self.assertTrue((root / 'hdr10_tmo_alg.c').is_file())
            with self.assertRaisesRegex(ValueError, 'noop-modules'):
                prepare({**noop_stub, 'noop_compat_stub': False}, Path(directory) / 'bad_flag')
            with self.assertRaisesRegex(ValueError, 'real-modules'):
                prepare({**hdr_real, 'local_dir': 'tools'}, Path(directory) / 'bad_dir')
            with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
                prepare({**hdr_real, 'local_files': {**hdr_real['local_files'], 'Makefile': '0' * 64}},
                        Path(directory) / 'bad_sha')
            root_real = Path(directory) / 'prepared_real'
            prepare(hdr_real, root_real)
            self.assertTrue((root_real / 'hdr10_tmo_alg.c').is_file())
        compiler = shutil.which('cc')
        if not compiler:
            self.skipTest('Host C compiler unavailable')
        with tempfile.TemporaryDirectory() as directory:
            inc = Path(directory) / 'include/linux'
            amv = inc / 'amlogic/media/amvecm'
            amv.mkdir(parents=True)
            (inc / 'init.h').write_text('#define __init\n#define __exit\n')
            (inc / 'types.h').write_text(
                '#include <stdint.h>\n#include <stdbool.h>\n'
                'typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;\n'
                'typedef int32_t s32; typedef int64_t s64;\n'
            )
            (inc / 'kernel.h').write_text(
                '#include <stdio.h>\n'
                '#define pr_info(...) ((void)0)\n'
                '#define clamp_t(type, val, lo, hi) ((type)((val)<(lo)?(lo):((val)>(hi)?(hi):(val))))\n'
                '#define min_t(type, a, b) ((type)((a)<(b)?(a):(b)))\n'
                '#define max_t(type, a, b) ((type)((a)>(b)?(a):(b)))\n'
                '#define max(a, b) ((a)>(b)?(a):(b))\n'
            )
            (inc / 'string.h').write_text('#include <string.h>\n')
            (inc / 'errno.h').write_text('#define ENODEV 19\n')
            (inc / 'math64.h').write_text(
                'static inline int64_t div64_s64(int64_t n, int64_t d){return d?n/d:0;}\n'
                'static inline uint64_t div64_u64(uint64_t n, uint64_t d){return d?n/d:0;}\n'
            )
            (inc / 'module.h').write_text(
                '#include <assert.h>\n'
                '#define module_param(name, type, perm) static const char *_parm_##name = #name ":" #type\n'
                '#define MODULE_PARM_DESC(name, desc)\n'
                '#define MODULE_DESCRIPTION(x)\n'
                '#define MODULE_AUTHOR(x)\n'
                '#define MODULE_LICENSE(x)\n'
                '#define MODULE_VERSION(x)\n'
                '#define EXPORT_SYMBOL(x)\n'
                'typedef int (*initfn_t)(void); typedef void (*exitfn_t)(void);\n'
                'static initfn_t _reg_init; static exitfn_t _reg_exit;\n'
                '#define module_init(fn) __attribute__((constructor)) static void _set_i(void){_reg_init=fn;}\n'
                '#define module_exit(fn) __attribute__((constructor)) static void _set_e(void){_reg_exit=fn;}\n'
            )
            (amv / 'hdr10_tmo_alg.h').write_text(
                '#ifndef _HDR10_TMO_ALG_H\n#define _HDR10_TMO_ALG_H\n'
                'struct aml_vm_reg { u32 ogain_lut[149]; };\n'
                'struct aml_tmo_reg_sw {\n'
                '  int tmo_en, reg_highlight, reg_hist_th, reg_light_th;\n'
                '  int reg_highlight_th1, reg_highlight_th2, reg_display_e;\n'
                '  int reg_middle_a, reg_middle_a_adj, reg_middle_b, reg_middle_s;\n'
                '  int reg_max_th1, reg_middle_th, reg_thold1, reg_thold2, reg_thold3, reg_thold4;\n'
                '  int reg_max_th2, reg_pnum_th, reg_hl0, reg_hl1, reg_hl2, reg_hl3;\n'
                '  int reg_display_adj, reg_avg_th, reg_avg_adj, reg_low_adj;\n'
                '  int reg_high_en, reg_high_adj1, reg_high_adj2, reg_high_maxdiff, reg_high_mindiff;\n'
                '  unsigned int alpha; unsigned int *eo_lut; int w, h; int *oo_gain;\n'
                '  void (*pre_hdr10_tmo_alg)(struct aml_tmo_reg_sw *reg_tmo, u32 *gain, int *hist);\n'
                '};\n'
                'struct aml_tmo_reg_sw *tmo_fw_param_get(void);\n'
                '#endif\n'
            )
            driver = Path(directory) / 'harness.c'
            src_c = (ROOT / hdr_real['local_dir'] / 'hdr10_tmo_alg.c').read_text()
            driver.write_text(
                '#include <linux/types.h>\n'
                '#include <linux/amlogic/media/amvecm/hdr10_tmo_alg.h>\n'
                'static unsigned int test_eo[143];\n'
                'static struct aml_tmo_reg_sw fake_reg = {\n'
                '  .tmo_en = 1, .reg_highlight = 185, .reg_light_th = 110, .reg_hist_th = 120,\n'
                '  .reg_display_e = 700, .reg_middle_a = 102, .reg_middle_a_adj = 315,\n'
                '  .reg_middle_b = 27, .reg_middle_s = 64, .reg_pnum_th = 5000,\n'
                '  .reg_low_adj = 38, .reg_high_en = 2, .reg_high_adj1 = 13,\n'
                '  .reg_avg_adj = 150, .eo_lut = test_eo, .w = 1920, .h = 1080\n'
                '};\n'
                'struct aml_tmo_reg_sw *tmo_fw_param_get(void) { return &fake_reg; }\n'
                + src_c + '\n'
                'int main(void) {\n'
                '    u32 gain[149] = {0}; int hist[128] = {0}; int i;\n'
                '    for (i = 0; i < 143; i++) test_eo[i] = (u32)(i * 1877170U);\n'
                '    hist[80] = 500000; hist[115] = 20000;\n'
                '    (void)_parm_alpha; (void)_parm_hdr10_tmo_debug;\n'
                '    assert(alpha == 250 && hdr10_tmo_debug == 0);\n'
                '    assert(_reg_init && _reg_init() == 0);\n'
                '    assert(fake_reg.pre_hdr10_tmo_alg != NULL);\n'
                '    fake_reg.pre_hdr10_tmo_alg(&fake_reg, gain, hist);\n'
                '    assert(gain[0] > 0 && gain[148] > 0 && gain[148] < 1024);\n'
                '    assert(_reg_exit); _reg_exit();\n'
                '    assert(fake_reg.pre_hdr10_tmo_alg == NULL);\n'
                '    return 0;\n'
                '}\n'
            )
            bin_path = Path(directory) / 'real_tmo_check'
            subprocess.run([compiler, '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror',
                            '-I', str(Path(directory) / 'include'), str(driver), '-o', str(bin_path)],
                           check=True, capture_output=True)
            subprocess.run([str(bin_path)], check=True, capture_output=True)


if __name__ == '__main__':unittest.main()
