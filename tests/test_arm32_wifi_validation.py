import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from apply_arm64_kernel_edits import apply


class WiFiValidationTests(unittest.TestCase):
    def edits(self):
        profile = json.loads((ROOT / 'ports/stock-arm32-droidspaces/external-probes.json').read_text())
        return next(row for row in profile['sources'] if row['id'] == 'wifi')['source_edits']

    def execute_c(self, code):
        compiler = shutil.which('cc')
        if not compiler:
            self.skipTest('Host C compiler unavailable')
        with tempfile.TemporaryDirectory() as directory:
            source, binary = Path(directory) / 'validation.c', Path(directory) / 'validation'
            source.write_text(code)
            result = subprocess.run([compiler, '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                                     str(source), '-o', str(binary)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            subprocess.run([str(binary)], check=True, capture_output=True)

    def test_exact_testmode_guard_rejects_short_null_negative_and_accepts_mac_bytes(self):
        edit = next(e for e in self.edits() if 'if (data && len)' in e['old'])
        code = r'''#include <stdint.h>
#include <stddef.h>
#include <errno.h>
#include <assert.h>
#define MAC_ADDR_LEN 6
typedef struct {
    uint32_t hdr[2], version, flag;
    uint8_t aucMacAddr[MAC_ADDR_LEN];
} NL80211_DRIVER_GET_STA_STATISTICS_PARAMS, *P_NL80211_DRIVER_GET_STA_STATISTICS_PARAMS;
static int check(void *data, int len) {
    P_NL80211_DRIVER_GET_STA_STATISTICS_PARAMS prParams = NULL;
    GUARD
    return prParams->aucMacAddr[5];
}
int main(void) {
    NL80211_DRIVER_GET_STA_STATISTICS_PARAMS params = {0};
    int needed = (int)(offsetof(NL80211_DRIVER_GET_STA_STATISTICS_PARAMS, aucMacAddr) + MAC_ADDR_LEN);
    params.aucMacAddr[5] = 0x7e;
    assert(check(NULL, needed) == -EINVAL);
    assert(check(&params, -1) == -EINVAL);
    assert(check(&params, 0) == -EINVAL);
    assert(check(&params, needed - 1) == -EINVAL);
    assert(check(&params, needed) == 0x7e);
    assert(check(&params, (int)sizeof(params)) == 0x7e);
    return 0;
}
'''.replace('GUARD', edit['new'])
        self.execute_c(code)

    def test_exact_peer_guard_rejects_truncation_and_overlong_rate_arrays(self):
        edit = next(e for e in self.edits() if '*pu4SetInfoLen = sizeof(CMD_PEER_ADD_T);' in e['old'])
        code = r'''#include <stdint.h>
#include <stddef.h>
#include <assert.h>
#define TDLS_STATUS_FAIL (-1)
typedef struct { uint8_t aucSupRate[50]; uint16_t u2SupRateLen; } CMD_PEER_UPDATE_T;
static int check(void *pvSetBuffer, uint32_t u4SetBufferLen, uint32_t *pu4SetInfoLen) {
    CMD_PEER_UPDATE_T *prCmd;
    if (!pvSetBuffer || !pu4SetInfoLen) return TDLS_STATUS_FAIL;
    GUARD
    return 0;
}
int main(void) {
    CMD_PEER_UPDATE_T cmd = {0}; uint32_t required = 0;
    assert(check(NULL, 0, &required) == TDLS_STATUS_FAIL);
    assert(check(&cmd, sizeof(cmd), NULL) == TDLS_STATUS_FAIL);
    assert(check(&cmd, 0, &required) == TDLS_STATUS_FAIL);
    assert(required == sizeof(cmd));
    assert(check(&cmd, sizeof(cmd)-1, &required) == TDLS_STATUS_FAIL);
    assert(check(&cmd, sizeof(cmd), &required) == 0);
    cmd.u2SupRateLen = 50;
    assert(check(&cmd, sizeof(cmd), &required) == 0);
    cmd.u2SupRateLen = 51;
    assert(check(&cmd, sizeof(cmd), &required) == TDLS_STATUS_FAIL);
    return 0;
}
'''.replace('GUARD', edit['new'])
        self.execute_c(code)

    def test_reapplying_or_missing_expected_source_is_not_silently_accepted(self):
        edit = next(e for e in self.edits() if 'if (data && len)' in e['old'])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            file = root / edit['file']
            file.parent.mkdir(parents=True)
            file.write_text(edit['old'])
            apply(root, [edit])
            with self.assertRaises(ValueError): apply(root, [edit])

    def test_embedded_source_mac_fix_does_not_remove_blacklist_body(self):
        edit = next(e for e in self.edits() if e['old'] == 'if (prAuthFrame->aucSrcAddr) {')
        self.assertTrue(edit['new'].endswith('{'))
        self.assertNotIn('kalP2PCmpBlackList', edit['old'])
        self.assertNotIn('kalP2PCmpBlackList', edit['new'])
        # Only the always-true guard is changed, not the following blacklist call.
        self.assertEqual(edit['count'], 1)


if __name__ == '__main__':
    unittest.main()
