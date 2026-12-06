#!/usr/bin/env python3
"""Build a LOCAL UNTESTED eMMC user-area dump. Never open a block device.

Requires Python 3.9+, debugfs, mke2fs, tune2fs and e2fsck. No root or loop mounts needed.
Stock backup is read-only; original userdata is never read. No flash command exists.
"""
import argparse
import gzip
import hashlib
import json
import lzma
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import tempfile
import urllib.request
from urllib.parse import urlparse
import zlib
"""Data-only TCP ADB default hardening of PRIVATE vendor working-copy files."""
import hashlib
import os
import re
import struct


def tcp_edits(data, rc=False):
    edits, offset, action = [], 0, ''
    for line in data.splitlines(keepends=True):
        if rc and line.startswith(b'on '):
            action = line.strip().decode('ascii', errors='replace')[:200]
        pattern = (rb'^\s*setprop\s+(service\.adb\.tcp\.port|persist\.adb\.tcp\.port|adb\.network\.port)\s+([^#\r\n]+)' if rc else
                   rb'^\s*(service\.adb\.tcp\.port|persist\.adb\.tcp\.port|adb\.network\.port)\s*=([^#\r\n]+)')
        match = re.match(pattern, line)
        if match:
            value = match[2].strip()
            if value in (b'${persist.adb.tcp.port}', b'${service.adb.tcp.port}', b'${adb.network.port}') and rc:
                offset += len(line)
                continue
            if not re.fullmatch(rb'-?[0-9]{1,6}', value):
                raise ValueError('Unknown TCP ADB default expression needs review: '+repr(value[:100]))
            if int(value) > 0:
                old = value
                leading = len(match[2])-len(match[2].lstrip())
                new = (b'-1' if len(old) >= 2 else b'0').ljust(len(old), b' ')
                edits.append({'offset': offset+match.start(2)+leading, 'old': old, 'new': new,
                              'property': match[1].decode(), 'original_port': int(value), 'action': action})
        offset += len(line)
    return edits


def reject_remote_defaults(data, rc=False):
    pattern = (rb'^\s*setprop\s+persist\.sys\.phh\.remote\s+([^#\r\n]+)' if rc else
               rb'^\s*persist\.sys\.phh\.remote\s*=([^#\r\n]+)')
    for line in data.splitlines():
        match = re.match(pattern, line)
        if match and match[1].strip() != b'false':
            raise ValueError('PHH remote-support enablement/default expression needs review')


def image_names(image, directory, tool):
    data = tool(['debugfs', '-R', 'ls -p '+directory, str(image)], timeout=60)
    names = set()
    for line in data.decode('ascii', errors='replace').splitlines():
        fields = line.split('/')
        if len(fields) >= 6 and re.fullmatch(r'[A-Za-z0-9_.@+-]{1,120}', fields[5]) and fields[5] not in ('.', '..'):
            names.add(fields[5])
    return sorted(names)


def review_system_integration(image, profile, tool):
    for path, expected in profile['required_rc_sha256'].items():
        if hashlib.sha256(tool(['debugfs', '-R', 'cat '+path, str(image)])).hexdigest() != expected:
            raise ValueError('Required audited legacy-init/APEX compatibility file mismatch')
    for path in profile['required_system_paths']:
        if not re.search(rb'Inode: +[0-9]+', tool(['debugfs', '-R', 'stat '+path, str(image)])):
            raise ValueError('Required audited SELinux/FCM/APEX resource is missing')
    # Never silently alter system: the upstream image has an AVB footer.
    optional_features = []
    for path in ['/etc/prop.default', '/build.prop', *profile['candidate_rc_paths']]:
        data = tool(['debugfs', '-R', 'cat '+path, str(image)])
        reject_remote_defaults(data, rc=path.endswith('.rc'))
        findings = tcp_edits(data, rc=path.endswith('.rc'))
        if findings:
            allowed = profile.get('opt_in_tcp_actions', {}).get(path, {})
            if (hashlib.sha256(data).hexdigest() != allowed.get('sha256') or
                    any(f['action'] != allowed.get('action') for f in findings)):
                raise ValueError('System positive TCP ADB default needs review in '+path+' '+findings[0]['action'])
            optional_features.append({'path': path, 'requires_explicit_opt_in': allowed['action'],
                                      'default_enablement_found_in_scanned_props_rc': False})

    return {'review_run_url': profile['audit_run_url'], 'legacy_init_apex_files_match': True,
            'selinux28_fcm3_resources_present': True, 'positive_system_tcp_defaults_found': False,
            'formal_checkvintf_passed': False, 'full_linker_compatibility_proven': False,
            'usb_adb_requires_separate_security_review': True, 'boot_tested': False,
            'optional_tcp_adb_features_not_removed': optional_features}


def patch_ext4_file(image, path, edits, tool):
    before_stat = tool(['debugfs', '-R', 'stat '+path, str(image)])
    if not re.search(rb'Type: +regular', before_stat):
        raise ValueError('Refusing to patch a non-regular vendor file')
    data = tool(['debugfs', '-R', 'cat '+path, str(image)])
    expected = bytearray(data)
    physical_edits = []
    with image.open('r+b') as target:
        target.seek(1024)
        sb = target.read(1024)
        if len(sb) != 1024 or sb[56:58] != b'\x53\xef':
            raise ValueError('Vendor working copy is not raw ext4')
        log_block = struct.unpack_from('<I', sb, 24)[0]
        if log_block > 6 or struct.unpack_from('<I', sb, 100)[0] & 0x4000:
            raise ValueError('Unsupported/shared-block vendor filesystem; no data patch applied')
        block_size = 1024 << log_block
        total_blocks = struct.unpack_from('<I', sb, 4)[0]
        if struct.unpack_from('<I', sb, 96)[0] & 0x80:
            total_blocks |= struct.unpack_from('<I', sb, 336)[0] << 32
        for edit in edits:
            offset, old, new = edit['offset'], edit['old'], edit['new']
            if len(old) != len(new) or data[offset:offset+len(old)] != old:
                raise ValueError('Vendor data-patch precondition mismatch')
            expected[offset:offset+len(old)] = new
            done = 0
            while done < len(new):
                logical, within = divmod(offset+done, block_size)
                mapped = tool(['debugfs', '-R', 'bmap '+path+' '+str(logical), str(image)]).strip()
                if not re.fullmatch(rb'[0-9]+', mapped) or not 0 < int(mapped) < total_blocks:
                    raise ValueError('Vendor file block mapping is not safe to patch')
                count = min(len(new)-done, block_size-within)
                physical = int(mapped)*block_size+within
                target.seek(physical)
                if target.read(count) != old[done:done+count]:
                    raise ValueError('Physical vendor block does not match expected file bytes')
                target.seek(physical)
                target.write(new[done:done+count])
                target.flush()
                physical_edits.append({'offset_bytes': physical, 'size_bytes': count, 'file': path,
                                       'property': edit['property'], 'old_port': edit['original_port'],
                                       'new_port': int(new.strip())})
                done += count
        os.fsync(target.fileno())
    if tool(['debugfs', '-R', 'cat '+path, str(image)]) != bytes(expected):
        raise ValueError('Vendor file did not match the exact data-only patch')
    if tool(['debugfs', '-R', 'stat '+path, str(image)]) != before_stat:
        raise ValueError('Vendor inode/extent metadata changed unexpectedly')
    return physical_edits


def harden_vendor_adb(image, tool):
    with image.open('rb') as stream:
        stream.seek(-64, 2)
        if stream.read(4) == b'AVBf':
            raise ValueError('Vendor has AVB metadata; refusing unsigned vendor edits')
    tool(['e2fsck', '-fn', str(image)])
    paths = ['/build.prop', '/default.prop', '/etc/prop.default']
    for directory in ('/etc/init', '/etc/init/hw', '/etc'):
        paths += [directory+'/'+name for name in image_names(image, directory, tool) if name.endswith('.rc')]
    patches = []
    for path in sorted(set(paths)):
        data = tool(['debugfs', '-R', 'cat '+path, str(image)])
        reject_remote_defaults(data, rc=path.endswith('.rc'))
        edits = tcp_edits(data, rc=path.endswith('.rc'))
        if edits:
            patches += patch_ext4_file(image, path, edits, tool)
    for path in sorted(set(paths)):
        if tcp_edits(tool(['debugfs', '-R', 'cat '+path, str(image)]), rc=path.endswith('.rc')):
            raise ValueError('Positive vendor TCP ADB default remained after hardening')
    tool(['e2fsck', '-fn', str(image)])
    return {'scope': 'Disable explicit numeric TCP ADB defaults in scanned vendor props/rc only; not a complete network security audit',
            'patches': patches, 'inodes_and_selinux_labels_preserved': True,
            'usb_adb_authentication_changed': False, 'upstream_superuser_removed': False}


BUNDLE_CONFIG = json.loads('{"base":{"android_api_required":29,"binder_struct_bits_required":64,"discovered_in_run":"https://github.com/amirmasoud15/3/actions/runs/47636987194","download_url":"https://sourceforge.net/projects/andyyan-gsi/files/lineage-17.x/lineage-17.1-20210808-UNOFFICIAL-treble_a64_avS.img.xz/download","expected_download_sha256":"ec1fcce0efa94838311aca188b7dd8b200c3d0edaee9376951c064d7bff561ed","filename":"lineage-17.1-20210808-UNOFFICIAL-treble_a64_avS.img.xz","first_acquisition":{"android_api":29,"android_release":"10","binder_struct_bits_static":[64],"blocked_at":"Vendor text fstab has no unambiguous system entry; DTB mount-policy inspection added next","bytes":447756048,"candidate_created":false,"elf_bits":32,"lineage_version":"17.1-20210808-UNOFFICIAL-","publisher_hashes_compared":["md5","sha1","sha256"],"publisher_signature_verified":false,"run_url":"https://github.com/amirmasoud15/3/actions/runs/47637606420","security_patch":"2021-08-05"},"layout_required":"non-SAR A-only","lineage_version_required":"17.1","notes":["The exact entry was observed in both the publisher HTML catalog and RSS, not inferred from a filename guess.","This is a 2021 UNOFFICIAL third-party prebuilt base, not a fresh source build or official device release.","The upstream S variant includes superuser. No security or root-access-policy guarantee is made.","First acquisition must record actual hashes and compare publisher catalog hashes when present; a locally computed hash is not a publisher signature.","No kernel, bootloader, logo, vendor, ODM or product image is included in the proposed system-only artifact."],"publisher_project":"andyyan-gsi","publisher_signature_verified":false,"system_partition_budget_bytes":1610612736,"userspace_elf_bits_required":32},"evidence":{"artifacts":[{"expires_at":"2026-12-20T10:45:07Z","id":15983662389,"name":"system-lineage17.1-a64-aonly-UNTESTED","size_in_bytes":491945594},{"expires_at":"2026-12-20T10:45:06Z","id":15983498366,"name":"lineage17-candidate-compatibility","size_in_bytes":2482},{"expires_at":"2026-12-13T10:37:39Z","id":15983122982,"name":"lineage17-public-source-discovery","size_in_bytes":771}],"boot_tested":false,"cleanup_step_succeeded":true,"compiled_from_source":false,"conclusion":"success","evidence_source":"Complete JSON-valued Actions check-run annotations plus jobs/artifacts API; no log-body truncation","hardware_tested":false,"ready_for_flash":false,"ready_for_usb_boot":false,"records":{"Lineage Android ABI":{"layout":"non-SAR A-only","libbinder":{"abi":{"binder_struct_bits":[64],"meaning":"Compiler constants in stock libbinder; runtime BINDER_VERSION still required","status":"static-evidence"},"elf":{"binder_write_read_ioctl_literals":[],"bits":32,"machine":40}},"properties":{"ro.build.version.release":"10","ro.build.version.sdk":"29","ro.build.version.security_patch":"2021-08-05","ro.lineage.version":"17.1-20210808-UNOFFICIAL-","ro.product.cpu.abilist":"armeabi-v7a,armeabi","ro.product.cpu.abilist32":"armeabi-v7a,armeabi","ro.product.cpu.abilist64":""},"property_paths":["/build.prop","/etc/prop.default"]},"Lineage candidate created":{"archive_bytes":491937752,"archive_sha256":"f000baadac48ee86ee7efdaaa24cc69b89c5a1070cd5c00f6c38d1f162680ebc","filesystem_modified":false,"image_bytes":1322532864,"image_sha256":"d481c157579518248cb7f9921c24e1d51dcae21cf46cf0153e6d500d59aab7bd","ready_for_flash":false,"status":"experimental-system-candidate-created","upstream_avb_footer_preserved":true},"Lineage source filesystem":{"avb_footer":{"original_image_size":1301577728,"vbmeta_offset":1322205184,"vbmeta_size":1536,"version":[1,0]},"filesystem":{"block_size":4096,"blocks":317768,"filesystem_bytes":1301577728,"shared_blocks":false},"raw_bytes":1322532864},"Lineage source verified":{"md5":"e51c501b4fea51062457d8be2893fca3","publisher_metadata_compared":["md5","sha1","sha256"],"publisher_signature_verified":false,"sha1":"1b17280eaaa731338daea7855fd4b832314bfe7c","sha256":"ec1fcce0efa94838311aca188b7dd8b200c3d0edaee9376951c064d7bff561ed","size":447756048,"source_url":"https://sourceforge.net/projects/andyyan-gsi/files/lineage-17.x/lineage-17.1-20210808-UNOFFICIAL-treble_a64_avS.img.xz/download"},"Stock system mount policy":{"fstab_sha256":"a5c58fd993a73425463d8899df77e27ee431a1a75d98f2d86430ad9704977d08","manifest_target_level":"3","mount_policy_source":"vendor has no system entry; all three hash-linked stock boot DTBs agree","raw_stock_vendor_in_artifact":false,"stock_vendor_modified":false,"system_fstab":{"fs_mgr_flags":["wait"],"fstype":"ext4","mount_flags":["ro","barrier=1","inode_readahead_blks=8"],"mountpoint":"/system","verification_requested":false}}},"run_url":"https://github.com/amirmasoud15/3/actions/runs/47639402092","stock_boot_kernel_logo_bootloader_vendor_modified":false,"superseded_minimized_candidate":{"image_artifact_deleted":true,"reason":"Prefer original source bytes including AVB footer; no resizing is necessary","run_url":"https://github.com/amirmasoud15/3/actions/runs/47638318989"},"tool_commit":"e32a52342f6123e7c492c250266f6665541ad2db"},"firmware":{"odm.img":{"md5":"93d208d625d645dc5657957fac2bcc9f","size":134217728},"product.img":{"md5":"1fa4950b999c86b0f344cf031558cdbf","size":134217728},"system.img":{"md5":"2823e2be84407dd6e48419cea1b2ad5e","size":1610612736},"vendor.img":{"md5":"42a5ef9a81c1882be3e71fa7eff12d72","size":335544320}},"integration":{"audit_run_url":"https://github.com/amirmasoud15/3/actions/runs/47647360148","audit_tool_commit":"ce45559268f33149d11323e9efd71c27caef4301","boot_tested":false,"candidate_rc_paths":["/etc/init/adb_root.rc","/etc/init/adbd.rc","/etc/init/android.hardware.biometrics.fingerprint@2.1-service.oppo.rc","/etc/init/android.hidl.allocator@1.0-service.rc","/etc/init/android.system.suspend@1.0-service.rc","/etc/init/apex-setup.rc","/etc/init/apexd.rc","/etc/init/art_apex_boot_integrity.rc","/etc/init/ashmemd.rc","/etc/init/atrace.rc","/etc/init/atrace_userdebug.rc","/etc/init/audioserver.rc","/etc/init/blank_screen.rc","/etc/init/bootanim.rc","/etc/init/bootstat-debug.rc","/etc/init/bootstat.rc","/etc/init/bpfloader.rc","/etc/init/cameraserver.rc","/etc/init/cppreopts.rc","/etc/init/drmserver.rc","/etc/init/dumpstate.rc","/etc/init/flags_health_check.rc","/etc/init/gatekeeperd.rc","/etc/init/gpuservice.rc","/etc/init/gsid.rc","/etc/init/healthd.rc","/etc/init/heapprofd.rc","/etc/init/hwservicemanager.rc","/etc/init/idmap2d.rc","/etc/init/incidentd.rc","/etc/init/init-debug.rc","/etc/init/init.gsi.rc","/etc/init/init.legacy-gsi.rc","/etc/init/init.treble-environ.rc","/etc/init/installd.rc","/etc/init/iorapd.rc","/etc/init/keystore.rc","/etc/init/lineage-adb.rc","/etc/init/lineage-iosched.rc","/etc/init/lineage-radio.rc","/etc/init/lineage-ssh.rc","/etc/init/lineage-system.rc","/etc/init/lineage-updates.rc","/etc/init/llkd-debuggable.rc","/etc/init/llkd.rc","/etc/init/lmkd.rc","/etc/init/logcatd.rc","/etc/init/logd.rc","/etc/init/logtagd.rc","/etc/init/lpdumpd.rc","/etc/init/mdnsd.rc","/etc/init/mediadrmserver.rc","/etc/init/mediaextractor.rc","/etc/init/mediametrics.rc","/etc/init/mediaserver.rc","/etc/init/mediaswcodec-treble.rc","/etc/init/mtk-sms-fwk-ready.rc","/etc/init/mtpd.rc","/etc/init/netd.rc","/etc/init/otapreopt.rc","/etc/init/perfetto.rc","/etc/init/phh-remotectl.rc","/etc/init/racoon.rc","/etc/init/recovery-persist.rc","/etc/init/recovery-refresh.rc","/etc/init/rss_hwm_reset.rc","/etc/init/servicemanager.rc","/etc/init/statsd.rc","/etc/init/storaged.rc","/etc/init/su.rc","/etc/init/surfaceflinger.rc","/etc/init/tombstoned.rc","/etc/init/traceur.rc","/etc/init/twrp.rc","/etc/init/uncrypt.rc","/etc/init/update_engine.rc","/etc/init/update_verifier.rc","/etc/init/usbd.rc","/etc/init/vdc.rc","/etc/init/vndk.rc","/etc/init/vold.rc","/etc/init/vr_hwc.rc","/etc/init/wait_for_keymaster.rc","/etc/init/wifi-events.rc","/etc/init/wificond.rc","/etc/init/zygote/init.zygote32.rc","/etc/init/zygote/init.zygote32_64.rc","/etc/init/zygote/init.zygote64.rc","/etc/init/zygote/init.zygote64_32.rc"],"formal_checkvintf_passed":false,"full_symbol_namespace_resolution_passed":false,"legacy_apex_bootstrap_present":true,"opt_in_tcp_actions":{"/etc/init/phh-remotectl.rc":{"action":"on property:persist.sys.phh.remote=true","disabled_unless_explicitly_enabled":true,"sha256":"73b284ca417a64dc48dc48f150940e88beb3fa534b26a418131b10fc92dad03a"}},"ready_for_flash":false,"required_rc_sha256":{"/etc/init/apex-setup.rc":"35d3e12aea27bc610c00182945f68fb89eca70c563e4a011c18d778d770af1a1","/etc/init/init.treble-environ.rc":"aedf7c9a1a34f0f6e8d0b4927b327dc5b155dda241aa281a32faf7e349c59f08","/etc/init/vndk.rc":"3622c479c4e4d8ea843b13f923ecde8c6cfc6575c8ff0c7e1f9ec69331f40913"},"required_system_paths":["/etc/selinux/mapping/28.0.cil","/etc/vintf/compatibility_matrix.3.xml","/apex/com.android.runtime.release/apex_manifest.json","/apex/com.android.conscrypt/apex_manifest.json","/apex/com.android.media/apex_manifest.json"],"scope":"Static facts for exact pinned inputs, not boot approval","security_issue":{"required_action":"Disable default TCP ADB in the vendor working copy; retain explicit warning about unauthenticated USB development ADB and S-root","stock_vendor_default_tcp_port":"5555","system_ro_adb_secure":"0"},"selected_vendor_direct_needed_names_without_candidate":[],"selected_vendor_elf_probes":6,"stock_boot_sha256":"90e23cfff387d53c78fde95276c24d87a0b6baef3de97cc2241ca37336c13a47","system_sha256":"d481c157579518248cb7f9921c24e1d51dcae21cf46cf0153e6d500d59aab7bd","treble_classpath_override_present":true,"vendor_sepolicy_version":"28.0","vendor_target_level":"3","vndk28_library_counts":{"vndk":217,"vndk_sp":31}},"layout":{"backup_bytes":15634268160,"mpt_offset":37748736,"mpt_version":"01.00.00","partition_count":20,"partitions":[{"flags":0,"name":"bootloader","offset_bytes":0,"size_bytes":4194304},{"flags":0,"name":"reserved","offset_bytes":37748736,"size_bytes":67108864},{"flags":2,"name":"cache","offset_bytes":113246208,"size_bytes":1174405120},{"flags":0,"name":"env","offset_bytes":1296039936,"size_bytes":8388608},{"flags":1,"name":"logo","offset_bytes":1312817152,"size_bytes":8388608},{"flags":1,"name":"recovery","offset_bytes":1329594368,"size_bytes":25165824},{"flags":1,"name":"misc","offset_bytes":1363148800,"size_bytes":8388608},{"flags":1,"name":"dtbo","offset_bytes":1379926016,"size_bytes":8388608},{"flags":2,"name":"cri_data","offset_bytes":1396703232,"size_bytes":8388608},{"flags":2,"name":"param","offset_bytes":1413480448,"size_bytes":16777216},{"flags":1,"name":"boot","offset_bytes":1438646272,"size_bytes":16777216},{"flags":1,"name":"rsv","offset_bytes":1463812096,"size_bytes":16777216},{"flags":1,"name":"metadata","offset_bytes":1488977920,"size_bytes":16777216},{"flags":1,"name":"vbmeta","offset_bytes":1514143744,"size_bytes":2097152},{"flags":1,"name":"tee","offset_bytes":1524629504,"size_bytes":33554432},{"flags":1,"name":"vendor","offset_bytes":1566572544,"size_bytes":335544320},{"flags":1,"name":"odm","offset_bytes":1910505472,"size_bytes":134217728},{"flags":1,"name":"system","offset_bytes":2053111808,"size_bytes":1610612736},{"flags":1,"name":"product","offset_bytes":3672113152,"size_bytes":134217728},{"flags":4,"name":"data","offset_bytes":3814719488,"size_bytes":11819548672}],"provenance":"User-supplied read-only MPT report from stock-emmc.raw.img; version-1 checksum reported verified. Rechecked against the actual input by the local builder."}}')
TOOL_VERSION = '1.2-integration-adb'
CHUNK = 8 * 1024**2


def load_config():
    if BUNDLE_CONFIG is not None:
        return BUNDLE_CONFIG
    root = Path(__file__).resolve().parents[1] / 'config'
    return {name: json.loads((root / filename).read_text()) for name, filename in (
        ('layout', 'stock-emmc-layout.json'), ('firmware', 'stock-firmware.json'),
        ('base', 'lineage17-base.json'), ('evidence', 'lineage17-candidate-evidence.json'),
        ('integration', 'android10-integration-profile.json'))}


def open_regular(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ValueError('Input must be a regular file, never a disk/block device')
    return os.fdopen(fd, 'rb')


def digest_range(stream, offset, size, algorithm='sha256'):
    digest = hashlib.new(algorithm)
    stream.seek(offset)
    while size:
        data = stream.read(min(CHUNK, size))
        if not data:
            raise ValueError('Truncated input')
        digest.update(data)
        size -= len(data)
    return digest.hexdigest()


def copy_range(source, target, offset, size, target_offset=None):
    source.seek(offset)
    target.seek(offset if target_offset is None else target_offset)
    while size:
        data = source.read(min(CHUNK, size))
        if not data:
            raise ValueError('Truncated input during copy')
        target.write(data)
        size -= len(data)


def parse_mpt(stream, layout):
    if os.fstat(stream.fileno()).st_size != layout['backup_bytes']:
        raise ValueError('Backup size differs from the known original raw backup; gzip input is not accepted')
    stream.seek(layout['mpt_offset'])
    header = stream.read(24)
    if len(header) != 24 or header[:4] != b'MPT\0':
        raise ValueError('Expected stock MPT not found; do not use the current Armbian disk')
    version = header[4:16].split(b'\0', 1)[0].decode('ascii')
    count, checksum = struct.unpack_from('<II', header, 16)
    if version not in ('01.00.00', '01.02.00') or not 1 <= count <= 32:
        raise ValueError('Unsupported MPT version/count')
    raw = stream.read(count * 40)
    if len(raw) != count * 40:
        raise ValueError('Truncated MPT')
    words = struct.unpack('<' + 'I' * (len(raw) // 4), raw)
    # Amlogic v1 intentionally repeats the FIRST record count times; v2 fixes it.
    actual = (sum(words[:10]) * count if version == '01.00.00' else sum(words)) & 0xffffffff
    if checksum != actual:
        raise ValueError('MPT checksum mismatch')
    entries = []
    for i in range(count):
        name, size, offset, flags = struct.unpack_from('<16sQQI', raw, i * 40)
        name = name.split(b'\0', 1)[0].decode('ascii')
        if not re.fullmatch(r'[A-Za-z0-9_-]{1,16}', name) or not 0 < size <= layout['backup_bytes'] - offset:
            raise ValueError('Invalid MPT entry')
        entries.append(dict(name=name, offset_bytes=offset, size_bytes=size, flags=flags))
    ordered = sorted(entries, key=lambda p: p['offset_bytes'])
    if len({p['name'] for p in entries}) != count or any(
            a['offset_bytes'] + a['size_bytes'] > b['offset_bytes'] for a, b in zip(ordered, ordered[1:])):
        raise ValueError('Duplicate/overlapping partitions')
    if version != layout['mpt_version'] or entries != layout['partitions']:
        raise ValueError('Actual MPT differs from the user-confirmed layout')
    return {p['name']: p for p in entries}


def tool(args, timeout=600):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=timeout, env=dict(os.environ, LC_ALL='C'), check=False)
    if result.returncode:
        raise ValueError('Host tool failed: ' + args[0] + '; no flashable image is released')
    return result.stdout


def parse_reserved_size(value):
    # Android 9 fs_mgr parse_size uses decimal bytes with optional binary K/M/G.
    match = re.fullmatch(r'([0-9]{1,20})([kKmMgG]?)', value)
    if not match:
        raise ValueError('Invalid reservedsize: expected nonnegative decimal bytes or K/M/G')
    size = int(match[1]) * (1024 ** {'': 0, 'K': 1, 'M': 2, 'G': 3}[match[2].upper()])
    if size > 2**64 - 1:
        raise ValueError('reservedsize exceeds unsigned 64-bit size')
    return size


def reserved_block_count(filesystem_blocks, requested_bytes):
    if type(requested_bytes) is not int or not 0 <= requested_bytes <= 2**64 - 1:
        raise ValueError('Invalid reserved-size policy')
    # Android 9 tune_reserved_size caps reservations at 2% of ALL filesystem
    # blocks, not 2% of free space, and sets reserved-disk GID 1065.
    return min(requested_bytes // 4096, filesystem_blocks // 50)


def data_policy(text):
    entries = {}
    for line in text.decode('utf-8', errors='strict').splitlines():
        fields = line.split('#', 1)[0].split()
        if len(fields) < 5 or fields[1] not in ('/data', '/cache'):
            continue
        mount = fields[1]
        if mount in entries or fields[2] != 'ext4':
            raise ValueError('Ambiguous or unsupported userdata/cache filesystem policy')
        flags = fields[4].split(',')
        footer = False
        length_reservation = False
        reserved_bytes = None
        for flag in flags:
            key, sep, value = flag.partition('=')
            if key in ('forceencrypt', 'forcefdeorfbe', 'fileencryption', 'metadata_encryption', 'keydirectory',
                       'avb', 'verify', 'verifyatboot', 'logical', 'formattable_with_metadata'):
                raise ValueError('Encryption/verification/storage policy needs review; refusing a guessed userdata image')
            if key == 'encryptable':
                if value != 'footer':
                    raise ValueError('Only optional encryptable=footer is supported')
                footer = True
            if key == 'length':
                if value != '-16384':
                    raise ValueError('Unsupported explicit filesystem length')
                length_reservation = True
            if key == 'reservedsize':
                if reserved_bytes is not None:
                    raise ValueError('Duplicate reservedsize policy')
                reserved_bytes = parse_reserved_size(value)
        if length_reservation and not footer:
            raise ValueError('A footer length without optional encryptable=footer needs review')
        # Do not export original block paths or arbitrary fstab values into reports.
        entries[mount] = {'filesystem': 'ext4', 'optional_crypto_footer_bytes': 16384 if footer else 0,
                          'reserved_size_bytes': reserved_bytes}
    if set(entries) != {'/data', '/cache'}:
        raise ValueError('Both /data and /cache ext4 entries are required in stock vendor fstab')
    return entries


def zero_range(target, offset, size):
    target.seek(offset)
    zeros = bytes(min(CHUNK, size))
    while size:
        count = min(len(zeros), size)
        target.write(zeros[:count])
        size -= count


def preserved_ranges(end, changed):
    cursor = 0
    result = []
    for offset, size in sorted(changed):
        if offset < cursor or offset + size > end:
            raise ValueError('Invalid replacement range')
        if offset > cursor:
            result.append((cursor, offset - cursor))
        cursor = offset + size
    if cursor < end:
        result.append((cursor, end - cursor))
    return result


def fresh_ext4(path, size, footer, label, reserved_bytes=None):
    filesystem_size = (size - footer) // 4096 * 4096
    if filesystem_size < 32 * 1024**2:
        raise ValueError('Fresh filesystem size is too small')
    blocks = filesystem_size // 4096
    reserved = reserved_block_count(blocks, reserved_bytes) if reserved_bytes is not None else 0
    with path.open('xb') as output:
        output.truncate(size)
    # Explicit legacy feature set: do not inherit modern host mke2fs defaults.
    features = 'none,has_journal,ext_attr,resize_inode,dir_index,filetype,extent,sparse_super,large_file,uninit_bg,dir_nlink,extra_isize'
    tool(['mke2fs', '-q', '-t', 'ext4', '-b', '4096', '-I', '256', '-m', '0', '-L', label,
          '-O', features, '-E', 'lazy_itable_init=0,lazy_journal_init=0', '-F', str(path), str(filesystem_size // 4096)])
    if reserved_bytes is not None:
        tool(['tune2fs', '-r', str(reserved), '-g', '1065', str(path)])
    # Verify numeric superblock fields directly; never infer success from a log.
    with path.open('rb') as stream:
        stream.seek(1024)
        sb = stream.read(1024)
    if (len(sb) != 1024 or sb[56:58] != b'\x53\xef' or
            struct.unpack_from('<I', sb, 4)[0] != blocks or
            struct.unpack_from('<I', sb, 8)[0] != reserved or
            (reserved_bytes is not None and struct.unpack_from('<H', sb, 82)[0] != 1065)):
        raise ValueError('Fresh ext4 reservation/superblock verification failed')
    tool(['e2fsck', '-fn', str(path)])
    return {'filesystem_bytes': filesystem_size, 'optional_crypto_footer_bytes': footer,
            'reserved_size_requested_bytes': reserved_bytes, 'reserved_blocks': reserved,
            'reserved_bytes_effective': reserved * 4096,
            'reserved_gid': struct.unpack_from('<H', sb, 82)[0]}


def decoded_chunks(stream):
    first = stream.read(6)
    stream.seek(0)
    if first != b'\xfd7zXZ\0':
        while True:
            chunk = stream.read(CHUNK)
            if not chunk:
                return
            yield chunk
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=512 * 1024**2)
    while True:
        compressed = stream.read(1024**2)
        if not compressed:
            raise ValueError('Truncated XZ stream')
        while True:
            data = decoder.decompress(compressed, max_length=CHUNK)
            compressed = b''
            yield data
            if decoder.eof:
                if decoder.unused_data or stream.read(1):
                    raise ValueError('Trailing data after XZ stream')
                return
            if decoder.needs_input:
                break


def expand_sparse(source, target, expected_size):
    header = source.read(28)
    if len(header) != 28:
        raise ValueError('Truncated sparse image header')
    magic, major, minor, file_hdr, chunk_hdr, block_size, blocks, chunks, checksum = struct.unpack('<I4H4I', header)
    if (magic != 0xed26ff3a or major != 1 or minor != 0 or not 28 <= file_hdr <= 4096
            or not 12 <= chunk_hdr <= 4096 or not 4 <= block_size <= 65536 or block_size % 4
            or blocks * block_size != expected_size or not 0 < chunks <= 1000000):
        raise ValueError('Unsupported/oversized sparse header')
    if len(source.read(file_hdr - 28)) != file_hdr - 28:
        raise ValueError('Truncated sparse header extension')
    written, crc = 0, 0
    def emit(data):
        nonlocal written, crc
        if written + len(data) > expected_size:
            raise ValueError('Sparse image exceeds pinned size')
        target.write(data)
        crc = zlib.crc32(data, crc)
        written += len(data)
    for _ in range(chunks):
        chunk = source.read(chunk_hdr)
        if len(chunk) != chunk_hdr:
            raise ValueError('Truncated sparse chunk header')
        kind, reserved, count, total = struct.unpack_from('<2H2I', chunk)
        size = count * block_size
        if size > expected_size - written:
            raise ValueError('Sparse chunk exceeds pinned size')
        if kind == 0xcac1 and total == chunk_hdr + size:
            while size:
                data = source.read(min(size, CHUNK))
                if not data:
                    raise ValueError('Truncated sparse RAW chunk')
                emit(data)
                size -= len(data)
        elif kind in (0xcac2, 0xcac3) and total == chunk_hdr + (4 if kind == 0xcac2 else 0):
            fill = source.read(4) if kind == 0xcac2 else bytes(4)
            if len(fill) != 4:
                raise ValueError('Truncated sparse FILL chunk')
            buffer = fill * (min(size, CHUNK) // 4)
            while size:
                take = min(size, len(buffer))
                emit(buffer[:take])
                size -= take
        elif kind == 0xcac4 and count == 0 and total == chunk_hdr + 4:
            value = source.read(4)
            if len(value) != 4 or struct.unpack('<I', value)[0] != crc:
                raise ValueError('Sparse chunk CRC mismatch')
        else:
            raise ValueError('Unsupported/invalid sparse chunk')
    if written != expected_size or source.read(1) or (checksum and checksum != crc):
        raise ValueError('Sparse image size/trailing data/checksum mismatch')


def unpack_system(source, dest, expected):
    with tempfile.TemporaryDirectory(prefix='decode-', dir=dest.parent) as tmp:
        decoded = Path(tmp) / 'source.img'
        count = 0
        with open_regular(source) as stream, decoded.open('xb') as output:
            for chunk in decoded_chunks(stream):
                count += len(chunk)
                if count > 2 * expected['image_bytes'] + 4096:
                    raise ValueError('Decoded source exceeds size budget')
                output.write(chunk)
        with decoded.open('rb') as stream, dest.open('xb') as output:
            magic = stream.read(4)
            stream.seek(0)
            if magic == b'\x3a\xff\x26\xed':
                expand_sparse(stream, output, expected['image_bytes'])
            else:
                if count != expected['image_bytes']:
                    raise ValueError('Raw system size mismatch')
                copy_range(stream, output, 0, count, 0)
    with dest.open('rb') as stream:
        if digest_range(stream, 0, expected['image_bytes']) != expected['image_sha256']:
            raise ValueError('System does not match the pinned, statically verified candidate')


def download_system(path, spec):
    print('Downloading pinned unofficial Lineage base (about 448 MB)...', flush=True)
    request = urllib.request.Request(spec['download_url'], headers={'User-Agent': 'LocalLineageDumpBuilder/1.0'})
    digest, count = hashlib.sha256(), 0
    with urllib.request.urlopen(request, timeout=120) as response, path.open('xb') as output:
        host = urlparse(response.geturl()).hostname or ''
        if host != 'sourceforge.net' and not host.endswith('.sourceforge.net'):
            raise ValueError('Unexpected publisher redirect')
        while True:
            chunk = response.read(CHUNK)
            if not chunk:
                break
            count += len(chunk)
            if count > 600 * 1024**2:
                raise ValueError('Source download exceeds size limit')
            digest.update(chunk)
            output.write(chunk)
    if digest.hexdigest() != spec['expected_download_sha256']:
        raise ValueError('Source download SHA-256 mismatch')


def verify_stock(source, parts, config):
    expected = {name.removesuffix('.img'): item for name, item in config['firmware'].items()}
    expected.update({
        'bootloader': {'size': 4194304, 'md5': 'd2eb57658e48cf68ec822723c8f162ec'},
        'boot': {'size': 16777216, 'md5': '4f2fd038869da8005d0869c9388a2aac'},
        'logo': {'size': 8388608, 'md5': 'a762f17eee3e55b07919e4e6d5fe2748'},
        'dtbo': {'size': 8388608, 'md5': '40e234792c60859200f85ac1b3e72c6e'},
        'recovery': {'size': 25165824, 'md5': 'c7578649bed1ff44f7111e25ff54358d'},
        'vbmeta': {'size': 2097152, 'md5': 'b2d1236c286a3c0704224fe4105eca49'}})
    for name, item in expected.items():
        part = parts[name]
        if part['size_bytes'] != item['size'] or digest_range(
                source, part['offset_bytes'], part['size_bytes'], 'md5') != item['md5']:
            raise ValueError('Stock backup partition mismatch: ' + name)
        print('Stock partition verified: ' + name, flush=True)


def run(args, config):
    for name in ('debugfs', 'mke2fs', 'tune2fs', 'e2fsck'):
        if not shutil.which(name):
            raise ValueError('Missing host tool: ' + name + '; install the e2fsprogs package first')
    # Open/validate the source before making any output. Never accept a live disk.
    with open_regular(args.backup) as source:
        initial_stat = os.fstat(source.fileno())
        parts = parse_mpt(source, config['layout'])
        verify_stock(source, parts, config)
        args.output.mkdir(parents=False, exist_ok=False)
        report = {'tool_version': TOOL_VERSION, 'status': 'started', 'ready_for_flash': False, 'ready_for_usb_boot': False,
                  'boot_tested': False, 'hardware_tested': False, 'stock_kernel_boot_modified': False,
                  'stock_backup_modified': False, 'original_userdata_read': False,
                  'contains_device_specific_non_userdata_state': True,
                  'warning': 'PRIVATE to this device. NOT a boot-tested ROM, USB boot image, or full-chip backup. No flashing operation is implemented.'}
        report_path = args.output / 'REPORT.json'
        try:
            with tempfile.TemporaryDirectory(prefix='work-', dir=args.output) as tmp:
                work = Path(tmp)
                vendor = work / 'vendor.img'
                with vendor.open('xb') as target:
                    copy_range(source, target, parts['vendor']['offset_bytes'], parts['vendor']['size_bytes'], 0)
                fstab = tool(['debugfs', '-R', 'cat /etc/fstab.amlogic', str(vendor)], timeout=60)
                report['fresh_filesystem_policy'] = data_policy(fstab)
                print('MPT, stock images and data/cache policy verified.', flush=True)
                if not args.build_untested:
                    report['status'] = 'preflight-passed-no-dump-built'
                    print('Preflight only. Use --build-untested to create a new experimental FILE, never to flash.')
                    return
                # Conservative free-space budget includes a worst-case gzip output.
                if shutil.disk_usage(work).free < 32 * 1024**3:
                    raise ValueError('At least 32 GiB free space required on the OUTPUT filesystem')
                candidate = config['evidence']['records']['Lineage candidate created']
                system_source = args.system
                if system_source is None:
                    system_source = work / 'source.img.xz'
                    download_system(system_source, config['base'])
                system = work / 'system.img'
                unpack_system(system_source, system, candidate)
                tool(['e2fsck', '-fn', str(system)])
                if system.stat().st_size > parts['system']['size_bytes']:
                    raise ValueError('Candidate exceeds system partition')
                report['integration_preflight'] = review_system_integration(system, config['integration'], tool)
                report['security_hardening'] = harden_vendor_adb(vendor, tool)
                fresh = {}
                report['fresh_filesystems'] = {}
                for name in ('data', 'cache'):
                    fresh[name] = work / (name + '.img')
                    policy = report['fresh_filesystem_policy']['/' + name]
                    print('Creating EMPTY ' + name + ' filesystem...', flush=True)
                    report['fresh_filesystems'][name] = fresh_ext4(
                        fresh[name], parts[name]['size_bytes'], policy['optional_crypto_footer_bytes'],
                        name, reserved_bytes=policy['reserved_size_bytes'])
                raw = work / 'dump.img'
                end = parts['data']['offset_bytes']
                # New file starts empty: no old data sectors are read/copied at all.
                with raw.open('x+b') as target:
                    target.truncate(config['layout']['backup_bytes'])
                    print('Copying original NON-userdata prefix into new image...', flush=True)
                    copy_range(source, target, 0, end)
                    changed = [(parts[n]['offset_bytes'], parts[n]['size_bytes']) for n in ('cache', 'system', 'metadata')]
                    # Clear only the 2-KiB bootloader-message area, not unknown misc payloads.
                    changed.append((parts['misc']['offset_bytes'], 2048))
                    changed += [(parts['vendor']['offset_bytes']+p['offset_bytes'], p['size_bytes'])
                                for p in report['security_hardening']['patches']]
                    for offset, size in changed:
                        zero_range(target, offset, size)
                    for name, path in [('system', system), ('vendor', vendor), *fresh.items()]:
                        with path.open('rb') as input_image:
                            copy_range(input_image, target, 0, path.stat().st_size, parts[name]['offset_bytes'])
                    target.flush()
                    os.fsync(target.fileno())
                    report['preserved_regions'] = []
                    for offset, size in preserved_ranges(end, changed):
                        expected = digest_range(source, offset, size)
                        if digest_range(target, offset, size) != expected:
                            raise ValueError('Unmodified backup range failed preservation check')
                        report['preserved_regions'].append({'offset_bytes': offset, 'size_bytes': size, 'sha256': expected})
                    if digest_range(target, parts['system']['offset_bytes'], candidate['image_bytes']) != candidate['image_sha256']:
                        raise ValueError('Embedded system SHA-256 mismatch')
                    for name in ('data', 'cache'):
                        with fresh[name].open('rb') as fs:
                            expected = digest_range(fs, 0, parts[name]['size_bytes'])
                        if digest_range(target, parts[name]['offset_bytes'], parts[name]['size_bytes']) != expected:
                            raise ValueError('Fresh filesystem copy mismatch')
                    report['raw_bytes'] = config['layout']['backup_bytes']
                    report['raw_sha256'] = digest_range(target, 0, report['raw_bytes'])
                now = os.fstat(source.fileno())
                if (now.st_size, now.st_mtime_ns, now.st_ctime_ns) != (initial_stat.st_size, initial_stat.st_mtime_ns, initial_stat.st_ctime_ns):
                    raise ValueError('Original backup changed during preparation')
                archive = args.output / 'lineage17-stock-kernel-emmc-UNTESTED.img.gz.partial'
                print('Compressing and then VERIFYING the complete new dump; this can take time...', flush=True)
                with raw.open('rb') as src, archive.open('xb') as output:
                    with gzip.GzipFile(filename='', fileobj=output, mode='wb', compresslevel=1, mtime=0) as dest:
                        shutil.copyfileobj(src, dest, CHUNK)
                digest, count = hashlib.sha256(), 0
                with gzip.open(archive, 'rb') as stream:
                    while True:
                        data = stream.read(CHUNK)
                        if not data:
                            break
                        digest.update(data)
                        count += len(data)
                if count != report['raw_bytes'] or digest.hexdigest() != report['raw_sha256']:
                    raise ValueError('Compressed dump round-trip verification failed')
                with archive.open('rb') as stream:
                    report['gzip_sha256'] = digest_range(stream, 0, archive.stat().st_size)
                report['changed'] = ['system replaced with pinned Lineage base; system partition tail zeroed',
                                     'data and cache replaced with new empty ext4 filesystems',
                                     'metadata zeroed for new userdata; misc bootloader-message first 2048 bytes cleared',
                                     'vendor TCP ADB defaults disabled by exact data-only edits; other prefix bytes verified unchanged']
                report['remaining_gates'] = ['Legacy-init/APEX shim hashes and SELinux28 resources statically checked; runtime behavior remains untested',
                                             'AVB acceptance, formal VINTF/linker checks, device boot and hardware tests not completed',
                                             'Old unofficial S-root base; not a security upgrade',
                                             'Full restore would replace current Armbian and potentially its bootloader; external recovery OS required']
                final = archive.with_suffix('')
                (args.output / 'SHA256SUMS').write_text(report['gzip_sha256'] + '  ' + final.name + '\n')
                report['status'] = 'experimental-dump-created-NOT-FLASH-VALIDATED'
                archive.rename(final)
                print('Created experimental dump: ' + str(final) + '\nNOT boot tested. Do NOT restore yet.', flush=True)
        except BaseException as error:
            report['status'] = 'blocked-no-approved-dump'
            report['reason'] = str(error) if isinstance(error, ValueError) else type(error).__name__
            for partial in args.output.glob('*.partial'):
                partial.unlink()
            raise
        finally:
            report_path.write_text(json.dumps(report, indent=2) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', action='version', version='%(prog)s ' + TOOL_VERSION)
    parser.add_argument('--backup', type=Path, default=Path('/ddbr/stock-emmc.raw.img'))
    parser.add_argument('--system', type=Path, help='Optional pinned raw .img or .img.xz; otherwise download the pinned upstream base')
    parser.add_argument('--output', type=Path, default=Path('/ddbr/lineage17-dump-UNTESTED'), help='NEW directory on a filesystem with 32 GiB free for build mode')
    parser.add_argument('--build-untested', action='store_true', help='Create an experimental regular FILE only; without this, preflight only')
    args = parser.parse_args()
    os.environ['PATH'] = os.environ.get('PATH', '') + os.pathsep + '/usr/sbin' + os.pathsep + '/sbin'
    os.umask(0o077)
    try:
        run(args, load_config())
    except (Exception, KeyboardInterrupt) as error:
        print('STOP: ' + (str(error) if isinstance(error, (ValueError, FileExistsError, FileNotFoundError)) else type(error).__name__))
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
