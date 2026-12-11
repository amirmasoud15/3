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
