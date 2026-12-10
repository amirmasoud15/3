#!/usr/bin/env python3
"""Align stock ARM32 Android9 ramdisk/init/cmdline with rebuilt kernel & pack boot.img.

Preserves the stock static ELF32 EM_ARM /init binary, stock multi-DTB (`second`),
stock header addresses/OS metadata, and Android v1 16 MiB partition layout while:
  1. Verifying stock static /init and Droidspaces/Android cgroup + qtaguid rc setup;
  2. Stripping debug symbols (`--strip-unneeded`, keeping .symtab/.modinfo/__versions)
     from rebuilt .ko modules, validating ELF32 EM_ARM vermagic, and staging them
     in `/lib/modules/` inside the ramdisk;
  3. Overlaying `/lib/modules` onto `/vendor/lib/modules` in `init.rc` `on early-init`
     (after Stage-1 DT fstab mounts `/vendor` and before vendor init scripts run `insmod`);
  4. Aligning kernel `cmdline` (`swapaccount=1`, rejecting `cgroup_disable=`) and
     recomputing Android v1 SHA-1 boot ID and uImage CRCs, followed by full readback.

No device access or flash is performed. Output remains unvalidated on hardware
(`ready_for_flash=false`) until tested on the target board.
"""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import zlib

from stock_boot_audit import inflate

ROOT = Path(__file__).resolve().parents[1]
LIMIT = 16777216
EXPECTED_PAGE_SIZE = 2048
EXPECTED_HEADER_VERSION = 1
UIMAGE_MAGIC = 0x27051956
ZIMAGE_ARM32_MAGIC = bytes.fromhex('18286f01')
CPIO_NEWC_MAGIC = b'070701'
CPIO_CRC_MAGIC = b'070702'

MODULE_OVERLAY_COMMENT = '# Coordinate rebuilt ARM32 kernel modules over stock /vendor/lib/modules'
MODULE_OVERLAY_MOUNT = 'mount overlay overlay /vendor/lib/modules ro lowerdir=/lib/modules:/vendor/lib/modules'

REQUIRED_INIT_RC_LINES = (
    'mount cgroup none /acct nodev noexec nosuid cpuacct',
    'mount cgroup none /dev/memcg nodev noexec nosuid memory',
    'mount cgroup none /dev/stune nodev noexec nosuid schedtune',
    'mount cgroup none /dev/cpuctl nodev noexec nosuid cpu',
    'mount cpuset none /dev/cpuset nodev noexec nosuid',
    'mount cgroup2 cg2_bpf /dev/cg2_bpf nodev noexec nosuid',
    'mount bpf bpf /sys/fs/bpf nodev noexec nosuid',
    'chown root net_bw_acct /proc/net/xt_qtaguid/ctrl',
    'chown root net_bw_stats /proc/net/xt_qtaguid/stats',
    'chmod 0644 /dev/xt_qtaguid',
    'mount rootfs rootfs / remount bind ro',
)


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def verify_elf32_arm_header(data):
    """Validate minimal ELF32 little-endian EM_ARM header from first 52+ bytes."""
    if len(data) < 52 or data[:4] != b'\x7fELF':
        raise ValueError('Not an ELF binary')
    if data[4] != 1 or data[5] != 1:
        raise ValueError('Not an ELF32 little-endian binary')
    e_machine = struct.unpack_from('<H', data, 18)[0]
    if e_machine != 40:
        raise ValueError(f'Expected EM_ARM (40), got {e_machine}')
    return e_machine


def parse_elf32(data):
    """Parse minimal ELF32 little-endian header, program headers, and sections."""
    if len(data) < 52 or data[:4] != b'\x7fELF':
        raise ValueError('Not an ELF binary')
    if data[4] != 1 or data[5] != 1:
        raise ValueError('Not an ELF32 little-endian binary')
    (
        e_type, e_machine, _e_version, _e_entry,
        e_phoff, e_shoff, _e_flags, _e_ehsize,
        e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx,
    ) = struct.unpack_from('<HHIIIIIHHHHHH', data, 16)

    has_interp = False
    dynamic_needed_count = 0
    if e_phnum and e_phoff:
        if e_phentsize < 32 or e_phoff + e_phnum * e_phentsize > len(data):
            raise ValueError('Corrupt ELF32 program headers')
        for idx in range(e_phnum):
            p_type, p_offset, _p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_flags, _p_align = struct.unpack_from(
                '<8I', data, e_phoff + idx * e_phentsize
            )
            if p_type == 3:  # PT_INTERP
                has_interp = True
            elif p_type == 2 and p_filesz >= 8:  # PT_DYNAMIC
                dyn_end = min(len(data), p_offset + p_filesz)
                for off in range(p_offset, dyn_end - 7, 8):
                    d_tag, _d_val = struct.unpack_from('<iI', data, off)
                    if d_tag == 0:  # DT_NULL
                        break
                    if d_tag == 1:  # DT_NEEDED
                        dynamic_needed_count += 1

    sections = {}
    if e_shnum and e_shoff:
        if e_shentsize < 40 or e_shoff + e_shnum * e_shentsize > len(data):
            raise ValueError('Corrupt ELF32 section headers')
        if e_shstrndx >= e_shnum:
            raise ValueError('Invalid ELF32 shstrndx')
        shstr_off, shstr_sz = struct.unpack_from('<II', data, e_shoff + e_shstrndx * e_shentsize + 16)
        if shstr_off + shstr_sz > len(data):
            raise ValueError('Corrupt ELF32 shstrtab')
        shstr = data[shstr_off:shstr_off + shstr_sz]
        for idx in range(e_shnum):
            (
                sh_name, sh_type, _sh_flags, _sh_addr,
                sh_offset, sh_size, _sh_link, _sh_info,
                _sh_addralign, _sh_entsize,
            ) = struct.unpack_from('<10I', data, e_shoff + idx * e_shentsize)
            if sh_type != 8 and sh_offset + sh_size > len(data):  # SHT_NOBITS == 8
                raise ValueError('ELF32 section exceeds file size')
            name = shstr[sh_name:].split(b'\0', 1)[0].decode('ascii', 'replace')
            sections[name] = {'type': sh_type, 'offset': sh_offset, 'size': sh_size}

    return {
        'e_type': e_type,
        'e_machine': e_machine,
        'has_interp': has_interp,
        'dynamic_needed_count': dynamic_needed_count,
        'sections': sections,
    }


def verify_static_arm32_init(data):
    info = parse_elf32(data)
    if info['e_machine'] != 40:
        raise ValueError(f"Expected EM_ARM (40) init binary, got {info['e_machine']}")
    if info['e_type'] not in (2, 3):  # ET_EXEC or ET_DYN
        raise ValueError(f"Expected executable/PIE init binary, got e_type={info['e_type']}")
    if info['has_interp'] or info['dynamic_needed_count'] != 0:
        raise ValueError('init must remain static with no PT_INTERP or DT_NEEDED')
    return info


def parse_modinfo(data, info):
    sec = info['sections'].get('.modinfo')
    if not sec or sec['size'] == 0:
        raise ValueError('Kernel module missing .modinfo section')
    raw = data[sec['offset']:sec['offset'] + sec['size']]
    parsed = {}
    for entry in raw.split(b'\0'):
        if not entry or b'=' not in entry:
            continue
        k, v = entry.split(b'=', 1)
        parsed.setdefault(k.decode('ascii', 'replace'), []).append(v.decode('utf-8', 'replace'))
    return parsed


def verify_kernel_module(data, name, expected_release=None):
    info = parse_elf32(data)
    if info['e_machine'] != 40 or info['e_type'] != 1:  # ET_REL + EM_ARM
        raise ValueError(f'Module {name} is not ELF32 EM_ARM ET_REL')
    if '.symtab' not in info['sections'] or info['sections']['.symtab']['size'] == 0:
        raise ValueError(f'Module {name} missing .symtab (do not use --strip-all)')
    if '__versions' not in info['sections'] or info['sections']['__versions']['size'] == 0:
        raise ValueError(f'Module {name} missing __versions (MODVERSIONS broken)')
    modinfo = parse_modinfo(data, info)
    vermagic = modinfo.get('vermagic', [])
    if len(vermagic) != 1:
        raise ValueError(f'Module {name} missing unique vermagic')
    vm = vermagic[0]
    if 'ARMv7' not in vm or 'modversions' not in vm:
        raise ValueError(f'Module {name} unexpected vermagic: {vm!r}')
    if expected_release and not vm.startswith(expected_release + ' '):
        raise ValueError(f'Module {name} vermagic {vm!r} does not start with release {expected_release!r}')
    return {
        'vermagic': vm,
        'depends': modinfo.get('depends', [''])[0],
        'license': ','.join(modinfo.get('license', [])),
        'section_count': len(info['sections']),
    }


def collect_and_prepare_modules(module_dirs, work_dir, strip_tool='arm-linux-gnueabi-strip', expected_release=None):
    """Collect .ko files recursively, deduplicate/check conflicts, strip debug info, and verify ELF/vermagic."""
    discovered = {}
    for mdir in module_dirs:
        mdir = Path(mdir)
        if not mdir.is_dir():
            raise ValueError(f'Module directory does not exist: {mdir}')
        resolved_root = mdir.resolve()
        for path in sorted(mdir.rglob('*.ko')):
            if not path.is_file() or path.is_symlink():
                continue
            if not path.resolve().is_relative_to(resolved_root):
                raise ValueError(f'Module path escapes directory: {path}')
            raw = path.read_bytes()
            raw_sha = sha256_bytes(raw)
            if path.name in discovered:
                prev_path, prev_sha = discovered[path.name]
                if prev_sha != raw_sha:
                    raise ValueError(
                        f'Duplicate conflicting module {path.name}: {prev_path} ({prev_sha}) vs {path} ({raw_sha})'
                    )
                continue
            discovered[path.name] = (path, raw_sha)

    if not discovered:
        raise ValueError('No .ko modules found in provided module directories')

    prepared = []
    work_dir_path = Path(work_dir)
    work_dir_path.mkdir(parents=True, exist_ok=True)
    strip_active = strip_tool not in (None, '', 'none')
    if strip_active and shutil.which(strip_tool) is None:
        raise FileNotFoundError(f'Requested strip tool not found in PATH: {strip_tool}')

    for mod_name in sorted(discovered):
        src_path, unstripped_sha = discovered[mod_name]
        unstripped_bytes = src_path.read_bytes()
        verify_kernel_module(unstripped_bytes, mod_name, expected_release=expected_release)

        dst_path = work_dir_path / mod_name
        dst_path.write_bytes(unstripped_bytes)
        if strip_active:
            res = subprocess.run(
                [strip_tool, '--strip-unneeded', str(dst_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode != 0:
                raise RuntimeError(f'{strip_tool} failed on {mod_name}: {res.stderr.strip()}')

        stripped_bytes = dst_path.read_bytes()
        if len(stripped_bytes) > len(unstripped_bytes):
            raise ValueError(f'Stripped module {mod_name} grew unexpectedly')
        meta = verify_kernel_module(stripped_bytes, mod_name, expected_release=expected_release)
        prepared.append({
            'name': mod_name,
            'source_rel': str(src_path),
            'unstripped_bytes': len(unstripped_bytes),
            'unstripped_sha256': unstripped_sha,
            'stripped_bytes': len(stripped_bytes),
            'stripped_sha256': sha256_bytes(stripped_bytes),
            'data': stripped_bytes,
            **meta,
        })
    return prepared


def parse_cpio_newc(raw):
    """Parse an entire CPIO newc/crc archive into ordered entry dicts."""
    entries = []
    off = 0
    saw_trailer = False
    while off < len(raw):
        magic = raw[off:off + 6]
        if magic not in (CPIO_NEWC_MAGIC, CPIO_CRC_MAGIC):
            raise ValueError(f'Unexpected CPIO magic at offset {off}: {magic!r}')
        if off + 110 > len(raw):
            raise ValueError('Truncated CPIO header')
        vals = [int(raw[off + 6 + i * 8:off + 14 + i * 8], 16) for i in range(13)]
        ino, mode, uid, gid, nlink, mtime, filesize, devmajor, devminor, rdevmajor, rdevminor, namesize, check = vals
        if not 1 <= namesize <= 4096 or off + 110 + namesize > len(raw):
            raise ValueError('Invalid CPIO namesize')
        name_bytes = raw[off + 110:off + 110 + namesize]
        if name_bytes[-1:] != b'\0':
            raise ValueError('CPIO filename missing NUL terminator')
        name = name_bytes[:-1].decode('utf-8')
        data_start = (off + 110 + namesize + 3) & ~3
        if data_start + filesize > len(raw):
            raise ValueError(f'Truncated CPIO payload for {name}')
        data = raw[data_start:data_start + filesize]
        off = (data_start + filesize + 3) & ~3
        if name == 'TRAILER!!!':
            saw_trailer = True
            break
        entries.append({
            'name': name,
            'ino': ino,
            'mode': mode,
            'uid': uid,
            'gid': gid,
            'nlink': nlink,
            'mtime': mtime,
            'devmajor': devmajor,
            'devminor': devminor,
            'rdevmajor': rdevmajor,
            'rdevminor': rdevminor,
            'data': data,
        })
    if not saw_trailer:
        raise ValueError('CPIO stream missing TRAILER!!!')
    return entries


def build_cpio_newc(entries):
    """Build deterministic CPIO newc (070701) archive padded to 512 bytes."""
    out = bytearray()
    next_ino = 300000
    all_entries = list(entries) + [{
        'name': 'TRAILER!!!',
        'mode': 0o000755,
        'uid': 0,
        'gid': 0,
        'nlink': 1,
        'mtime': 0,
        'devmajor': 0,
        'devminor': 0,
        'rdevmajor': 0,
        'rdevminor': 0,
        'data': b'',
    }]
    for entry in all_entries:
        name_bytes = entry['name'].encode('utf-8') + b'\0'
        data = entry['data']
        hdr = (
            b'070701'
            + f'{next_ino:08x}'.encode('ascii')
            + f"{entry['mode']:08x}".encode('ascii')
            + f"{entry['uid']:08x}".encode('ascii')
            + f"{entry['gid']:08x}".encode('ascii')
            + f"{entry['nlink']:08x}".encode('ascii')
            + f"{entry['mtime']:08x}".encode('ascii')
            + f'{len(data):08x}'.encode('ascii')
            + f"{entry['devmajor']:08x}".encode('ascii')
            + f"{entry['devminor']:08x}".encode('ascii')
            + f"{entry['rdevmajor']:08x}".encode('ascii')
            + f"{entry['rdevminor']:08x}".encode('ascii')
            + f'{len(name_bytes):08x}'.encode('ascii')
            + b'00000000'
        )
        next_ino += 1
        out.extend(hdr)
        out.extend(name_bytes)
        while len(out) & 3:
            out.append(0)
        out.extend(data)
        while len(out) & 3:
            out.append(0)
    rem = len(out) % 512
    if rem:
        out.extend(bytes(512 - rem))
    return bytes(out)


def gzip_deterministic(data):
    buf = io.BytesIO()
    with gzip.GzipFile(filename='', mode='wb', fileobj=buf, compresslevel=9, mtime=0) as gz:
        gz.write(data)
    return buf.getvalue()


def align_init_rc(init_rc_bytes, add_module_overlay=True):
    """Validate Android/Droidspaces cgroup & qtaguid hooks and insert early-init overlay."""
    text = init_rc_bytes.decode('utf-8')
    lines = text.splitlines()
    stripped_set = {line.strip() for line in lines}
    missing_req = [req for req in REQUIRED_INIT_RC_LINES if req not in stripped_set]
    if missing_req:
        raise ValueError('Stock init.rc missing expected lines: ' + ', '.join(missing_req))

    if MODULE_OVERLAY_MOUNT in stripped_set:
        raise ValueError('init.rc already contains module overlay mount')

    if not add_module_overlay:
        return init_rc_bytes, []

    anchor = '    restorecon /postinstall'
    hits = [i for i, line in enumerate(lines) if line == anchor]
    if len(hits) != 1:
        raise ValueError(f'Expected unique "{anchor}" anchor in init.rc, found {len(hits)}')

    idx = hits[0]
    # Confirm anchor resides inside `on early-init` before the next `on ` section.
    in_early_init = False
    for j in range(idx - 1, -1, -1):
        s = lines[j].strip()
        if s.startswith('on '):
            in_early_init = (s == 'on early-init')
            break
    if not in_early_init:
        raise ValueError('Anchor restorecon /postinstall is not inside `on early-init`')

    inserted = [
        '',
        '    ' + MODULE_OVERLAY_COMMENT,
        '    ' + MODULE_OVERLAY_MOUNT,
    ]
    new_lines = lines[:idx + 1] + inserted + lines[idx + 1:]
    trailing = '\n' if text.endswith('\n') else ''
    return ('\n'.join(new_lines) + trailing).encode('utf-8'), inserted


def align_cmdline(raw_cmdline_field):
    """Preserve stock permissive cmdline, reject cgroup_disable=, append swapaccount=1."""
    stock_str = raw_cmdline_field.split(b'\0', 1)[0].decode('ascii')
    tokens = stock_str.split()
    for tok in tokens:
        if tok.startswith('cgroup_disable='):
            raise ValueError(f'Stock cmdline contains forbidden token: {tok}')
    if 'androidboot.selinux=permissive' not in tokens:
        raise ValueError('Expected androidboot.selinux=permissive in stock cmdline')
    if 'swapaccount=1' not in tokens:
        tokens.append('swapaccount=1')
    aligned_str = ' '.join(tokens)
    encoded = aligned_str.encode('ascii')
    if len(encoded) >= 512:
        raise ValueError(f'Aligned cmdline exceeds 511 bytes ({len(encoded)})')
    return stock_str, aligned_str, encoded.ljust(512, b'\0')


def stage_ramdisk(stock_ramdisk_gz, prepared_modules):
    """Rebuild ramdisk preserving stock /init & metadata while aligning init.rc + /lib/modules."""
    stock_cpio = inflate(stock_ramdisk_gz, 64 * 1024**2)
    entries = parse_cpio_newc(stock_cpio)
    by_name = {e['name']: e for e in entries}

    for req in ('init', 'init.rc', 'init.environ.rc', 'init.zygote32.rc', 'init.usb.rc', 'init.usb.configfs.rc', 'ueventd.rc', 'vendor'):
        if req not in by_name:
            raise ValueError(f'Stock ramdisk missing expected entry: {req}')
    if 'lib' in by_name or 'lib/modules' in by_name:
        raise ValueError('Stock ramdisk unexpectedly already contains lib or lib/modules')

    init_elf = verify_static_arm32_init(by_name['init']['data'])
    stock_init_sha256 = sha256_bytes(by_name['init']['data'])

    aligned_init_rc, inserted_lines = align_init_rc(
        by_name['init.rc']['data'],
        add_module_overlay=bool(prepared_modules),
    )

    new_entries = []
    for entry in entries:
        item = dict(entry)
        if item['name'] == 'init.rc':
            item['data'] = aligned_init_rc
        new_entries.append(item)

    if prepared_modules:
        for dname in ('lib', 'lib/modules'):
            new_entries.append({
                'name': dname,
                'mode': 0o040755,
                'uid': 0,
                'gid': 0,
                'nlink': 1,
                'mtime': 0,
                'devmajor': 0,
                'devminor': 0,
                'rdevmajor': 0,
                'rdevminor': 0,
                'data': b'',
            })
        for mod in prepared_modules:
            new_entries.append({
                'name': f"lib/modules/{mod['name']}",
                'mode': 0o100644,
                'uid': 0,
                'gid': 0,
                'nlink': 1,
                'mtime': 0,
                'devmajor': 0,
                'devminor': 0,
                'rdevmajor': 0,
                'rdevminor': 0,
                'data': mod['data'],
            })

    rebuilt_cpio = build_cpio_newc(new_entries)
    rebuilt_gz = gzip_deterministic(rebuilt_cpio)
    return rebuilt_gz, {
        'stock_ramdisk_gzip_bytes': len(stock_ramdisk_gz),
        'stock_ramdisk_cpio_bytes': len(stock_cpio),
        'stock_ramdisk_entry_count': len(entries),
        'aligned_ramdisk_gzip_bytes': len(rebuilt_gz),
        'aligned_ramdisk_cpio_bytes': len(rebuilt_cpio),
        'aligned_ramdisk_entry_count': len(new_entries),
        'stock_init_sha256': stock_init_sha256,
        'init_elf': {k: v for k, v in init_elf.items() if k != 'sections'},
        'init_rc_inserted_lines': inserted_lines,
        'init_rc_sha256': sha256_bytes(aligned_init_rc),
        'rebuilt_cpio_sha256': sha256_bytes(rebuilt_cpio),
        'rebuilt_ramdisk_gzip_sha256': sha256_bytes(rebuilt_gz),
    }


def verify_aligned_boot(assembled, stock_boot, zimage, prepared_modules, expected_init_sha256, expected_cmdline):
    """Independent full readback verification of packed 16 MiB boot image."""
    if len(assembled) != LIMIT or assembled[:8] != b'ANDROID!':
        raise ValueError('Assembled boot image size or magic invalid')
    ks, ka, rs, ra, ss, sa, tags, page, version, osver = struct.unpack_from('<10I', assembled, 8)
    s_ks, s_ka, s_rs, s_ra, s_ss, s_sa, s_tags, s_page, s_version, s_osver = struct.unpack_from('<10I', stock_boot, 8)
    if (ka, ra, sa, tags, page, version, osver) != (s_ka, s_ra, s_sa, s_tags, s_page, s_version, s_osver):
        raise ValueError('Boot header addresses, page size, version, or os_version drifted')
    if struct.unpack_from('<IQI', assembled, 1632) != (0, 0, 1648):
        raise ValueError('recovery_dtbo fields or header_size altered')
    actual_cmdline = assembled[64:576].split(b'\0', 1)[0].decode('ascii')
    if actual_cmdline != expected_cmdline:
        raise ValueError('Readback cmdline mismatch')

    align = lambda n: (n + page - 1) // page * page
    s_ro = s_page + align(s_ks)
    s_so = s_ro + align(s_rs)
    stock_dt = stock_boot[s_so:s_so + s_ss]

    ro = page + align(ks)
    so = ro + align(rs)
    if so + align(ss) > LIMIT or any(assembled[so + align(ss):]):
        raise ValueError('Assembled boot exceeds limit or has non-zero trailer')

    kernel = assembled[page:page + ks]
    ramdisk = assembled[ro:ro + rs]
    second = assembled[so:so + ss]
    if second != stock_dt:
        raise ValueError('Multi-DTB second area drifted')

    # Verify uImage CRC and zImage payload
    fields = list(struct.unpack('>7I4B32s', kernel[:64]))
    hdr = bytearray(kernel[:64])
    hdr[4:8] = bytes(4)
    if fields[0] != UIMAGE_MAGIC or fields[8:11] != [2, 2, 0] or zlib.crc32(hdr) != fields[1]:
        raise ValueError('Assembled uImage header CRC invalid')
    if fields[3] != len(zimage) or kernel[64:] != zimage or zlib.crc32(zimage) != fields[6]:
        raise ValueError('Assembled uImage payload mismatch')

    # Verify Android v1 SHA-1 ID
    digest = hashlib.sha1()
    for part in (kernel, ramdisk, second):
        digest.update(part)
        digest.update(struct.pack('<I', len(part)))
    digest.update(struct.pack('<I', 0))
    if assembled[576:608] != digest.digest() + bytes(12):
        raise ValueError('Android v1 SHA-1 boot ID mismatch')

    # Inflate ramdisk and verify /init, init.rc, and all staged .ko payloads
    entries = {e['name']: e for e in parse_cpio_newc(inflate(ramdisk, 64 * 1024**2))}
    if sha256_bytes(entries['init']['data']) != expected_init_sha256:
        raise ValueError('Readback /init SHA-256 mismatch')
    verify_static_arm32_init(entries['init']['data'])
    rc_lines = [l.strip() for l in entries['init.rc']['data'].decode('utf-8').splitlines()]
    if prepared_modules and MODULE_OVERLAY_MOUNT not in rc_lines:
        raise ValueError('Readback init.rc missing module overlay mount')

    for mod in prepared_modules:
        key = f"lib/modules/{mod['name']}"
        if key not in entries:
            raise ValueError(f'Readback ramdisk missing module {key}')
        if sha256_bytes(entries[key]['data']) != mod['stripped_sha256']:
            raise ValueError(f'Readback ramdisk module {key} hash mismatch')

    return True


def align_and_pack(
    stock_boot_bytes,
    zimage_bytes,
    vmlinux_elf_bytes,
    module_dirs,
    strip_tool='arm-linux-gnueabi-strip',
    expected_release=None,
    uimage_label='ARM32-4.9.113-DS-EXP',
):
    """Align ramdisk + init + cmdline + modules with built ARM32 kernel and pack 16 MiB boot.img."""
    if len(stock_boot_bytes) != LIMIT or stock_boot_bytes[:8] != b'ANDROID!':
        raise ValueError('Expected 16 MiB Android boot image')

    verify_elf32_arm_header(vmlinux_elf_bytes)
    if len(zimage_bytes) < 48 or zimage_bytes[36:40] != ZIMAGE_ARM32_MAGIC:
        raise ValueError('Replacement kernel is not ARM32 zImage')

    ks, ka, rs, ra, ss, sa, tags, page, version = struct.unpack_from('<9I', stock_boot_bytes, 8)
    if page != EXPECTED_PAGE_SIZE or version != EXPECTED_HEADER_VERSION:
        raise ValueError('Unsupported stock boot page_size or header_version')
    if struct.unpack_from('<IQI', stock_boot_bytes, 1632) != (0, 0, 1648):
        raise ValueError('Unsupported stock recovery DTBO header fields')

    align = lambda n: (n + page - 1) // page * page
    ro = page + align(ks)
    so = ro + align(rs)
    if not ks or not rs or not ss or so + align(ss) > LIMIT or any(stock_boot_bytes[so + align(ss):]):
        raise ValueError('Invalid stock boot bounds or non-zero signature trailer')

    old_k = stock_boot_bytes[page:page + ks]
    old_rd = stock_boot_bytes[ro:ro + rs]
    old_dt = stock_boot_bytes[so:so + ss]

    fields = list(struct.unpack('>7I4B32s', old_k[:64]))
    orig_hdr = bytearray(old_k[:64])
    orig_hdr[4:8] = bytes(4)
    if (
        fields[0] != UIMAGE_MAGIC
        or fields[8:11] != [2, 2, 0]
        or zlib.crc32(orig_hdr) != fields[1]
        or fields[3] != ks - 64
        or zlib.crc32(old_k[64:]) != fields[6]
    ):
        raise ValueError('Corrupt or unsupported stock ARM32 uImage wrapper')

    fields[1] = 0
    fields[3] = len(zimage_bytes)
    fields[6] = zlib.crc32(zimage_bytes)
    fields[11] = uimage_label.encode('ascii')[:32].ljust(32, b'\0')
    wrapper = bytearray(struct.pack('>7I4B32s', *fields))
    struct.pack_into('>I', wrapper, 4, zlib.crc32(wrapper))
    kernel = bytes(wrapper) + zimage_bytes

    with tempfile.TemporaryDirectory() as tmpdir:
        prepared_modules = (
            collect_and_prepare_modules(
                module_dirs,
                tmpdir,
                strip_tool=strip_tool,
                expected_release=expected_release,
            )
            if module_dirs else []
        )

    ramdisk_gz, ramdisk_report = stage_ramdisk(old_rd, prepared_modules)
    stock_cmdline, aligned_cmdline, cmdline_field = align_cmdline(stock_boot_bytes[64:576])

    used = page + align(len(kernel)) + align(len(ramdisk_gz)) + align(len(old_dt))
    if used > LIMIT:
        raise ValueError(
            f'Aligned boot image ({used} bytes) exceeds 16 MiB partition ({LIMIT} bytes); nothing truncated'
        )

    header = bytearray(stock_boot_bytes[:page])
    struct.pack_into('<I', header, 8, len(kernel))
    struct.pack_into('<I', header, 16, len(ramdisk_gz))
    header[64:576] = cmdline_field

    digest = hashlib.sha1()
    for part in (kernel, ramdisk_gz, old_dt):
        digest.update(part)
        digest.update(struct.pack('<I', len(part)))
    digest.update(struct.pack('<I', 0))
    header[576:608] = digest.digest() + bytes(12)

    assembled = bytearray(header)
    for part in (kernel, ramdisk_gz, old_dt):
        assembled.extend(part)
        assembled.extend(bytes(align(len(part)) - len(part)))
    assembled.extend(bytes(LIMIT - len(assembled)))
    assembled_bytes = bytes(assembled)

    verify_aligned_boot(
        assembled_bytes,
        stock_boot_bytes,
        zimage_bytes,
        prepared_modules,
        ramdisk_report['stock_init_sha256'],
        aligned_cmdline,
    )

    unstripped_total = sum(m['unstripped_bytes'] for m in prepared_modules)
    stripped_total = sum(m['stripped_bytes'] for m in prepared_modules)
    report = {
        'scope': 'Aligned ARM32 Droidspaces kernel + ramdisk/init/cmdline + stripped module overlay; NOT device tested.',
        'kernel_zimage_bytes': len(zimage_bytes),
        'kernel_wrapped_bytes': len(kernel),
        'kernel_zimage_sha256': sha256_bytes(zimage_bytes),
        'vmlinux_architecture': 'ELF32 EM_ARM',
        'expected_kernel_release': expected_release,
        'multidtb_bytes': len(old_dt),
        'stock_multidtb_preserved': True,
        'stock_load_addresses_preserved': True,
        'stock_init_preserved': True,
        'cmdline_stock': stock_cmdline,
        'cmdline_aligned': aligned_cmdline,
        'module_overlay_active': bool(prepared_modules),
        'module_overlay_target': '/vendor/lib/modules' if prepared_modules else None,
        'module_overlay_source': '/lib/modules' if prepared_modules else None,
        'staged_module_count': len(prepared_modules),
        'staged_modules_unstripped_bytes': unstripped_total,
        'staged_modules_stripped_bytes': stripped_total,
        'staged_modules': [
            {k: m[k] for k in ('name', 'unstripped_bytes', 'stripped_bytes', 'unstripped_sha256', 'stripped_sha256', 'vermagic', 'depends', 'license')}
            for m in prepared_modules
        ],
        'ramdisk': ramdisk_report,
        'boot_partition_bytes': LIMIT,
        'boot_used_padded_bytes': used,
        'boot_spare_bytes': LIMIT - used,
        'fits_whole_boot_partition': True,
        'readback_verified': True,
        'boot_sha256': sha256_bytes(assembled_bytes),
        'board_boot_tested': False,
        'droidspaces_runtime_tested': False,
        'ready_for_flash': False,
    }
    return assembled_bytes, report


def parse_utsrelease_header(header_path):
    """Return (uts_release, vermagic_prefix) from include/generated/utsrelease.h."""
    text = Path(header_path).read_text(encoding='utf-8')
    m_rel = re.search(r'^#define\s+UTS_RELEASE\s+"([^"]+)"', text, re.MULTILINE)
    m_rely = re.search(r'^#define\s+UTS_RELEASEY\s+"([^"]+)"', text, re.MULTILINE)
    if not m_rel:
        raise ValueError(f'Missing UTS_RELEASE in {header_path}')
    uts_release = m_rel.group(1)
    vermagic_prefix = m_rely.group(1) if m_rely else uts_release
    return uts_release, vermagic_prefix


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--boot', type=Path, required=True, help='Stock 16 MiB boot.img authority')
    parser.add_argument('--zimage', type=Path, required=True, help='Built ARM32 zImage')
    parser.add_argument('--vmlinux', type=Path, required=True, help='Built ELF32 vmlinux')
    parser.add_argument('--module-dir', type=Path, action='append', default=[], help='Directory containing built .ko modules (repeatable)')
    parser.add_argument('--strip-tool', default='arm-linux-gnueabi-strip', help='Strip binary (or "none" to skip)')
    parser.add_argument('--kernel-release', default=None, help='Expected kernel release prefix in module vermagic')
    parser.add_argument('--utsrelease-header', type=Path, default=None, help='Path to include/generated/utsrelease.h (resolves UTS_RELEASEY/UTS_RELEASE)')
    parser.add_argument('--uimage-label', default='ARM32-4.9.113-DS-EXP', help='32-byte uImage name field')
    parser.add_argument('--output', type=Path, required=True, help='Output path for packed boot.img')
    parser.add_argument('--report', type=Path, required=True, help='Output JSON verification report')
    parser.add_argument('--allow-fixture', action='store_true', help='Skip stock-boot-profile.json SHA-256 check (for synthetic fixtures)')
    args = parser.parse_args()

    try:
        stock_bytes = args.boot.read_bytes()
        if not args.allow_fixture:
            expected = json.loads((ROOT / 'config/stock-boot-profile.json').read_text())
            if sha256_bytes(stock_bytes) != expected['boot_sha256']:
                raise ValueError('Wrong stock boot authority (SHA-256 differs from config/stock-boot-profile.json)')

        uts_release = None
        expected_release = args.kernel_release
        if args.utsrelease_header is not None:
            uts_release, vermagic_prefix = parse_utsrelease_header(args.utsrelease_header)
            if expected_release is None:
                expected_release = vermagic_prefix

        zimage_bytes = args.zimage.read_bytes()
        with args.vmlinux.open('rb') as vf:
            vmlinux_header = vf.read(52)

        assembled, report = align_and_pack(
            stock_bytes,
            zimage_bytes,
            vmlinux_header,
            args.module_dir,
            strip_tool=args.strip_tool,
            expected_release=expected_release,
            uimage_label=args.uimage_label,
        )
        if uts_release is not None:
            report['uts_release'] = uts_release

        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_bytes(assembled)
        args.report.write_text(json.dumps(report, indent=2) + '\n')
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as error:
        msg = (type(error).__name__ + ': ' + str(error)).replace('%', '%25').replace('\n', '%0A')
        print('::error title=Align ARM32 boot::' + msg)
        raise


if __name__ == '__main__':
    main()
