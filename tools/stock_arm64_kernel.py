#!/usr/bin/env python3
"""Stock-aligned ARM64 (AArch64) 4.9.113 kernel config, ELF64/.ko verifier, and Image.gz 16 MiB boot packer.

Targets Amlogic GXLX2 (S905L2 / p291) running pure AArch64 userspace (Android 10 ARM64 / Armbian /
64-bit Linux + Droidspaces), keeping standard CONFIG_COMPAT=y and ARMV8_DEPRECATED=y enabled.
For Android boot.img packaging, writes RAW arch/arm64/boot/Image.gz (NO 64-byte uImage wrapper),
matching Amlogic Pie U-Boot (`common/bootm.c` / `common/image-android.c` `android_image_get_comp`).

No device access or flash is performed. Output remains unvalidated on hardware (`ready_for_flash=false`)
until tested by the operator.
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
import sys
import tempfile

TOOLS_DIR = Path(__file__).resolve().parent
ROOT = TOOLS_DIR.parent
sys.path.insert(0, str(TOOLS_DIR))

import align_arm32_ramdisk_boot as align_common  # noqa: E402
from stock_arm32_kernel import values as parse_kconfig_values, safe as redact_kconfig_value  # noqa: E402
from stock_boot_audit import inflate  # noqa: E402

LIMIT = 16777216
EXPECTED_PAGE_SIZE = 2048
EXPECTED_HEADER_VERSION = 1
EM_AARCH64 = 183
ARM64_IMAGE_MAGIC = b'ARM\x64'
EXPECTED_ARM64_TEXT_OFFSET = 0x01080000

# Symbols from stock ARM32 config that must NEVER be copied onto meson64_defconfig (ARCH=arm64).
ARM32_ARCH_ONLY_PREFIXES = (
    'CONFIG_ARM_',
    'CONFIG_CPU_V7',
    'CONFIG_CPU_32',
    'CONFIG_VFP',
    'CONFIG_THUMB',
    'CONFIG_OABI_',
    'CONFIG_HAVE_ARM_',
    'CONFIG_CRYPTO_SHA1_ARM',
    'CONFIG_CRYPTO_SHA2_ARM',
    'CONFIG_CRYPTO_SHA512_ARM',
    'CONFIG_CRYPTO_AES_ARM',
    'CONFIG_CRYPTO_SPECK',
    'CONFIG_DEBUG_LL',
    'CONFIG_VMSPLIT_',
    'CONFIG_UNWINDER_',
    'CONFIG_KASAN',
    'CONFIG_ARM64_',
    'CONFIG_ARCH_MMAP_RND_',
)

ARM32_ARCH_ONLY_SYMBOLS = frozenset({
    'CONFIG_ARM',
    'CONFIG_ARM64',
    'CONFIG_64BIT',
    'CONFIG_ARM64_A32',
    'CONFIG_AEABI',
    'CONFIG_HIGHMEM',
    'CONFIG_DEBUG_HIGHMEM',
    'CONFIG_BOUNCE',
    'CONFIG_NEON',
    'CONFIG_KERNEL_MODE_NEON',
    'CONFIG_MMU',
    'CONFIG_PAGE_OFFSET',
    'CONFIG_PHYS_OFFSET',
    'CONFIG_PHYS_ADDR_T_64BIT',
    'CONFIG_ARCH_PHYS_ADDR_T_64BIT',
    'CONFIG_ARCH_DMA_ADDR_T_64BIT',
    'CONFIG_ZONE_DMA',
    'CONFIG_ARCH_MULTIPLATFORM',
    'CONFIG_ARCH_MULTI_V7',
    'CONFIG_ARCH_MULTI_V6_V7',
    'CONFIG_ARCH_MESON',
    'CONFIG_ARCH_MESON64',
    'CONFIG_ARCH_MESON64_USE_A32',
    'CONFIG_PLAT_MESON',
    'CONFIG_ARM_CRYPTO',
    'CONFIG_UNCOMPRESS_INCLUDE',
    'CONFIG_ARM_UNWIND',
    'CONFIG_FRAME_POINTER',
    'CONFIG_GENERIC_LOCKBREAK',
    'CONFIG_ALIGNMENT_TRAP',
    'CONFIG_FLATMEM',
    'CONFIG_FLAT_NODE_MEM_MAP',
    'CONFIG_SPARSEMEM',
    'CONFIG_SPARSEMEM_MANUAL',
    'CONFIG_SPARSEMEM_VMEMMAP',
    'CONFIG_SPARSEMEM_EXTREME',
    'CONFIG_NO_BOOTMEM',
    'CONFIG_SYS_SUPPORTS_APM_EMULATION',
    'CONFIG_CPU_ENDIAN_BE8',
    'CONFIG_CMDLINE',
    'CONFIG_CMDLINE_FROM_BOOTLOADER',
    'CONFIG_CMDLINE_EXTEND',
    'CONFIG_CMDLINE_FORCE',
    'CONFIG_LOCALVERSION',
    'CONFIG_LOCALVERSION_AUTO',
    'CONFIG_HZ',
    'CONFIG_HZ_100',
    'CONFIG_HZ_250',
    'CONFIG_HZ_300',
    'CONFIG_HZ_1000',
    'CONFIG_NR_CPUS',
    'CONFIG_COMPAT',
    'CONFIG_COMPAT_VDSO',
    'CONFIG_COMPAT_BINFMT_ELF',
    'CONFIG_BINFMT_ELF',
    'CONFIG_AUDIT_ARCH_COMPAT_GENERIC',
    'CONFIG_PGTABLE_LEVELS',
    'CONFIG_GENERIC_ALLOCATOR',
    'CONFIG_ANDROID_BINDER_IPC_32BIT',
    'CONFIG_CROSS_COMPILE',
    'CONFIG_MODULES',
    'CONFIG_MODULE_UNLOAD',
    'CONFIG_MODVERSIONS',
    'CONFIG_UNMAP_KERNEL_AT_EL0',
    'CONFIG_HARDEN_BRANCH_PREDICTOR',
    'CONFIG_RANDOMIZE_BASE',
    'CONFIG_RANDOMIZE_MODULE_REGION_FULL',
    'CONFIG_RELOCATABLE',
    'CONFIG_SWP_EMULATION',
    'CONFIG_CP15_BARRIER_EMULATION',
    'CONFIG_SETEND_EMULATION',
    'CONFIG_ARMV8_DEPRECATED',
})


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def is_arm32_arch_symbol(symbol):
    if symbol in ARM32_ARCH_ONLY_SYMBOLS:
        return True
    return symbol.startswith(ARM32_ARCH_ONLY_PREFIXES)


def merge_stock_onto_arm64_base(base_vals, stock_vals, addition_vals, strict_keys=None):
    """Merge stock board/driver/container config onto meson64_defconfig without pulling ARM32 arch options."""
    merged = dict(base_vals)
    for k, v in stock_vals.items():
        if is_arm32_arch_symbol(k):
            continue
        if v == 'n':
            # Keep 64-bit platform/arch/base capabilities enabled unless explicitly disabled later.
            if k.startswith(('CONFIG_ARCH_', 'CONFIG_HAVE_', 'CONFIG_CRYPTO_')) or base_vals.get(k) in ('y', 'm'):
                if k not in base_vals:
                    merged[k] = 'n'
                elif base_vals[k] == 'n':
                    merged[k] = 'n'
            else:
                merged[k] = 'n'
        else:
            merged[k] = v

    # Apply additive ARM64 + Droidspaces + Android 10 requirements last.
    merged.update(addition_vals)
    merged['CONFIG_LOCALVERSION'] = '""'
    merged['CONFIG_LOCALVERSION_AUTO'] = 'n'
    merged['CONFIG_ANDROID_BINDER_DEVICES'] = '"binder,hwbinder,vndbinder"'
    merged['CONFIG_ANDROID_BINDER_IPC'] = 'y'
    merged['CONFIG_ANDROID_BINDER_IPC_32BIT'] = 'n'
    merged['CONFIG_64BIT'] = 'y'
    merged['CONFIG_ARM64'] = 'y'
    merged['CONFIG_COMPAT'] = 'y'
    merged['CONFIG_MODVERSIONS'] = 'y'
    merged['CONFIG_MODULE_UNLOAD'] = 'y'
    return merged


def verify_elf64_aarch64_header(data):
    """Validate minimal ELF64 little-endian EM_AARCH64 header from first 64+ bytes."""
    if len(data) < 64 or data[:4] != b'\x7fELF':
        raise ValueError('Not an ELF binary')
    if data[4] != 2 or data[5] != 1:
        raise ValueError('Not an ELF64 little-endian binary')
    e_type, e_machine = struct.unpack_from('<HH', data, 16)
    if e_machine != EM_AARCH64:
        raise ValueError(f'Expected EM_AARCH64 ({EM_AARCH64}), got {e_machine}')
    return {'e_type': e_type, 'e_machine': e_machine}


def parse_elf64(data):
    """Parse minimal ELF64 little-endian header, program headers, and sections."""
    if len(data) < 64 or data[:4] != b'\x7fELF':
        raise ValueError('Not an ELF binary')
    if data[4] != 2 or data[5] != 1:
        raise ValueError('Not an ELF64 little-endian binary')
    (
        e_type, e_machine, _e_version, _e_entry,
        e_phoff, e_shoff, _e_flags, _e_ehsize,
        e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx,
    ) = struct.unpack_from('<HHIQQQIHHHHHH', data, 16)

    has_interp = False
    if e_phnum and e_phoff:
        if e_phentsize < 56 or e_phoff + e_phnum * e_phentsize > len(data):
            raise ValueError('Corrupt ELF64 program headers')
        for idx in range(e_phnum):
            p_type = struct.unpack_from('<I', data, e_phoff + idx * e_phentsize)[0]
            if p_type == 3:  # PT_INTERP
                has_interp = True

    sections = {}
    headers = []
    if e_shnum and e_shoff:
        if e_shentsize < 64 or e_shoff + e_shnum * e_shentsize > len(data):
            raise ValueError('Corrupt ELF64 section headers')
        if e_shstrndx >= e_shnum:
            raise ValueError('Invalid ELF64 shstrndx')
        shstr_off, shstr_sz = struct.unpack_from('<QQ', data, e_shoff + e_shstrndx * e_shentsize + 24)
        if shstr_off + shstr_sz > len(data):
            raise ValueError('Corrupt ELF64 shstrtab')
        shstr = data[shstr_off:shstr_off + shstr_sz]
        for idx in range(e_shnum):
            fields = struct.unpack_from('<IIQQQQIIQQ', data, e_shoff + idx * e_shentsize)
            sh_name, sh_type, _sh_flags, _sh_addr, sh_offset, sh_size, sh_link, _sh_info, _sh_addralign, sh_entsize = fields
            if sh_type != 8 and sh_offset + sh_size > len(data):  # SHT_NOBITS == 8
                raise ValueError('ELF64 section exceeds file size')
            name = shstr[sh_name:].split(b'\0', 1)[0].decode('ascii', 'replace')
            sec = {
                'type': sh_type,
                'offset': sh_offset,
                'size': sh_size,
                'link': sh_link,
                'entsize': sh_entsize,
            }
            sections[name] = sec
            headers.append(sec)

    return {
        'e_type': e_type,
        'e_machine': e_machine,
        'has_interp': has_interp,
        'sections': sections,
        'headers': headers,
    }


def _cstring(data, offset):
    if offset >= len(data):
        raise ValueError('String offset outside section')
    end = data.find(b'\0', offset)
    if end < 0:
        raise ValueError('Unterminated ELF string')
    return data[offset:end].decode('utf-8', errors='backslashreplace')


def module_metadata_arm64(data):
    """Parse ELF64 EM_AARCH64 .ko metadata, __versions (64-bit crc), and undefined imports."""
    info = parse_elf64(data)
    if info['e_type'] != 1 or info['e_machine'] != EM_AARCH64:
        raise ValueError('Expected relocatable ELF64 EM_AARCH64 module')

    modinfo = {}
    sec_modinfo = info['sections'].get('.modinfo')
    if sec_modinfo and sec_modinfo['size']:
        raw_mi = data[sec_modinfo['offset']:sec_modinfo['offset'] + sec_modinfo['size']]
        for item in raw_mi.split(b'\0'):
            key, sep, value = item.partition(b'=')
            if sep and key in (b'name', b'vermagic', b'depends', b'license', b'version', b'srcversion', b'intree', b'alias'):
                modinfo.setdefault(key.decode(), []).append(value.decode('utf-8', errors='backslashreplace'))

    versions = {}
    sec_vers = info['sections'].get('__versions')
    if sec_vers and sec_vers['size']:
        raw_v = data[sec_vers['offset']:sec_vers['offset'] + sec_vers['size']]
        if len(raw_v) % 64:
            raise ValueError('Unexpected ARM64 __versions record size (expected multiple of 64 bytes)')
        for pos in range(0, len(raw_v), 64):
            crc = struct.unpack_from('<Q', raw_v, pos)[0]
            name = _cstring(raw_v[pos:pos + 64], 8)
            if not name or name in versions:
                raise ValueError('Invalid or duplicate versioned symbol in ARM64 module')
            versions[name] = '0x%08x' % (crc & 0xFFFFFFFF)

    imports = set()
    headers = info['headers']
    for sec in headers:
        if sec['type'] != 2:  # SHT_SYMTAB
            continue
        if sec['link'] >= len(headers) or sec['entsize'] != 24:
            raise ValueError('Invalid ELF64 symbol table')
        table = data[sec['offset']:sec['offset'] + sec['size']]
        str_sec = headers[sec['link']]
        names = data[str_sec['offset']:str_sec['offset'] + str_sec['size']]
        if len(table) % 24:
            raise ValueError('Truncated ELF64 symbol table')
        for pos in range(0, len(table), 24):
            st_name, st_info, _st_other, st_shndx, _st_value, _st_size = struct.unpack_from('<IBBHQQ', table, pos)
            if st_name and st_shndx == 0 and (st_info >> 4) in (1, 2):  # STB_GLOBAL or STB_WEAK
                imports.add(_cstring(names, st_name))

    return {
        'architecture': 'ELF64 EM_AARCH64',
        'modinfo': modinfo,
        'sections': info['sections'],
        'versioned_symbols': versions,
        'undefined_global_or_weak_symbols': sorted(imports),
    }


def verify_arm64_module(data, name, expected_release=None):
    """Validate stripped or unstripped ELF64 EM_AARCH64 .ko integrity and vermagic."""
    parsed = module_metadata_arm64(data)
    sections = parsed['sections']
    if '.symtab' not in sections or sections['.symtab']['size'] == 0:
        raise ValueError(f'Module {name} missing .symtab (do not use --strip-all)')
    if '__versions' not in sections or sections['__versions']['size'] == 0:
        raise ValueError(f'Module {name} missing __versions (MODVERSIONS broken)')
    modinfo = parsed['modinfo']
    vermagic = modinfo.get('vermagic', [])
    if len(vermagic) != 1:
        raise ValueError(f'Module {name} missing unique vermagic')
    vm = vermagic[0]
    if 'aarch64' not in vm or 'modversions' not in vm:
        raise ValueError(f'Module {name} unexpected ARM64 vermagic: {vm!r}')
    if expected_release and not vm.startswith(expected_release + ' '):
        raise ValueError(f'Module {name} vermagic {vm!r} does not start with release {expected_release!r}')
    return {
        'vermagic': vm,
        'depends': modinfo.get('depends', [''])[0],
        'license': ','.join(modinfo.get('license', [])),
        'section_count': len(sections),
        'versioned_symbol_count': len(parsed['versioned_symbols']),
    }


def verify_arm64_raw_image(image_bytes, expected_text_offset=EXPECTED_ARM64_TEXT_OFFSET):
    """Verify uncompressed ARM64 kernel Image header (magic ARM\\x64 at +56, text_offset at +8)."""
    if len(image_bytes) < 64 or image_bytes[56:60] != ARM64_IMAGE_MAGIC:
        raise ValueError('Not a valid ARM64 Linux Image (missing ARMd magic at offset 56)')
    text_offset, image_size, flags = struct.unpack_from('<QQQ', image_bytes, 8)
    if expected_text_offset is not None and text_offset != expected_text_offset:
        raise ValueError(f'Unexpected ARM64 TEXT_OFFSET: {text_offset:#x}, expected {expected_text_offset:#x}')
    return {
        'text_offset': text_offset,
        'image_size': image_size,
        'flags': flags,
        'actual_bytes': len(image_bytes),
    }


def verify_arm64_image_gz(image_gz_bytes, expected_text_offset=EXPECTED_ARM64_TEXT_OFFSET):
    """Verify raw gzip-compressed ARM64 Image.gz (no uImage wrapper)."""
    if len(image_gz_bytes) < 18 or image_gz_bytes[:2] != b'\x1f\x8b':
        raise ValueError('ARM64 Image.gz must begin with raw gzip header 0x1f 0x8b (no uImage wrapper)')
    raw_image = inflate(image_gz_bytes, 96 * 1024**2)
    meta = verify_arm64_raw_image(raw_image, expected_text_offset=expected_text_offset)
    meta['compressed_bytes'] = len(image_gz_bytes)
    meta['uncompressed_sha256'] = sha256_bytes(raw_image)
    meta['compressed_sha256'] = sha256_bytes(image_gz_bytes)
    return meta


def unpack_arm64_kernel_payload(kernel_bytes, expected_text_offset=EXPECTED_ARM64_TEXT_OFFSET):
    """Validate and normalize either raw uncompressed ARM64 Image or raw gzip Image.gz (no uImage wrapper)."""
    if len(kernel_bytes) >= 2 and kernel_bytes[:2] == b'\x1f\x8b':
        raw_image = inflate(kernel_bytes, 96 * 1024**2)
        meta = verify_arm64_raw_image(raw_image, expected_text_offset=expected_text_offset)
        meta['compressed'] = True
        meta['compressed_bytes'] = len(kernel_bytes)
        meta['compressed_sha256'] = sha256_bytes(kernel_bytes)
        meta['uncompressed_sha256'] = sha256_bytes(raw_image)
        return raw_image, meta
    meta = verify_arm64_raw_image(kernel_bytes, expected_text_offset=expected_text_offset)
    meta['compressed'] = False
    meta['compressed_bytes'] = len(kernel_bytes)
    meta['uncompressed_sha256'] = sha256_bytes(kernel_bytes)
    meta['compressed_sha256'] = None
    return kernel_bytes, meta


def collect_and_prepare_arm64_modules(module_dirs, work_dir, strip_tool='aarch64-linux-gnu-strip', expected_release=None):
    """Collect ELF64 .ko files recursively, deduplicate, strip debug symbols, and verify vermagic."""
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
        verify_arm64_module(unstripped_bytes, mod_name, expected_release=expected_release)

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
        meta = verify_arm64_module(stripped_bytes, mod_name, expected_release=expected_release)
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


def verify_aligned_arm64_boot(
    assembled,
    stock_boot,
    kernel_bytes,
    prepared_modules,
    expected_init_sha256,
    expected_cmdline,
    boot_limit=LIMIT,
):
    """Independent full readback verification of packed ARM64 boot image."""
    if len(assembled) != boot_limit or assembled[:8] != b'ANDROID!':
        raise ValueError('Assembled ARM64 boot image size or magic invalid')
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
    if so + align(ss) > boot_limit or any(assembled[so + align(ss):]):
        raise ValueError('Assembled ARM64 boot exceeds limit or has non-zero trailer')

    kernel = assembled[page:page + ks]
    ramdisk = assembled[ro:ro + rs]
    second = assembled[so:so + ss]
    if second != stock_dt:
        raise ValueError('Multi-DTB second area drifted')
    if kernel != kernel_bytes:
        raise ValueError('Assembled ARM64 kernel readback mismatch')
    unpack_arm64_kernel_payload(kernel)

    # Verify Android v1 SHA-1 ID
    digest = hashlib.sha1()
    for part in (kernel, ramdisk, second):
        digest.update(part)
        digest.update(struct.pack('<I', len(part)))
    digest.update(struct.pack('<I', 0))
    if assembled[576:608] != digest.digest() + bytes(12):
        raise ValueError('Android v1 SHA-1 boot ID mismatch')

    entries = {e['name']: e for e in align_common.parse_cpio_newc(inflate(ramdisk, 64 * 1024**2))}
    if sha256_bytes(entries['init']['data']) != expected_init_sha256:
        raise ValueError('Readback /init SHA-256 mismatch')
    rc_lines = [l.strip() for l in entries['init.rc']['data'].decode('utf-8').splitlines()]
    if prepared_modules and align_common.MODULE_OVERLAY_MOUNT not in rc_lines:
        raise ValueError('Readback init.rc missing module overlay mount')

    for mod in prepared_modules:
        key = f"lib/modules/{mod['name']}"
        if key not in entries:
            raise ValueError(f'Readback ramdisk missing module {key}')
        if sha256_bytes(entries[key]['data']) != mod['stripped_sha256']:
            raise ValueError(f'Readback ramdisk module {key} hash mismatch')

    return True


def align_and_pack_arm64(
    stock_boot_bytes,
    image_gz_bytes,
    vmlinux_elf_bytes,
    module_dirs,
    strip_tool='aarch64-linux-gnu-strip',
    expected_release=None,
    pack_raw_image=False,
    boot_limit=LIMIT,
):
    """Pack ARM64 Image(.gz) + stripped ELF64 modules + aligned ramdisk into boot.img."""
    if len(stock_boot_bytes) != LIMIT or stock_boot_bytes[:8] != b'ANDROID!':
        raise ValueError('Expected 16 MiB Android boot image')

    verify_elf64_aarch64_header(vmlinux_elf_bytes)
    raw_image, image_meta = unpack_arm64_kernel_payload(image_gz_bytes)

    ks, ka, rs, ra, ss, sa, tags, page, version = struct.unpack_from('<9I', stock_boot_bytes, 8)
    if page != EXPECTED_PAGE_SIZE or version != EXPECTED_HEADER_VERSION:
        raise ValueError('Unsupported stock boot page_size or header_version')
    if ka != EXPECTED_ARM64_TEXT_OFFSET:
        raise ValueError(f'Unexpected stock kernel_addr {ka:#x}; expected {EXPECTED_ARM64_TEXT_OFFSET:#x}')
    if struct.unpack_from('<IQI', stock_boot_bytes, 1632) != (0, 0, 1648):
        raise ValueError('Unsupported stock recovery DTBO header fields')

    align = lambda n: (n + page - 1) // page * page
    ro = page + align(ks)
    so = ro + align(rs)
    if not ks or not rs or not ss or so + align(ss) > LIMIT or any(stock_boot_bytes[so + align(ss):]):
        raise ValueError('Invalid stock boot bounds or non-zero signature trailer')

    old_rd = stock_boot_bytes[ro:ro + rs]
    old_dt = stock_boot_bytes[so:so + ss]

    with tempfile.TemporaryDirectory() as tmpdir:
        prepared_modules = (
            collect_and_prepare_arm64_modules(
                module_dirs,
                tmpdir,
                strip_tool=strip_tool,
                expected_release=expected_release,
            )
            if module_dirs else []
        )

    ramdisk_gz, ramdisk_report = align_common.stage_ramdisk(old_rd, prepared_modules)
    stock_cmdline, aligned_cmdline, cmdline_field = align_common.align_cmdline(stock_boot_bytes[64:576])

    kernel = raw_image if pack_raw_image else image_gz_bytes
    used = page + align(len(kernel)) + align(len(ramdisk_gz)) + align(len(old_dt))
    if used > boot_limit:
        raise ValueError(
            f'Aligned ARM64 boot image ({used} bytes) exceeds {boot_limit} byte partition; nothing truncated'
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
    assembled.extend(bytes(boot_limit - len(assembled)))
    assembled_bytes = bytes(assembled)

    verify_aligned_arm64_boot(
        assembled_bytes,
        stock_boot_bytes,
        kernel,
        prepared_modules,
        ramdisk_report['stock_init_sha256'],
        aligned_cmdline,
        boot_limit=boot_limit,
    )

    unstripped_total = sum(m['unstripped_bytes'] for m in prepared_modules)
    stripped_total = sum(m['stripped_bytes'] for m in prepared_modules)
    report = {
        'scope': 'Aligned ARM64 (AArch64) 4.9.113 GXLX2 + Droidspaces kernel + stripped ELF64 module overlay; NOT device tested.',
        'architecture': 'arm64',
        'kernel_format': 'raw uncompressed Image (IH_COMP_NONE)' if pack_raw_image else 'raw Image.gz (Amlogic Pie ARM64 bootm IMAGE_FORMAT_ANDROID)',
        'kernel_image_gz_bytes': len(image_gz_bytes),
        'kernel_packed_bytes': len(kernel),
        'kernel_image_uncompressed_bytes': image_meta['actual_bytes'],
        'kernel_text_offset': hex(image_meta['text_offset']),
        'kernel_image_gz_sha256': sha256_bytes(image_gz_bytes),
        'kernel_image_uncompressed_sha256': image_meta['uncompressed_sha256'],
        'vmlinux_architecture': 'ELF64 EM_AARCH64',
        'expected_kernel_release': expected_release,
        'multidtb_bytes': len(old_dt),
        'stock_multidtb_preserved': True,
        'stock_load_addresses_preserved': True,
        'stock_init_preserved_for_compat_boot': True,
        'userspace_target_note': 'Primary deliverable targets pure 64-bit userspace (Android 10 ARM64 / Armbian / 64-bit Linux + Droidspaces); optional 16 MiB Android 9 boot image also preserves stock ELF32 /init via CONFIG_COMPAT=y without verified 32-bit vendor HALs.',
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
        'boot_partition_bytes': boot_limit,
        'boot_used_padded_bytes': used,
        'boot_spare_bytes': boot_limit - used,
        'fits_whole_boot_partition': True,
        'readback_verified': True,
        'boot_sha256': sha256_bytes(assembled_bytes),
        'board_boot_tested': False,
        'droidspaces_runtime_tested': False,
        'ready_for_flash': False,
    }
    return assembled_bytes, report


def derive_arm64_config(
    kernel_dir,
    stock_config_path,
    fragment_paths,
    out_config_path,
    out_defconfig_path=None,
    out_public_config_path=None,
    base_defconfig='meson64_defconfig',
    cross_compile='aarch64-linux-gnu-',
    work_dir=None,
):
    """Derive 4.9.113 ARM64 GXLX2 + Droidspaces .config from meson64_defconfig + stock features."""
    kernel_dir = Path(kernel_dir).resolve()
    stock_text = Path(stock_config_path).read_text(encoding='utf-8')
    stock_vals = parse_kconfig_values(stock_text)
    additions_text = '\n'.join(Path(p).read_text(encoding='utf-8') for p in fragment_paths)
    addition_vals = parse_kconfig_values(additions_text)

    cleanup = False
    if work_dir is None:
        work_dir = Path(tempfile.mkdtemp(prefix='gxlx2-arm64-cfg-'))
        cleanup = True
    else:
        work_dir = Path(work_dir).resolve()
        work_dir.mkdir(parents=True, exist_ok=True)

    try:
        cfg_out = work_dir / 'cfg'
        verify_out = work_dir / 'verify'
        cfg_out.mkdir(parents=True, exist_ok=True)
        verify_out.mkdir(parents=True, exist_ok=True)

        make_base = [
            'make', '-C', str(kernel_dir), 'ARCH=arm64',
            f'CROSS_COMPILE={cross_compile}', 'HOSTCFLAGS=-fcommon',
        ]
        subprocess.run(make_base + [f'O={cfg_out}', base_defconfig], check=True)
        base_vals = parse_kconfig_values((cfg_out / '.config').read_text(encoding='utf-8'))

        merged = merge_stock_onto_arm64_base(base_vals, stock_vals, addition_vals)
        lines = [f'# {k} is not set' if v == 'n' else f'{k}={v}' for k, v in sorted(merged.items())]
        (cfg_out / '.config').write_text('\n'.join(lines) + '\n', encoding='utf-8')

        subprocess.run(make_base + [f'O={cfg_out}', 'olddefconfig'], check=True)
        resolved = parse_kconfig_values((cfg_out / '.config').read_text(encoding='utf-8'))

        # Verify all requested additive options and critical ARM64/Android10/GXLX2 invariants.
        missing = {
            k: {'requested': v, 'resolved': resolved.get(k, 'n')}
            for k, v in addition_vals.items()
            if resolved.get(k, 'n') != v
        }
        hard_checks = {
            'CONFIG_64BIT': 'y',
            'CONFIG_ARM64': 'y',
            'CONFIG_ARM': 'n',
            'CONFIG_ARM64_A32': 'n',
            'CONFIG_COMPAT': 'y',
            'CONFIG_ARMV8_DEPRECATED': 'y',
            'CONFIG_EFI': 'n',
            'CONFIG_AMLOGIC_VMAP': 'n',
            'CONFIG_RANDOMIZE_BASE': 'n',
            'CONFIG_RELOCATABLE': 'n',
            'CONFIG_BLK_CGROUP': 'y',
            'CONFIG_ANDROID_BINDER_IPC': 'y',
            'CONFIG_ANDROID_BINDER_IPC_32BIT': 'n',
            'CONFIG_ANDROID_BINDER_DEVICES': '"binder,hwbinder,vndbinder"',
            'CONFIG_AMLOGIC_PINCTRL_MESON_GXLX': 'y',
            'CONFIG_SECURITY_SELINUX': 'y',
            'CONFIG_TRACING': 'y',
            'CONFIG_MODVERSIONS': 'y',
            'CONFIG_MODULE_UNLOAD': 'y',
            'CONFIG_LOCALVERSION': '""',
            'CONFIG_LOCALVERSION_AUTO': 'n',
        }
        bad = {k: resolved.get(k, 'n') for k, v in hard_checks.items() if resolved.get(k, 'n') != v}
        if missing or bad:
            raise ValueError(
                'ARM64 Kconfig dropped required options: '
                + json.dumps({'missing': missing, 'bad': bad})[:1500]
            )

        out_config_path = Path(out_config_path)
        out_config_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(cfg_out / '.config', out_config_path)

        if out_public_config_path is not None:
            public = []
            for k, v in sorted(resolved.items()):
                r = redact_kconfig_value(k, v)
                public.append(f'# {k}=<redacted string>' if isinstance(r, dict) else f'# {k} is not set' if v == 'n' else f'{k}={v}')
            Path(out_public_config_path).parent.mkdir(parents=True, exist_ok=True)
            Path(out_public_config_path).write_text('\n'.join(public) + '\n', encoding='utf-8')

        defconfig_meta = None
        if out_defconfig_path is not None:
            subprocess.run(make_base + [f'O={cfg_out}', 'savedefconfig'], check=True)
            defcfg_bytes = (cfg_out / 'defconfig').read_bytes()
            Path(out_defconfig_path).parent.mkdir(parents=True, exist_ok=True)
            Path(out_defconfig_path).write_bytes(defcfg_bytes)

            tmp_name = '__verify_gxlx2_arm64_tmp_defconfig'
            tmp_cfg = kernel_dir / 'arch/arm64/configs' / tmp_name
            try:
                tmp_cfg.write_bytes(defcfg_bytes)
                subprocess.run(make_base + [f'O={verify_out}', tmp_name], check=True)
            finally:
                if tmp_cfg.exists():
                    tmp_cfg.unlink()
            rt_vals = parse_kconfig_values((verify_out / '.config').read_text(encoding='utf-8'))
            diff = {k: {'expected': v, 'roundtrip': rt_vals.get(k, 'n')} for k, v in resolved.items() if rt_vals.get(k, 'n') != v}
            if diff:
                raise ValueError('ARM64 savedefconfig roundtrip mismatch: ' + json.dumps(diff)[:1000])
            defconfig_meta = {
                'defconfig_bytes': len(defcfg_bytes),
                'defconfig_sha256': sha256_bytes(defcfg_bytes),
                'roundtrip_verified': True,
            }

        shared_with_stock = sorted(set(stock_vals) & set(resolved))
        return {
            'ok': True,
            'architecture': 'arm64',
            'base_defconfig': base_defconfig,
            'resolved_symbol_count': len(resolved),
            'stock_shared_symbol_count': len(shared_with_stock),
            'stock_equal_shared_count': sum(stock_vals[k] == resolved[k] for k in shared_with_stock),
            'all_requested_options_resolved': True,
            'defconfig': defconfig_meta,
            'hardware_tested': False,
            'ready_for_flash': False,
        }
    finally:
        if cleanup and work_dir.exists():
            shutil.rmtree(work_dir)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='mode', required=True)

    c = sub.add_parser('config')
    c.add_argument('--kernel', type=Path, required=True)
    c.add_argument('--stock-config', type=Path, required=True)
    c.add_argument('--fragment', type=Path, action='append', required=True)
    c.add_argument('--out-config', type=Path, required=True)
    c.add_argument('--out-defconfig', type=Path, default=None)
    c.add_argument('--out-public-config', type=Path, default=None)
    c.add_argument('--base-defconfig', default='meson64_defconfig')
    c.add_argument('--cross-compile', default='aarch64-linux-gnu-')
    c.add_argument('--report', type=Path, required=True)

    k = sub.add_parser('pack')
    k.add_argument('--boot', type=Path, required=True)
    k.add_argument('--image-gz', type=Path, required=True)
    k.add_argument('--vmlinux', type=Path, required=True)
    k.add_argument('--module-dir', type=Path, action='append', default=[])
    k.add_argument('--strip-tool', default='aarch64-linux-gnu-strip')
    k.add_argument('--utsrelease-header', type=Path, default=None)
    k.add_argument('--kernel-release', default=None)
    k.add_argument('--output', type=Path, required=True)
    k.add_argument('--report', type=Path, required=True)
    k.add_argument('--allow-fixture', action='store_true')

    a = p.parse_args()
    if a.mode == 'config':
        rep = derive_arm64_config(
            kernel_dir=a.kernel,
            stock_config_path=a.stock_config,
            fragment_paths=a.fragment,
            out_config_path=a.out_config,
            out_defconfig_path=a.out_defconfig,
            out_public_config_path=a.out_public_config,
            base_defconfig=a.base_defconfig,
            cross_compile=a.cross_compile,
        )
        a.report.parent.mkdir(parents=True, exist_ok=True)
        a.report.write_text(json.dumps(rep, indent=2) + '\n', encoding='utf-8')
    else:
        stock_bytes = a.boot.read_bytes()
        if not a.allow_fixture:
            expected = json.loads((ROOT / 'config/stock-boot-profile.json').read_text(encoding='utf-8'))
            if sha256_bytes(stock_bytes) != expected['boot_sha256']:
                raise ValueError('Wrong stock boot authority (SHA-256 differs from config/stock-boot-profile.json)')
        uts_release = None
        expected_release = a.kernel_release
        if a.utsrelease_header is not None:
            uts_release, vermagic_prefix = align_common.parse_utsrelease_header(a.utsrelease_header)
            if expected_release is None:
                expected_release = vermagic_prefix
        with a.vmlinux.open('rb') as vf:
            vmlinux_header = vf.read(64)
        assembled, rep = align_and_pack_arm64(
            stock_bytes,
            a.image_gz.read_bytes(),
            vmlinux_header,
            a.module_dir,
            strip_tool=a.strip_tool,
            expected_release=expected_release,
        )
        if uts_release is not None:
            rep['uts_release'] = uts_release
        a.output.parent.mkdir(parents=True, exist_ok=True)
        a.report.parent.mkdir(parents=True, exist_ok=True)
        a.output.write_bytes(assembled)
        a.report.write_text(json.dumps(rep, indent=2) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main()
