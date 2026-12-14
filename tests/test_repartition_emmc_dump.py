import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

import repartition_emmc_dump as repart  # noqa: E402


def _build_fdt_with_partitions(part_sizes, extra_nodes=True):
    """Build a valid big-endian Flattened Device Tree (FDT v17) with `/partitions` nodes."""
    strings = bytearray()
    str_off = {}

    def add_str(s):
        if s not in str_off:
            str_off[s] = len(strings)
            strings.extend(s.encode('ascii') + b'\x00')
        return str_off[s]

    struct_blk = bytearray()

    def align4(buf):
        while len(buf) & 3:
            buf.append(0)

    def begin_node(name):
        struct_blk.extend(struct.pack('>I', 1))
        struct_blk.extend(name.encode('ascii') + b'\x00')
        align4(struct_blk)

    def end_node():
        struct_blk.extend(struct.pack('>I', 2))

    def prop(name, val):
        off = add_str(name)
        struct_blk.extend(struct.pack('>III', 3, len(val), off))
        struct_blk.extend(val)
        align4(struct_blk)

    begin_node('')
    prop('compatible', b'amlogic, gxlx2\x00')
    prop('#address-cells', struct.pack('>I', 2))
    prop('#size-cells', struct.pack('>I', 2))

    if extra_nodes:
        begin_node('reserved-memory')
        begin_node('ramoops@0x07400000')
        prop('reg', struct.pack('>QQ', 0x07400000, 0x100000))
        end_node()
        end_node()

    begin_node('partitions')
    prop('parts', struct.pack('>I', len(part_sizes)))
    for idx, (pname, size_val, mask_val) in enumerate(part_sizes):
        prop(f'part-{idx}', struct.pack('>I', idx + 1))
        begin_node(pname)
        prop('pname', pname.encode('ascii') + b'\x00')
        prop('size', struct.pack('>Q', size_val))
        prop('mask', struct.pack('>I', mask_val))
        prop('phandle', struct.pack('>I', idx + 1))
        end_node()
    end_node()

    end_node()
    struct_blk.extend(struct.pack('>I', 9))  # FDT_END

    off_mem_rsv = 40
    mem_rsv = b'\x00' * 16  # 1 empty terminator entry
    off_struct = off_mem_rsv + len(mem_rsv)
    off_strings = off_struct + len(struct_blk)
    totalsize = off_strings + len(strings)
    hdr = struct.pack(
        '>10I',
        0xD00DFEED, totalsize, off_struct, off_strings, off_mem_rsv,
        17, 16, 0, len(strings), len(struct_blk),
    )
    return hdr + mem_rsv + bytes(struct_blk) + bytes(strings)


def _build_aml_v2_multi_dtb(part_sizes, tokens_list):
    """Build an Amlogic `AML_` v2 multi-DTB matching `khadas/u-boot` `aml_dt.c` layout."""
    header_sz = 12 + len(tokens_list) * 56
    pad_hdr = ((header_sz + 511) // 512) * 512
    blob = bytearray(pad_hdr)
    struct.pack_into('<4sII', blob, 0, b'AML_', 2, len(tokens_list))
    for idx, toks in enumerate(tokens_list):
        fdt = _build_fdt_with_partitions(part_sizes)
        # Align each FDT to 512B boundary inside container like stock aml_dt
        while len(blob) % 512:
            blob.append(0)
        off = len(blob)
        blob.extend(fdt)
        while len(blob) % 512:
            blob.append(0)
        e_off = 12 + idx * 56
        for j in range(3):
            t_b = toks[j].encode('ascii')[:16].ljust(16, b'\x00')
            blob[e_off + j * 16:e_off + (j + 1) * 16] = t_b
        struct.pack_into('<II', blob, e_off + 48, off, len(fdt))
    return bytes(blob)


def _build_aml_dtb_rsv_copy(dtb_blob, timestamp=10):
    buf = bytearray(repart.AML_DTB_COPY_SIZE)
    assert len(dtb_blob) <= repart.AML_DTB_COPY_SIZE - 16
    buf[:len(dtb_blob)] = dtb_blob
    struct.pack_into('<3I', buf, repart.AML_DTB_COPY_SIZE - 16, repart.AML_DTB_RSV_MAGIC, 1, timestamp)
    csum = repart._calc_aml_dtb_rsv_checksum(bytes(buf))
    struct.pack_into('<I', buf, repart.AML_DTB_COPY_SIZE - 4, csum)
    return bytes(buf)


def _make_static_elf64():
    buf = bytearray(128)
    buf[:4] = b'\x7fELF'
    buf[4] = 2
    buf[5] = 1
    struct.pack_into('<HHI', buf, 16, 2, 183, 1)
    struct.pack_into('<Q', buf, 32, 64)
    struct.pack_into('<HHH', buf, 54, 56, 1, 0)
    struct.pack_into('<I', buf, 64, 1)
    return bytes(buf)


def _make_cpio_gz(entries):
    import io
    out = bytearray()
    for idx, (name, mode, data) in enumerate(entries, start=1):
        nb = (name + '\0').encode('ascii')
        hdr = (
            b'070701'
            + f'{idx:08x}'.encode()
            + f'{mode:08x}'.encode()
            + b'00000000' * 4
            + f'{len(data):08x}'.encode()
            + b'00000000' * 4
            + f'{len(nb):08x}'.encode()
            + b'00000000'
        )
        out.extend(hdr + nb)
        while len(out) & 3:
            out.append(0)
        out.extend(data)
        while len(out) & 3:
            out.append(0)
    tname = b'TRAILER!!!\0'
    thdr = b'070701' + b'00009999' + f'{0o000755:08x}'.encode() + b'00000000' * 9 + f'{len(tname):08x}'.encode() + b'00000000'
    out.extend(thdr + tname)
    while len(out) % 512:
        out.append(0)
    buf = io.BytesIO()
    with gzip.GzipFile(filename='', mode='wb', fileobj=buf, compresslevel=1, mtime=0) as gz:
        gz.write(bytes(out))
    return buf.getvalue()


def _make_arm64_boot_gz(boot_size, dtb_blob, raw_kernel_size=65536):
    import io
    raw_img = bytearray(raw_kernel_size)
    struct.pack_into('<QQQ', raw_img, 8, 0x01080000, raw_kernel_size, 0)
    raw_img[56:60] = b'ARM\x64'
    raw_img[128:140] = b'TESTKERNEL64'
    k_buf = io.BytesIO()
    with gzip.GzipFile(filename='', mode='wb', fileobj=k_buf, compresslevel=1, mtime=0) as gz:
        gz.write(bytes(raw_img))
    kernel_gz = k_buf.getvalue()
    ramdisk_gz = _make_cpio_gz([('init', 0o100755, _make_static_elf64())])

    hdr = bytearray(2048)
    hdr[:8] = b'ANDROID!'
    struct.pack_into('<10I', hdr, 8, len(kernel_gz), 0x1080000, len(ramdisk_gz), 0x1000000,
                     len(dtb_blob), 0xF00000, 0x100, 2048, 1, 0x12000128)
    hdr[64:576] = b'androidboot.selinux=permissive'.ljust(512, b'\0')
    d = hashlib.sha1()
    for p in (kernel_gz, ramdisk_gz, dtb_blob):
        d.update(p)
        d.update(struct.pack('<I', len(p)))
    d.update(struct.pack('<I', 0))
    hdr[576:608] = d.digest() + bytes(12)

    align = lambda n: ((n + 2047) // 2048) * 2048
    img = bytearray(hdr)
    for p in (kernel_gz, ramdisk_gz, dtb_blob):
        img.extend(p)
        img.extend(bytes(align(len(p)) - len(p)))
    assert len(img) <= boot_size
    img.extend(bytes(boot_size - len(img)))
    return bytes(img), bytes(raw_img), ramdisk_gz


class RepartitionEmmcDumpTests(unittest.TestCase):
    def test_expanded_layout_config_matches_computed_stock_expansion(self):
        stock = json.loads((ROOT / 'config' / 'stock-emmc-layout.json').read_text(encoding='utf-8'))
        expanded = json.loads((ROOT / 'config' / 'expanded-emmc-layout-30m-2.5g.json').read_text(encoding='utf-8'))

        for key in ('backup_bytes', 'mpt_offset', 'mpt_version', 'partition_count', 'partitions'):
            self.assertEqual(repart.EMBEDDED_STOCK_EMMC_LAYOUT[key], stock[key])

        computed = repart.compute_resized_layout(stock, boot_mib=30, system_mib=2560)
        self.assertEqual(computed['backup_bytes'], expanded['backup_bytes'])
        self.assertEqual(computed['partitions'], expanded['partitions'])

        by_name = {p['name']: p for p in computed['partitions']}
        self.assertEqual(by_name['boot']['offset_bytes'], 1438646272)
        self.assertEqual(by_name['boot']['size_bytes'], 30 * 1024 * 1024)
        self.assertEqual(by_name['system']['size_bytes'], 2560 * 1024 * 1024)
        self.assertEqual(by_name['data']['size_bytes'], 10234 * 1024 * 1024)

        import patch_android10_arm64_dump as dpatch
        self.assertEqual(repart.PROTECTED_STOCK_MD5, dpatch.PROTECTED_STOCK_MD5)

    def test_patch_multi_dtb_and_aml_dtb_rsv_dual_copies(self):
        part_specs = [
            ('bootloader', 4 * 1024**2, 0),
            ('logo', 8 * 1024**2, 1),
            ('boot', 16 * 1024**2, 1),
            ('vendor', 320 * 1024**2, 1),
            ('system', 1536 * 1024**2, 1),
            ('data', 0xFFFFFFFF, 4),
        ]
        dtb_blob = _build_aml_v2_multi_dtb(
            part_specs,
            [('gxlx2', 'p291', '1g'), ('gxlx2', 'p291', '2g'), ('gxlx2', 'p291', '2g_s905l3b')],
        )
        rsv = bytearray(5 * 1024 * 1024)
        keybox_marker = b'UNIFYKEY-DO-NOT-TOUCH!' * 100
        tail_marker = b'RESERVED-TAIL-KEEP!' * 50
        rsv[0x4000:0x4000 + len(keybox_marker)] = keybox_marker
        rsv[0x480000:0x480000 + len(tail_marker)] = tail_marker

        # Copy 0 older (ts=10), Copy 1 newer (ts=11) with intentionally older boot=16M on copy 0 vs copy 1
        old_cpy0 = _build_aml_dtb_rsv_copy(dtb_blob, timestamp=10)
        old_cpy1 = _build_aml_dtb_rsv_copy(dtb_blob, timestamp=11)
        rsv[0x400000:0x440000] = old_cpy0
        rsv[0x440000:0x480000] = old_cpy1

        stock = json.loads((ROOT / 'config' / 'stock-emmc-layout.json').read_text(encoding='utf-8'))
        expanded = repart.compute_resized_layout(stock, boot_mib=30, system_mib=2560)
        target_sizes = {'boot': 30 * 1024 * 1024, 'system': 2560 * 1024 * 1024}

        new_rsv, rsv_info = repart.update_reserved_partition(bytes(rsv), expanded, target_sizes)
        self.assertTrue(rsv_info['aml_dtb']['updated'])
        self.assertEqual(rsv_info['aml_dtb']['source_copy_index'], 1)
        self.assertEqual(rsv_info['aml_dtb']['old_timestamp'], 11)
        self.assertEqual(rsv_info['aml_dtb']['new_timestamp'], 12)

        # Unchanged keybox and tail in reserved stay 100% identical byte-for-byte
        self.assertEqual(new_rsv[0x4000:0x4000 + len(keybox_marker)], keybox_marker)
        self.assertEqual(new_rsv[0x480000:0x480000 + len(tail_marker)], tail_marker)

        # Both copies match byte-for-byte and pass checksum + DTB size readback verification
        self.assertEqual(new_rsv[0x400000:0x440000], new_rsv[0x440000:0x480000])
        repart.verify_reserved_partition_after_write(new_rsv, expanded, target_sizes)

        # Verify vendor and data sizes in FDT stayed untouched across all 3 DTBs
        _, check_info = repart.patch_dtb_container(
            new_rsv[0x400000:0x440000 - 16],
            {'vendor': 320 * 1024**2, 'data': 0xFFFFFFFF, 'boot': 30 * 1024**2, 'system': 2560 * 1024**2},
        )
        self.assertEqual(len(check_info['dtbs']), 3)
        for d in check_info['dtbs']:
            self.assertEqual(d['patched']['vendor']['old_bytes'], 320 * 1024**2)
            self.assertEqual(d['patched']['data']['old_bytes'], 0xFFFFFFFF)
            self.assertEqual(d['patched']['boot']['old_bytes'], 30 * 1024**2)
            self.assertEqual(d['patched']['system']['old_bytes'], 2560 * 1024**2)

    @unittest.skipUnless(
        all(shutil.which(t) or Path('/sbin/' + t).is_file() for t in ('mke2fs', 'debugfs', 'e2fsck')),
        'e2fsprogs required',
    )
    def test_end_to_end_repartition_with_raw_kernel_dtb_sync_and_moved_partitions(self):
        mke2fs = shutil.which('mke2fs') or '/sbin/mke2fs'
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            mib = 1024 * 1024
            # Build realistic 20-partition compact layout with 5 MiB `reserved` so 0x400000/0x440000 + tail execute!
            specs = [
                ('bootloader', 256 * 1024, 0),
                ('reserved', 5 * mib, 0),
                ('cache', 34 * mib, 2),
                ('env', 64 * 1024, 0),
                ('logo', 64 * 1024, 1),
                ('recovery', 64 * 1024, 1),
                ('misc', 64 * 1024, 1),
                ('dtbo', 64 * 1024, 1),
                ('cri_data', 64 * 1024, 2),
                ('param', 64 * 1024, 2),
                ('boot', 16 * mib, 1),
                ('rsv', 64 * 1024, 1),
                ('metadata', 64 * 1024, 1),
                ('vbmeta', 64 * 1024, 1),
                ('tee', 128 * 1024, 1),
                ('vendor', 8 * mib, 1),
                ('odm', 128 * 1024, 1),
                ('system', 16 * mib, 1),
                ('product', 128 * 1024, 1),
                ('data', 40 * mib, 4),
            ]
            gap = 64 * 1024
            boot_gap = 128 * 1024
            off = 0
            parts = []
            for idx, (nm, sz, fl) in enumerate(specs):
                parts.append({'name': nm, 'offset_bytes': off, 'size_bytes': sz, 'flags': fl})
                off += sz + (boot_gap if idx == 0 else gap)
            total = off + 280 * mib  # Plenty of room for boot=16->30M (+14M) & system=16->256M (+240M) while leaving >34M data!
            parts[-1]['size_bytes'] = total - parts[-1]['offset_bytes']
            layout = {
                'backup_bytes': total,
                'mpt_offset': parts[1]['offset_bytes'],
                'mpt_version': '01.00.00',
                'partition_count': len(parts),
                'partitions': parts,
            }
            p_map = {p['name']: p for p in parts}

            part_specs = [
                ('bootloader', 256 * 1024, 0),
                ('boot', 16 * mib, 1),
                ('vendor', 8 * mib, 1),
                ('system', 16 * mib, 1),
                ('data', 0xFFFFFFFF, 4),
            ]
            dtb_blob = _build_aml_v2_multi_dtb(part_specs, [('gxlx2', 'p291', '2g')])
            boot_bytes, expected_raw_kernel, _ = _make_arm64_boot_gz(16 * mib, dtb_blob)

            # Build real ext4 vendor & system images
            ven_tree = td / 'ven_tree'
            (ven_tree / 'etc').mkdir(parents=True)
            (ven_tree / 'etc' / 'fstab.amlogic').write_text(
                '/dev/block/data /data ext4 noatime wait,encryptable=footer,reservedsize=1M\n'
                '/dev/block/cache /cache ext4 noatime wait\n',
                encoding='utf-8',
            )
            ven_img = td / 'vendor_in.img'
            subprocess.run([mke2fs, '-q', '-t', 'ext4', '-d', str(ven_tree), str(ven_img), '8M'], check=True)

            sys_tree = td / 'sys_tree'
            (sys_tree / 'system' / 'bin').mkdir(parents=True)
            (sys_tree / 'system' / 'bin' / 'marker').write_bytes(b'SYSTEM-EXT4-OK')
            sys_img = td / 'system_in.img'
            subprocess.run([mke2fs, '-q', '-t', 'ext4', '-d', str(sys_tree), str(sys_img), '16M'], check=True)

            raw_dump = td / 'stock_dump.img'
            rsv_key_marker = b'PERSIST-KEYBOX-HMAC!' * 32
            rsv_tail_marker = b'PERSIST-RSV-TAIL!' * 16
            misc_tail_marker = b'MISC-TAIL-PRESERVE!' * 16
            markers = {
                'bootloader': b'BOOTLDR!' * 32,
                'env': b'ENV-DATA!' * 32,
                'logo': b'LOGO-PIC!' * 32,
                'recovery': b'REC-IMG!' * 32,
                'dtbo': b'DTBO-OK!' * 32,
                'cri_data': b'CRI-KEEP!' * 32,
                'param': b'PARAM-OK!' * 32,
                'rsv': b'RSV-MOVED-EXACT!' * 32,
                'vbmeta': b'AVB0-MOVED!' * 32,
                'tee': b'TEE-TA-MOVED!' * 32,
                'odm': b'ODM-MOVED-EXACT!' * 32,
                'product': b'PRODUCT-MOVED!' * 32,
            }
            with raw_dump.open('wb') as fh:
                fh.truncate(total)
                for nm, blob in markers.items():
                    fh.seek(p_map[nm]['offset_bytes'])
                    fh.write(blob)
                fh.seek(p_map['metadata']['offset_bytes'])
                fh.write(b'OLD-METADATA-WIPE' * 32)
                fh.seek(p_map['misc']['offset_bytes'])
                fh.write(b'boot-recovery\x00' + b'X' * (2048 - 14) + misc_tail_marker)
                fh.seek(p_map['boot']['offset_bytes'])
                fh.write(boot_bytes)
                fh.seek(p_map['vendor']['offset_bytes'])
                fh.write(ven_img.read_bytes())
                fh.seek(p_map['system']['offset_bytes'])
                fh.write(sys_img.read_bytes())

                # Reserved: MPT + keybox + dual aml_dtb_rsv + tail
                rsv_buf = bytearray(p_map['reserved']['size_bytes'])
                mpt = repart.build_mpt_bytes(layout)
                rsv_buf[:len(mpt)] = mpt
                rsv_buf[0x4000:0x4000 + len(rsv_key_marker)] = rsv_key_marker
                rsv_buf[0x400000:0x440000] = _build_aml_dtb_rsv_copy(dtb_blob, timestamp=5)
                rsv_buf[0x440000:0x480000] = _build_aml_dtb_rsv_copy(dtb_blob, timestamp=5)
                rsv_buf[0x480000:0x480000 + len(rsv_tail_marker)] = rsv_tail_marker
                fh.seek(p_map['reserved']['offset_bytes'])
                fh.write(rsv_buf)

            gz_dump = td / 'stock_dump.img.gz'
            with raw_dump.open('rb') as src_f, gzip.open(gz_dump, 'wb', compresslevel=1) as dst_f:
                shutil.copyfileobj(src_f, dst_f, 4 * mib)
            raw_dump.unlink()

            # 1. Protected MD5 mismatch must block unless --allow-modified-protected
            with self.assertRaisesRegex(ValueError, 'Protected partition'):
                repart.repartition_dump(
                    gz_dump,
                    boot_mib=30,
                    system_mib=256,
                    repartition_untested=False,
                    base_layout=layout,
                    min_data_bytes=34 * mib,
                )

            # 2. Must block --repartition-untested without --reset-data-and-cache
            with self.assertRaisesRegex(ValueError, 'reset-data-and-cache'):
                repart.repartition_dump(
                    gz_dump,
                    output_path=td / 'out_bad',
                    boot_mib=30,
                    system_mib=256,
                    repartition_untested=True,
                    reset_data_and_cache=False,
                    allow_modified_protected=True,
                    base_layout=layout,
                    min_data_bytes=34 * mib,
                    skip_fs_space_check=True,
                )

            # 3. Execute full repartition (30 MiB boot + uncompressed Image, 256 MiB zero-padded system, shifted partitions)
            out_dir = td / 'out_ok'
            rep = repart.repartition_dump(
                gz_dump,
                output_path=out_dir,
                boot_mib=30,
                system_mib=256,
                repartition_untested=True,
                reset_data_and_cache=True,
                allow_modified_protected=True,
                base_layout=layout,
                min_data_bytes=34 * mib,
                skip_fs_space_check=True,
            )
            self.assertEqual(rep['status'], 'experimental-repartitioned-dump-created')
            self.assertEqual(rep['boot_update']['kernel_action'], 'decompressed-arm64-Image-gz-to-raw-Image')
            self.assertEqual(rep['boot_update']['total_bytes'], 30 * mib)
            self.assertTrue(rep['reserved_update']['aml_dtb']['updated'])
            self.assertTrue(rep['full_gzip_roundtrip_verified'])

            out_gz = out_dir / 'android10-arm64-repartitioned-UNTESTED.img.gz'
            self.assertTrue(out_gz.is_file())
            self.assertTrue((out_dir / 'SHA256SUMS').is_file())
            self.assertTrue((out_dir / 'REPORT.json').is_file())

            with gzip.open(out_gz, 'rb') as fh:
                out_raw = fh.read()
            self.assertEqual(len(out_raw), total)

            new_parts = {p['name']: p for p in rep['new_layout']['partitions']}
            # Verify boot unpacked to raw Image (`ARM\x64`), patched DTB, and valid SHA-1 ID with trailing 0
            bo = new_parts['boot']['offset_bytes']
            out_boot = out_raw[bo:bo + 30 * mib]
            ks, _, rs, _, ss, _, _, pg, ver = struct.unpack_from('<9I', out_boot, 8)
            align = lambda n: ((n + pg - 1) // pg) * pg
            out_k = out_boot[pg:pg + ks]
            out_r = out_boot[pg + align(ks):pg + align(ks) + rs]
            out_s = out_boot[pg + align(ks) + align(rs):pg + align(ks) + align(rs) + ss]
            self.assertEqual(out_k, expected_raw_kernel)
            self.assertEqual(out_k[56:60], b'ARM\x64')
            chk_d = hashlib.sha1()
            for part in (out_k, out_r, out_s):
                chk_d.update(part)
                chk_d.update(struct.pack('<I', len(part)))
            chk_d.update(struct.pack('<I', 0))
            self.assertEqual(out_boot[576:596], chk_d.digest())

            # Verify reserved aml_dtb copy 0/1 match boot `second` DTB cleanly & keybox/tail kept
            ro = new_parts['reserved']['offset_bytes']
            out_rsv = out_raw[ro:ro + new_parts['reserved']['size_bytes']]
            self.assertEqual(out_rsv[0x4000:0x4000 + len(rsv_key_marker)], rsv_key_marker)
            self.assertEqual(out_rsv[0x480000:0x480000 + len(rsv_tail_marker)], rsv_tail_marker)
            self.assertEqual(out_rsv[0x400000:0x400000 + len(out_s)], out_s)

            # Verify moved partitions kept byte-for-byte + system prefix matches + padding zeroed + misc tail kept
            for nm in ('bootloader', 'env', 'logo', 'recovery', 'dtbo', 'cri_data', 'param',
                       'rsv', 'vbmeta', 'tee', 'odm', 'product'):
                po = new_parts[nm]['offset_bytes']
                self.assertEqual(out_raw[po:po + len(markers[nm])], markers[nm], msg=f'{nm} mismatch')

            vo = new_parts['vendor']['offset_bytes']
            self.assertEqual(out_raw[vo:vo + 8 * mib], ven_img.read_bytes())
            so = new_parts['system']['offset_bytes']
            self.assertEqual(out_raw[so:so + 16 * mib], sys_img.read_bytes())
            self.assertEqual(out_raw[so + 16 * mib:so + 256 * mib], bytes((256 - 16) * mib))

            mo = new_parts['metadata']['offset_bytes']
            self.assertEqual(out_raw[mo:mo + new_parts['metadata']['size_bytes']], bytes(new_parts['metadata']['size_bytes']))
            ko = new_parts['misc']['offset_bytes']
            self.assertEqual(out_raw[ko:ko + 2048], bytes(2048))
            self.assertEqual(out_raw[ko + 2048:ko + 2048 + len(misc_tail_marker)], misc_tail_marker)

    def test_standalone_single_file_cli_help(self):
        with tempfile.TemporaryDirectory() as td:
            alone = Path(td) / 'repartition_emmc_dump.py'
            shutil.copy2(ROOT / 'tools' / 'repartition_emmc_dump.py', alone)
            res = subprocess.run(
                [sys.executable, str(alone), '--help'],
                cwd=td,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            self.assertIn('--repartition-untested', res.stdout)
            self.assertIn('--boot-mib', res.stdout)
            self.assertIn('--system-mib', res.stdout)


if __name__ == '__main__':
    unittest.main()
