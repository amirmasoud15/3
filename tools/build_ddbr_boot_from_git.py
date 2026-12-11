#!/usr/bin/env python3
"""Reconstruct the 4.9.113 experimental 16 MiB boot.img (and optional DDBR eMMC dump) using ONLY git files.

Pure Python 3.9+ standard-library script (zero `gh` CLI, zero `pip`, zero cross-compiler).
After `git clone`, this reads the user's own stock `boot` partition from `/ddbr/BACKUP-arm-64-emmc.img.gz`
(or an explicit `--boot` / `--backup`), verifies every public file in `deliverables/stock-arm32-4.9.113/`
by SHA-256, aligns the user's stock Android 9 ramdisk + `/init` + `init.rc` overlay + `cmdline` with
the 38 stripped 4.9.113 `.ko` modules and `kernel-ARM32-EXPERIMENTAL.zImage`, and optionally streams
only the 16 MiB `boot` slot into a new verified `.img.gz` dump.

Never touches `/dev/...`, never modifies the input backup, and preserves `ready_for_flash=false`
in machine reports until explicitly validated by the operator for their own device.
"""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import struct
import sys
import tarfile
import tempfile
import zlib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

import align_arm32_ramdisk_boot as align_boot  # noqa: E402
import patch_emmc_boot_dump as emmc_patch  # noqa: E402

CHUNK = 4 * 1024**2
DEFAULT_DELIVERABLES = ROOT / 'deliverables/stock-arm32-4.9.113'


def sha256_file(path):
    h = hashlib.sha256()
    with emmc_patch.open_regular(path) as stream:
        while True:
            buf = stream.read(CHUNK)
            if not buf:
                break
            h.update(buf)
    return h.hexdigest()


def load_and_verify_deliverables(deliverables_dir, unpack_dir):
    """Verify SHA-256s in deliverables/stock-arm32-4.9.113 and safely extract stripped .ko modules."""
    deliverables_dir = Path(deliverables_dir)
    if not deliverables_dir.is_dir():
        raise ValueError(f'Deliverables directory does not exist: {deliverables_dir}')

    manifest_path = deliverables_dir / 'manifest.json'
    if not manifest_path.is_file() or manifest_path.is_symlink():
        raise ValueError(f'Missing manifest.json in {deliverables_dir}')
    manifest = json.loads(manifest_path.read_text(encoding='utf-8'))

    if manifest.get('kernel_version') != '4.9.113':
        raise ValueError(f"Expected 4.9.113 deliverables manifest, got {manifest.get('kernel_version')!r}")

    required_checks = [
        ('kernel_file', 'kernel_sha256'),
        ('modules_archive', 'modules_archive_sha256'),
        ('utsrelease_header', 'utsrelease_header_sha256'),
        ('vmlinux_header', 'vmlinux_header_sha256'),
        ('boot_report', 'boot_report_sha256'),
    ]
    resolved = {}
    for name_key, sha_key in required_checks:
        rel_name = manifest.get(name_key)
        expected_sha = manifest.get(sha_key)
        if not rel_name or not expected_sha:
            raise ValueError(f'Manifest missing {name_key} or {sha_key}')
        rel = PurePosixPath(rel_name)
        if rel.is_absolute() or '..' in rel.parts or len(rel.parts) != 1:
            raise ValueError(f'Unsafe deliverable filename: {rel_name}')
        fpath = deliverables_dir / rel.name
        actual_sha = sha256_file(fpath)
        if actual_sha != expected_sha:
            raise ValueError(f'Deliverable SHA-256 mismatch for {rel.name}: expected {expected_sha}, got {actual_sha}')
        resolved[name_key] = fpath

    sums_path = deliverables_dir / 'SHA256SUMS'
    if sums_path.is_file():
        for line in sums_path.read_text(encoding='utf-8').splitlines():
            if not line.strip():
                continue
            digest, _, fname = line.partition('  ')
            if not fname or '/' in fname or '..' in fname:
                raise ValueError(f'Malformed SHA256SUMS line: {line!r}')
            target = deliverables_dir / fname
            if sha256_file(target) != digest:
                raise ValueError(f'SHA256SUMS mismatch for {fname}')

    zimage_bytes = resolved['kernel_file'].read_bytes()
    if len(zimage_bytes) < 48 or zimage_bytes[36:40] != align_boot.ZIMAGE_ARM32_MAGIC:
        raise ValueError('Deliverable kernel is not a valid ARM32 zImage')

    vmlinux_header = resolved['vmlinux_header'].read_bytes()
    align_boot.verify_elf32_arm_header(vmlinux_header)

    uts_release, vermagic_prefix = align_boot.parse_utsrelease_header(resolved['utsrelease_header'])
    boot_report = json.loads(resolved['boot_report'].read_text(encoding='utf-8'))
    expected_modules = {m['name']: m for m in boot_report.get('staged_modules', [])}
    if not expected_modules or len(expected_modules) != boot_report.get('staged_module_count'):
        raise ValueError('Invalid staged_modules metadata in aligned-boot-report.json')

    mod_dir = Path(unpack_dir) / 'modules'
    mod_dir.mkdir(parents=True, exist_ok=True)
    extracted_names = []
    with emmc_patch.open_regular(resolved['modules_archive']) as af:
        with tarfile.open(fileobj=af, mode='r:gz') as tar:
            for member in tar.getmembers():
                parts = PurePosixPath(member.name).parts
                if member.name.startswith('/') or '..' in parts or not parts:
                    raise ValueError(f'Unsafe archive member path: {member.name}')
                if member.isdir():
                    continue
                if not member.isreg() or member.issym() or member.islnk():
                    raise ValueError(f'Non-regular archive member forbidden: {member.name}')
                mod_name = parts[-1]
                if not mod_name.endswith('.ko') or mod_name in extracted_names:
                    raise ValueError(f'Unexpected or duplicate module in archive: {member.name}')
                with tar.extractfile(member) as stream:
                    mod_data = stream.read()
                exp = expected_modules.get(mod_name)
                if exp is None:
                    raise ValueError(f'Archive contains unexpected module not in aligned-boot-report.json: {mod_name}')
                if len(mod_data) != exp['stripped_bytes'] or hashlib.sha256(mod_data).hexdigest() != exp['stripped_sha256']:
                    raise ValueError(f'Stripped module {mod_name} SHA-256/size mismatch against aligned-boot-report.json')
                align_boot.verify_kernel_module(mod_data, mod_name, expected_release=vermagic_prefix)
                (mod_dir / mod_name).write_bytes(mod_data)
                extracted_names.append(mod_name)

    if set(extracted_names) != set(expected_modules):
        missing = sorted(set(expected_modules) - set(extracted_names))
        raise ValueError('Modules archive missing expected modules: ' + ', '.join(missing))

    return {
        'manifest': manifest,
        'boot_report': boot_report,
        'zimage_bytes': zimage_bytes,
        'vmlinux_header': vmlinux_header,
        'uts_release': uts_release,
        'vermagic_prefix': vermagic_prefix,
        'module_dir': mod_dir,
        'module_count': len(extracted_names),
    }


def extract_stock_boot_from_backup(backup_path, layout):
    """Stream ONLY up to the end of `boot` partition from backup dump, verifying MPT first."""
    mpt_start = layout['mpt_offset']
    mpt_size = 24 + len(layout['partitions']) * 40
    boot_part = next(p for p in layout['partitions'] if p['name'] == 'boot')
    boot_start = boot_part['offset_bytes']
    boot_size = boot_part['size_bytes']
    stop_at = max(mpt_start + mpt_size, boot_start + boot_size)

    mpt_buf = bytearray()
    boot_buf = bytearray()
    total = 0
    next_gib = 1

    with emmc_patch.open_regular(backup_path) as source:
        with emmc_patch.open_decoded_stream(source) as stream:
            while total < stop_at:
                step = min(CHUNK, stop_at - total)
                chunk = stream.read(step)
                if not chunk:
                    raise ValueError(
                        f'Backup stream truncated at {total} bytes before reaching boot partition end ({stop_at})'
                    )
                for rstart, rsize, buf in ((mpt_start, mpt_size, mpt_buf), (boot_start, boot_size, boot_buf)):
                    lo = max(rstart, total)
                    hi = min(rstart + rsize, total + len(chunk))
                    if lo < hi:
                        buf.extend(chunk[lo - total:hi - total])
                total += len(chunk)
                next_gib = emmc_patch._maybe_report_progress('Extract boot', total, stop_at, next_gib)

    emmc_patch.verify_mpt(bytes(mpt_buf), layout, layout['backup_bytes'])
    if len(boot_buf) != boot_size:
        raise ValueError('Failed to extract complete 16 MiB boot partition from backup')
    stock_boot_bytes = bytes(boot_buf)
    emmc_patch.parse_and_validate_boot_image(stock_boot_bytes, label='backup stock boot')
    return stock_boot_bytes


def build_from_git(
    deliverables_dir=DEFAULT_DELIVERABLES,
    backup_path=None,
    boot_input_path=None,
    boot_output_path=None,
    dump_output_path=None,
    layout=None,
    compresslevel=1,
    allow_different_stock_boot=False,
    allow_different_dtb=False,
    allow_fixture=False,
    dry_run=False,
):
    if layout is None:
        layout = emmc_patch.STOCK_EMMC_LAYOUT
    if bool(backup_path) == bool(boot_input_path):
        raise ValueError('Specify exactly one of --backup or --boot')
    if dump_output_path is not None and backup_path is None:
        raise ValueError('--output (patched eMMC .img.gz) requires --backup')
    if not dry_run and boot_output_path is None and dump_output_path is None:
        raise ValueError('Specify at least one of --boot-output, --output, or --dry-run')

    if boot_output_path is not None and dump_output_path is not None:
        if Path(boot_output_path).resolve() == Path(dump_output_path).resolve():
            raise ValueError('--boot-output and --output must be distinct paths')

    for out_p in (boot_output_path, dump_output_path):
        if out_p is not None:
            out_p = Path(out_p)
            if out_p.is_symlink():
                raise ValueError(f'Output path must not be a symlink: {out_p}')
            if out_p.is_dir():
                raise ValueError(f'Output path is a directory: {out_p}')
            if out_p.exists():
                raise FileExistsError(f'Output file already exists (refusing to overwrite): {out_p}')
            partial = out_p.with_name(out_p.name + '.partial')
            if partial.exists():
                raise FileExistsError(f'Partial file already exists: {partial}')

    with tempfile.TemporaryDirectory(prefix='ddbr-git-49113-') as tmp:
        tmp_path = Path(tmp)
        print('Verifying 4.9.113 deliverables and 38 stripped modules...', flush=True)
        bundle = load_and_verify_deliverables(deliverables_dir, tmp_path)

        if boot_input_path is not None:
            with emmc_patch.open_regular(boot_input_path) as bf:
                stock_boot_bytes = bf.read()
            emmc_patch.parse_and_validate_boot_image(stock_boot_bytes, label=str(boot_input_path))
        else:
            print(f'Extracting stock 16 MiB boot partition from {backup_path}...', flush=True)
            stock_boot_bytes = extract_stock_boot_from_backup(backup_path, layout)

        stock_sha = align_boot.sha256_bytes(stock_boot_bytes)
        expected_stock_sha = json.loads((ROOT / 'config/stock-boot-profile.json').read_text(encoding='utf-8'))['boot_sha256']
        matches_pinned_stock = stock_sha == expected_stock_sha
        if not allow_fixture and not allow_different_stock_boot and not matches_pinned_stock:
            raise ValueError(
                f'Extracted stock boot SHA-256 ({stock_sha}) differs from pinned stock-boot-profile.json '
                f'({expected_stock_sha}); pass --allow-different-stock-boot only if intentional'
            )

        print('Reconstructing aligned 16 MiB 4.9.113 boot.img...', flush=True)
        assembled_boot, boot_report = align_boot.align_and_pack(
            stock_boot_bytes,
            bundle['zimage_bytes'],
            bundle['vmlinux_header'],
            [bundle['module_dir']],
            strip_tool='none',
            expected_release=bundle['vermagic_prefix'],
        )
        boot_report['uts_release'] = bundle['uts_release']
        boot_report['stock_boot_sha256'] = stock_sha
        boot_report['matches_pinned_stock_boot'] = matches_pinned_stock

        expected_boot_sha = bundle['manifest'].get('expected_aligned_boot_sha256')
        if matches_pinned_stock and expected_boot_sha:
            if boot_report['boot_sha256'] != expected_boot_sha:
                raise ValueError(
                    f"Reconstructed boot SHA-256 ({boot_report['boot_sha256']}) does not match "
                    f'expected CI build ({expected_boot_sha})'
                )
            boot_report['matches_ci_aligned_boot_sha256'] = True

        result = {
            'status': 'dry-run-verified' if dry_run else 'built-from-git',
            'deliverables_dir': str(deliverables_dir),
            'source_run_id': bundle['manifest'].get('source_run_id'),
            'kernel_version': bundle['uts_release'],
            'vermagic_prefix': bundle['vermagic_prefix'],
            'staged_module_count': bundle['module_count'],
            'stock_boot_sha256': stock_sha,
            'matches_pinned_stock_boot': matches_pinned_stock,
            'reconstructed_boot_sha256': boot_report['boot_sha256'],
            'boot_used_padded_bytes': boot_report['boot_used_padded_bytes'],
            'boot_spare_bytes': boot_report['boot_spare_bytes'],
            'readback_verified': boot_report['readback_verified'],
            'ready_for_flash': False,
            'device_tested': False,
        }
        if 'matches_ci_aligned_boot_sha256' in boot_report:
            result['matches_ci_aligned_boot_sha256'] = boot_report['matches_ci_aligned_boot_sha256']

        staged_boot_path = tmp_path / 'boot-ARM32-4.9.113.img'
        staged_boot_path.write_bytes(assembled_boot)

        if dry_run:
            if backup_path is not None:
                dump_preflight = emmc_patch.patch_emmc_boot(
                    input_path=backup_path,
                    boot_path=staged_boot_path,
                    layout=layout,
                    allow_different_dtb=allow_different_dtb,
                    dry_run=True,
                )
                result['dump_preflight'] = dump_preflight
            return result

        if boot_output_path is not None:
            boot_out = Path(boot_output_path)
            boot_out.parent.mkdir(parents=True, exist_ok=True)
            boot_partial = boot_out.with_name(boot_out.name + '.partial')
            try:
                boot_partial.write_bytes(assembled_boot)
                boot_partial.rename(boot_out)
            except BaseException:
                boot_partial.unlink(missing_ok=True)
                raise
            boot_sha_file = boot_out.with_name(boot_out.name + '.sha256')
            boot_sha_file.write_text(f"{boot_report['boot_sha256']}  {boot_out.name}\n", encoding='utf-8')
            boot_rep_file = boot_out.with_name(boot_out.name + '.report.json')
            boot_rep_file.write_text(json.dumps(boot_report, indent=2) + '\n', encoding='utf-8')
            result['boot_output_path'] = str(boot_out)

        if dump_output_path is not None:
            print(f'Streaming patched eMMC backup to {dump_output_path}...', flush=True)
            dump_report = emmc_patch.patch_emmc_boot(
                input_path=backup_path,
                output_path=dump_output_path,
                boot_path=staged_boot_path,
                layout=layout,
                compresslevel=compresslevel,
                allow_different_dtb=allow_different_dtb,
                dry_run=False,
            )
            result['dump_patch'] = dump_report

        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        '--deliverables-dir',
        type=Path,
        default=DEFAULT_DELIVERABLES,
        help='Directory containing 4.9.113 public git deliverables (default: deliverables/stock-arm32-4.9.113)',
    )
    src_group = parser.add_mutually_exclusive_group()
    src_group.add_argument(
        '--backup',
        type=Path,
        default=None,
        help='Regular stock eMMC backup .img.gz or raw .img (e.g. /ddbr/BACKUP-arm-64-emmc.img.gz), NEVER /dev/...',
    )
    src_group.add_argument(
        '--boot',
        type=Path,
        default=None,
        help='Direct 16 MiB stock boot.img input instead of extracting from --backup',
    )
    parser.add_argument(
        '--boot-output',
        type=Path,
        default=None,
        help='Optional output path for reconstructed 16 MiB boot.img (e.g. /ddbr/boot-ARM32-4.9.113.img)',
    )
    parser.add_argument(
        '--output',
        type=Path,
        default=None,
        help='Optional output path for stream-patched eMMC backup .img.gz (requires --backup)',
    )
    parser.add_argument(
        '--compresslevel',
        type=int,
        default=1,
        help='Gzip compression level 1..9 for --output (default: 1)',
    )
    parser.add_argument(
        '--allow-different-stock-boot',
        action='store_true',
        help='Allow stock boot whose SHA-256 differs from config/stock-boot-profile.json',
    )
    parser.add_argument(
        '--allow-different-dtb',
        action='store_true',
        help='Allow replacement boot multi-DTB mismatch when patching backup',
    )
    parser.add_argument(
        '--allow-fixture',
        action='store_true',
        help='Skip stock-boot-profile.json SHA-256 check (for synthetic tests)',
    )
    parser.add_argument(
        '--dry-run',
        action='store_true',
        help='Verify deliverables, stock boot, and packed boot in memory without writing output files',
    )
    args = parser.parse_args()

    if args.backup is None and args.boot is None:
        args.backup = Path('/ddbr/BACKUP-arm-64-emmc.img.gz')

    try:
        res = build_from_git(
            deliverables_dir=args.deliverables_dir,
            backup_path=args.backup,
            boot_input_path=args.boot,
            boot_output_path=args.boot_output,
            dump_output_path=args.output,
            compresslevel=args.compresslevel,
            allow_different_stock_boot=args.allow_different_stock_boot,
            allow_different_dtb=args.allow_different_dtb,
            allow_fixture=args.allow_fixture,
            dry_run=args.dry_run,
        )
        print(json.dumps(res, indent=2))
        return 0
    except (ValueError, OSError, EOFError, zlib.error, tarfile.TarError) as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
