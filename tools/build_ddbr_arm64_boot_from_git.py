#!/usr/bin/env python3
"""Reconstruct the 4.9.113 ARM64 experimental 16 MiB boot.img (and optional DDBR eMMC dump) using ONLY git files.

Pure Python 3.9+ standard-library script (zero `gh` CLI, zero `pip`, zero cross-compiler).
After `git clone`, verifies every public file in `deliverables/stock-arm64-4.9.113/` by SHA-256,
packs raw `kernel-ARM64-EXPERIMENTAL.Image.gz` (NO uImage header, matching Amlogic Pie ARM64 U-Boot
`android_image_get_comp`) + the 38 stripped ELF64 `EM_AARCH64` `.ko` modules + aligned ramdisk/cmdline,
and optionally stream-patches ONLY the 16 MiB `boot` slot inside `/ddbr/BACKUP-arm-64-emmc.img.gz`.

Note: Preserving stock ELF32 `/init` in Android 9 boot.img relies on `CONFIG_COMPAT=y` experimentally;
for pure 64-bit Linux / Armbian / Android 10 userspace, use `kernel-ARM64-EXPERIMENTAL.Image.gz` (or
`Image`) + `modules-ARM64-stripped.tar.gz` directly. Never touches `/dev/...`.
"""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import sys
import tarfile
import tempfile
import zlib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

import align_arm32_ramdisk_boot as align_common  # noqa: E402
import build_ddbr_boot_from_git as ddbr_a32  # noqa: E402
import patch_emmc_boot_dump as emmc_patch  # noqa: E402
import stock_arm64_kernel as arm64_k  # noqa: E402

DEFAULT_DELIVERABLES = ROOT / 'deliverables/stock-arm64-4.9.113'


def load_and_verify_arm64_deliverables(deliverables_dir, unpack_dir):
    """Verify SHA-256s in deliverables/stock-arm64-4.9.113 and safely extract 38 stripped ELF64 .ko modules."""
    deliverables_dir = Path(deliverables_dir)
    if not deliverables_dir.is_dir():
        raise ValueError(f'ARM64 deliverables directory does not exist: {deliverables_dir}')

    manifest_path = deliverables_dir / 'manifest.json'
    if not manifest_path.is_file() or manifest_path.is_symlink():
        raise ValueError(f'Missing manifest.json in {deliverables_dir}')
    manifest = json.loads(manifest_path.read_text(encoding='utf-8'))

    if manifest.get('kernel_version') != '4.9.113' or manifest.get('architecture') != 'arm64':
        raise ValueError(
            f"Expected 4.9.113 arm64 deliverables manifest, got version={manifest.get('kernel_version')!r}, "
            f"arch={manifest.get('architecture')!r}"
        )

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
        actual_sha = ddbr_a32.sha256_file(fpath)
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
            if ddbr_a32.sha256_file(target) != digest:
                raise ValueError(f'SHA256SUMS mismatch for {fname}')

    image_gz_bytes = resolved['kernel_file'].read_bytes()
    arm64_k.verify_arm64_image_gz(image_gz_bytes)

    vmlinux_header = resolved['vmlinux_header'].read_bytes()
    arm64_k.verify_elf64_aarch64_header(vmlinux_header)

    uts_release, vermagic_prefix = align_common.parse_utsrelease_header(resolved['utsrelease_header'])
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
                arm64_k.verify_arm64_module(mod_data, mod_name, expected_release=vermagic_prefix)
                (mod_dir / mod_name).write_bytes(mod_data)
                extracted_names.append(mod_name)

    if set(extracted_names) != set(expected_modules):
        missing = sorted(set(expected_modules) - set(extracted_names))
        raise ValueError('Modules archive missing expected modules: ' + ', '.join(missing))

    return {
        'manifest': manifest,
        'boot_report': boot_report,
        'image_gz_bytes': image_gz_bytes,
        'vmlinux_header': vmlinux_header,
        'uts_release': uts_release,
        'vermagic_prefix': vermagic_prefix,
        'module_dir': mod_dir,
        'module_count': len(extracted_names),
    }


def build_arm64_from_git(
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

    with tempfile.TemporaryDirectory(prefix='ddbr-git-arm64-49113-') as tmp:
        tmp_path = Path(tmp)
        print('Verifying ARM64 4.9.113 deliverables and 38 stripped ELF64 modules...', flush=True)
        bundle = load_and_verify_arm64_deliverables(deliverables_dir, tmp_path)

        if boot_input_path is not None:
            with emmc_patch.open_regular(boot_input_path) as bf:
                stock_boot_bytes = bf.read()
            emmc_patch.parse_and_validate_boot_image(stock_boot_bytes, label=str(boot_input_path), arch='arm')
        else:
            print(f'Extracting stock 16 MiB boot partition from {backup_path}...', flush=True)
            stock_boot_bytes = ddbr_a32.extract_stock_boot_from_backup(backup_path, layout)

        stock_sha = arm64_k.sha256_bytes(stock_boot_bytes)
        expected_stock_sha = json.loads((ROOT / 'config/stock-boot-profile.json').read_text(encoding='utf-8'))['boot_sha256']
        matches_pinned_stock = stock_sha == expected_stock_sha
        if not allow_fixture and not allow_different_stock_boot and not matches_pinned_stock:
            raise ValueError(
                f'Extracted stock boot SHA-256 ({stock_sha}) differs from pinned stock-boot-profile.json '
                f'({expected_stock_sha}); pass --allow-different-stock-boot only if intentional'
            )

        print('Reconstructing aligned 16 MiB ARM64 4.9.113 boot.img (raw Image.gz)...', flush=True)
        assembled_boot, boot_report = arm64_k.align_and_pack_arm64(
            stock_boot_bytes,
            bundle['image_gz_bytes'],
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
                    f"Reconstructed ARM64 boot SHA-256 ({boot_report['boot_sha256']}) does not match "
                    f'expected CI build ({expected_boot_sha})'
                )
            boot_report['matches_ci_aligned_boot_sha256'] = True

        result = {
            'status': 'dry-run-verified' if dry_run else 'built-from-git',
            'architecture': 'arm64',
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

        staged_boot_path = tmp_path / 'boot-ARM64-4.9.113.img'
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
            print(f'Streaming patched ARM64 eMMC backup to {dump_output_path}...', flush=True)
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
    parser.add_argument('--deliverables-dir', type=Path, default=DEFAULT_DELIVERABLES)
    src_group = parser.add_mutually_exclusive_group()
    src_group.add_argument('--backup', type=Path, default=None)
    src_group.add_argument('--boot', type=Path, default=None)
    parser.add_argument('--boot-output', type=Path, default=None)
    parser.add_argument('--output', type=Path, default=None)
    parser.add_argument('--compresslevel', type=int, default=1)
    parser.add_argument('--allow-different-stock-boot', action='store_true')
    parser.add_argument('--allow-different-dtb', action='store_true')
    parser.add_argument('--allow-fixture', action='store_true')
    parser.add_argument('--dry-run', action='store_true')
    args = parser.parse_args()

    if args.backup is None and args.boot is None:
        args.backup = Path('/ddbr/BACKUP-arm-64-emmc.img.gz')

    try:
        res = build_arm64_from_git(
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
