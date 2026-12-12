#!/usr/bin/env python3
"""Incrementally update `boot` (and optionally `vendor`) on an existing Android 10 ARM64 eMMC dump.

Designed for updating an already-built `android10-arm64-UNTESTED.img.gz` (which already contains
`system` and protected stock partitions) WITHOUT re-downloading or re-writing the 461 MiB
`system-ARM64-aosp10-slim-EXPERIMENTAL.img.xz` image.

Supports two safe modes:
  1. Recommended (`boot` + `vendor`): pass `--release-tag android10-arm64-exp-48969034594` (or local
     `--boot` + `--vendor`). Updates `boot` (16 MiB) and `vendor` (320 MiB) so all 35 `.ko` kernel
     modules match the new kernel's `CONFIG_MODVERSIONS` symbol CRCs, while preserving `system`,
     `odm`, `product`, `data`, `cache`, and all protected stock partitions byte-for-byte.
  2. Boot-only (`--boot` without `--vendor`, or `--release-tag ... --boot-only`): replaces ONLY the
     16 MiB `boot` slot and leaves `vendor`, `system`, and all other partitions byte-for-byte
     untouched (prints a warning because `CONFIG_MODVERSIONS=y` may reject old vendor `.ko` modules).

Never modifies the original input file, never opens `/dev/...`, verifies Amlogic MPT (`01.00.00`),
verifies DTB/load-address compatibility against the dump's current `boot`, and performs full gzip
round-trip SHA-256 verification of all preserved ranges and replaced partition(s).
"""
import argparse
import gzip
import hashlib
import json
import lzma
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

import patch_android10_arm64_dump as base  # noqa: E402


def _boot_header_and_dtb_info(boot_bytes):
    if len(boot_bytes) < 2048 or boot_bytes[:8] != b'ANDROID!':
        raise ValueError('Invalid ANDROID! boot header')
    fields = struct.unpack_from('<10I', boot_bytes, 8)
    ks, ka, rs, ra, ss, sa, tags, page, version, os_ver = fields
    if page != 2048 or version != 1:
        raise ValueError(f'Unexpected boot header page_size={page} version={version}')
    align = lambda n: ((n + page - 1) // page) * page
    k_off = page
    r_off = k_off + align(ks)
    s_off = r_off + align(rs)
    end_used = s_off + align(ss)
    if not ks or not rs or not ss or end_used > len(boot_bytes):
        raise ValueError(f'Invalid boot section offsets/sizes (end_used={end_used})')
    second = boot_bytes[s_off:s_off + ss]
    return {
        'addresses': {
            'kernel_addr': ka,
            'ramdisk_addr': ra,
            'second_addr': sa,
            'tags_addr': tags,
            'page_size': page,
            'header_version': version,
            'os_version': os_ver,
        },
        'second_bytes': len(second),
        'second_sha256': hashlib.sha256(second).hexdigest(),
    }


def _acquire_release_boot_vendor(
    release_tag=None,
    release_manifest=None,
    vendor_variant='dual-abi',
    include_vendor=True,
    cache_dir=None,
):
    if release_manifest is not None:
        manifest = json.loads(Path(release_manifest).read_text(encoding='utf-8'))
    else:
        tag = base.resolve_latest_arm64_release_tag() if release_tag == 'latest' else str(release_tag)
        if cache_dir is None:
            raise ValueError('cache_dir is required when downloading release assets')
        manifest_url = f'{base.TRUSTED_RELEASE_PREFIX}{tag}/android10-arm64-release-manifest.json'
        manifest_path = Path(cache_dir) / 'android10-arm64-release-manifest.json'
        base.download_verified_asset(manifest_url, manifest_path, max_bytes=1024 * 1024)
        manifest = json.loads(manifest_path.read_text(encoding='utf-8'))

    if manifest.get('schema_version') != 1 or 'assets' not in manifest:
        raise ValueError('Invalid android10-arm64-release-manifest.json schema')
    if cache_dir is None:
        raise ValueError('cache_dir is required')
    cache_dir = Path(cache_dir)
    assets = manifest['assets']

    boot_spec = assets.get('boot')
    if not boot_spec:
        raise ValueError('Release manifest missing boot asset')
    boot_path = base.download_verified_asset(
        boot_spec['download_url'],
        cache_dir / boot_spec['filename'],
        expected_bytes=int(boot_spec['archive_bytes']),
        expected_sha256=str(boot_spec['archive_sha256']),
    )

    vendor_path = None
    if include_vendor:
        v_key = 'vendor_dual_abi' if vendor_variant == 'dual-abi' else 'vendor_strict_arm64'
        v_spec = assets.get(v_key)
        if not v_spec:
            raise ValueError(f'Release manifest missing vendor asset: {v_key}')
        vendor_path = base.download_verified_asset(
            v_spec['download_url'],
            cache_dir / v_spec['filename'],
            expected_bytes=int(v_spec['archive_bytes']),
            expected_sha256=str(v_spec['archive_sha256']),
        )

    return boot_path, vendor_path, manifest


def _inspect_existing_dump(source, layout, changed_ranges):
    parts = {p['name']: p for p in layout['partitions']}
    kept_ranges = base.preserved_ranges(layout['backup_bytes'], changed_ranges)
    kept_hashes = [hashlib.sha256() for _ in kept_ranges]

    mpt = bytearray()
    mpt_start = layout['mpt_offset']
    mpt_size = 24 + len(parts) * 40

    boot_part = parts['boot']
    boot_start = boot_part['offset_bytes']
    boot_end = boot_start + boot_part['size_bytes']
    dump_boot = bytearray()

    sys_part = parts['system']
    sys_start = sys_part['offset_bytes']
    sys_end = sys_start + sys_part['size_bytes']
    sys_hash = hashlib.sha256()
    sys_prefix_limit = min(sys_part['size_bytes'], 1610612736)
    sys_prefix_hash = hashlib.sha256()
    sys_tail_nonzero = False

    total = 0
    whole = hashlib.sha256()
    with base.decoded(source) as stream:
        while True:
            chunk = stream.read(base.CHUNK)
            if not chunk:
                break
            if total + len(chunk) > layout['backup_bytes']:
                raise ValueError('Decoded dump exceeds expected eMMC backup length')
            whole.update(chunk)
            base.update_ranges(chunk, total, kept_ranges, kept_hashes)

            for rstart, rend, target in ((mpt_start, mpt_start + mpt_size, mpt), (boot_start, boot_end, dump_boot)):
                lo = max(rstart, total)
                hi = min(rend, total + len(chunk))
                if lo < hi:
                    target.extend(chunk[lo - total:hi - total])

            lo = max(sys_start, total)
            hi = min(sys_end, total + len(chunk))
            if lo < hi:
                sys_chunk = chunk[lo - total:hi - total]
                sys_hash.update(sys_chunk)
                rel = lo - sys_start
                if rel < sys_prefix_limit:
                    p_take = min(len(sys_chunk), sys_prefix_limit - rel)
                    sys_prefix_hash.update(sys_chunk[:p_take])
                    if p_take < len(sys_chunk) and any(sys_chunk[p_take:]):
                        sys_tail_nonzero = True
                elif any(sys_chunk):
                    sys_tail_nonzero = True

            total += len(chunk)

    base.mpt_check(bytes(mpt), layout, total)
    dump_boot_bytes = bytes(dump_boot)
    dump_boot_info = _boot_header_and_dtb_info(dump_boot_bytes)
    sys_sha = sys_hash.hexdigest()
    sys_prefix_sha = sys_prefix_hash.hexdigest()
    pinned_match = (sys_sha == base.PINNED_SLIM_SYSTEM_SHA256) or (
        sys_part['size_bytes'] > 1610612736
        and sys_prefix_sha == base.PINNED_SLIM_SYSTEM_SHA256
        and not sys_tail_nonzero
    )
    return {
        'raw_bytes': total,
        'raw_sha256': whole.hexdigest(),
        'dump_boot_sha256': hashlib.sha256(dump_boot_bytes).hexdigest(),
        'dump_boot_info': dump_boot_info,
        'dump_system_sha256': sys_sha,
        'dump_system_prefix_sha256': sys_prefix_sha,
        'dump_system_matches_pinned_aosp10': pinned_match,
        'preserved_ranges': [
            {'offset_bytes': o, 'size_bytes': n, 'sha256': h.hexdigest()}
            for (o, n), h in zip(kept_ranges, kept_hashes)
        ],
    }


def _resolve_output_targets(output_arg):
    out = Path(output_arg)
    if out.name.endswith('.img.gz'):
        if out.exists() or out.is_symlink():
            raise FileExistsError(f'Output file already exists (refusing to overwrite): {out}')
        out.parent.mkdir(parents=True, exist_ok=True)
        return {
            'mode': 'file',
            'work_parent': out.parent,
            'partial': out.with_name(out.name + '.partial'),
            'final': out,
            'sha_file': out.with_name(out.name + '.sha256'),
            'report_file': out.with_name(out.name + '.report.json'),
            'created_dir': None,
        }
    if out.exists() or out.is_symlink():
        raise FileExistsError(f'Output directory already exists (provide a new path): {out}')
    out.mkdir(parents=False, exist_ok=False)
    final = out / 'android10-arm64-UNTESTED.img.gz'
    return {
        'mode': 'dir',
        'work_parent': out,
        'partial': out / 'android10-arm64-UNTESTED.img.gz.partial',
        'final': final,
        'sha_file': out / 'SHA256SUMS',
        'report_file': out / 'REPORT.json',
        'created_dir': out,
    }


def run_updater(
    input_path,
    output_path,
    boot_path=None,
    vendor_path=None,
    release_tag=None,
    release_manifest=None,
    vendor_variant='dual-abi',
    boot_only=False,
    reset_cache_and_metadata=False,
    allow_different_dtb=False,
    require_pinned_system=False,
    cache_dir=None,
    layout=None,
    skip_fs_space_check=False,
    dry_run=False,
):
    if boot_only and vendor_path is not None:
        raise ValueError('Cannot combine --boot-only with --vendor')
    if vendor_path is not None:
        for cmd in ('debugfs', 'e2fsck'):
            if not (shutil.which(cmd) or Path('/sbin/' + cmd).is_file()):
                raise ValueError(f'Missing required Linux e2fsprogs tool: {cmd}')

    # If user gave --boot manually without --vendor and without --release-tag, treat as boot-only.
    effective_boot_only = bool(boot_only or (boot_path is not None and vendor_path is None and not release_tag and release_manifest is None))

    targets = None
    if not dry_run:
        targets = _resolve_output_targets(output_path)
        work_parent = targets['work_parent']
    else:
        work_parent = None

    report = {
        'version': 'android10-arm64-dump-updater-1.0',
        'status': 'preflight-started',
        'mode': 'boot-only' if effective_boot_only else 'boot-and-vendor',
        'ready_for_flash': False,
        'device_tested': False,
        'source_dump_modified': False,
        'system_partition_untouched': True,
    }

    with base.open_regular(input_path) as source:
        if layout is None:
            layout = base.detect_layout_from_dump(source)
        parts = {p['name']: p for p in layout['partitions']}
        initial = os.fstat(source.fileno())
        try:
            with tempfile.TemporaryDirectory(prefix='upd-', dir=work_parent) as tmp:
                work = Path(tmp)
                if not dry_run and not skip_fs_space_check and shutil.disk_usage(work).free < 3 * 1024 ** 3:
                    raise ValueError('At least 3 GiB free space required on output filesystem')

                manifest = None
                if boot_path is None or (not effective_boot_only and vendor_path is None and (release_tag or release_manifest is not None)):
                    if not release_tag and release_manifest is None:
                        raise ValueError('Provide --boot (and optional --vendor), OR --release-tag / --release-manifest')
                    dl_dir = Path(cache_dir) if cache_dir is not None else (work / 'release_cache')
                    dl_boot, dl_ven, manifest = _acquire_release_boot_vendor(
                        release_tag=release_tag,
                        release_manifest=release_manifest,
                        vendor_variant=vendor_variant,
                        include_vendor=not effective_boot_only,
                        cache_dir=dl_dir,
                    )
                    boot_path = boot_path or dl_boot
                    if not effective_boot_only:
                        vendor_path = vendor_path or dl_ven
                    report['release'] = {
                        'tag': manifest.get('release_tag'),
                        'vendor_variant': None if effective_boot_only else vendor_variant,
                        'skipped_system_download': True,
                    }

                # 1. Fail-fast verification of replacement boot (and optional vendor) BEFORE streaming dump.
                boot_img = work / 'boot.img'
                base.unpack_image_maybe_xz(boot_path, boot_img, parts['boot']['size_bytes'], allow_xz=False)
                report['boot'] = base.verify_arm64_boot_image(boot_img, parts['boot']['size_bytes'])
                new_boot_dtb = _boot_header_and_dtb_info(boot_img.read_bytes())
                report['boot']['second_sha256'] = new_boot_dtb['second_sha256']
                report['boot']['addresses'] = new_boot_dtb['addresses']

                replacements = [(parts['boot']['offset_bytes'], parts['boot']['size_bytes'], boot_img)]
                changed_names = ['boot']

                vendor_img = None
                if not effective_boot_only and vendor_path is not None:
                    vendor_img = work / 'vendor.img'
                    base.unpack_image_maybe_xz(vendor_path, vendor_img, parts['vendor']['size_bytes'], allow_xz=True)
                    report['vendor'] = base.verify_arm64_vendor_image(vendor_img)
                    replacements.append((parts['vendor']['offset_bytes'], parts['vendor']['size_bytes'], vendor_img))
                    changed_names.append('vendor')
                else:
                    report['warnings'] = [
                        'boot-only update leaves existing vendor.img untouched; if kernel config changed '
                        '(CONFIG_MODVERSIONS=y), old vendor /vendor/lib/modules/*.ko may fail insmod '
                        'unless vendor is also updated.'
                    ]
                    print('WARNING:', report['warnings'][0], file=sys.stderr)

                if manifest is not None:
                    if report['boot']['sha256'] != manifest['assets']['boot']['raw_sha256']:
                        raise ValueError('Replacement boot.img SHA-256 differs from release manifest')
                    if vendor_img is not None:
                        v_key = 'vendor_dual_abi' if vendor_variant == 'dual-abi' else 'vendor_strict_arm64'
                        if report['vendor']['sha256'] != manifest['assets'][v_key]['raw_sha256']:
                            raise ValueError('Replacement vendor.img SHA-256 differs from release manifest')

                if reset_cache_and_metadata:
                    replacements.append((parts['metadata']['offset_bytes'], parts['metadata']['size_bytes'], None))
                    replacements.append((parts['misc']['offset_bytes'], 2048, None))
                    changed_names.extend(['metadata', 'misc[0:2048]'])

                changed_ranges = [(off, sz) for off, sz, _ in replacements]

                # 2. Stream and verify input dump MPT, existing boot DTB/addresses, system, and preserved ranges.
                dump_info = _inspect_existing_dump(source, layout, changed_ranges)
                report['input'] = dump_info

                if require_pinned_system and not dump_info['dump_system_matches_pinned_aosp10']:
                    raise ValueError(
                        f"Input dump system SHA-256 ({dump_info['dump_system_sha256']}) != pinned {base.PINNED_SLIM_SYSTEM_SHA256}"
                    )

                if not allow_different_dtb:
                    old_dtb = dump_info['dump_boot_info']
                    if new_boot_dtb['second_sha256'] != old_dtb['second_sha256']:
                        raise ValueError(
                            'Replacement boot multi-DTB (second) differs from dump boot multi-DTB '
                            '(pass --allow-different-dtb only if intentional)'
                        )
                    if new_boot_dtb['addresses'] != old_dtb['addresses']:
                        raise ValueError(
                            'Replacement boot load addresses/page_size/os_version differ from dump boot '
                            '(pass --allow-different-dtb only if intentional)'
                        )

                if dry_run:
                    report['status'] = 'preflight-passed-no-output-written'
                    return report

                # 3. Stream updated gzip dump + full round-trip readback verification.
                plan = base.segments(layout['backup_bytes'], replacements)
                partial = targets['partial']
                partial.unlink(missing_ok=True)
                try:
                    built = base.stream_build(source, partial, plan, dump_info['raw_sha256'])
                    base.verify_output(partial, built, dump_info['preserved_ranges'])

                    now = os.fstat(source.fileno())
                    if (now.st_ino, now.st_size, now.st_mtime_ns, now.st_ctime_ns) != (
                        initial.st_ino, initial.st_size, initial.st_mtime_ns, initial.st_ctime_ns
                    ):
                        raise ValueError('Original input dump changed during construction')

                    gz_sha = base.sha256_file(partial)
                    partial.replace(targets['final'])
                    targets['sha_file'].write_text(f"{gz_sha}  {targets['final'].name}\n", encoding='utf-8')
                    report.update({
                        'status': 'experimental-android10-arm64-dump-updated',
                        'output': built,
                        'output_file': str(targets['final']),
                        'gzip_sha256': gz_sha,
                        'changed_partitions': changed_names,
                        'unchanged_regions_verified': True,
                        'full_gzip_roundtrip_verified': True,
                    })
                    targets['report_file'].write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
                    return report
                except Exception:
                    partial.unlink(missing_ok=True)
                    raise
        except Exception as exc:
            report.update({'status': 'FAILED-no-output-written', 'error_type': type(exc).__name__, 'reason': str(exc)[:1200]})
            if targets is not None and targets['report_file'].parent.is_dir():
                targets['report_file'].write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
            raise


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input', type=Path, required=True, help='Already-built Android 10 ARM64 dump (.img.gz or .img), NEVER /dev/...')
    p.add_argument('--output', type=Path, help='New output directory or .img.gz path (required unless --dry-run)')
    p.add_argument('--boot', type=Path, help='Local 16 MiB boot-ARM64-android10-EXPERIMENTAL.img')
    p.add_argument('--vendor', type=Path, help='Optional local vendor-ARM64[-STRICT]-EXPERIMENTAL.img or .img.xz')
    p.add_argument('--release-tag', help='Published Release tag (e.g. android10-arm64-exp-48969034594 or "latest")')
    p.add_argument('--release-manifest', type=Path, help='Optional local android10-arm64-release-manifest.json')
    p.add_argument('--vendor-variant', choices=('dual-abi', 'strict-arm64'), default='dual-abi')
    p.add_argument('--boot-only', action='store_true', help='Replace ONLY boot (16 MiB) and leave vendor/system untouched')
    p.add_argument('--reset-cache-and-metadata', action='store_true', help='Also zero metadata and misc[0:2048]')
    p.add_argument('--allow-different-dtb', action='store_true', help='Allow replacement boot whose second DTB/addresses differ')
    p.add_argument('--require-pinned-system', action='store_true', help='Fail if input dump system partition != pinned slim AOSP 10 SHA-256')
    p.add_argument('--cache-dir', type=Path, help='Optional cache directory for downloaded boot/vendor assets')
    p.add_argument('--layout', type=Path, help='Optional custom stock-emmc-layout.json')
    p.add_argument('--dry-run', action='store_true', help='Verify input dump and replacement boot/vendor without writing output')
    args = p.parse_args()

    if not args.dry_run and args.output is None:
        p.error('--output is required unless --dry-run is specified')

    try:
        rep = run_updater(
            input_path=args.input,
            output_path=args.output,
            boot_path=args.boot,
            vendor_path=args.vendor,
            release_tag=args.release_tag,
            release_manifest=args.release_manifest,
            vendor_variant=args.vendor_variant,
            boot_only=args.boot_only,
            reset_cache_and_metadata=args.reset_cache_and_metadata,
            allow_different_dtb=args.allow_different_dtb,
            require_pinned_system=args.require_pinned_system,
            cache_dir=args.cache_dir,
            layout=base.load_layout(args.layout) if args.layout else None,
            dry_run=args.dry_run,
        )
        print(json.dumps({
            'status': rep['status'],
            'mode': rep['mode'],
            'changed_partitions': rep.get('changed_partitions', []),
            'system_partition_untouched': rep['system_partition_untouched'],
            'dump_system_matches_pinned_aosp10': rep.get('input', {}).get('dump_system_matches_pinned_aosp10'),
            'output_file': rep.get('output_file'),
            'ready_for_flash': False,
            'device_tested': False,
        }, indent=2))
        return 0
    except (ValueError, OSError, EOFError, lzma.LZMAError, subprocess.SubprocessError) as exc:
        p.exit(1, f'Stopped: {exc}\nNo flash operation exists.\n')


if __name__ == '__main__':
    sys.exit(main())
