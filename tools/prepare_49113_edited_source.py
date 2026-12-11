#!/usr/bin/env python3
"""Export, verify, and materialize the exact edited Linux 4.9.113 GXLX2/Droidspaces source files.

Subcommands:
  - export-edited: compare a patched 4.9.113 kernel tree against the clean pinned upstream
    LineageOS/android_kernel_amlogic_linux-4.9-pie@01f2925df36b tree, plus patched/custom
    external driver files from external-probes-4.9.113.json, and write them cleanly to
    source/stock-arm32-4.9.113/ with a SHA-256 SOURCE-MANIFEST.json.
  - materialize: verify every file in source/stock-arm32-4.9.113/ against SOURCE-MANIFEST.json
    and overlay them onto an unpacked clean upstream 4.9.113 kernel (and optional external
    driver trees) to reproduce the exact edited source without requiring `gh` or JSON patch tools.
"""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import shutil
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from port_kernel_edits import kernel_version  # noqa: E402


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def safe_rel_path(root, name):
    rel = PurePosixPath(name)
    if rel.is_absolute() or '..' in rel.parts or not rel.parts:
        raise ValueError('Unsafe relative path: ' + name)
    target = root.joinpath(*rel.parts)
    if target.is_symlink() or not target.resolve().is_relative_to(root.resolve()):
        raise ValueError('Path escapes root: ' + name)
    return target


def collect_regular_files(tree_root):
    """Collect regular non-git relative POSIX paths under tree_root."""
    tree_root = Path(tree_root).resolve()
    files = {}
    for p in sorted(tree_root.rglob('*')):
        if p.is_symlink():
            continue
        rel = p.relative_to(tree_root)
        if '.git' in rel.parts:
            continue
        if p.is_file():
            files[rel.as_posix()] = p
    return files


def export_edited_sources(
    kernel_dir,
    upstream_kernel_dir,
    output_dir,
    external_work_dir=None,
    external_profile_path=ROOT / 'ports/stock-arm32-droidspaces/external-probes-4.9.113.json',
    target_redacted_config=None,
    stock_redacted_config=None,
    source_run_id=None,
):
    kernel_dir = Path(kernel_dir).resolve()
    upstream_kernel_dir = Path(upstream_kernel_dir).resolve()
    output_dir = Path(output_dir)

    if kernel_dir == upstream_kernel_dir:
        raise ValueError('--kernel and --upstream-kernel must be distinct directories')
    for d in (kernel_dir, upstream_kernel_dir):
        if not d.is_dir() or not (d / 'Makefile').is_file():
            raise ValueError(f'Invalid kernel directory: {d}')
    if kernel_version(kernel_dir) != '4.9.113' or kernel_version(upstream_kernel_dir) != '4.9.113':
        raise ValueError('Both --kernel and --upstream-kernel must be Linux 4.9.113')

    if output_dir.exists():
        if output_dir.is_symlink() or not output_dir.is_dir():
            raise ValueError(f'Unsafe output directory: {output_dir}')
        shutil.rmtree(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    kernel_out = output_dir / 'kernel'
    kernel_out.mkdir(parents=True, exist_ok=True)

    patched_files = collect_regular_files(kernel_dir)
    upstream_files = collect_regular_files(upstream_kernel_dir)

    kernel_entries = []
    for rel, src_path in sorted(patched_files.items()):
        data = src_path.read_bytes()
        up_path = upstream_files.get(rel)
        if up_path is None:
            change_kind = 'added'
        elif up_path.read_bytes() != data:
            change_kind = 'modified'
        else:
            continue
        dst = safe_rel_path(kernel_out, rel)
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(data)
        kernel_entries.append({
            'path': rel,
            'change': change_kind,
            'bytes': len(data),
            'sha256': sha256_bytes(data),
        })

    if not kernel_entries:
        raise ValueError('No edited or added kernel files found between --kernel and --upstream-kernel')

    config_entries = []
    cfg_out = output_dir / 'kernel-config'
    for label, cfg_path in (('TARGET-REDACTED.config', target_redacted_config), ('STOCK-REDACTED.config', stock_redacted_config)):
        if cfg_path is not None:
            cfg_path = Path(cfg_path)
            if not cfg_path.is_file() or cfg_path.is_symlink():
                raise ValueError(f'Missing or invalid config file: {cfg_path}')
            cfg_out.mkdir(parents=True, exist_ok=True)
            data = cfg_path.read_bytes()
            (cfg_out / label).write_bytes(data)
            config_entries.append({
                'path': f'kernel-config/{label}',
                'bytes': len(data),
                'sha256': sha256_bytes(data),
            })

    external_entries = {}
    if external_work_dir is not None:
        external_work_dir = Path(external_work_dir).resolve()
        profile = json.loads(Path(external_profile_path).read_text(encoding='utf-8'))
        ext_out = output_dir / 'external-modules'
        ext_out.mkdir(parents=True, exist_ok=True)

        for src in profile.get('sources', []):
            pid = src['id']
            pdir = external_work_dir / pid
            if not pdir.is_dir():
                raise ValueError(f'Missing external probe work directory: {pdir}')

            selected_rels = set()
            if 'local_dir' in src:
                for rel, path in collect_regular_files(pdir).items():
                    if rel.endswith(('.o', '.ko', '.mod.c', '.order', '.symvers')):
                        continue
                    selected_rels.add(rel)
            elif 'files' in src and (src.get('source_edits') or src.get('extra_files')):
                # Small file-list driver with edits (e.g., bluetooth 9 files): export its clean source set.
                for rel, path in collect_regular_files(pdir).items():
                    if rel.endswith(('.o', '.ko', '.mod.c', '.order', '.symvers')):
                        continue
                    selected_rels.add(rel)
            else:
                for row in src.get('extra_files', []):
                    selected_rels.add(row['target'])
                for row in src.get('source_edits', []):
                    selected_rels.add(row['file'])

            rows = []
            if selected_rels:
                probe_out = ext_out / pid
                probe_out.mkdir(parents=True, exist_ok=True)
                for rel in sorted(selected_rels):
                    src_file = safe_rel_path(pdir, rel)
                    if not src_file.is_file():
                        raise ValueError(f'Missing edited/extra external source file {pid}:{rel}')
                    data = src_file.read_bytes()
                    dst_file = safe_rel_path(probe_out, rel)
                    dst_file.parent.mkdir(parents=True, exist_ok=True)
                    dst_file.write_bytes(data)
                    rows.append({
                        'path': rel,
                        'bytes': len(data),
                        'sha256': sha256_bytes(data),
                    })
            external_entries[pid] = {
                'repository': src.get('repository', 'local:' + src.get('local_dir', '')),
                'commit': src.get('commit', 'local-real-module'),
                'exported_file_count': len(rows),
                'files': rows,
            }

    manifest = {
        'scope': 'Complete edited/backported Linux 4.9.113 GXLX2/Droidspaces source files and external module edits.',
        'kernel_version': '4.9.113',
        'upstream_repository': 'LineageOS/android_kernel_amlogic_linux-4.9-pie',
        'upstream_commit': '01f2925df36b70f0c250f9636ad811ee2d1e8bac',
        'source_run_id': source_run_id,
        'kernel_edited_file_count': len(kernel_entries),
        'kernel_files': kernel_entries,
        'config_files': config_entries,
        'external_modules': external_entries,
        'ready_for_flash': False,
    }
    (output_dir / 'SOURCE-MANIFEST.json').write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')
    readme = [
        '# Edited Linux 4.9.113 GXLX2 + Droidspaces Source Snapshot',
        '',
        '- Base upstream tree: `LineageOS/android_kernel_amlogic_linux-4.9-pie@01f2925df36b70f0c250f9636ad811ee2d1e8bac` (`4.9.113`)',
        f"- Kernel modified/backported/generated files in `kernel/`: **{len(kernel_entries)}**",
        f"- External module edited/overlay sets in `external-modules/`: **{len(external_entries)}**",
        '',
        'To apply all edited kernel files cleanly onto an unpacked upstream `4.9.113` tree:',
        '',
        '```bash',
        'python3 tools/prepare_49113_edited_source.py materialize \\',
        f'  --edited-dir {output_dir.as_posix()} \\',
        '  --kernel /path/to/unpacked-4.9.113-pie',
        '```',
        '',
        'Full ready-to-compile ~58,000-file source archives are also attached to the corresponding GitHub Release.',
    ]
    (output_dir / 'README.md').write_text('\n'.join(readme) + '\n', encoding='utf-8')
    return manifest


def materialize_edited_sources(edited_dir, kernel_dir, external_work_dir=None):
    edited_dir = Path(edited_dir).resolve()
    kernel_dir = Path(kernel_dir).resolve()
    manifest_path = edited_dir / 'SOURCE-MANIFEST.json'
    if not manifest_path.is_file() or manifest_path.is_symlink():
        raise ValueError(f'Missing SOURCE-MANIFEST.json in {edited_dir}')
    manifest = json.loads(manifest_path.read_text(encoding='utf-8'))

    if not kernel_dir.is_dir() or kernel_version(kernel_dir) != manifest['kernel_version']:
        raise ValueError(f'Target --kernel must be unpacked Linux {manifest["kernel_version"]}')

    kernel_src_root = edited_dir / 'kernel'
    applied_kernel = 0
    for row in manifest.get('kernel_files', []):
        rel = row['path']
        src = safe_rel_path(kernel_src_root, rel)
        if not src.is_file():
            raise ValueError(f'Missing edited kernel file in snapshot: {rel}')
        data = src.read_bytes()
        if sha256_bytes(data) != row['sha256'] or len(data) != row['bytes']:
            raise ValueError(f'SHA-256 or byte mismatch for edited kernel file: {rel}')
        dst = safe_rel_path(kernel_dir, rel)
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(data)
        applied_kernel += 1

    applied_external = 0
    if external_work_dir is not None:
        external_work_dir = Path(external_work_dir).resolve()
        ext_src_root = edited_dir / 'external-modules'
        for pid, meta in manifest.get('external_modules', {}).items():
            for row in meta.get('files', []):
                rel = row['path']
                src = safe_rel_path(ext_src_root / pid, rel)
                if not src.is_file():
                    raise ValueError(f'Missing external edited file in snapshot: {pid}/{rel}')
                data = src.read_bytes()
                if sha256_bytes(data) != row['sha256'] or len(data) != row['bytes']:
                    raise ValueError(f'SHA-256 mismatch for external file: {pid}/{rel}')
                dst = safe_rel_path(external_work_dir / pid, rel)
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(data)
                applied_external += 1

    return {
        'ok': True,
        'kernel_version': manifest['kernel_version'],
        'applied_kernel_files': applied_kernel,
        'applied_external_files': applied_external,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='mode', required=True)

    exp = sub.add_parser('export-edited')
    exp.add_argument('--kernel', type=Path, required=True)
    exp.add_argument('--upstream-kernel', type=Path, required=True)
    exp.add_argument('--output-dir', type=Path, required=True)
    exp.add_argument('--external-work', type=Path, default=None)
    exp.add_argument('--external-profile', type=Path,
                     default=ROOT / 'ports/stock-arm32-droidspaces/external-probes-4.9.113.json')
    exp.add_argument('--target-redacted-config', type=Path, default=None)
    exp.add_argument('--stock-redacted-config', type=Path, default=None)
    exp.add_argument('--source-run-id', default=None)

    mat = sub.add_parser('materialize')
    mat.add_argument('--edited-dir', type=Path, default=ROOT / 'source/stock-arm32-4.9.113')
    mat.add_argument('--kernel', type=Path, required=True)
    mat.add_argument('--external-work', type=Path, default=None)

    args = parser.parse_args()
    if args.mode == 'export-edited':
        res = export_edited_sources(
            kernel_dir=args.kernel,
            upstream_kernel_dir=args.upstream_kernel,
            output_dir=args.output_dir,
            external_work_dir=args.external_work,
            external_profile_path=args.external_profile,
            target_redacted_config=args.target_redacted_config,
            stock_redacted_config=args.stock_redacted_config,
            source_run_id=args.source_run_id,
        )
        print(json.dumps({
            'ok': True,
            'kernel_edited_file_count': res['kernel_edited_file_count'],
            'external_modules': {k: v['exported_file_count'] for k, v in res['external_modules'].items()},
        }, indent=2))
    else:
        res = materialize_edited_sources(
            edited_dir=args.edited_dir,
            kernel_dir=args.kernel,
            external_work_dir=args.external_work,
        )
        print(json.dumps(res, indent=2))


if __name__ == '__main__':
    main()
