#!/usr/bin/env python3
"""Apply pinned kernel backports and clean-room overlays before source edits.

Reads a pinned manifest (``ports/stock-arm32-droidspaces/backports-4.9.113.json``):
  - ``local_overlays``: SHA-256 verified files from ``ports/stock-arm32-droidspaces/overlays/``;
  - ``sources``: pinned GitHub repository blobs (fetched via ``gh api`` and
    verified against both Git blob SHA-1 and file SHA-256, or read from
    explicit ``--local-cache repo_id=/path`` directories in offline tests);
  - ``source_edits``: deterministic edits applied to the backported files.

All target paths are strictly validated so nothing can escape ``--source``.
"""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path, PurePosixPath
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from apply_arm64_kernel_edits import apply  # noqa: E402
from port_kernel_edits import kernel_version  # noqa: E402


def git_blob_sha(data):
    return hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest()


def safe_rel_path(root, name):
    rel = PurePosixPath(name)
    if rel.is_absolute() or '..' in rel.parts or not rel.parts:
        raise ValueError('Unsafe relative path: ' + name)
    target = root.joinpath(*rel.parts)
    if target.is_symlink() or not target.resolve().is_relative_to(root.resolve()):
        raise ValueError('Path escapes root: ' + name)
    return target


def _fetch_blob(repository, blob_sha, local_root=None, source_rel=None, target_rel=None):
    if local_root is not None:
        src = safe_rel_path(local_root, source_rel)
        if not src.is_file() and target_rel:
            alt = safe_rel_path(local_root, target_rel)
            if alt.is_file():
                src = alt
        if not src.is_file():
            raise ValueError('Missing local-cache backport file: ' + str(src))
        return src.read_bytes()
    out = subprocess.check_output(['gh', 'api', f'repos/{repository}/git/blobs/{blob_sha}'])
    blob = json.loads(out)
    return base64.b64decode(blob['content'], validate=False)


def apply_backports(kernel, manifest, local_caches=None):
    local_caches = local_caches or {}
    overlay_root = (ROOT / 'ports/stock-arm32-droidspaces/overlays').resolve()
    copied = []

    for row in manifest.get('local_overlays', []):
        src = safe_rel_path(overlay_root, row['source'])
        if not src.is_file():
            raise ValueError('Missing local overlay file: ' + row['source'])
        data = src.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if digest != row['sha256']:
            raise ValueError('Local overlay checksum mismatch: ' + row['source'])
        dst = safe_rel_path(kernel, row['target'])
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(data)
        copied.append({'kind': 'local_overlay', 'source': row['source'],
                       'target': row['target'], 'sha256': digest})

    for source in manifest.get('sources', []):
        src_id = source['id']
        repo = source['repository']
        local_root = local_caches.get(src_id)
        if local_root is not None:
            local_root = Path(local_root).resolve()
        rows = source.get('files', [])
        targets = [r['target'] for r in rows]
        if len(targets) != len(set(targets)):
            raise ValueError('Duplicate backport target in ' + src_id)

        def process_row(row):
            data = _fetch_blob(repo, row['blob'], local_root=local_root,
                               source_rel=row['source'], target_rel=row['target'])
            if git_blob_sha(data) != row['blob']:
                raise ValueError(f'Git blob SHA-1 mismatch for {src_id}:{row["source"]}')
            sha256 = hashlib.sha256(data).hexdigest()
            if sha256 != row['sha256']:
                raise ValueError(f'SHA-256 mismatch for {src_id}:{row["source"]}')
            dst = safe_rel_path(kernel, row['target'])
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(data)
            return {'kind': src_id, 'source': row['source'],
                    'target': row['target'], 'blob': row['blob'], 'sha256': sha256}

        with ThreadPoolExecutor(max_workers=12) as pool:
            copied.extend(pool.map(process_row, rows))

    edits = apply(kernel, manifest.get('source_edits', []))
    return {'copied_count': len(copied), 'copied': copied,
            'source_edit_count': len(edits), 'source_edits': edits}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--manifest', type=Path, required=True)
    parser.add_argument('--expect-version')
    parser.add_argument('--local-cache', action='append', default=[],
                        help='Optional id=/path mapping for offline testing')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()

    if not args.source.is_dir():
        raise SystemExit('source tree missing: ' + str(args.source))
    version = kernel_version(args.source)
    if args.expect_version and version != args.expect_version:
        raise SystemExit('source is ' + version + ', expected ' + args.expect_version)

    caches = {}
    for item in args.local_cache:
        if '=' not in item:
            raise SystemExit('invalid --local-cache format, expected id=/path: ' + item)
        k, _, v = item.partition('=')
        caches[k] = Path(v)

    manifest = json.loads(args.manifest.read_text())
    result = apply_backports(args.source, manifest, local_caches=caches)
    report = {
        'source': str(args.source),
        'kernel_version': version,
        'manifest': str(args.manifest),
        'ok': True,
        **result,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'kernel_version': version, 'ok': True,
                      'copied_count': result['copied_count'],
                      'source_edit_count': result['source_edit_count']}, indent=2))


if __name__ == '__main__':
    main()
