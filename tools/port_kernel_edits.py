#!/usr/bin/env python3
"""Port the pinned ARM32 reference edits onto a different kernel source base.

Every edit gets an explicit verdict instead of a silent string replacement:

``applied``          the exact old text was found once and replaced
``already_applied``  the new text is already present, nothing to do
``obsolete_on_base`` a recorded override says this base already has the stock
                     semantics, so the edit must not be applied (with a reason)
``absent``           the edit names a file this base does not ship
``unmatched``        the old text is not present in this base
``ambiguous``        the old text appears a different number of times

``absent``, ``unmatched`` and ``ambiguous`` block the port and the tree is left
byte-identical: the tool never writes a half-ported source tree. ``obsolete``
entries must be declared in the overrides file, keyed by file plus the SHA-256
of the old text, so a base that silently changes an edit target cannot hide
behind a stale excuse.
"""
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BLOCKING = ('absent', 'unmatched', 'ambiguous')


def _safe_target(source, name):
    if Path(name).is_absolute() or '..' in Path(name).parts:
        raise ValueError('unsafe kernel source edit path: '+name)
    target = source/name
    if target.is_symlink() or not target.resolve().is_relative_to(source.resolve()):
        raise ValueError('kernel source edit escapes the source tree: '+name)
    return target


def kernel_version(source):
    """Return the VERSION.PATCHLEVEL.SUBLEVEL this tree reports."""
    parts = {}
    for line in (source/'Makefile').read_text(errors='replace').splitlines()[:8]:
        if '=' in line:
            key, _, value = line.partition('=')
            key = key.strip()
            if key in ('VERSION', 'PATCHLEVEL', 'SUBLEVEL'):
                parts[key] = value.strip()
    missing = {'VERSION', 'PATCHLEVEL', 'SUBLEVEL'} - set(parts)
    if missing:
        raise ValueError('kernel Makefile has no version: '+', '.join(sorted(missing)))
    return '.'.join(parts[k] for k in ('VERSION', 'PATCHLEVEL', 'SUBLEVEL'))


def old_digest(edit):
    return hashlib.sha256(edit['old'].encode()).hexdigest()


def overrides_by_digest(overrides):
    if not overrides:
        return {}
    table = {}
    for record in overrides.get('edits', []):
        if record.get('status') != 'obsolete_on_base':
            raise ValueError('only obsolete_on_base overrides are accepted')
        if not record.get('reason'):
            raise ValueError('an obsolete override must state a reason')
        table[(record['file'], record['old_sha256'])] = record
    return table


def classify(source, edits, overrides=None):
    """Classify every edit without touching the tree."""
    table = overrides_by_digest(overrides)
    state, verdicts = {}, []
    for index, edit in enumerate(edits):
        name, old, new = edit['file'], edit['old'], edit['new']
        count = edit.get('count', 1)
        record = {'index': index, 'file': name, 'old_sha256': old_digest(edit),
                  'expected_count': count, 'spec': edit.get('spec')}
        override = table.get((name, old_digest(edit)))
        target = _safe_target(source, name)
        if override:
            verdicts.append({**record, 'status': 'obsolete_on_base',
                             'reason': override['reason']})
            continue
        if not target.exists():
            verdicts.append({**record, 'status': 'absent'})
            continue
        text = state.get(target, target.read_text(errors='surrogateescape'))
        # Several edits prepend/append text, so the new text still contains the
        # old anchor. Testing for the new text first is what makes a second port
        # idempotent instead of duplicating the hunk.
        if new and new in text:
            verdicts.append({**record, 'status': 'already_applied',
                             'reason': edit.get('reason')})
        elif text.count(old) == count:
            state[target] = text.replace(old, new)
            verdicts.append({**record, 'status': 'applied', 'reason': edit.get('reason')})
        elif text.count(old) == 0:
            verdicts.append({**record, 'status': 'unmatched'})
        else:
            verdicts.append({**record, 'status': 'ambiguous',
                             'found_count': text.count(old)})
    return state, verdicts


def port(source, edits, overrides=None):
    state, verdicts = classify(source, edits, overrides)
    blocking = [v for v in verdicts if v['status'] in BLOCKING]
    written = []
    if not blocking:
        for target, text in state.items():
            original = target.read_text(errors='surrogateescape')
            if original != text:
                target.write_text(text, errors='surrogateescape')
                written.append({'file': str(target.relative_to(source)),
                                'old_sha256': hashlib.sha256(
                                    original.encode('utf-8', 'surrogateescape')).hexdigest(),
                                'new_sha256': hashlib.sha256(
                                    text.encode('utf-8', 'surrogateescape')).hexdigest()})
    counts = {}
    for verdict in verdicts:
        counts[verdict['status']] = counts.get(verdict['status'], 0) + 1
    return {'verdicts': verdicts, 'counts': counts, 'blocking': blocking, 'written': written}


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--edits', type=Path, action='append',
                        help='edit list; repeat to apply several lists in order '
                             '(default: the pinned ARM32 edit list)')
    parser.add_argument('--overrides', type=Path)
    parser.add_argument('--expect-version')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()

    if not args.source.is_dir():
        raise SystemExit('source tree missing: '+str(args.source))
    version = kernel_version(args.source)
    if args.expect_version and version != args.expect_version:
        raise SystemExit('source is '+version+', expected '+args.expect_version)

    specs = args.edits or [ROOT/'ports/stock-arm32-droidspaces/source-edits.json']
    edits = []
    for spec in specs:
        for edit in json.loads(Path(spec).read_text()):
            edits.append({**edit, 'spec': str(spec)})
    overrides = json.loads(args.overrides.read_text()) if args.overrides else None
    result = port(args.source, edits, overrides)

    report = {'source': str(args.source), 'kernel_version': version,
              'expected_version': args.expect_version,
              'edit_files': [str(spec) for spec in specs],
              'overrides': str(args.overrides) if args.overrides else None,
              'ok': not result['blocking'],
              'counts': result['counts'],
              'blocking': result['blocking'],
              'written': result['written'],
              'edits': result['verdicts'],
              'tree_modified': bool(result['written'])}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps({k: report[k] for k in
                      ('kernel_version', 'ok', 'counts', 'tree_modified')}, indent=2))
    if result['blocking']:
        raise SystemExit('port blocked: '
                         + ', '.join(v['status']+' '+v['file'] for v in result['blocking']))


if __name__ == '__main__':
    main()
