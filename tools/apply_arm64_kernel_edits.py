#!/usr/bin/env python3
"""Apply narrowly scoped, precondition-checked reference-kernel source edits."""
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def apply(source, edits):
    pending = {}
    results = []
    for edit in edits:
        name = edit['file']
        if Path(name).is_absolute() or '..' in Path(name).parts:
            raise ValueError('Unsafe kernel source edit path')
        target = source/name
        if target.is_symlink() or not target.resolve().is_relative_to(source.resolve()):
            raise ValueError('Kernel source edit escapes source tree')
        original = pending.get(target, target.read_bytes())
        old, new = edit['old'].encode(), edit['new'].encode()
        if original.count(old) != edit['count']:
            raise ValueError('Kernel source edit precondition mismatch: '+name)
        updated = original.replace(old, new)
        pending[target] = updated
        results.append({'file': name, 'reason': edit['reason'],
                        'old_sha256': hashlib.sha256(original).hexdigest(),
                        'new_sha256': hashlib.sha256(updated).hexdigest()})
    for target, updated in pending.items():
        target.write_bytes(updated)
    return results


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    args = parser.parse_args()
    edits = json.loads((ROOT/'ports/android10-arm64/kernel/source-edits.json').read_text())
    print(json.dumps(apply(args.source, edits), indent=2))
