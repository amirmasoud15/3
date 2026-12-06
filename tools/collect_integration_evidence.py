#!/usr/bin/env python3
"""Collect complete hash-framed integration facts from a successful branch run."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess
import zlib


def reassemble(annotations):
    pieces = [json.loads(a['message']) for a in annotations if a['title'] == 'Android10 integration chunk']
    if not pieces:
        raise ValueError('No integration evidence')
    for item in pieces:
        if (type(item['part']) is not int or type(item['parts']) is not int or
                not 0 <= item['part'] < item['parts'] <= 80 or
                not re.fullmatch(r'[0-9a-f]{64}', item['sha256'])):
            raise ValueError('Invalid integration framing')
    pieces.sort(key=lambda item: item['part'])
    if (len(pieces) != pieces[0]['parts'] or [p['part'] for p in pieces] != list(range(len(pieces))) or
            len({(p['parts'], p['sha256'], p.get('encoding', 'base64')) for p in pieces}) != 1):
        raise ValueError('Incomplete/duplicate integration evidence')
    packed = b''.join(base64.b64decode(p['data'], validate=True) for p in pieces)
    encoding = pieces[0].get('encoding', 'base64')
    if encoding == 'zlib+base64':
        decoder = zlib.decompressobj()
        raw = decoder.decompress(packed, 120001)
        if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
            raise ValueError('Incomplete/oversized compressed integration evidence')
    elif encoding == 'base64':
        raw = packed
    else:
        raise ValueError('Unknown integration encoding')
    if len(raw) > 120000 or hashlib.sha256(raw).hexdigest() != pieces[0]['sha256']:
        raise ValueError('Integration evidence checksum mismatch')
    return json.loads(raw)


def collect(run_id):
    def api(path):
        return json.loads(subprocess.check_output(['gh', 'api', 'repos/amirmasoud15/3/'+path]))
    run = api('actions/runs/'+str(run_id))
    if run['head_branch'] != 'arena/f2a80eb2-3' or run['conclusion'] != 'success':
        raise ValueError('Run must succeed on current branch')
    job = next(j for j in api('actions/runs/'+str(run_id)+'/jobs?per_page=100')['jobs'] if j['name'] == 'integration')
    if job['conclusion'] != 'success' or not any(s['name'] == 'Remove all working system and raw stock images' and
                                               s['conclusion'] == 'success' for s in job['steps']):
        raise ValueError('Audit/cleanup not successful')
    annotations = api('check-runs/'+str(job['id'])+'/annotations?per_page=100')
    if len(annotations) >= 100:
        raise ValueError('Annotation pagination required')
    return {'run_url': run['html_url'], 'tool_commit': run['head_sha'], 'cleanup_succeeded': True,
            'evidence': reassemble(annotations)}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', required=True, type=int)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = collect(args.run)
    with args.output.open('x') as stream:
        json.dump(report, stream, indent=2)
        stream.write('\n')
