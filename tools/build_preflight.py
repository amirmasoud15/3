#!/usr/bin/env python3
"""Measure runner capacity; this is not a LineageOS build or a compatibility test."""
import json
import os
from pathlib import Path
import shutil


def measure(directory):
    disk = shutil.disk_usage(directory)
    mem_kib = None
    for line in Path('/proc/meminfo').read_text().splitlines():
        if line.startswith('MemTotal:'):
            mem_kib = int(line.split()[1])
            break
    gib = 1024**3
    return {
        'cpu_count': os.cpu_count(),
        'available_disk_gib': round(disk.free / gib, 1),
        'total_disk_gib': round(disk.total / gib, 1),
        'memory_gib': round(mem_kib * 1024 / gib, 1) if mem_kib else None,
        'project_source_build_disk_budget_gib': 200,
        'project_source_build_memory_budget_gib': 16,
        'meets_project_budget': disk.free >= 200 * gib and bool(mem_kib and mem_kib * 1024 >= 16 * gib),
        'build_started': False,
        'note': 'Conservative project budget, not a universal Android build requirement. A verified prebuilt base is a separate possible path.'
    }


if __name__ == '__main__':
    result = measure(Path.cwd())
    print('::notice title=Lineage build capacity::' + json.dumps(result, separators=(',', ':')))
    if os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as stream:
            stream.write('## Build capacity preflight — NO OS build performed\n\n```json\n')
            stream.write(json.dumps(result, indent=2))
            stream.write('\n```\n')
