#!/usr/bin/env python3
"""Run the HOST-ONLY binding/history design prototype, never a kernel driver.

Success demonstrates finite serialized model invariants only. It is not an
implementation of Linux namespace lifetime, UID permissions or Android proc
compatibility and must not increase hardware/project completion percentages.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from probe_arm32_external_drivers import build_environment

ROOT = Path(__file__).resolve().parents[1]
SOURCES = ('experimental/qtaguid-ledger/ledger.h',
           'experimental/qtaguid-ledger/ledger.c', 'tests/qtaguid_ledger_scenarios.c')
CASES = ('identity', 'history', 'teardown', 'limits', 'generations', 'conservation',
          'cross_namespace')
BASE_FLAGS = ['-std=c11', '-Wall', '-Wextra', '-Werror', '-Wconversion', '-Wshadow']


def compile_model(directory, sanitized=False):
    compiler = shutil.which('cc')
    if not compiler:
        raise ValueError('Host compiler cc is required')
    executable = directory / ('ledger-ubsan' if sanitized else 'ledger-optimized')
    flags = (['-O1', '-fsanitize=undefined', '-fno-sanitize-recover=all'] if sanitized else ['-O2'])
    command = [compiler, *BASE_FLAGS, *flags, '-I', str(ROOT / 'experimental/qtaguid-ledger'),
               str(ROOT / SOURCES[1]), str(ROOT / SOURCES[2]), '-o', str(executable)]
    result = subprocess.run(command, capture_output=True, text=True, timeout=60,
                            env=build_environment(os.environ))
    if result.returncode:
        raise ValueError('Host prototype compile failed: ' + result.stderr[:4000])
    return executable, BASE_FLAGS + flags


def execute_case(executable, case):
    if case not in CASES:
        raise ValueError('Unknown ledger model case')
    result = subprocess.run([str(executable), case], capture_output=True, text=True,
                            timeout=30, cwd=executable.parent, env=build_environment(os.environ))
    if result.returncode:
        raise ValueError('Host prototype case failed: ' + case + ': ' + result.stderr[:3000])
    parsed = json.loads(result.stdout)
    if parsed != {'case': case, 'passed': True}:
        raise ValueError('Unexpected model output')
    return parsed


def probe():
    sources = [{'path': name, 'sha256': hashlib.sha256((ROOT / name).read_bytes()).hexdigest()}
               for name in SOURCES]
    modes = []
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        for sanitized in (False, True):
            executable, flags = compile_model(root, sanitized)
            modes.append({'mode': 'undefined-sanitized' if sanitized else 'optimized',
                          'host_compile_passed': True, 'compiler_flags': flags,
                          'cases': [execute_case(executable, case) for case in CASES]})
    return {'scope': __doc__.strip(), 'sources': sources, 'modes': modes,
            'serialized_randomized_transitions_per_mode': 128 * 1024,
            'random_seed': '0x51a7c0de',
            'proven_in_this_model': [
                'Different device tokens and namespace epochs do not alias solely because names match.',
                'Checkpointed rename segments conserve four device counters instead of duplicating raw snapshots.',
                'Pre-rename/pre-detach tickets finish in their acquired history row after binding slot reuse.',
                'Namespace drain rejects new work and refuses close until live bindings and tickets are gone.',
                'Old generations/epochs and duplicate ticket completions are rejected without mutation.',
                'Capacity, late-counter overflow and decreasing raw snapshots fail atomically and explicitly.'],
            'not_implemented': [
                'Any integration with actual QTAGUID source, kernel netns/pernet lifetime or driver callbacks.',
                'Kernel synchronization, real concurrent access or safe hardware sampling order.',
                'UID/tag access control, socket lookup and Android proc/HAL compatibility.',
                'A production namespace visibility policy, automatic reset detection or unbounded history.',
                'A real kernel epoch/cookie allocator; the host manager is a serialized design abstraction.'],
            'prototype_only': True, 'namespace_fix_integrated': False,
            'kernel_build_performed': False, 'kernel_feature_enabled': False,
            'actual_linux_netns_tested': False, 'board_runtime_tested': False,
            'ready_for_flash': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = probe()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    main()
