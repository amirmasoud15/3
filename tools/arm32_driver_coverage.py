#!/usr/bin/env python3
"""Count active stock filename coverage from one recorded external build.

This is NOT a hardware compatibility or project-completion percentage. No
binaries are loaded, executed, patched or installed by this report generator.
"""
import argparse
import json
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]


def module_name(path):
    name = PurePosixPath(path)
    if name.is_absolute() or '..' in name.parts or name.suffix != '.ko':
        raise ValueError('Invalid built module path')
    return name.stem.replace('-', '_')


def coverage(build, live, arch='arm'):
    probes = build.get('external-probes', {}).get('results')
    if not probes or not build.get('run_url'):
        raise ValueError('No identified external build results; coverage cannot be inferred')
    active = live['loaded_module_names']
    if not active or len(active) != len(set(active)) or live['loaded_module_count'] != len(active):
        raise ValueError('Empty or inconsistent active stock module inventory')
    compiled_flag = 'compiled_ARM64_modules' if arch == 'arm64' else 'compiled_ARM32_modules'
    built = set()
    accepted_families = []
    excluded_families = []
    noop_stub_families = []
    noop_stub_built = set()
    for probe in probes:
        checks = probe.get('rebuilt_module_version_checks', [])
        modules = probe.get('modules', [])
        paths = [module['path'] for module in modules]
        check_paths = [check['module'] for check in checks]
        passed = (probe['build_exit_code'] == 0
                  and probe.get(compiled_flag) is True
                  and probe.get('link_checks_pass') is True
                  and probe.get('rebuilt_module_version_checks_pass') is True
                  and bool(paths) and len(paths) == len(set(paths))
                  and len(check_paths) == len(set(check_paths))
                  and set(paths) == set(check_paths)
                  and all(check.get('static_crc_checks_pass') is True for check in checks))
        if probe.get('noop_compat_stub') is True:
            excluded_families.append(probe['id'])
            if passed:
                noop_stub_families.append(probe['id'])
                noop_stub_built.update(module_name(path) for path in paths)
            continue
        if not passed:
            excluded_families.append(probe['id'])
            continue
        built.update(module_name(path) for path in paths)
        accepted_families.append(probe['id'])
    matched = sorted(set(active) & built)
    missing = sorted(set(active) - built)
    noop_stubs = sorted(set(active) & noop_stub_built)
    result = {
        'scope': 'Active stock module FILENAME coverage from recorded ARM32 compile/CRC/link checks only; not hardware functionality or project completion.',
        'run_url': build['run_url'],
        'source_recipe_commit': build.get('source_recipe_commit'),
        'counted_probe_families': accepted_families,
        'excluded_probe_families': excluded_families,
        'active_stock_module_count': len(active),
        'matched_active_filename_count': len(matched),
        'matched_active_filenames': matched,
        'missing_active_filenames': missing,
        'active_filename_build_coverage_percent': round(100 * len(matched) / len(active), 1),
        'hardware_functionality_percent': None,
        'project_completion_percent': None,
        'hardware_equivalence_verified': False,
        'ready_for_flash': False,
    }
    if noop_stub_families or noop_stubs:
        result['noop_compat_stub_families'] = noop_stub_families
        result['noop_compat_stub_filenames'] = noop_stubs
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-report', type=Path, default=ROOT / 'config/stock-arm32-kernel-build.json')
    parser.add_argument('--live-report', type=Path, default=ROOT / 'config/stock-arm32-live-device.json')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = coverage(json.loads(args.build_report.read_text()), json.loads(args.live_report.read_text()))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(f"{result['matched_active_filename_count']}/{result['active_stock_module_count']} active filenames ({result['active_filename_build_coverage_percent']}%); hardware/project completion unknown; NOT FOR FLASH")


if __name__ == '__main__':
    main()
