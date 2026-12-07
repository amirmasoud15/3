#!/usr/bin/env python3
"""Isolated source/object compile gates, NOT a board image or module installer."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
FLAGS = ('-Wno-error -Werror=implicit-function-declaration '
         '-Werror=incompatible-pointer-types -Werror=pointer-to-int-cast '
         '-Werror=int-to-pointer-cast -Werror=int-conversion')


def inspect_object(path):
    from elftools.elf.elffile import ELFFile
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        if (elf.elfclass != 64 or elf['e_machine'] != 'EM_AARCH64' or
                elf['e_type'] != 'ET_REL'):
            raise ValueError('Not an AArch64 relocatable object: '+path.name)
        symbols = elf.get_section_by_name('.symtab')
        functions = sum(s['st_info']['type'] == 'STT_FUNC' and s['st_shndx'] != 'SHN_UNDEF'
                        for s in symbols.iter_symbols()) if symbols else 0
        if not functions:
            raise ValueError('Empty/placeholder object rejected: '+path.name)
    return {'elf_bits': 64, 'machine': 'EM_AARCH64', 'defined_function_count': functions,
            'sha256': hashlib.sha256(path.read_bytes()).hexdigest(), 'size_bytes': path.stat().st_size}


def annotation(kind, title, message):
    # Logs and source files are not instructions; escape Actions command syntax.
    escaped = message.replace('%', '%25').replace('\r', '%0D').replace('\n', '%0A')
    print('::'+kind+' title='+title+'::'+escaped, flush=True)


def run_stage(stage, kernel, output, bluetooth, reports):
    report = {'stage': stage['id'], 'name': stage['name'], 'state': 'compile-blocked',
              'architecture': 'arm64', 'objects': {}, 'loadable_module_ready': False,
              'hardware_tested': False, 'android10_hal_verified': False,
              'full_kernel_linked': False, 'module_symvers_validated': False}
    log = reports/(stage['id']+'.log')
    try:
        config = set((output/'.config').read_text().splitlines())
        required = ['CONFIG_64BIT=y', 'CONFIG_COMPAT=y']+stage['required_config']
        if not set(required).issubset(config):
            raise ValueError('Missing config: '+', '.join(sorted(set(required)-config)))
        report['verified_config'] = required
        command = ['make', '-C', str(kernel), 'O='+str(output), 'ARCH=arm64',
                   'CROSS_COMPILE=aarch64-linux-gnu-', 'CROSS_COMPILE_ARM32=arm-linux-gnueabi-',
                   'KCFLAGS='+FLAGS, '-j2']
        if stage['external']:
            base = bluetooth
            command += ['M='+str(bluetooth), '_module_'+str(bluetooth)]
        else:
            base = output
            command += [stage['target']]
        # Do not let an earlier object satisfy verification after a failed command.
        with log.open('w') as stream:
            result = subprocess.run(command, stdout=stream, stderr=subprocess.STDOUT,
                                    timeout=600, check=False)
        text = log.read_text(errors='replace')
        report['make_exit_code'] = result.returncode
        warnings = [s for s in text.splitlines() if 'warning:' in s]
        report['warning_lines'] = len(warnings)
        report['compiler_warning_examples'] = list(dict.fromkeys(warnings))[:8]
        report['log_sha256'] = hashlib.sha256(log.read_bytes()).hexdigest()
        if result.returncode:
            failures = list(dict.fromkeys(s for s in text.splitlines()
                if any(word in s.lower() for word in ('error:', 'error ', 'no rule to make', 'undefined reference'))))
            report['compiler_errors'] = failures[:30]
            raise RuntimeError('make failed; see '+log.name)
        for name in stage['expected_objects']:
            report['objects'][name] = inspect_object(base/name)
        report['state'] = 'arm64-object-compile-passed-NOT-INSTALLABLE'
    except Exception as exc:
        report['failure'] = str(exc)
    (reports/(stage['id']+'.json')).write_text(json.dumps(report, indent=2)+'\n')
    annotation('notice', stage['id']+' result', json.dumps(report, separators=(',', ':')))
    for error in report.get('compiler_errors', [])[:8]:
        annotation('error', stage['id'], error)
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('kernel', 'output', 'bluetooth', 'reports'):
        parser.add_argument('--'+name, type=Path, required=True)
    parser.add_argument('--group', choices=('all', 'board', 'media'), default='all')
    args = parser.parse_args()
    manifest = json.loads((ROOT/'ports/android10-arm64/driver-stages.json').read_text())
    reports = args.reports.resolve()
    reports.mkdir(parents=True, exist_ok=True)
    stages = [s for s in manifest['stages'] if args.group == 'all' or s['group'] == args.group]
    if not stages:
        parser.error('No driver stages selected')
    results = [run_stage(stage, args.kernel.resolve(), args.output.resolve(),
                         args.bluetooth.resolve(), reports) for stage in stages]
    summary = {'reference_kernel_commit': manifest['kernel']['commit'],
               'kernel_configuration_is_compile_reference_not_board_approval': True,
               'results': results, 'boot_image_created': False, 'device_modified': False}
    (reports/('stage-results-'+args.group+'.json')).write_text(json.dumps(summary, indent=2)+'\n')
    raise SystemExit(0 if all(r['state'].startswith('arm64-object-compile-passed') for r in results) else 1)
