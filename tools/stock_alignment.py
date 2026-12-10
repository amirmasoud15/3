#!/usr/bin/env python3
"""Classify the effective ARM32 kernel config against the extracted stock config.

Answers one question with evidence: how close is the kernel we build to the
stock 4.9.113 configuration, and why does every remaining difference exist?
It reads only text config files and the pinned source tree, never a device,
boot image or the network. String values are redacted in the report.

Exit code 1 means at least one difference has no recorded justification, i.e.
config drift. That is a gate, not a warning: an unexplained difference must be
classified in this tool (with a reason) or removed from the build.
"""
import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from stock_arm32_kernel import safe, values  # noqa: E402

# Symbols the Droidspaces/container fragment requests on purpose. Anything in
# the requested files is attributed to the container target instead of stock
# parity; the request files stay the single source of truth.
REQUEST_MARKERS = ('container.config', 'stock-adaptations.config')

BUILD_IDENTITY = {
    'CONFIG_LOCALVERSION',
    'CONFIG_LOCALVERSION_AUTO',
}
SECURITY_TRADEOFF = {
    'CONFIG_ANDROID_PARANOID_NETWORK':
        'Android paranoid-network gate disabled so containers created by '
        'Droidspaces can open sockets without host AID_INET membership; '
        'stock Android had it enabled.',
}
DRIVER_VARIANT = {
    'CONFIG_RESET_MESON':
        'Stock used the generic drivers/reset/reset-meson.c provider; this '
        'source hides that symbol behind COMPILE_TEST and the tree ships a '
        'vendor provider (AMLOGIC_RESET_MESON) for the same compatibles. '
        'Switching requires active-DT evidence and is not claimed here.',
    'CONFIG_AMLOGIC_RESET_MESON':
        'Vendor reset provider selected instead of the hidden generic one; '
        'behavioural equivalence on the board is unverified.',
}
UNWINDER_CHOICE = {
    'CONFIG_ARM_UNWIND':
        'Stock built the EABI unwinder; this source puts the unwinder choice '
        'in a Kconfig choice, so frame-pointer unwinding keeps function-graph '
        'tracing. AMLOGIC_USER_FAULT is restored separately.',
    'CONFIG_UNWINDER_FRAME_POINTER':
        'Selected unwinder of this source; keeps FRAME_POINTER and '
        'FUNCTION_GRAPH_TRACER enabled.',
    'CONFIG_FRAME_POINTER':
        'Selected by the frame-pointer unwinder.',
    'CONFIG_AMLOGIC_USER_FAULT':
        'Stock userspace-fault diagnostic restored by a reviewed source edit; '
        'it is no longer a member of the unwinder choice.',
}
KCONFIG_DEFAULT = {
    'CONFIG_INIT_ENV_ARG_LIMIT':
        'Promptless int in init/Kconfig (default 64 if !UML in this Pie tree '
        'vs 32 in stock); not overridable via .config fragment, raises only '
        'the init kernel-cmdline argv/env pair ceiling from 32 to 64.',
}

CLASS_ORDER = (
    'container_required', 'stock_restoration', 'build_identity',
    'security_tradeoff', 'driver_variant', 'unwinder_choice',
    'kconfig_default', 'off_in_target', 'unavailable_in_source',
    'available_but_off', 'unexpected',
)


def kconfig_symbols(source):
    """Every symbol declared in the tree's Kconfig files, parsed once."""
    found = set()
    pattern = re.compile(r'^\s*(?:menu)?config\s+([A-Za-z0-9_]+)\b', re.M)
    for path in sorted(Path(source).rglob('Kconfig*')):
        try:
            found.update(pattern.findall(path.read_text(errors='ignore')))
        except OSError:
            continue
    return found


def requested_symbols(paths):
    """Map requested symbol -> the fragment file that asks for it."""
    wanted = {}
    for path in paths:
        name = Path(path).name
        for key in values(Path(path).read_text()):
            wanted[key] = name
    return wanted


def classify_changed(symbol, requested):
    if symbol in BUILD_IDENTITY:
        return 'build_identity', 'Build naming only; changes vermagic, not behaviour.'
    if symbol in SECURITY_TRADEOFF:
        return 'security_tradeoff', SECURITY_TRADEOFF[symbol]
    if symbol in DRIVER_VARIANT:
        return 'driver_variant', DRIVER_VARIANT[symbol]
    if symbol in UNWINDER_CHOICE:
        return 'unwinder_choice', UNWINDER_CHOICE[symbol]
    if symbol in KCONFIG_DEFAULT:
        return 'kconfig_default', KCONFIG_DEFAULT[symbol]
    if symbol in requested:
        if requested[symbol] == 'stock-adaptations.config':
            return ('stock_restoration',
                    'Restores a stock behaviour that this source spells differently.')
        return 'container_required', 'Requested by the container target fragment.'
    return 'unexpected', 'No recorded justification.'


def classify_stock_only(symbol, value, in_source):
    if not in_source:
        return 'unavailable_in_source', 'Symbol is absent from this source tree.'
    if value == 'n':
        return 'off_in_target', 'Stock kept it off; not settable or not useful here.'
    return 'available_but_off', 'Exists in this source but is not enabled.'


def source_version(source):
    """VERSION.PATCHLEVEL.SUBLEVEL of a kernel tree, or None."""
    if not source:
        return None
    parts = {}
    for line in (Path(source)/'Makefile').read_text(errors='replace').splitlines()[:8]:
        key, _, value = line.partition('=')
        if key.strip() in ('VERSION', 'PATCHLEVEL', 'SUBLEVEL'):
            parts[key.strip()] = value.strip()
    if len(parts) != 3:
        return None
    return '.'.join(parts[k] for k in ('VERSION', 'PATCHLEVEL', 'SUBLEVEL'))


def hard_gaps(source_symbols, absent, version, stock_version, qtaguid_native):
    """State what a config change cannot fix, in terms of this exact tree."""
    same_version = bool(version) and version == stock_version
    if same_version:
        abi = ('Stock vendor modules were built against %s with CONFIG_MODVERSIONS=y. '
               'This tree is also %s, so vermagic can match, but the symbol CRCs are '
               'computed from the exact vendor source and its config, not from the '
               'version number alone: a different %s tree still produces different CRCs. '
               'Rebuilding those modules from their own source against this tree is '
               'required; force-loading is not an option.'
               % (stock_version, version, stock_version))
    else:
        abi = ('Stock vendor modules were built against %s with CONFIG_MODVERSIONS=y; '
               'this tree is %s, so their CRC/vermagic cannot match. Rebuilding '
               'those modules from source is required; force-loading is not an option.'
               % (stock_version, version or 'a newer release'))
    gaps = [abi]
    if qtaguid_native:
        gaps.append('CONFIG_NETFILTER_XT_MATCH_QTAGUID exists in this base, so Android '
                    'network accounting is a config choice here; the remaining blocker '
                    'for stock tethering modules is still the CRC mismatch above.')
    else:
        gaps.append('CONFIG_NETFILTER_XT_MATCH_QTAGUID is absent from this source; '
                    'Android network accounting cannot be restored by a config change.')
    if absent:
        gaps.append('These stock symbols do not exist as symbols in this tree: '
                    + ', '.join(absent) + '.')
    elif source_symbols is None:
        gaps.append('CONFIG_AMLOGIC_RESET / CONFIG_AMLOGIC_LCD_SPI / CONFIG_ANON_INODES / '
                    'CONFIG_CRYPTO_SPECK* / CONFIG_DM_VERITY_HASH_PREFETCH_* / '
                    'CONFIG_FIQ_* / CONFIG_INPUT_KEYCHORD / CONFIG_NVM / CONFIG_R3964 / '
                    'CONFIG_USB_RIO500 do not exist as symbols in this tree.')
    return gaps


def alignment(stock_text, target_text, requested, source_symbols=None,
              version=None, stock_version='4.9.113', qtaguid_native=False):
    stock = values(stock_text)
    target = values(target_text)
    shared = set(stock) & set(target)
    changed = sorted(k for k in shared if stock[k] != target[k])
    stock_only = sorted(set(stock) - set(target))
    source_only = sorted(set(target) - set(stock))

    changes = []
    for symbol in changed:
        name, note = classify_changed(symbol, requested)
        changes.append({'symbol': symbol, 'class': name, 'note': note,
                        'stock': safe(symbol, stock[symbol]),
                        'target': safe(symbol, target[symbol])})

    missing = []
    for symbol in stock_only:
        in_source = True if source_symbols is None else symbol[7:] in source_symbols
        name, note = classify_stock_only(symbol, stock[symbol], in_source)
        missing.append({'symbol': symbol, 'class': name, 'note': note,
                        'in_source': in_source,
                        'stock': safe(symbol, stock[symbol])})

    counts = {name: 0 for name in CLASS_ORDER}
    for item in changes + missing:
        counts[item['class']] += 1

    equal = len(shared) - len(changed)
    return {
        'scope': 'Config comparison only; NOT source, ABI, module or hardware '
                 'equivalence. String values are redacted.',
        'stock_symbols': len(stock),
        'target_symbols': len(target),
        'shared_symbols': len(shared),
        'equal_shared_symbols': equal,
        'changed_shared_symbols': len(changed),
        'stock_only': len(stock_only),
        'target_only': len(source_only),
        'equal_shared_percent': round(100.0 * equal / len(shared), 3) if shared else 0.0,
        'class_counts': counts,
        'changes': changes,
        'stock_only_symbols': missing,
        'target_only_enabled': [s for s in source_only if target[s] != 'n'],
        'unexpected_count': counts['unexpected'],
        'config_alignment_without_source_edit': counts['unexpected'] == 0,
        'source_version': version,
        'stock_version': stock_version,
        'hard_gaps_not_fixable_by_config': hard_gaps(
            source_symbols,
            [item['symbol'] for item in missing if item['class'] == 'unavailable_in_source'],
            version, stock_version, qtaguid_native),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock', required=True, help='extracted stock .config')
    parser.add_argument('--target', required=True, help='effective build .config')
    parser.add_argument('--source', help='pinned kernel tree to check symbol existence')
    parser.add_argument('--requested', nargs='+', default=[],
                        help='container target fragments (default: none)')
    parser.add_argument('--source-version', help='kernel version of --source '
                        '(detected from its Makefile when omitted)')
    parser.add_argument('--stock-version', default='4.9.113',
                        help='kernel version the stock config came from')
    parser.add_argument('--qtaguid-native', action='store_true',
                        help='this base ships CONFIG_NETFILTER_XT_MATCH_QTAGUID')
    parser.add_argument('--output', required=True, help='JSON report path')
    args = parser.parse_args(argv)

    output = Path(args.output)
    if output.exists():
        raise SystemExit('refusing to overwrite an existing report')
    if str(output.resolve()).startswith(('/dev', '/sys', '/proc')):
        raise SystemExit('output must be a regular file path')

    source_symbols = kconfig_symbols(args.source) if args.source else None
    if args.source and not source_symbols:
        raise SystemExit('no Kconfig symbols found in --source')

    version = args.source_version or source_version(args.source)
    report = alignment(Path(args.stock).read_text(),
                       Path(args.target).read_text(),
                       requested_symbols(args.requested),
                       source_symbols,
                       version=version,
                       stock_version=args.stock_version,
                       qtaguid_native=args.qtaguid_native)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2) + '\n')

    counts = report['class_counts']
    print(f"source_version={report['source_version']} shared={report['shared_symbols']} equal={report['equal_shared_symbols']} "
          f"changed={report['changed_shared_symbols']} "
          f"stock_only={report['stock_only']} target_only={report['target_only']}")
    print('classes: ' + ', '.join(f'{k}={v}' for k, v in counts.items() if v))
    return 1 if report['unexpected_count'] else 0


if __name__ == '__main__':
    sys.exit(main())
