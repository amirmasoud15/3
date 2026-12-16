#!/usr/bin/env python3
"""Build a clean, LineageOS-style standalone Linux 4.9.113 GXLX2 + Droidspaces Git repo.

Produces a complete 0-to-100 standalone kernel repository based on
LineageOS/android_kernel_amlogic_linux-4.9-pie@01f2925df36b with layered,
maintainer-style commits:
  0. Upstream 4.9-pie (4.9.113) base tree
  1. ARM32 build, GCC 8-14, USBNET guard, and Droidspaces cgroup/qtaguid fixes
  2. GXLX2 (S905L2/P291, 0x2A, ic_type=16) SoC, HDMITX, media, and stock pinctrl
  3. Pie/Q UVM, video_composer, videotunnel, tunnel_sync, and video_sink backports
  4. arch/arm/configs/gxlx2_p291_droidspaces_defconfig, build script, and README.md
  5. Complete patched external-modules/ (media, wifi, bluetooth, mali, tb_detect, hdr10_tmo_alg)

Can optionally verify git fsck --full --strict, package a standalone .git bundle
for direct push to a fresh empty GitHub repository, and export a clean .tar.xz tree.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS_DIR))

import apply_arm64_kernel_edits as ake  # noqa: E402
import gxlx_pinctrl_port as gxlx_pinctrl  # noqa: E402
import port_kernel_backports as pkb  # noqa: E402
import port_kernel_edits as pke  # noqa: E402
import prepare_49113_edited_source as p49  # noqa: E402
import probe_arm32_external_drivers as ext_probe  # noqa: E402
import stock_arm64_kernel as arm64_k  # noqa: E402
from stock_arm32_kernel import values as parse_kconfig_values  # noqa: E402

UPSTREAM_REPO_URL = 'https://github.com/LineageOS/android_kernel_amlogic_linux-4.9-pie.git'
UPSTREAM_COMMIT = '01f2925df36b70f0c250f9636ad811ee2d1e8bac'
DEFAULT_BRANCH = 'lineage-4.9-gxlx2'
DEFAULT_BRANCH_ARM64 = 'lineage-4.9-gxlx2-arm64'
DEFAULT_AUTHOR_NAME = 'GXLX2 ARM32 Droidspaces Maintainers'
DEFAULT_AUTHOR_NAME_ARM64 = 'GXLX2 ARM64 Droidspaces Maintainers'
DEFAULT_AUTHOR_EMAIL = 'noreply@users.noreply.github.com'
DEFAULT_COMMIT_DATE = '2026-12-11T00:00:00Z'

COMMIT1_KERNEL_FILES = (
    'Makefile',
    'arch/arm/boot/compressed/head.S',
    'arch/arm/boot/compressed/piggy.S',
    'arch/arm/mm/proc-v7.S',
    'drivers/net/usb/Makefile',
    'include/linux/workqueue.h',
    'kernel/cgroup.c',
    'net/netfilter/xt_qtaguid.c',
)

COMMIT1_ARM64_KERNEL_FILES = (
    'Makefile',
    'drivers/net/usb/Makefile',
    'include/linux/workqueue.h',
    'kernel/cgroup.c',
    'net/netfilter/xt_qtaguid.c',
)

PINCTRL_FILES = (
    'drivers/amlogic/pinctrl/Kconfig',
    'drivers/amlogic/pinctrl/Makefile',
    'drivers/amlogic/pinctrl/pinctrl-meson-gxlx.c',
)

SHARED_BACKPORT_OVERRIDDEN_FILES = frozenset({
    'drivers/amlogic/media/deinterlace/deinterlace.c',
    'drivers/amlogic/media/enhancement/amvecm/amcsc_pip.c',
    'drivers/amlogic/media/video_sink/vpp.c',
    'include/linux/amlogic/cpu_version.h',
    'include/linux/amlogic/media/amvecm/amvecm.h',
})


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _git_env(author_name=DEFAULT_AUTHOR_NAME, author_email=DEFAULT_AUTHOR_EMAIL,
             commit_date=DEFAULT_COMMIT_DATE, base_env=None):
    env = dict(os.environ if base_env is None else base_env)
    env['GIT_AUTHOR_NAME'] = author_name
    env['GIT_AUTHOR_EMAIL'] = author_email
    env['GIT_AUTHOR_DATE'] = commit_date
    env['GIT_COMMITTER_NAME'] = author_name
    env['GIT_COMMITTER_EMAIL'] = author_email
    env['GIT_COMMITTER_DATE'] = commit_date
    return env


def _run_git(repo_dir, args, env=None, capture=True):
    cmd = ['git', '-C', str(repo_dir)] + list(args)
    res = subprocess.run(
        cmd,
        env=env,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        msg = (res.stderr or res.stdout or '').strip()
        raise RuntimeError(f'git {" ".join(args)} failed ({res.returncode}): {msg}')
    return res.stdout if capture else ''


def _init_base_repo(repo_dir, branch_name, history_mode, upstream_kernel_dir=None,
                    upstream_url=UPSTREAM_REPO_URL, upstream_commit=UPSTREAM_COMMIT):
    repo_dir = Path(repo_dir).resolve()
    if repo_dir.exists():
        raise ValueError(f'Target --repo-dir already exists: {repo_dir}')
    repo_dir.mkdir(parents=True, exist_ok=True)
    _run_git(repo_dir, ['init', '-q'])

    if upstream_kernel_dir is not None:
        src = Path(upstream_kernel_dir).resolve()
        if not src.is_dir() or not (src / 'Makefile').is_file():
            raise ValueError(f'Invalid --upstream-kernel-dir: {src}')
        if (src / '.git').exists():
            # Fetch exact commit from local git repo
            if history_mode == 'full-history':
                _run_git(repo_dir, ['fetch', '-q', '--no-tags', str(src), 'HEAD'])
                _run_git(repo_dir, ['checkout', '-q', '-b', branch_name, 'FETCH_HEAD'])
                base_commit = _run_git(repo_dir, ['rev-parse', 'HEAD']).strip()
            else:
                _run_git(repo_dir, ['fetch', '-q', '--no-tags', '--depth', '1', str(src), 'HEAD'])
                tree_sha = _run_git(repo_dir, ['rev-parse', 'FETCH_HEAD^{tree}']).strip()
                base_commit = _create_orphan_root_commit(repo_dir, tree_sha, branch_name, upstream_commit)
        else:
            if history_mode == 'full-history':
                raise ValueError('--history-mode full-history requires git fetch or a git --upstream-kernel-dir')
            shutil.copytree(src, repo_dir, symlinks=True, dirs_exist_ok=True)
            _run_git(repo_dir, ['checkout', '--orphan', branch_name])
            _run_git(repo_dir, ['add', '-A', '-f'])
            env = _git_env('LineageOS Import', 'noreply@lineageos.org', '2024-01-01T00:00:00Z')
            _run_git(repo_dir, [
                'commit', '--no-verify', '-q', '-m',
                f'Import LineageOS android_kernel_amlogic_linux-4.9-pie (4.9.113)\n\n'
                f'Base commit: LineageOS/android_kernel_amlogic_linux-4.9-pie@{upstream_commit}\n',
            ], env=env)
            base_commit = _run_git(repo_dir, ['rev-parse', 'HEAD']).strip()
    else:
        if history_mode == 'full-history':
            _run_git(repo_dir, ['fetch', '-q', '--no-tags', upstream_url, 'lineage-22.1'])
            _run_git(repo_dir, ['fetch', '-q', '--no-tags', upstream_url, upstream_commit])
            _run_git(repo_dir, ['checkout', '-q', '-b', branch_name, upstream_commit])
            base_commit = _run_git(repo_dir, ['rev-parse', 'HEAD']).strip()
        else:
            _run_git(repo_dir, ['fetch', '-q', '--no-tags', '--depth', '1', upstream_url, upstream_commit])
            fetched = _run_git(repo_dir, ['rev-parse', 'FETCH_HEAD']).strip()
            if fetched != upstream_commit:
                raise ValueError(f'Fetched upstream commit {fetched} != expected {upstream_commit}')
            tree_sha = _run_git(repo_dir, ['rev-parse', 'FETCH_HEAD^{tree}']).strip()
            base_commit = _create_orphan_root_commit(repo_dir, tree_sha, branch_name, upstream_commit)

    return base_commit


def _create_orphan_root_commit(repo_dir, tree_sha, branch_name, upstream_commit):
    env = _git_env('LineageOS Import', 'noreply@lineageos.org', '2024-01-01T00:00:00Z')
    msg = (
        'Import LineageOS android_kernel_amlogic_linux-4.9-pie (4.9.113)\n\n'
        f'Base commit: LineageOS/android_kernel_amlogic_linux-4.9-pie@{upstream_commit}\n'
        'Upstream ref: lineage-22.1\n'
    )
    root_commit = subprocess.check_output(
        ['git', '-C', str(repo_dir), 'commit-tree', tree_sha, '-m', msg],
        env=env,
        text=True,
    ).strip()
    _run_git(repo_dir, ['update-ref', f'refs/heads/{branch_name}', root_commit])
    _run_git(repo_dir, ['symbolic-ref', 'HEAD', f'refs/heads/{branch_name}'])
    for stale in (repo_dir / '.git/shallow', repo_dir / '.git/FETCH_HEAD'):
        if stale.exists():
            stale.unlink()
    _run_git(repo_dir, ['checkout', '-q', '-f', branch_name])
    _run_git(repo_dir, ['reflog', 'expire', '--expire=now', '--all'])
    _run_git(repo_dir, ['gc', '--prune=now', '-q'])
    return root_commit


def _commit_staged(repo_dir, message, step_index, arch='arm'):
    author = DEFAULT_AUTHOR_NAME_ARM64 if arch == 'arm64' else DEFAULT_AUTHOR_NAME
    env = _git_env(author_name=author, commit_date=f'2026-12-11T00:0{step_index}:00Z')
    _run_git(repo_dir, ['add', '-A'])
    status = _run_git(repo_dir, ['status', '--porcelain']).strip()
    if not status:
        raise ValueError(f'Expected changes for commit step {step_index} ({message}), but working tree is clean')
    _run_git(repo_dir, ['commit', '--no-verify', '-q', '-m', message], env=env)
    return _run_git(repo_dir, ['rev-parse', 'HEAD']).strip()


def _copy_snapshot_files(snapshot_kernel_dir, repo_dir, rel_paths):
    for rel in rel_paths:
        src = p49.safe_rel_path(snapshot_kernel_dir, rel)
        if not src.is_file():
            raise ValueError(f'Missing snapshot kernel file: {rel}')
        dst = p49.safe_rel_path(repo_dir, rel)
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(src.read_bytes())


def _apply_kernel_commits(repo_dir, snapshot_dir, source_mode='pipeline', stock_boot=None,
                          backport_caches=None, expect_version='4.9.113', arch='arm'):
    if arch not in ('arm', 'arm64'):
        raise ValueError('Unsupported kernel repo arch: ' + str(arch))
    snapshot_dir = Path(snapshot_dir).resolve()
    manifest_path = snapshot_dir / 'SOURCE-MANIFEST.json'
    manifest = json.loads(manifest_path.read_text(encoding='utf-8')) if manifest_path.is_file() else None
    snapshot_kernel = snapshot_dir / 'kernel'
    c1_files = COMMIT1_ARM64_KERNEL_FILES if arch == 'arm64' else COMMIT1_KERNEL_FILES

    commits = []

    # Commit 1: Arch build fixes, GCC 8-14 warnings, USBNET guard, Droidspaces cgroup/qtaguid
    if source_mode == 'snapshot':
        _copy_snapshot_files(snapshot_kernel, repo_dir, c1_files)
    else:
        arm64_edits = json.loads((ROOT / 'ports/android10-arm64/kernel/source-edits.json').read_text(encoding='utf-8'))
        ake.apply(repo_dir, arm64_edits)
        edits = []
        base_spec = (
            'ports/stock-arm64-droidspaces/source-edits-base.json'
            if arch == 'arm64'
            else 'ports/stock-arm32-droidspaces/source-edits.json'
        )
        for spec_rel in (base_spec, 'ports/stock-arm32-droidspaces/source-edits-4.9.113.json'):
            for row in json.loads((ROOT / spec_rel).read_text(encoding='utf-8')):
                edits.append({**row, 'spec': spec_rel})
        overrides = (
            None
            if arch == 'arm64'
            else json.loads((ROOT / 'ports/stock-arm32-droidspaces/port-overrides-4.9.113.json').read_text(encoding='utf-8'))
        )
        res = pke.port(repo_dir, edits, overrides)
        if res['blocking']:
            raise ValueError('Commit 1 kernel port blocked: ' + json.dumps(res['blocking']))

    if arch == 'arm64':
        c1_msg = (
            'arm64: droidspaces: apply GCC 8-14, USBNET, LOCALVERSION, and cgroup/qtaguid fixes\n\n'
            '- Backport GCC 8-14 cc-disable-warning guards and workqueue enum cast\n'
            '- Guard GobiNet.o behind CONFIG_USB_USBNET and honor CONFIG_LOCALVERSION\n'
            '- Adapt Droidspaces cgroup prefix handling and harden xt_qtaguid device tracking\n'
        )
    else:
        c1_msg = (
            'arm: droidspaces: apply ARM32 build, GCC 8-14, USBNET, and cgroup/qtaguid fixes\n\n'
            '- Fix ARM32 ELF section/syntax attributes for modern GNU binutils\n'
            '- Backport GCC 8-14 cc-disable-warning guards and workqueue enum cast\n'
            '- Guard GobiNet.o behind CONFIG_USB_USBNET and honor CONFIG_LOCALVERSION\n'
            '- Adapt Droidspaces cgroup prefix handling and harden xt_qtaguid device tracking\n'
        )
    commits.append({'step': 1, 'sha': _commit_staged(repo_dir, c1_msg, 1, arch=arch), 'subject': c1_msg.splitlines()[0]})

    # Commit 2: GXLX2 (S905L2/P291) SoC, HDMITX, media, and stock pinctrl
    gxlx2_spec = ROOT / 'ports/stock-arm32-droidspaces/source-edits-gxlx2-4.9.113.json'
    gxlx2_edits = [{**row, 'spec': 'source-edits-gxlx2-4.9.113.json'}
                   for row in json.loads(gxlx2_spec.read_text(encoding='utf-8'))]
    gxlx2_files = sorted({row['file'] for row in gxlx2_edits})

    if source_mode == 'snapshot':
        non_shared = [f for f in gxlx2_files if f not in SHARED_BACKPORT_OVERRIDDEN_FILES]
        _copy_snapshot_files(snapshot_kernel, repo_dir, non_shared + list(PINCTRL_FILES))
    else:
        res = pke.port(repo_dir, gxlx2_edits, None)
        if res['blocking']:
            raise ValueError('Commit 2 GXLX2 port blocked: ' + json.dumps(res['blocking']))
        if stock_boot is not None:
            tables = json.loads((gxlx_pinctrl.BOARD / 'stock-tables.json').read_text(encoding='utf-8'))
            gxlx_pinctrl.prepare(repo_dir, Path(stock_boot), tables)
        else:
            fallback_manifest_path = ROOT / 'source/stock-arm32-4.9.113/SOURCE-MANIFEST.json'
            pinctrl_manifest = manifest or (json.loads(fallback_manifest_path.read_text(encoding='utf-8')) if fallback_manifest_path.is_file() else None)
            pinctrl_kernel = snapshot_kernel if (snapshot_kernel / 'drivers/amlogic/pinctrl/pinctrl-meson-gxlx.c').is_file() else (ROOT / 'source/stock-arm32-4.9.113/kernel')
            if not pinctrl_manifest:
                raise ValueError('Either --stock-boot or source/stock-arm32-4.9.113/SOURCE-MANIFEST.json is required for pinctrl')
            by_path = {row['path']: row for row in pinctrl_manifest['kernel_files']}
            for rel in PINCTRL_FILES:
                src = p49.safe_rel_path(pinctrl_kernel, rel)
                data = src.read_bytes()
                if p49.sha256_bytes(data) != by_path[rel]['sha256']:
                    raise ValueError(f'Snapshot SHA-256 mismatch for {rel}')
                dst = p49.safe_rel_path(repo_dir, rel)
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(data)

    c2_prefix = 'arm64' if arch == 'arm64' else 'arm'
    c2_msg = (
        f'{c2_prefix}: meson: add GXLX2 (S905L2/P291) SoC, HDMITX, media, and stock pinctrl support\n\n'
        '- Add MESON_CPU_MAJOR_ID_GXLX2 (0x2A), is_meson_gxlx2_cpu(), and GXLX clock/DDR/MMC parity\n'
        '- Add ic_type=16 HDMITX MMIO map, HPD/DDC/PHY/HPLL/FE clocks, VDAC, CVBS, and smartcard fixes\n'
        '- Update amvecm, DI, VPP, debug_lockup/ramoops, watchdog, bt_device, and leds-gpio for GXLX2\n'
        '- Add stock-data pinctrl-meson-gxlx driver and Kconfig/Makefile wiring\n'
    )
    commits.append({'step': 2, 'sha': _commit_staged(repo_dir, c2_msg, 2, arch=arch), 'subject': c2_msg.splitlines()[0]})

    # Commit 3: Pie/Q UVM, video_composer, videotunnel, tunnel_sync, and video_sink backports
    bp_manifest = json.loads((ROOT / 'ports/stock-arm32-droidspaces/backports-4.9.113.json').read_text(encoding='utf-8'))
    if source_mode == 'snapshot':
        covered = set(c1_files) | (set(gxlx2_files) - SHARED_BACKPORT_OVERRIDDEN_FILES) | set(PINCTRL_FILES)
        remaining = [row['path'] for row in manifest['kernel_files'] if row['path'] not in covered]
        _copy_snapshot_files(snapshot_kernel, repo_dir, remaining)
    else:
        pkb.apply_backports(repo_dir, bp_manifest, local_caches=backport_caches or {})

    c3_msg = (
        f'{c2_prefix}: meson: backport Pie/Q UVM, video_composer, videotunnel, tunnel_sync, and video_sink updates\n\n'
        '- Backport meson UVM allocator/core, video_composer, v4lvideo, videotunnel, and video_sink\n'
        '- Add tunnel_sync overlay and am_hdr10_tmo_fw dynamic HDR10 TMO hook\n'
        '- Synchronize vfm, frame_sync, amvecm/amcsc_pip, and DI API exports\n'
    )
    commits.append({'step': 3, 'sha': _commit_staged(repo_dir, c3_msg, 3, arch=arch), 'subject': c3_msg.splitlines()[0]})

    # Strict SHA-256 verification against committed 4.9.113 snapshot manifest when matching arch
    verified_kernel_files = 0
    manifest_arch = manifest.get('architecture', 'arm') if manifest is not None else None
    if manifest is not None and manifest_arch == arch and pke.kernel_version(repo_dir) == expect_version:
        expected_map = {row['path']: row for row in manifest['kernel_files']}
        base_sha = commits[0]['sha'] + '~1'
        changed = [
            line for line in _run_git(repo_dir, ['diff', '--name-only', base_sha, 'HEAD']).splitlines()
            if line.strip()
        ]
        if set(changed) != set(expected_map):
            missing = sorted(set(expected_map) - set(changed))
            extra = sorted(set(changed) - set(expected_map))
            raise ValueError(f'Kernel diff mismatch vs SOURCE-MANIFEST.json: missing={missing}, extra={extra}')
        for rel, meta in sorted(expected_map.items()):
            path = p49.safe_rel_path(repo_dir, rel)
            data = path.read_bytes()
            if len(data) != meta['bytes'] or p49.sha256_bytes(data) != meta['sha256']:
                raise ValueError(f'SHA-256 or size mismatch after Commit 3 for {rel}')
            verified_kernel_files += 1

    return commits, verified_kernel_files


def generate_defconfig_from_redacted(kernel_dir, target_redacted_config, out_defconfig,
                                     base_defconfig='meson64_a32_defconfig',
                                     arch='arm', cross_compile='arm-linux-gnueabi-',
                                     work_dir=None):
    """Generate a minimal savedefconfig matching TARGET-REDACTED.config and verify roundtrip."""
    kernel_dir = Path(kernel_dir).resolve()
    redacted_text = Path(target_redacted_config).read_text(encoding='utf-8')
    target_vals = parse_kconfig_values(redacted_text)
    redacted_keys = set()
    for line in redacted_text.splitlines():
        if line.startswith('# CONFIG_') and '=<redacted string>' in line:
            key = line[2:].split('=', 1)[0]
            redacted_keys.add(key)

    cleanup = False
    if work_dir is None:
        import tempfile
        work_dir = Path(tempfile.mkdtemp(prefix='gxlx2-defcfg-'))
        cleanup = True
    else:
        work_dir = Path(work_dir).resolve()
        work_dir.mkdir(parents=True, exist_ok=True)

    try:
        cfg_out = work_dir / 'cfg'
        verify_out = work_dir / 'verify'
        cfg_out.mkdir(parents=True, exist_ok=True)
        verify_out.mkdir(parents=True, exist_ok=True)

        make_base = [
            'make', '-C', str(kernel_dir), f'ARCH={arch}',
            f'CROSS_COMPILE={cross_compile}', 'HOSTCFLAGS=-fcommon',
        ]
        subprocess.run(make_base + [f'O={cfg_out}', base_defconfig], check=True)

        base_vals = parse_kconfig_values((cfg_out / '.config').read_text(encoding='utf-8'))
        merged = dict(target_vals)
        # Redacted string symbols retain base_defconfig / Kconfig defaults
        for rk in redacted_keys:
            if rk in base_vals:
                merged[rk] = base_vals[rk]

        lines = []
        for k in sorted(merged):
            v = merged[k]
            lines.append(f'# {k} is not set' if v == 'n' else f'{k}={v}')
        (cfg_out / '.config').write_text('\n'.join(lines) + '\n', encoding='utf-8')

        subprocess.run(make_base + [f'O={cfg_out}', 'olddefconfig'], check=True)
        normalized_vals = parse_kconfig_values((cfg_out / '.config').read_text(encoding='utf-8'))
        subprocess.run(make_base + [f'O={cfg_out}', 'savedefconfig'], check=True)

        defconfig_bytes = (cfg_out / 'defconfig').read_bytes()
        Path(out_defconfig).parent.mkdir(parents=True, exist_ok=True)
        Path(out_defconfig).write_bytes(defconfig_bytes)

        # Roundtrip verification via the written defconfig name under arch/arm/configs/
        tmp_name = '__verify_gxlx2_tmp_defconfig'
        tmp_cfg_path = kernel_dir / f'arch/{arch}/configs/{tmp_name}'
        try:
            tmp_cfg_path.write_bytes(defconfig_bytes)
            subprocess.run(make_base + [f'O={verify_out}', tmp_name], check=True)
        finally:
            if tmp_cfg_path.exists():
                tmp_cfg_path.unlink()

        resolved_vals = parse_kconfig_values((verify_out / '.config').read_text(encoding='utf-8'))
        diff_target = {
            k: {'expected': v, 'resolved': resolved_vals.get(k, 'n')}
            for k, v in target_vals.items()
            if resolved_vals.get(k, 'n') != v
        }
        diff_norm = {
            k: {'normalized': v, 'resolved': resolved_vals.get(k, 'n')}
            for k, v in normalized_vals.items()
            if resolved_vals.get(k, 'n') != v
        }
        if diff_target or diff_norm:
            raise ValueError(
                'defconfig roundtrip mismatch: '
                + json.dumps({'target_diff': diff_target, 'norm_diff': diff_norm})[:1000]
            )
        return {
            'ok': True,
            'defconfig_bytes': len(defconfig_bytes),
            'defconfig_sha256': p49.sha256_bytes(defconfig_bytes),
            'verified_target_symbols': len(target_vals),
            'redacted_defaults_preserved': sorted(redacted_keys),
        }
    finally:
        if cleanup and work_dir.exists():
            shutil.rmtree(work_dir)


def _render_build_script(include_external_modules, arch='arm'):
    if arch == 'arm64':
        default_cross = 'aarch64-linux-gnu-'
        default_host = 'stock-arm64'
        defconfig_name = 'gxlx2_p291_droidspaces_arm64_defconfig'
        image_target = 'Image Image.gz dtbs'
        arch_label = 'ARM64'
    else:
        default_cross = 'arm-linux-gnueabi-'
        default_host = 'stock-arm32'
        defconfig_name = 'gxlx2_p291_droidspaces_defconfig'
        image_target = 'zImage'
        arch_label = 'ARM32'

    script = f'''#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${{BASH_SOURCE[0]}}")" && pwd)"
OUT_DIR="${{OUT_DIR:-$ROOT_DIR/out}}"
JOBS="${{JOBS:-$(nproc)}}"
CROSS_COMPILE="${{CROSS_COMPILE:-{default_cross}}}"

export ARCH={arch}
export CROSS_COMPILE
export LOCALVERSION="${{LOCALVERSION-}}"
export KBUILD_BUILD_USER="${{KBUILD_BUILD_USER:-arena}}"
export KBUILD_BUILD_HOST="${{KBUILD_BUILD_HOST:-{default_host}}}"
export KBUILD_BUILD_TIMESTAMP="${{KBUILD_BUILD_TIMESTAMP:-Sun Dec 6 00:00:00 UTC 2026}}"
export KBUILD_BUILD_VERSION="${{KBUILD_BUILD_VERSION:-1}}"
export KCFLAGS="${{KCFLAGS:--Wno-error -Werror=implicit-function-declaration -Werror=incompatible-pointer-types -Werror=pointer-to-int-cast -Werror=int-to-pointer-cast -Werror=int-conversion}}"

mkdir -p "$OUT_DIR/dist/modules" "$OUT_DIR/dist/modules-stripped"

echo "==> [1/3] Configuring {defconfig_name}"
make -C "$ROOT_DIR" O="$OUT_DIR" ARCH={arch} CROSS_COMPILE="$CROSS_COMPILE" \\
  LOCALVERSION="$LOCALVERSION" HOSTCFLAGS=-fcommon {defconfig_name}

echo "==> [2/3] Building {arch_label} {image_target} and in-tree modules"
make -C "$ROOT_DIR" O="$OUT_DIR" ARCH={arch} CROSS_COMPILE="$CROSS_COMPILE" \\
  LOCALVERSION="$LOCALVERSION" HOSTCFLAGS=-fcommon -j"$JOBS" {image_target} modules
'''
    if include_external_modules:
        script += f'''
echo "==> [3/3] Building patched external drivers (external-modules/)"
EXT_ROOT="$ROOT_DIR/external-modules"
run_external_make() {{
  local label="$1"; shift
  local log="$OUT_DIR/ext_build_${{label}}.log"
  local status=0 diagnostics safe
  "$@" 2>&1 | tee "$log" || status=${{PIPESTATUS[0]}}
  if [ "$status" -ne 0 ]; then
    diagnostics="$(grep -n -C 3 -E 'error:|Error|No such file|undefined' "$log" | tail -n 60 || true)"
    [ -n "$diagnostics" ] || diagnostics="$(tail -n 60 "$log")"
    if [ -n "${{GITHUB_STEP_SUMMARY:-}}" ]; then
      {{ printf '## External driver build failed: %s (exit %s)\\n\\n' "$label" "$status"; printf '\\`\\`\\`text\\n%s\\n\\`\\`\\`\\n' "$diagnostics"; }} >> "$GITHUB_STEP_SUMMARY"
    fi
    safe="$(printf '%s' "$diagnostics" | sed -e 's/%/%25/g' -e 's/\\r/%0D/g' -e ':a;N;$!ba;s/\\n/%0A/g')"
    echo "::error title=External driver build failed ($label), exit $status::$safe"
    return "$status"
  fi
}}
if [ -d "$EXT_ROOT/bluetooth" ]; then
  run_external_make bluetooth make -C "$ROOT_DIR" O="$OUT_DIR" ARCH={arch} CROSS_COMPILE="$CROSS_COMPILE" \\
    M="$EXT_ROOT/bluetooth" \\
    AUTOCONF_H="$OUT_DIR/include/generated/autoconf.h" \\
    -j"$JOBS" modules
fi

if [ -d "$EXT_ROOT/media/drivers" ]; then
  run_external_make media make -C "$ROOT_DIR" O="$OUT_DIR" ARCH={arch} CROSS_COMPILE="$CROSS_COMPILE" \\
    M="$EXT_ROOT/media/drivers" \\
    EXTRA_CFLAGS="-I$EXT_ROOT/media/drivers/include" \\
    CONFIG_AMLOGIC_MEDIA_VDEC_MPEG12=m \\
    CONFIG_AMLOGIC_MEDIA_VDEC_MPEG2_MULTI=m \\
    CONFIG_AMLOGIC_MEDIA_VDEC_MPEG4=m \\
    CONFIG_AMLOGIC_MEDIA_VDEC_MPEG4_MULTI=m \\
    CONFIG_AMLOGIC_MEDIA_VDEC_VC1=m \\
    CONFIG_AMLOGIC_MEDIA_VDEC_H264=m \\
    CONFIG_AMLOGIC_MEDIA_VDEC_H264_MULTI=m \\
    CONFIG_AMLOGIC_MEDIA_VDEC_H264_MVC=m \\
    CONFIG_AMLOGIC_MEDIA_VDEC_H265=m \\
    CONFIG_AMLOGIC_MEDIA_VDEC_VP9=m \\
    CONFIG_AMLOGIC_MEDIA_VDEC_MJPEG=m \\
    CONFIG_AMLOGIC_MEDIA_VDEC_MJPEG_MULTI=m \\
    CONFIG_AMLOGIC_MEDIA_VDEC_REAL=m \\
    CONFIG_AMLOGIC_MEDIA_VDEC_AVS=m \\
    CONFIG_AMLOGIC_MEDIA_VDEC_AVS_MULTI=m \\
    CONFIG_AMLOGIC_MEDIA_VDEC_AVS2=m \\
    CONFIG_AMLOGIC_MEDIA_VENC_H264=m \\
    CONFIG_AMLOGIC_MEDIA_VENC_H265=m \\
    -j"$JOBS" modules
fi

if [ -d "$EXT_ROOT/mali" ]; then
  run_external_make mali make -C "$EXT_ROOT/mali" ARCH={arch} CROSS_COMPILE="$CROSS_COMPILE" \\
    KDIR="$OUT_DIR" \\
    TARGET_PLATFORM=meson_bu \\
    MALI_PLATFORM=meson_bu \\
    USING_UMP=0 \\
    USING_PROFILING=0 \\
    USING_INTERNAL_PROFILING=0 \\
    USING_GPU_UTILIZATION=1 \\
    USING_DVFS=0 \\
    USING_DMA_BUF_FENCE=0 \\
    MALI_UPPER_HALF_SCHEDULING=1 \\
    OS_MEMORY_KERNEL_BUFFER_SIZE_IN_MB=16 \\
    BUILD=release \\
    -j"$JOBS"
fi

if [ -d "$EXT_ROOT/wifi/drv_wlan/MT6632/wlan" ]; then
  run_external_make wifi make -C "$ROOT_DIR" O="$OUT_DIR" ARCH={arch} CROSS_COMPILE="$CROSS_COMPILE" \\
    M="$EXT_ROOT/wifi/drv_wlan/MT6632/wlan" \\
    -j"$JOBS" modules
fi

if [ -d "$EXT_ROOT/tb_detect" ]; then
  run_external_make tb_detect make -C "$ROOT_DIR" O="$OUT_DIR" ARCH={arch} CROSS_COMPILE="$CROSS_COMPILE" \\
    M="$EXT_ROOT/tb_detect" \\
    CONFIG_TB_DETECT=m \\
    -j"$JOBS" modules
fi

if [ -d "$EXT_ROOT/hdr10_tmo_alg" ]; then
  run_external_make hdr10_tmo_alg make -C "$ROOT_DIR" O="$OUT_DIR" ARCH={arch} CROSS_COMPILE="$CROSS_COMPILE" \\
    M="$EXT_ROOT/hdr10_tmo_alg" \\
    -j"$JOBS" modules
fi
'''
    if arch == 'arm64':
        script += '''
cp "$OUT_DIR/arch/arm64/boot/Image" "$OUT_DIR/dist/Image"
cp "$OUT_DIR/arch/arm64/boot/Image.gz" "$OUT_DIR/dist/Image.gz"
'''
    else:
        script += '''
cp "$OUT_DIR/arch/arm/boot/zImage" "$OUT_DIR/dist/zImage"
'''
    script += '''rm -f "$OUT_DIR/dist/modules/"*.ko "$OUT_DIR/dist/modules-stripped/"*.ko
find "$OUT_DIR" -path "$OUT_DIR/dist" -prune -o -name '*.ko' -type f -print0 | while IFS= read -r -d '' ko; do
  cp "$ko" "$OUT_DIR/dist/modules/$(basename "$ko")"
done
'''
    if include_external_modules:
        script += '''find "$EXT_ROOT" -name '*.ko' -type f -print0 | while IFS= read -r -d '' ko; do
  cp "$ko" "$OUT_DIR/dist/modules/$(basename "$ko")"
done
'''
    script += '''
STRIP_BIN="${CROSS_COMPILE}strip"
if command -v "$STRIP_BIN" >/dev/null 2>&1; then
  for ko in "$OUT_DIR/dist/modules/"*.ko; do
    [ -e "$ko" ] || continue
    out_ko="$OUT_DIR/dist/modules-stripped/$(basename "$ko")"
    cp "$ko" "$out_ko"
    "$STRIP_BIN" --strip-unneeded "$out_ko"
  done
fi

echo "==> Build complete:"
echo "    kernel release : $(cat "$OUT_DIR/include/config/kernel.release")"
'''
    if arch == 'arm64':
        script += '''echo "    Image          : $OUT_DIR/dist/Image"
echo "    Image.gz       : $OUT_DIR/dist/Image.gz"
'''
    else:
        script += '''echo "    zImage         : $OUT_DIR/dist/zImage"
'''
    script += '''echo "    modules (.ko)  : $(find "$OUT_DIR/dist/modules" -name '*.ko' | wc -l)"
echo "    stripped (.ko) : $(find "$OUT_DIR/dist/modules-stripped" -name '*.ko' | wc -l)"
'''
    return script


def _render_repo_readme(upstream_commit, include_external_modules, arch='arm'):
    if arch == 'arm64':
        ext_section = ''
        if include_external_modules:
            ext_section = '''
### External Out-of-Tree Drivers (`external-modules/`)

All 6 stock-aligned native ARM64 external driver families are included pre-patched in this repository:

- `external-modules/media/` — `LineageOS/android_hardware_amlogic_kernel-modules_media-pie@87c3bf3e` + `vdec_sync.{c,h}` + GXLX2 CPU/AVINFO edits
- `external-modules/wifi/` — `khadas/android_hardware_wifi_mtk_drivers_mt7668@fd76e104` + GCC/bounds fixes (`wlan_mt76x8_sdio.ko`)
- `external-modules/bluetooth/` — MediaTek MT76xx SDIO BT driver (`btmtksdio.ko`) with `wakeup_source_register` and `CONFIG_COMPAT` `.compat_ioctl` support
- `external-modules/mali/` — `khadas/android_vendor_amlogic_gpu@be29f1f2` Utgard Mali (`mali.ko`, `meson_bu`, API 900) + `def_clock`/DVFS/RCU hardening
- `external-modules/tb_detect/` — `khadas/android_hardware_amlogic_tb_modules@9ad840af` (`tb_detect.ko`, linking `64bit/tbff_fwalg_20190322.o_shipped`)
- `external-modules/hdr10_tmo_alg/` — GPL dynamic HDR10 TMO module (`hdr10_tmo_alg.ko`)
'''
        return f'''# Linux 4.9.113 ARM64 (AArch64) Kernel — Amlogic GXLX2 (S905L2 / P291) + Droidspaces

Complete standalone LineageOS-style 64-bit kernel repository for Amlogic GXLX2 (S905L2 / `p291`) targeting pure AArch64 userspace (Android 10 ARM64 / Armbian / 64-bit Linux + Droidspaces), with standard `CONFIG_COMPAT=y` enabled.

- **Upstream base:** `LineageOS/android_kernel_amlogic_linux-4.9-pie@{upstream_commit}` (`4.9.113`)
- **Target defconfig:** `arch/arm64/configs/gxlx2_p291_droidspaces_arm64_defconfig` (`ARCH=arm64`, `LOCALVERSION=""`, `kernel.release: 4.9.113`)
- **Kernel updates layered in clean commits:**
  1. GCC 8–14 compatibility, `GobiNet` guard, `LOCALVERSION` handling, Droidspaces cgroup prefix fix, and hardened `xt_qtaguid`
  2. GXLX2 (`0x2A`) SoC ID, `ic_type=16` HDMITX MMIO/clocks, VDAC/CVBS/smartcard/DDR/DI/VPP/amvecm/debug/wdt/bt/sdio/led parity, and stock-data `pinctrl-meson-gxlx`
  3. Backported UVM, `video_composer`, `v4lvideo`, `videotunnel`, `tunnel_sync`, `video_sink`, `vfm`, and `am_hdr10_tmo_fw`
  4. Unified `gxlx2_p291_droidspaces_arm64_defconfig` and `./build_gxlx2_arm64_49113.sh`
{ext_section}
## Quick Build (Ubuntu 22.04 / 24.04)

```bash
sudo apt-get update
sudo apt-get install -y gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu make bc bison flex libssl-dev libelf-dev
./build_gxlx2_arm64_49113.sh
```

Outputs are collected cleanly under `out/dist/`:
- `out/dist/Image` and `out/dist/Image.gz` (use raw `Image.gz` in Amlogic ARM64 `boot.img`, never `uImage`)
- `out/dist/modules/*.ko` (all 38 native ELF64 `EM_AARCH64` in-tree + external kernel modules)
- `out/dist/modules-stripped/*.ko` (`aarch64-linux-gnu-strip --strip-unneeded`)

## Manual Step-by-Step Build

```bash
export ARCH=arm64
export CROSS_COMPILE=aarch64-linux-gnu-
export LOCALVERSION=
export KCFLAGS="-Wno-error -Werror=implicit-function-declaration -Werror=incompatible-pointer-types -Werror=pointer-to-int-cast -Werror=int-to-pointer-cast -Werror=int-conversion"

make O=out LOCALVERSION= HOSTCFLAGS=-fcommon gxlx2_p291_droidspaces_arm64_defconfig
make O=out LOCALVERSION= HOSTCFLAGS=-fcommon -j"$(nproc)" Image Image.gz dtbs modules
```
'''
    ext_section = ''
    if include_external_modules:
        ext_section = '''
### External Out-of-Tree Drivers (`external-modules/`)

All 6 stock-aligned external driver families are included pre-patched in this repository:

- `external-modules/media/` — `LineageOS/android_hardware_amlogic_kernel-modules_media-pie@87c3bf3e` + `vdec_sync.{c,h}` + GXLX2 CPU/AVINFO edits (`decoder_common.ko`, `amvdec_*.ko`, `stream_input.ko`, `media_clock.ko`, `firmware.ko`, `encoder.ko`, etc.)
- `external-modules/wifi/` — `khadas/android_hardware_wifi_mtk_drivers_mt7668@fd76e104` + GCC/bounds fixes (`wlan_mt76x8_sdio.ko`)
- `external-modules/bluetooth/` — MediaTek MT76xx SDIO BT driver (`btmtksdio.ko`) with target kernel `wakeup_source_register` compatibility
- `external-modules/mali/` — `khadas/android_vendor_amlogic_gpu@be29f1f2` Utgard Mali (`mali.ko`, `meson_bu`, API 900)
- `external-modules/tb_detect/` — `khadas/android_hardware_amlogic_tb_modules@9ad840af` (`tb_detect.ko`)
- `external-modules/hdr10_tmo_alg/` — GPL dynamic HDR10 TMO module (`hdr10_tmo_alg.ko`)
'''
    return f'''# Linux 4.9.113 ARM32 Kernel — Amlogic GXLX2 (S905L2 / P291) + Droidspaces

Complete standalone LineageOS-style kernel repository for Amlogic GXLX2 (S905L2 / `p291`) ARM32 Android 9 TV boxes with Droidspaces container support and stock-aligned hardware/media parity.

- **Upstream base:** `LineageOS/android_kernel_amlogic_linux-4.9-pie@{upstream_commit}` (`4.9.113`)
- **Target defconfig:** `arch/arm/configs/gxlx2_p291_droidspaces_defconfig` (`ARCH=arm`, `LOCALVERSION=""`, `vermagic: 4.9.y`)
- **Kernel updates layered in clean commits:**
  1. ARM32 GNU assembler / GCC 8–14 compatibility, `GobiNet` guard, `LOCALVERSION` handling, Droidspaces cgroup prefix fix, and hardened `xt_qtaguid`
  2. GXLX2 (`0x2A`) SoC ID, `ic_type=16` HDMITX MMIO/clocks, VDAC/CVBS/smartcard/DDR/DI/VPP/amvecm/debug/wdt/bt/sdio/led parity, and stock-data `pinctrl-meson-gxlx`
  3. Backported UVM, `video_composer`, `v4lvideo`, `videotunnel`, `tunnel_sync`, `video_sink`, `vfm`, and `am_hdr10_tmo_fw`
  4. Unified `gxlx2_p291_droidspaces_defconfig` and `./build_gxlx2_49113.sh`
{ext_section}
## Quick Build (Ubuntu 22.04 / 24.04)

```bash
sudo apt-get update
sudo apt-get install -y gcc-arm-linux-gnueabi binutils-arm-linux-gnueabi make bc bison flex libssl-dev libelf-dev
./build_gxlx2_49113.sh
```

Outputs are collected cleanly under `out/dist/`:
- `out/dist/zImage`
- `out/dist/modules/*.ko` (all 38 in-tree + external ARM32 kernel modules)
- `out/dist/modules-stripped/*.ko` (`arm-linux-gnueabi-strip --strip-unneeded`)

## Manual Step-by-Step Build

```bash
export ARCH=arm
export CROSS_COMPILE=arm-linux-gnueabi-
export LOCALVERSION=
export KCFLAGS="-Wno-error -Werror=implicit-function-declaration -Werror=incompatible-pointer-types -Werror=pointer-to-int-cast -Werror=int-to-pointer-cast -Werror=int-conversion"

make O=out LOCALVERSION= HOSTCFLAGS=-fcommon gxlx2_p291_droidspaces_defconfig
make O=out LOCALVERSION= HOSTCFLAGS=-fcommon -j"$(nproc)" zImage modules
```
'''


def _collect_ext_tree_entries(ext_root):
    entries = set()
    for p in ext_root.rglob('*'):
        rel = p.relative_to(ext_root).as_posix()
        if p.is_symlink() or p.is_file():
            entries.add(rel)
    return entries


def _populate_external_modules(repo_dir, snapshot_dir, external_cache=None, arch='arm'):
    ext_root = repo_dir / 'external-modules'
    ext_root.mkdir(parents=True, exist_ok=True)

    probes_path = (
        ROOT / 'ports/stock-arm64-droidspaces/external-probes-4.9.113.json'
        if arch == 'arm64'
        else ROOT / 'ports/stock-arm32-droidspaces/external-probes-4.9.113.json'
    )
    profile = json.loads(probes_path.read_text(encoding='utf-8'))
    if external_cache is not None:
        cache_root = Path(external_cache).resolve()
        for src in profile['sources']:
            pid = src['id']
            cached = cache_root / pid
            if not cached.is_dir():
                raise ValueError(f'Missing external module cache directory: {cached}')
            shutil.copytree(cached, ext_root / pid, symlinks=True)
    else:
        for src in profile['sources']:
            pid = src['id']
            target = ext_root / pid
            ext_probe.prepare(src, target)
            ake.apply(target, src.get('source_edits', []))
        for tgz in ext_root.glob('*.tar.gz'):
            tgz.unlink()

    # Override kernel top-level .gitignore patterns inside external-modules/
    (ext_root / '.gitignore').write_text(
        '# Keep vendored firmware/version/prebuilt objects tracked while ignoring build artifacts\n'
        '!*.bin\n'
        '!/mali/.version\n'
        '!*.o_shipped\n'
        'Module.markers\n'
        '.tmp_versions/\n',
        encoding='utf-8',
    )

    # Verify edited external files against snapshot SOURCE-MANIFEST.json if matching arch
    manifest_path = Path(snapshot_dir) / 'SOURCE-MANIFEST.json'
    verified_ext = 0
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
        if manifest.get('architecture', 'arm') == arch:
            for pid, meta in manifest.get('external_modules', {}).items():
                for row in meta.get('files', []):
                    target = p49.safe_rel_path(ext_root / pid, row['path'])
                    if not target.is_file():
                        raise ValueError(f'Missing expected external module file: {pid}/{row["path"]}')
                    data = target.read_bytes()
                    if len(data) != row['bytes'] or p49.sha256_bytes(data) != row['sha256']:
                        raise ValueError(f'External module SHA-256 mismatch: {pid}/{row["path"]}')
                    verified_ext += 1

    # Stage explicitly with -f on clean unbuilt external-modules/ and assert 100% file coverage
    disk_files = _collect_ext_tree_entries(ext_root)
    _run_git(repo_dir, ['add', '-f', '--', 'external-modules'])
    ls_raw = subprocess.check_output(
        ['git', '-C', str(repo_dir), 'ls-files', '-z', '--', 'external-modules']
    )
    tracked = {
        item.decode('utf-8', errors='surrogateescape')
        for item in ls_raw.split(b'\0')
        if item
    }
    expected_git_paths = {f'external-modules/{rel}' for rel in disk_files}
    if tracked != expected_git_paths:
        missing = sorted(expected_git_paths - tracked)
        extra = sorted(tracked - expected_git_paths)
        raise ValueError(f'Staged external-modules mismatch: missing={missing[:10]}, extra={extra[:10]}')

    author = DEFAULT_AUTHOR_NAME_ARM64 if arch == 'arm64' else DEFAULT_AUTHOR_NAME
    env = _git_env(author_name=author, commit_date='2026-12-11T00:05:00Z')
    bt_note = (
        '- bluetooth: Realme R mt76xx sdio btmtksdio + wakeup_source_register + compat_ioctl fixes\n'
        if arch == 'arm64'
        else '- bluetooth: Realme R mt76xx sdio btmtksdio + wakeup_source_register fix\n'
    )
    mali_note = (
        '- mali: khadas utgard r8p0-01rel0@be29f1f2 (meson_bu, API 900) + def_clock/DVFS/RCU hardening\n'
        if arch == 'arm64'
        else '- mali: khadas utgard r8p0-01rel0@be29f1f2 (meson_bu, API 900)\n'
    )
    msg = (
        'drivers: external-modules: add patched 4.9.113 media, wifi, bluetooth, mali, tb_detect, and hdr10_tmo_alg\n\n'
        '- media: LineageOS media-pie@87c3bf3e + vdec_sync + GXLX2 CPU/AMSTREAM_IOC_GET_AVINFO edits\n'
        '- wifi: khadas mt7668@fd76e104 + GCC/bounds/indentation fixes\n'
        + bt_note
        + mali_note
        + '- tb_detect: khadas tb_modules@9ad840af\n'
        '- hdr10_tmo_alg: GPL dynamic HDR10 TMO algorithm module\n'
    )
    _run_git(repo_dir, ['commit', '--no-verify', '-q', '-m', msg], env=env)
    return {
        'sha': _run_git(repo_dir, ['rev-parse', 'HEAD']).strip(),
        'subject': msg.splitlines()[0],
        'tracked_files': len(tracked),
        'verified_manifest_files': verified_ext,
    }


def build_clean_lineage_repo(
    repo_dir,
    branch_name=None,
    history_mode='clean-base',
    source_mode='pipeline',
    arch='arm',
    include_external_modules=True,
    upstream_kernel_dir=None,
    snapshot_dir=ROOT / 'source/stock-arm32-4.9.113',
    stock_boot=None,
    backport_caches=None,
    external_cache=None,
    target_redacted_config=ROOT / 'deliverables/stock-arm32-4.9.113/TARGET-REDACTED.config',
    defconfig_path=None,
    generate_defconfig=False,
    bundle_output=None,
    archive_output=None,
    report_path=None,
    verify_bare_push=False,
):
    if arch not in ('arm', 'arm64'):
        raise ValueError('Unsupported clean repo arch: ' + str(arch))
    if branch_name is None:
        branch_name = DEFAULT_BRANCH_ARM64 if arch == 'arm64' else DEFAULT_BRANCH

    repo_dir = Path(repo_dir).resolve()
    base_commit = _init_base_repo(
        repo_dir=repo_dir,
        branch_name=branch_name,
        history_mode=history_mode,
        upstream_kernel_dir=upstream_kernel_dir,
    )

    commits, verified_kernel_files = _apply_kernel_commits(
        repo_dir=repo_dir,
        snapshot_dir=snapshot_dir,
        source_mode=source_mode,
        stock_boot=stock_boot,
        backport_caches=backport_caches,
        arch=arch,
    )

    # Commit 4: defconfig + .gitignore (/out/) + build script + README.md
    if arch == 'arm64':
        defcfg_name = 'gxlx2_p291_droidspaces_arm64_defconfig'
        defcfg_dst = repo_dir / 'arch/arm64/configs' / defcfg_name
        default_committed = ROOT / 'ports/stock-arm64-droidspaces' / defcfg_name
        build_sh_name = 'build_gxlx2_arm64_49113.sh'
    else:
        defcfg_name = 'gxlx2_p291_droidspaces_defconfig'
        defcfg_dst = repo_dir / 'arch/arm/configs' / defcfg_name
        default_committed = ROOT / 'ports/stock-arm32-droidspaces' / defcfg_name
        build_sh_name = 'build_gxlx2_49113.sh'

    defcfg_info = None
    if generate_defconfig:
        if arch == 'arm64':
            stock_cfg_input = Path(target_redacted_config)
            tmp_cfg_out = repo_dir / '.tmp_arm64_defcfg_gen.config'
            try:
                arm64_rep = arm64_k.derive_arm64_config(
                    kernel_dir=repo_dir,
                    stock_config_path=stock_cfg_input,
                    fragment_paths=[
                        ROOT / 'ports/stock-arm32-droidspaces/container.config',
                        ROOT / 'ports/stock-arm64-droidspaces/arm64-additions.config',
                    ],
                    out_config_path=tmp_cfg_out,
                    out_defconfig_path=defcfg_dst,
                )
                defcfg_info = {
                    'ok': True,
                    **arm64_rep['defconfig'],
                    'resolved_symbol_count': arm64_rep['resolved_symbol_count'],
                }
            finally:
                if tmp_cfg_out.exists():
                    tmp_cfg_out.unlink()
        else:
            defcfg_info = generate_defconfig_from_redacted(
                kernel_dir=repo_dir,
                target_redacted_config=target_redacted_config,
                out_defconfig=defcfg_dst,
            )
    elif defconfig_path is not None:
        src_cfg = Path(defconfig_path).resolve()
        if not src_cfg.is_file():
            raise ValueError(f'Missing --defconfig: {src_cfg}')
        defcfg_dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_cfg, defcfg_dst)
        defcfg_info = {
            'ok': True,
            'source': str(src_cfg),
            'defconfig_bytes': defcfg_dst.stat().st_size,
            'defconfig_sha256': sha256_file(defcfg_dst),
        }
    else:
        if default_committed.is_file():
            defcfg_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(default_committed, defcfg_dst)
            defcfg_info = {
                'ok': True,
                'source': str(default_committed),
                'defconfig_bytes': defcfg_dst.stat().st_size,
                'defconfig_sha256': sha256_file(defcfg_dst),
            }
        elif arch == 'arm64':
            tmp_cfg_out = repo_dir / '.tmp_arm64_defcfg_gen.config'
            try:
                arm64_rep = arm64_k.derive_arm64_config(
                    kernel_dir=repo_dir,
                    stock_config_path=target_redacted_config,
                    fragment_paths=[
                        ROOT / 'ports/stock-arm32-droidspaces/container.config',
                        ROOT / 'ports/stock-arm64-droidspaces/arm64-additions.config',
                    ],
                    out_config_path=tmp_cfg_out,
                    out_defconfig_path=defcfg_dst,
                )
                defcfg_info = {
                    'ok': True,
                    **arm64_rep['defconfig'],
                    'resolved_symbol_count': arm64_rep['resolved_symbol_count'],
                }
            finally:
                if tmp_cfg_out.exists():
                    tmp_cfg_out.unlink()
        else:
            defcfg_info = generate_defconfig_from_redacted(
                kernel_dir=repo_dir,
                target_redacted_config=target_redacted_config,
                out_defconfig=defcfg_dst,
            )

    gitignore = repo_dir / '.gitignore'
    gi_text = gitignore.read_text(encoding='utf-8') if gitignore.exists() else ''
    if '\n/out/\n' not in ('\n' + gi_text + '\n'):
        gi_text = gi_text.rstrip('\n') + f'\n\n# Out-of-tree build directory used by {build_sh_name}\n/out/\n'
        gitignore.write_text(gi_text, encoding='utf-8')

    build_sh = repo_dir / build_sh_name
    build_sh.write_text(_render_build_script(include_external_modules, arch=arch), encoding='utf-8')
    build_sh.chmod(build_sh.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    (repo_dir / 'README.md').write_text(
        _render_repo_readme(UPSTREAM_COMMIT, include_external_modules, arch=arch),
        encoding='utf-8',
    )

    c4_prefix = 'arm64' if arch == 'arm64' else 'arm'
    c4_arch_word = 'ARM64 Image/Image.gz' if arch == 'arm64' else 'ARM32 zImage'
    c4_msg = (
        f'{c4_prefix}: configs: add {defcfg_name}, build script, and README.md\n\n'
        f'- Add {defcfg_name} aligned to stock 4.9.113 + Droidspaces\n'
        f'- Add {build_sh_name} one-shot {c4_arch_word} and module build wrapper\n'
        '- Ignore /out/ build outputs and document build instructions in README.md\n'
    )
    commits.append({'step': 4, 'sha': _commit_staged(repo_dir, c4_msg, 4, arch=arch), 'subject': c4_msg.splitlines()[0]})

    ext_summary = None
    if include_external_modules:
        ext_summary = _populate_external_modules(
            repo_dir=repo_dir,
            snapshot_dir=snapshot_dir,
            external_cache=external_cache,
            arch=arch,
        )
        commits.append({'step': 5, 'sha': ext_summary['sha'], 'subject': ext_summary['subject']})

    # Full git fsck integrity verification
    _run_git(repo_dir, ['fsck', '--full', '--strict'])

    bare_push_verified = False
    if verify_bare_push:
        import tempfile
        with tempfile.TemporaryDirectory(prefix='gxlx2-bare-check-') as tmp:
            bare = Path(tmp) / 'remote.git'
            subprocess.run(['git', 'init', '--bare', '-q', str(bare)], check=True)
            _run_git(bare, ['config', 'receive.fsckObjects', 'true'])
            _run_git(repo_dir, ['push', '-q', str(bare), f'refs/heads/{branch_name}'])
            _run_git(bare, ['fsck', '--full', '--strict'])
            bare_push_verified = True

    bundle_info = None
    if bundle_output is not None:
        bundle_path = Path(bundle_output).resolve()
        bundle_path.parent.mkdir(parents=True, exist_ok=True)
        _run_git(repo_dir, ['bundle', 'create', str(bundle_path), branch_name])
        _run_git(repo_dir, ['bundle', 'verify', str(bundle_path)])
        bundle_info = {
            'path': str(bundle_path),
            'bytes': bundle_path.stat().st_size,
            'sha256': sha256_file(bundle_path),
        }

    archive_info = None
    if archive_output is not None:
        archive_path = Path(archive_output).resolve()
        archive_path.parent.mkdir(parents=True, exist_ok=True)
        env = dict(os.environ, XZ_OPT='-T0 -6')
        top_name = archive_path.name
        for suffix in ('.tar.xz', '.txz'):
            if top_name.endswith(suffix):
                top_name = top_name[:-len(suffix)]
                break
        subprocess.run([
            'tar', '-cJf', str(archive_path),
            '--exclude=./.git',
            '--sort=name',
            '--owner=0', '--group=0', '--numeric-owner',
            '--transform', f's|^\\.|{top_name}|',
            '-C', str(repo_dir), '.',
        ], env=env, check=True)
        archive_info = {
            'path': str(archive_path),
            'bytes': archive_path.stat().st_size,
            'sha256': sha256_file(archive_path),
        }

    result = {
        'ok': True,
        'arch': arch,
        'repo_dir': str(repo_dir),
        'branch': branch_name,
        'history_mode': history_mode,
        'source_mode': source_mode,
        'upstream_repository': 'LineageOS/android_kernel_amlogic_linux-4.9-pie',
        'upstream_commit': UPSTREAM_COMMIT,
        'base_commit': base_commit,
        'head_commit': commits[-1]['sha'],
        'commits': commits,
        'verified_kernel_files': verified_kernel_files,
        'defconfig': defcfg_info,
        'include_external_modules': include_external_modules,
        'external_modules': ext_summary,
        'git_fsck_strict_passed': True,
        'bare_push_fsck_verified': bare_push_verified,
        'bundle': bundle_info,
        'archive': archive_info,
    }
    if report_path is not None:
        rp = Path(report_path).resolve()
        rp.parent.mkdir(parents=True, exist_ok=True)
        rp.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--repo-dir', type=Path, required=True, help='New directory where the clean Git repo will be built')
    parser.add_argument('--arch', choices=('arm', 'arm64'), default='arm')
    parser.add_argument('--branch', default=None)
    parser.add_argument('--history-mode', choices=('clean-base', 'full-history'), default='clean-base')
    parser.add_argument('--source-mode', choices=('pipeline', 'snapshot'), default='pipeline')
    parser.add_argument('--no-external-modules', action='store_true')
    parser.add_argument('--upstream-kernel-dir', type=Path, default=None)
    parser.add_argument('--snapshot-dir', type=Path, default=ROOT / 'source/stock-arm32-4.9.113')
    parser.add_argument('--stock-boot', type=Path, default=None)
    parser.add_argument('--backport-cache', action='append', default=[],
                        help='Optional id=/path mapping forwarded to port_kernel_backports')
    parser.add_argument('--external-cache', type=Path, default=None)
    parser.add_argument('--target-redacted-config', type=Path,
                        default=ROOT / 'deliverables/stock-arm32-4.9.113/TARGET-REDACTED.config')
    parser.add_argument('--defconfig', type=Path, default=None)
    parser.add_argument('--generate-defconfig', action='store_true')
    parser.add_argument('--bundle-output', type=Path, default=None)
    parser.add_argument('--archive-output', type=Path, default=None)
    parser.add_argument('--report', type=Path, default=None)
    parser.add_argument('--verify-bare-push', action='store_true')
    args = parser.parse_args()

    backport_caches = {}
    for item in args.backport_cache:
        if '=' not in item:
            raise SystemExit('invalid --backport-cache format, expected id=/path: ' + item)
        k, _, v = item.partition('=')
        backport_caches[k] = Path(v)

    res = build_clean_lineage_repo(
        repo_dir=args.repo_dir,
        branch_name=args.branch,
        history_mode=args.history_mode,
        source_mode=args.source_mode,
        arch=args.arch,
        include_external_modules=not args.no_external_modules,
        upstream_kernel_dir=args.upstream_kernel_dir,
        snapshot_dir=args.snapshot_dir,
        stock_boot=args.stock_boot,
        backport_caches=backport_caches,
        external_cache=args.external_cache,
        target_redacted_config=args.target_redacted_config,
        defconfig_path=args.defconfig,
        generate_defconfig=args.generate_defconfig,
        bundle_output=args.bundle_output,
        archive_output=args.archive_output,
        report_path=args.report,
        verify_bare_push=args.verify_bare_push,
    )
    print(json.dumps({
        'ok': res['ok'],
        'branch': res['branch'],
        'head_commit': res['head_commit'],
        'commit_count': len(res['commits']) + 1,
        'verified_kernel_files': res['verified_kernel_files'],
        'git_fsck_strict_passed': res['git_fsck_strict_passed'],
        'bare_push_fsck_verified': res['bare_push_fsck_verified'],
        'bundle': res['bundle'],
    }, indent=2))


if __name__ == '__main__':
    main()
