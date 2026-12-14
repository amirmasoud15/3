#!/usr/bin/env bash
# Experimental Android 10 Waydroid installer for Debian/Armbian ARM64.
# Uses preinstalled-image path; never invokes waydroid init -f or edits disks.
set -Eeuo pipefail
export DEBIAN_FRONTEND=noninteractive

say() { printf '\n[%s] %s\n' "$1" "$2"; }
die() { printf '\nSTOP: %s\n' "$*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || die 'Run this script with sudo.'
[ "$(dpkg --print-architecture)" = arm64 ] || die 'This installer requires Debian arm64.'
[ -d /run/systemd/system ] || die 'systemd is required.'
for c in apt-cache apt-get python3 curl sha256sum systemctl; do
  command -v "$c" >/dev/null || die "Required command missing: $c"
done
for p in /var/lib/waydroid /etc/waydroid-extra/images /usr/share/waydroid-extra/images; do
  [ ! -e "$p" ] && [ ! -L "$p" ] || die "Existing Waydroid data/images at $p; refusing to overwrite or reinitialize."
done
if ! grep -qw binder /proc/filesystems && ! grep -Eq '^CONFIG_ANDROID_BINDER_IPC=y$' "/boot/config-$(uname -r)" 2>/dev/null; then
  die 'Android binder support is not confirmed; no changes made.'
fi
candidate=$(apt-cache policy waydroid | awk '/Candidate:/ {print $2; exit}')
[ -n "$candidate" ] && [ "$candidate" != '(none)' ] || die 'No Waydroid package candidate in the configured APT repositories. No repositories were added. Send the output of: apt-cache policy waydroid'
for dir in / /etc /var/tmp; do
  free=$(df -Pk "$dir" | awk 'NR==2 {print $4}')
  [ "$free" -ge 8388608 ] || die "At least 8 GiB free is required on the filesystem containing $dir."
done

say PREFLIGHT 'Android 10: LineageOS 17.1 VANILLA system + MAINLINE vendor (2022-07-23).'
printf 'Waydroid APT candidate: %s\n' "$candidate"
printf 'Kernel: %s\n' "$(uname -r)"
if [ -r /proc/pressure/memory ]; then echo 'PSI interface: present (runtime use not yet tested)'; else echo 'WARNING: PSI interface unavailable; Android 10 memory management must be tested.'; fi
if [ -d /usr/share/wayland-sessions ]; then ls /usr/share/wayland-sessions || true; else echo 'WARNING: No installed Wayland desktop sessions found.'; fi
say WARNING 'This installs packages and writes Android images and configuration to the current root filesystem. It does not repartition or flash eMMC. Internet and ~8 GiB free are required.'
say WARNING 'Android 10 images are old and not known to receive security updates. Hardware acceleration, HDMI and boot have not been verified.'
echo 'APT simulation:'
apt-get -s install waydroid lxc || die 'APT simulation failed; no packages installed.'
printf '\nType INSTALL to continue: '
read -r answer
[ "$answer" = INSTALL ] || die 'Cancelled by user.'

work=$(mktemp -d /var/tmp/waydroid-a10.XXXXXXXX)
cleanup() { rm -rf -- "$work"; }
trap cleanup EXIT
say 1/5 'Downloading official archived Android 10 system (about 683 MB).'
curl --fail --location --retry 2 --progress-bar 'https://sourceforge.net/projects/waydroid/files/images/system/lineage/waydroid_arm64/lineage-17.1-20220723-VANILLA-waydroid_arm64-system.zip/download' -o "$work/system.zip"
say 2/5 'Downloading official archived MAINLINE vendor (about 79 MB).'
curl --fail --location --retry 2 --progress-bar 'https://sourceforge.net/projects/waydroid/files/images/vendor/waydroid_arm64/lineage-17.1-20220723-MAINLINE-waydroid_arm64-vendor.zip/download' -o "$work/vendor.zip"
say 3/5 'Checking SHA256 against the official Waydroid OTA index.'
printf '%s  %s\n' fc600f3cfa994c8d5619386b7ef764307731102a4ebd854424487f7858a04d91 "$work/system.zip" | sha256sum -c -
printf '%s  %s\n' 4a40747f9a9a5ecdc7d881cf546232a9a8ff68b90ecd489a90f6d6499175da21 "$work/vendor.zip" | sha256sum -c -

say 4/5 'Installing Waydroid and LXC from the configured APT repositories.'
apt-get install -y waydroid lxc
command -v waydroid >/dev/null || die 'Waydroid executable missing after package installation.'
config_py=/usr/lib/waydroid/tools/config/__init__.py
initializer_py=/usr/lib/waydroid/tools/actions/initializer.py
[ -f "$config_py" ] && [ -f "$initializer_py" ] || die 'Unsupported Waydroid package layout; cannot verify offline image initialization.'
grep -Fq '"/etc/waydroid-extra/images"' "$config_py" || die 'Package does not advertise the expected local image directory.'
grep -Fq 'if has_preinstalled_images:' "$initializer_py" || die 'Cannot confirm local image initialization in this Waydroid version.'
# Recheck after package installation. No -f, no deletion of existing installations.
[ ! -e /etc/waydroid-extra/images ] || die 'Image directory appeared during installation; refusing to overwrite.'
[ ! -e /usr/share/waydroid-extra/images ] || die 'Another preinstalled image directory appeared; refusing to select unknown images.'
if [ -e /var/lib/waydroid/waydroid.cfg ] || [ -e /var/lib/waydroid/rootfs ]; then
  die 'Waydroid was initialized during installation; refusing to modify it.'
fi

say 5/5 'Extracting only system.img and vendor.img, with ZIP CRC verification.'
mkdir -p /etc/waydroid-extra
mkdir /etc/waydroid-extra/images
python3 - "$work" /etc/waydroid-extra/images <<'PY'
import os, shutil, sys, zipfile
from pathlib import Path
work, dest = map(Path, sys.argv[1:])
items = []
for name in ('system', 'vendor'):
    zpath = work / (name + '.zip')
    with zipfile.ZipFile(zpath) as z:
        matches = [i for i in z.infolist() if i.filename == name + '.img' and not i.is_dir()]
        if len(matches) != 1:
            raise SystemExit(f'STOP: expected exactly one {name}.img at root of archive; no image extracted.')
        items.append((name, matches[0].file_size))
free = shutil.disk_usage(dest).free
if free < sum(size for _, size in items) + 512 * 1024 * 1024:
    raise SystemExit('STOP: insufficient space for extracted images; no image extracted.')
for name, size in items:
    with zipfile.ZipFile(work / (name + '.zip')) as z, z.open(name + '.img') as inp, (dest / (name + '.img')).open('xb') as out:
        done = 0
        last = -1
        while True:
            block = inp.read(4 * 1024 * 1024)
            if not block: break
            out.write(block)
            done += len(block)
            pct = done * 100 // size if size else 100
            if pct != last:
                print(f'{name}: {pct}% ({done}/{size} bytes)', flush=True)
                last = pct
        out.flush(); os.fsync(out.fileno())
        if done != size: raise SystemExit(f'STOP: short extraction for {name}')
print('Both ZIP member CRCs verified by zipfile.')
PY

say INIT 'Initializing with the two preinstalled local Android 10 images; no force or OTA upgrade.'
waydroid init
systemctl start waydroid-container
say DONE 'Android 10 images initialized and container service started. Android itself is not yet confirmed running.'
echo 'Start a non-root graphical Wayland session, then run: waydroid session start'
echo 'In that session, use another terminal to run: waydroid show-full-ui'
echo 'Check: waydroid status; once running: waydroid shell getprop ro.build.version.release'
echo 'Do not run waydroid upgrade: it can replace Android 10 with a newer image.'
echo 'If a stage failed, preserve the output; do not rerun init -f. Existing images are intentionally never overwritten.'
