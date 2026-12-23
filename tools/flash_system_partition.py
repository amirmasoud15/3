#!/usr/bin/env python3
"""Unpack a system image and write it to the Android `system` partition (Armbian).

  sudo python3 flash_system_partition.py lineage16-tv-ui-UNTESTED.zip --dry-run
  sudo python3 flash_system_partition.py lineage16-tv-ui-UNTESTED.zip

Accepts .zip, .xz, .gz, a raw .img or an Android sparse .img, in any nesting with
the zip outermost. Steps: find the eMMC and its `system` partition, unpack to a
raw .img, check it, ask, back up the current partition, write, read back.

Only the `system` range is ever written. `data` is NOT wiped. Python 3 standard
library only; `debugfs` (e2fsprogs) is used to recognise the image contents.
"""
import argparse
import fcntl
import gzip
import hashlib
import io
import lzma
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import struct
import subprocess
import sys
import time
import zipfile
import zlib

MIB = 1024 ** 2
CHUNK = 4 * MIB
MPT_OFFSET = 36 * MIB
BLKFLSBUF = 0x1261
SPARSE_MAGIC = b'\x3a\xff\x26\xed'
SYS_BLOCK = Path('/sys/class/block')
DEV = Path('/dev')

# The image built from this repository, and the partitions it was built against.
KNOWN_IMAGES = {
    '60256fb13b87fd6356b7194bcbf74538b54347fd6f7c8db16c78f034b3a9376c':
        'LineageOS 16 with the stock TV interface (run 51400321499, UNTESTED)',
}
STOCK_PARTS = {  # size and MD5, same values as config/android10-tv-release.json
    'boot': (16777216, '4f2fd038869da8005d0869c9388a2aac'),
    'vendor': (335544320, '42a5ef9a81c1882be3e71fa7eff12d72'),
    'odm': (134217728, '93d208d625d645dc5657957fac2bcc9f'),
    'product': (134217728, '1fa4950b999c86b0f344cf031558cdbf'),
}


class Stop(Exception):
    """A check failed. Nothing has been written to the partition."""


def say(message='', end='\n'):
    # A lost SSH session must not abort a write that is in progress.
    try:
        print(message, end=end, flush=True)
    except OSError:
        pass


class Progress:
    def __init__(self, label, total):
        self.label, self.total, self.done, self.shown = label, total, 0, -1

    def add(self, count):
        self.done += count
        step = self.done // (64 * MIB) if not self.total else self.done * 20 // self.total
        if step != self.shown:
            self.shown = step
            amount = '%d MiB' % (self.done // MIB) if not self.total else '%d%%' % (self.done * 100 // self.total)
            say('\r  %s: %s   ' % (self.label, amount), end='')

    def end(self):
        say('\r  %s: done, %d MiB   ' % (self.label, self.done // MIB))


# ---------------------------------------------------------------- unpacking

def pick_member(archive):
    names = [i for i in archive.infolist()
             if not i.is_dir() and re.search(r'\.img(\.xz|\.gz)?$', i.filename, re.I)]
    base = lambda info: Path(info.filename).name.lower()
    for wanted in (lambda n: re.fullmatch(r'system\.img(\.xz|\.gz)?', n),
                   lambda n: 'system' in n, lambda n: True):
        found = [i for i in names if wanted(base(i))]
        if len(found) == 1:
            return found[0]
        if found:
            raise Stop('More than one possible image in the zip, unpack it and pass one file: '
                       + ', '.join(i.filename for i in found))
    raise Stop('No .img, .img.xz or .img.gz inside the zip')


def exactly(stream, size):
    data = stream.read(size)
    if len(data) != size:
        raise Stop('The file ends too early; download or copy it again')
    return data


def unsparse(stream):
    """Yield raw bytes, or an int for a run of zeros, from an Android sparse image."""
    head = exactly(stream, 28)
    major, _, file_header, chunk_header, block, blocks, chunks, _ = struct.unpack_from('<HHHHIIII', head, 4)
    if major != 1 or file_header < 28 or chunk_header < 12 or not block or block % 4:
        raise Stop('Unsupported sparse image header')
    exactly(stream, file_header - 28)
    written = 0
    for _ in range(chunks):
        kind, _, count, total = struct.unpack_from('<HHII', exactly(stream, chunk_header))
        size, body = count * block, total - chunk_header
        if kind == 0xCAC1 and body == size:
            while size:
                part = exactly(stream, min(CHUNK, size))
                size -= len(part)
                yield part
        elif kind == 0xCAC2 and body == 4:
            fill = exactly(stream, 4)
            if fill == b'\0' * 4:
                yield size
            else:
                while size:
                    part = min(CHUNK, size)
                    size -= part
                    yield fill * (part // 4)
        elif kind == 0xCAC3 and body == 0:
            yield size
        elif kind == 0xCAC4 and body == 4:
            exactly(stream, 4)
            count = 0
        else:
            raise Stop('Damaged sparse image')
        written += count
    if written != blocks:
        raise Stop('Damaged sparse image: size does not match its header')


def plain(stream):
    while True:
        part = stream.read(CHUNK)
        if not part:
            return
        yield part


def same_contents(path, parts):
    with path.open('rb') as existing:
        for part in parts:
            left = part if isinstance(part, int) else 0
            if not left and existing.read(len(part)) != part:
                return False
            while left:
                data = existing.read(min(CHUNK, left))
                if not data or data.count(0) != len(data):
                    return False
                left -= len(data)
        return not existing.read(1)


def unpack(source, folder):
    """Return the raw .img for `source`, creating it in `folder` when needed."""
    source = Path(source)
    if not source.is_file():
        raise Stop('File not found: %s' % source)
    with source.open('rb') as raw:
        name, opened, archive = source.name, raw, None
        layers = []
        if raw.read(4) == b'PK\x03\x04':
            archive = zipfile.ZipFile(source)
            member = pick_member(archive)
            if member.flag_bits & 1:
                raise Stop('The zip is password protected')
            name, opened = Path(member.filename).name, archive.open(member)
            layers.append('zip')
        else:
            raw.seek(0)
        stream = io.BufferedReader(opened, MIB)
        while True:
            head = stream.peek(6)[:6]
            if head == b'\xfd7zXZ\0':
                stream, kind = io.BufferedReader(lzma.LZMAFile(stream), MIB), 'xz'
            elif head[:3] == b'\x1f\x8b\x08':
                stream, kind = io.BufferedReader(gzip.GzipFile(fileobj=stream), MIB), 'gz'
            else:
                break
            layers.append(kind)
            name = re.sub(r'\.(xz|gz)$', '', name, flags=re.I)
        sparse = head[:4] == SPARSE_MAGIC
        if not layers and not sparse:
            return source
        if not name.lower().endswith('.img'):
            name += '.img'
        target = folder / name
        if sparse and not layers:
            target = folder / (name[:-4] + '.raw.img')
        parts = unsparse(stream) if sparse else plain(stream)
        if target.exists():
            # Same name does not prove same contents: an older build uses it too.
            say('Comparing the existing %s with the archive' % target)
            if not same_contents(target, parts):
                raise Stop('%s exists and is different. Move or delete it, then try again.' % target)
            return target
        say('Unpacking %s to %s' % (' + '.join(layers + ['sparse'] * sparse), target))
        partial = target.with_name(target.name + '.partial')
        progress, size = Progress('unpacked', 0), 0
        try:
            with partial.open('wb') as out:
                for part in parts:
                    if isinstance(part, int):
                        size += part
                        progress.add(part)
                        continue
                    # Zero blocks stay holes, so the file needs less free space.
                    if part.count(0) != len(part):
                        out.seek(size)
                        out.write(part)
                    size += len(part)
                    progress.add(len(part))
                out.truncate(size)
                out.flush()
                os.fsync(out.fileno())
            os.replace(partial, target)
        finally:
            if partial.exists():
                partial.unlink()
        progress.end()
        return target


# ------------------------------------------------------------ image checks

def ext4_bytes(block):
    """Filesystem size from the first 2 KiB of a partition, or None if not ext4."""
    if len(block) < 2048 or block[1024 + 56:1024 + 58] != b'\x53\xef':
        return None
    low, = struct.unpack_from('<I', block, 1024 + 4)
    log, = struct.unpack_from('<I', block, 1024 + 24)
    incompat, = struct.unpack_from('<I', block, 1024 + 96)
    high = struct.unpack_from('<I', block, 1024 + 336)[0] if incompat & 0x80 else 0
    return (high << 32 | low) << (10 + log) if log <= 6 else None


def has_path(image, path):
    env = dict(os.environ, LC_ALL='C', PATH=os.environ.get('PATH', '') + ':/usr/sbin:/sbin')
    tool = shutil.which('debugfs', path=env['PATH'])
    if not tool:
        raise Stop('debugfs is missing. Install it with: sudo apt install -y e2fsprogs')
    result = subprocess.run([tool, '-R', 'stat ' + path, str(image)], env=env, timeout=120,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
    return b'Inode:' in result.stdout


def check_image(image):
    size = image.stat().st_size
    with image.open('rb') as stream:
        filesystem = ext4_bytes(stream.read(2048))
    if not filesystem:
        raise Stop('%s is not an ext4 image' % image.name)
    if filesystem > size or size % 512:
        raise Stop('%s is cut short: the filesystem needs %d bytes, the file has %d' % (image.name, filesystem, size))
    if not has_path(image, '/framework/framework.jar'):
        if has_path(image, '/system/framework/framework.jar'):
            raise Stop('This is a system-as-root (A/B) image. This box needs an A-only image.')
        raise Stop('%s is not an Android system image (no /framework/framework.jar)' % image.name)
    return size


def digest(stream, size, label, algorithm='sha256'):
    result, progress = hashlib.new(algorithm), Progress(label, size)
    while size:
        part = stream.read(min(CHUNK, size))
        if not part:
            raise OSError('Unexpected end while reading: ' + label)
        result.update(part)
        size -= len(part)
        progress.add(len(part))
    progress.end()
    return result.hexdigest()


# ------------------------------------------------------------- the device

def text(path):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return ''


def read_at(fd, offset, size):
    data = b''
    while len(data) < size:
        part = os.pread(fd, size - len(data), offset + len(data))
        if not part:
            break
        data += part
    return data


def read_mpt(fd, disk):
    header = read_at(fd, MPT_OFFSET, 24)
    if len(header) != 24 or header[:4] != b'MPT\0':
        raise Stop('no Android partition table (MPT) at 36 MiB')
    version = header[4:16].split(b'\0', 1)[0].decode('ascii', 'replace')
    count, checksum = struct.unpack_from('<II', header, 16)
    if version not in ('01.00.00', '01.02.00') or not 1 <= count <= 32:
        raise Stop('unsupported MPT version or partition count')
    raw = read_at(fd, MPT_OFFSET + 24, count * 40)
    words = struct.unpack('<%dI' % (len(raw) // 4), raw)
    # Amlogic v1 sums the FIRST record `count` times; v2 sums all records.
    actual = (sum(words[:10]) * count if version == '01.00.00' else sum(words)) & 0xffffffff
    if len(raw) != count * 40 or actual != checksum:
        raise Stop('the MPT is damaged (checksum)')
    parts = {}
    for index in range(count):
        name, size, offset, _ = struct.unpack_from('<16sQQI', raw, index * 40)
        name = name.split(b'\0', 1)[0].decode('ascii', 'replace')
        if name in parts or not size or offset + size > disk:
            raise Stop('the MPT has an invalid entry: ' + name)
        parts[name] = (offset, size)
    ordered = sorted(parts.values())
    if any(a[0] + a[1] > b[0] for a, b in zip(ordered, ordered[1:])):
        raise Stop('the MPT has overlapping partitions')
    return parts


def overlaps(offset, size, other, other_size):
    return offset < other + other_size and other < offset + size


def users(name, offset, size):
    """What the running Linux already uses inside this range of the disk."""
    found = []
    for node in sorted(SYS_BLOCK.glob(name + 'p*')):
        if not (node / 'partition').exists():
            continue
        start, sectors = text(node / 'start'), text(node / 'size')
        if not start.isdigit() or not sectors.isdigit() or overlaps(offset, size, int(start) * 512, int(sectors) * 512):
            found.append('Linux partition /dev/' + node.name)
    for loop in sorted(SYS_BLOCK.glob('loop*/loop')):
        if text(loop / 'backing_file') != str(DEV / name):
            continue
        start, limit = int(text(loop / 'offset') or 0), int(text(loop / 'sizelimit') or 0)
        if overlaps(offset, size, start, limit or 1 << 62):
            found.append('loop device /dev/' + loop.parent.name)
    holders = SYS_BLOCK / name / 'holders'
    if holders.is_dir():
        found += ['device mapper ' + h.name for h in sorted(holders.iterdir())]
    return found


def inspect_device(name):
    """Validate one eMMC and return its partitions. Read-only."""
    node, path = SYS_BLOCK / name, DEV / name
    if not re.fullmatch(r'mmcblk\d+', name) or not (node / 'device').exists():
        raise Stop('give the whole eMMC, for example /dev/mmcblk2, not a partition')
    if text(node / 'device/type') != 'MMC':
        raise Stop('this is an SD card, not the internal eMMC')
    if text(node / 'ro') != '0':
        raise Stop('the kernel marks it read-only')
    fd = os.open(str(path), os.O_RDONLY | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if not stat.S_ISBLK(info.st_mode) or text(node / 'dev') != '%d:%d' % (
                os.major(info.st_rdev), os.minor(info.st_rdev)):
            raise Stop('the device node does not match the kernel')
        parts = read_mpt(fd, int(text(node / 'size')) * 512)
        if 'system' not in parts or 'vendor' not in parts:
            raise Stop('the MPT has no system/vendor partition')
        busy = users(name, *parts['system'])
        if busy:
            raise Stop('the system area is in use by %s.\n  Armbian is probably installed on the eMMC, over Android. '
                       'Boot Armbian from USB/SD and restore the Android dump first.\n  If you just restored the dump, '
                       'reboot (still from USB/SD) and try again.' % ', '.join(busy))
        # A table left behind by an erased Android points at unrelated data.
        if not ext4_bytes(read_at(fd, parts['vendor'][0], 2048)):
            raise Stop('there is no Android vendor filesystem where the MPT says; Android is not on this eMMC. '
                       'Restore the dump first')
        current = ext4_bytes(read_at(fd, parts['system'][0], 2048))
    finally:
        os.close(fd)
    return {'name': name, 'path': path, 'parts': parts, 'has_system': bool(current)}


def find_device(requested):
    if requested:
        path = Path(requested)
        if path.parent != DEV:
            raise Stop('--device must be like /dev/mmcblk2')
        try:
            return inspect_device(path.name)
        except Stop as reason:
            raise Stop('%s: %s' % (requested, reason))
    good, bad = [], []
    for node in sorted(SYS_BLOCK.glob('mmcblk*')):
        if not re.fullmatch(r'mmcblk\d+', node.name):
            continue
        try:
            good.append(inspect_device(node.name))
        except Stop as reason:
            bad.append('/dev/%s: %s' % (node.name, reason))
    if len(good) == 1:
        return good[0]
    if good:
        raise Stop('More than one eMMC has Android. Choose with --device: ' + ', '.join(str(g['path']) for g in good))
    raise Stop('No usable Android eMMC found.\n' + ('\n'.join(bad) or 'No mmcblk device exists.'))


def changed_stock_parts(device):
    changed = []
    with open(device['path'], 'rb') as disk:
        for name, (size, md5) in STOCK_PARTS.items():
            offset, available = device['parts'].get(name, (0, 0))
            if available >= size:
                disk.seek(offset)
                if digest(disk, size, 'reading ' + name, 'md5') == md5:
                    continue
            changed.append(name)
    return changed


# ------------------------------------------------------- backup and flash

def back_up(device, folder):
    offset, size = device['parts']['system']
    target = folder / time.strftime('system-backup-%Y%m%d-%H%M%S.img.gz')
    partial = target.with_name(target.name + '.partial')
    say('Backing up the current system partition to %s' % target)
    seen, progress = hashlib.sha256(), Progress('saved', size)
    try:
        with open(device['path'], 'rb') as disk, partial.open('xb') as raw:
            disk.seek(offset)
            with gzip.GzipFile(fileobj=raw, mode='wb', compresslevel=1, filename='') as out:
                left = size
                while left:
                    part = disk.read(min(CHUNK, left))
                    if not part:
                        raise OSError('Unexpected end while reading the partition')
                    seen.update(part)
                    out.write(part)
                    left -= len(part)
                    progress.add(len(part))
            raw.flush()
            os.fsync(raw.fileno())
        progress.end()
        with gzip.open(partial, 'rb') as check:
            if digest(check, size, 'checking the backup') != seen.hexdigest() or check.read(1):
                raise OSError('The backup does not match the partition')
        os.replace(partial, target)
    finally:
        if partial.exists():
            partial.unlink()
    return target


def flash(fd, offset, image, size, sha256):
    """Write and read back. Any exception from here on means `system` is damaged."""
    written, progress = hashlib.sha256(), Progress('written', size)
    with image.open('rb') as source:
        position = 0
        while position < size:
            part = source.read(min(CHUNK, size - position))
            if not part:
                raise OSError('The image file became shorter')
            written.update(part)
            view = memoryview(part)
            while view:
                count = os.pwrite(fd, view, offset + position)
                view, position = view[count:], position + count
            progress.add(len(part))
    os.fsync(fd)
    progress.end()
    if written.hexdigest() != sha256:
        raise OSError('The image file changed while it was being written')
    fcntl.ioctl(fd, BLKFLSBUF)  # read back from the chip, not from the page cache
    with os.fdopen(os.dup(fd), 'rb') as disk:
        disk.seek(offset)
        if digest(disk, size, 'checking the partition') != sha256:
            raise OSError('The partition does not match the image')


def run(args):
    folder = Path(args.folder or Path(args.file).parent).resolve()
    if not folder.is_dir():
        raise Stop('Folder not found: %s' % folder)
    device = find_device(args.device)
    offset, room = device['parts']['system']
    say('eMMC: %s, system at byte %d, %d MiB' % (device['path'], offset, room // MIB))

    image = unpack(args.file, folder)
    size = check_image(image)
    if size > room:
        raise Stop('The image is %d MiB but the system partition is only %d MiB' % (size // MIB, room // MIB))
    with image.open('rb') as stream:
        sha256 = digest(stream, size, 'checking the image')

    say('\nImage:  %s\n        %d bytes, SHA-256 %s' % (image, size, sha256))
    say('        ' + KNOWN_IMAGES.get(sha256, 'not an image known to this script'))
    say('Target: %s, bytes %d to %d' % (device['path'], offset, offset + size))
    if not device['has_system']:
        say('WARNING: the system partition holds no ext4 filesystem now.')
    if sha256 in KNOWN_IMAGES:
        changed = changed_stock_parts(device)
        if changed:
            say('WARNING: not the stock version: %s. This image was built for the stock ones and may not boot.'
                % ', '.join(changed))
    if args.dry_run:
        say('\nAll checks finished. Dry run: nothing was written to the eMMC.')
        return 0
    try:
        answer = input('\nThis replaces the Android system partition. Type FLASH to continue: ')
    except EOFError:
        answer = ''
    if answer.strip() != 'FLASH':
        raise Stop('Cancelled')

    backup = None if args.no_backup else back_up(device, folder)
    if inspect_device(device['name']) != device:
        raise Stop('The eMMC changed while the script was running')
    fd = os.open(str(device['path']), os.O_RDWR | os.O_CLOEXEC)
    for number in (signal.SIGHUP, signal.SIGINT):
        signal.signal(number, signal.SIG_IGN)
    say('Writing. Do not remove power.')
    undo = 'sudo python3 %s %s --no-backup' % (sys.argv[0], backup) if backup else 'flash your own copy of system'
    try:
        flash(fd, offset, image, size, sha256)
    except Exception as error:
        say('\nFAILED while writing: %s\nThe system partition is now incomplete. Run this script again, or restore:\n  %s'
            % (error, undo))
        return 2
    finally:
        os.close(fd)
    say('\nDone. The partition matches the image.')
    if backup:
        say('To go back to the previous system:\n  ' + undo)
    say('`data` was not touched. For a different Android system, do a factory reset (wipe data) in recovery.')
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('file', help='the .zip, .img.xz, .img.gz or .img to flash')
    parser.add_argument('--device', help='the eMMC, only needed when it is not found by itself')
    parser.add_argument('--folder', help='where to put the .img and the backup (default: next to the file)')
    parser.add_argument('--dry-run', action='store_true', help='unpack and check everything, write nothing to the eMMC')
    parser.add_argument('--no-backup', action='store_true', help='do not save the current system partition first')
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        say('Run it with sudo.')
        return 1
    try:
        return run(args)
    except (Stop, OSError, EOFError, lzma.LZMAError, zlib.error, zipfile.BadZipFile, NotImplementedError,
            subprocess.SubprocessError) as error:
        say('\nSTOPPED: %s\nNothing was written to the eMMC.' % error)
        return 1
    except KeyboardInterrupt:
        say('\nSTOPPED. Nothing was written to the eMMC.')
        return 1


if __name__ == '__main__':
    sys.exit(main())
