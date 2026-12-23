#!/usr/bin/env python3
"""Exact, in-place edits of prebuilt APKs for another framework build.

A prebuilt system app has the framework's private resource IDs compiled into it.
Those IDs move between framework builds, so the app would silently show the wrong
text or crash. This module finds the IDs by walking real DEX instructions, the
resource table and compiled XML (never by searching raw bytes) and rewrites them
by resource *name*. Lengths and offsets never change. Nothing is executed.
"""
import hashlib
from pathlib import Path
import struct
import zipfile
import zlib

from dex_link import Dex

# Instruction sizes in 16-bit units, by opcode (DEX 035-039).
UNITS = [1] * 256
for _low, _high, _units in (
        (0x02, 0x02, 2), (0x03, 0x03, 3), (0x05, 0x05, 2), (0x06, 0x06, 3), (0x08, 0x08, 2),
        (0x09, 0x09, 3), (0x13, 0x13, 2), (0x14, 0x14, 3), (0x15, 0x16, 2), (0x17, 0x17, 3),
        (0x18, 0x18, 5), (0x19, 0x1A, 2), (0x1B, 0x1B, 3), (0x1C, 0x1C, 2), (0x1F, 0x20, 2),
        (0x22, 0x23, 2), (0x24, 0x26, 3), (0x29, 0x29, 2), (0x2A, 0x2C, 3), (0x2D, 0x3D, 2),
        (0x44, 0x6D, 2), (0x6E, 0x72, 3), (0x74, 0x78, 3), (0x90, 0xAF, 2), (0xD0, 0xE2, 2),
        (0xFA, 0xFB, 4), (0xFC, 0xFD, 3), (0xFE, 0xFF, 2)):
    for _op in range(_low, _high + 1):
        UNITS[_op] = _units


class Code:
    """Instruction walk over one uncompacted DEX."""

    def __init__(self, data):
        if data[:4] != b"dex\n":
            raise ValueError("Only standard DEX can be edited")
        self.dex, self.data = Dex(data), bytearray(data)

    def bodies(self):
        """(method, first instruction offset, end offset)"""
        dex, data = self.dex, self.data
        classes, class_off = struct.unpack_from("<II", data, 0x60)
        for index in range(classes):
            offset = struct.unpack_from("<I", data, class_off + 32 * index + 24)[0]
            if not offset:
                continue
            counts = []
            for _ in range(4):
                value, offset = dex._uleb(offset)
                counts.append(value)
            for _ in range(counts[0] + counts[1]):
                _, offset = dex._uleb(offset)
                _, offset = dex._uleb(offset)
            for count in counts[2:]:
                method = 0
                for _ in range(count):
                    step, offset = dex._uleb(offset)
                    method += step
                    _, offset = dex._uleb(offset)
                    code, offset = dex._uleb(offset)
                    if code:
                        size = struct.unpack_from("<I", data, code + 12)[0]
                        yield dex.methods[method], code + 16, code + 16 + 2 * size

    def instructions(self):
        """(method, offset, opcode); switch and array payloads get opcode None."""
        data = self.data
        for method, position, end in self.bodies():
            while position < end:
                unit = struct.unpack_from("<H", data, position)[0]
                if unit == 0x0100:
                    units, opcode = 2 * struct.unpack_from("<H", data, position + 2)[0] + 4, None
                elif unit == 0x0200:
                    units, opcode = 4 * struct.unpack_from("<H", data, position + 2)[0] + 2, None
                elif unit == 0x0300:
                    width, count = struct.unpack_from("<HI", data, position + 2)
                    units, opcode = (width * count + 1) // 2 + 4, None
                else:
                    units, opcode = UNITS[unit & 0xFF], unit & 0xFF
                yield method, position, opcode
                position += 2 * units
            if position != end:
                raise ValueError(f"Instruction walk lost alignment in {method}")

    def framework_constants(self):
        """(method, offset of the 32-bit value, value) for const and payload values 0x01TTEEEE."""
        data = self.data
        for method, offset, opcode in self.instructions():
            if opcode == 0x14:
                places = [offset + 2]
            elif opcode is None:
                kind, count = struct.unpack_from("<HH", data, offset)
                if kind == 0x0100:
                    places = [offset + 4]
                elif kind == 0x0200:
                    places = [offset + 4 + 4 * i for i in range(count)]
                elif struct.unpack_from("<H", data, offset + 2)[0] == 4:
                    places = [offset + 8 + 4 * i for i in range(struct.unpack_from("<I", data, offset + 4)[0])]
                else:
                    places = []
            else:
                places = []
            for place in places:
                value = struct.unpack_from("<I", data, place)[0]
                if value >> 24 == 1 and (value >> 16) & 0xFF:
                    yield method, place, value

    def field_reads(self, owner, name):
        """Offsets of sget/iget-style instructions that use a field."""
        wanted = {i for i, f in enumerate(self.dex.fields) if f[:2] == (owner, name)}
        for method, offset, opcode in self.instructions():
            if opcode is not None and 0x52 <= opcode <= 0x6D:
                if struct.unpack_from("<H", self.data, offset + 2)[0] in wanted:
                    yield method, offset, opcode

    def calls(self, owner, name):
        wanted = {i for i, m in enumerate(self.dex.methods) if m[:2] == (owner, name)}
        for method, offset, opcode in self.instructions():
            if opcode is not None and (0x6E <= opcode <= 0x72 or 0x74 <= opcode <= 0x78):
                if struct.unpack_from("<H", self.data, offset + 2)[0] in wanted:
                    yield method, offset, opcode

    def finish(self):
        self.data[12:32] = hashlib.sha1(self.data[32:]).digest()
        struct.pack_into("<I", self.data, 8, zlib.adler32(bytes(self.data[12:])))
        return bytes(self.data)


# --------------------------------------------------------------------------
# Compiled resources
# --------------------------------------------------------------------------
def chunks(data, start, end):
    while start < end:
        kind, header, size = struct.unpack_from("<HHI", data, start)
        if size < 8 or header > size or start + size > end:
            raise ValueError(f"Damaged resource chunk at {start:#x}")
        yield kind, start, header, size
        start += size


def pool(data, start):
    """[(offset, characters-prefix length, text)] of a string pool."""
    count, _, flags, strings, _ = struct.unpack_from("<5I", data, start + 8)
    header = struct.unpack_from("<H", data, start + 2)[0]
    rows = []
    for index in range(count):
        offset = start + strings + struct.unpack_from("<I", data, start + header + 4 * index)[0]
        if flags & 0x100:
            position = offset
            _, position = _length8(data, position)
            size, position = _length8(data, position)
            rows.append((offset, position - offset, bytes(data[position:position + size]).decode("utf-8", "replace")))
        else:
            size = struct.unpack_from("<H", data, offset)[0]
            skip = 2
            if size & 0x8000:
                size, skip = (size & 0x7FFF) << 16 | struct.unpack_from("<H", data, offset + 2)[0], 4
            rows.append((offset, skip, bytes(data[offset + skip:offset + skip + 2 * size]).decode("utf-16-le", "replace")))
    return rows, bool(flags & 0x100)


def _length8(data, position):
    value = data[position]
    if value & 0x80:
        return (value & 0x7F) << 8 | data[position + 1], position + 2
    return value, position + 1


class Table:
    """One application's resources.arsc."""

    def __init__(self, data):
        self.data = bytearray(data)
        kind, header, size = struct.unpack_from("<HHI", self.data, 0)
        if kind != 2 or size != len(self.data):
            raise ValueError("Not a resource table")
        self.strings, self.values, self.references, packages = None, {}, [], 0
        for kind, start, head, size in chunks(self.data, header, size):
            if kind == 1:
                self.strings, self.utf8 = pool(self.data, start)
            elif kind == 0x0200:
                packages += 1
                self._package(start, head, size)
        if packages != 1 or self.strings is None:
            raise ValueError("Expected exactly one resource package")

    def _package(self, start, head, size):
        data = self.data
        package = struct.unpack_from("<I", data, start + 8)[0]
        type_strings, _, key_strings, _ = struct.unpack_from("<4I", data, start + 12 + 256)
        types = [row[2] for row in pool(data, start + type_strings)[0]]
        keys = [row[2] for row in pool(data, start + key_strings)[0]]
        self.package = package
        for kind, offset, header, _ in chunks(data, start + head, start + size):
            if kind != 0x0201:
                continue
            number, flags = struct.unpack_from("<BB", data, offset + 8)
            count, entries = struct.unpack_from("<II", data, offset + 12)
            if flags & 1:
                raise ValueError("Sparse resource types are not supported")
            config = bytes(data[offset + 20:offset + header])
            config = config[4:struct.unpack_from("<I", config, 0)[0]].rstrip(b"\0")
            for index in range(count):
                relative = struct.unpack_from("<I", data, offset + header + 4 * index)[0]
                if relative == 0xFFFFFFFF:
                    continue
                entry = offset + entries + relative
                size, entry_flags, key = struct.unpack_from("<HHI", data, entry)
                name = f"{types[number - 1]}/{keys[key]}"
                if entry_flags & 1:
                    parent, amount = struct.unpack_from("<II", data, entry + 8)
                    self.references.append((name, entry + 8, parent))
                    for item in range(amount):
                        place = entry + size + 12 * item
                        self.references.append((name, place, struct.unpack_from("<I", data, place)[0]))
                        self._value(name, place + 4)
                else:
                    self.values.setdefault(name, []).append((config, entry + size))
                    self._value(name, entry + size)

    def _value(self, name, place):
        kind, value = struct.unpack_from("<BI", self.data, place + 3)
        if kind in (1, 2, 7, 8):
            self.references.append((name, place + 4, value))

    def get(self, name):
        """Default-configuration (type, data) of a simple resource."""
        rows = self.values.get(name, [])
        if len(rows) != 1 or rows[0][0]:
            raise ValueError(f"{name} does not have exactly one default value")
        return rows[0][1], *struct.unpack_from("<BI", self.data, rows[0][1] + 3)

    def set_number(self, name, value):
        """Change a bool (0x12) or integer (0x10/0x11) in place."""
        place, kind, old = self.get(name)
        if isinstance(value, bool):
            if kind != 0x12:
                raise ValueError(f"{name} is not a boolean")
            new = 0xFFFFFFFF if value else 0
        else:
            if kind not in (0x10, 0x11):
                raise ValueError(f"{name} is not an integer")
            new = value & 0xFFFFFFFF
        struct.pack_into("<I", self.data, place + 4, new)
        return old, new

    def set_string(self, name, value):
        """Replace a string that no other resource uses with one that is not longer."""
        place, kind, index = self.get(name)
        if kind != 3:
            raise ValueError(f"{name} is not a string")
        users = sum(1 for rows in self.values.values() for _, p in rows
                    if self.data[p + 3] == 3 and struct.unpack_from("<I", self.data, p + 4)[0] == index)
        offset, prefix, old = self.strings[index]
        if users != 1 or not old.isascii() or not value.isascii() or not 0 < len(value) <= len(old) or len(value) > 127:
            raise ValueError(f"{name} cannot be replaced in place")
        if self.utf8:
            # Same-size prefix: one or two bytes for both the character and byte counts.
            count = [len(value)] if len(old) < 128 else [0x80, len(value)]
            blob = bytes(count * 2) + value.encode()
            room = prefix + len(old) + 1
        else:
            blob, room = struct.pack("<H", len(value)) + value.encode("utf-16-le"), prefix + 2 * len(old) + 2
        self.data[offset:offset + room] = blob + b"\0" * (room - len(blob))
        return old, value

    def finish(self):
        return bytes(self.data)


def xml_references(data):
    """(where, offset, id) in a compiled XML file, plus the attribute ID list."""
    kind, header, size = struct.unpack_from("<HHI", data, 0)
    if kind != 3 or size > len(data):
        raise ValueError("Not compiled XML")
    found, attributes = [], []
    for kind, start, head, size in chunks(data, header, size):
        if kind == 0x0180:
            attributes = list(struct.unpack_from(f"<{(size - head) // 4}I", data, start + head))
            found += [("attribute", start + head + 4 * i, v) for i, v in enumerate(attributes)]
        elif kind == 0x0102:
            first, width, count = struct.unpack_from("<HHH", data, start + head + 8)
            for index in range(count):
                place = start + head + first + width * index + 12
                value_kind, value = struct.unpack_from("<BI", data, place + 3)
                if value_kind in (1, 2, 7, 8):
                    found.append(("value", place + 4, value))
    return found, attributes


# --------------------------------------------------------------------------
# Whole APK
# --------------------------------------------------------------------------
def is_xml(name, data):
    return name.endswith(".xml") and data[:4] == b"\x03\x00\x08\x00"


def scan(path, moved):
    """Every use of a framework ID whose name differs between the two frameworks."""
    rows = []
    with zipfile.ZipFile(path) as archive:
        for name in archive.namelist():
            if name.startswith("classes") and name.endswith(".dex"):
                for method, offset, value in Code(archive.read(name)).framework_constants():
                    if value in moved:
                        rows.append((name, method[0] + "->" + method[1], offset, value))
            elif name == "resources.arsc":
                table = Table(archive.read(name))
                rows += [(name, where, offset, value) for where, offset, value in table.references if value in moved]
            elif name.endswith(".xml"):
                data = archive.read(name)
                if is_xml(name, data):
                    rows += [(name, where, offset, value) for where, offset, value in xml_references(data)[0]
                             if value in moved]
    return rows


def rewrite(source, target, edits):
    """Copy an APK, passing named entries through `edits`; drops the old signature."""
    with zipfile.ZipFile(source) as old, zipfile.ZipFile(target, "w") as new:
        names = old.namelist()
        if len(names) != len(set(names)):
            raise ValueError("Duplicate ZIP entries")
        for info in old.infolist():
            upper = info.filename.upper()
            if upper.startswith("META-INF/") and (upper.endswith((".SF", ".RSA", ".DSA", ".EC")) or upper.endswith("MANIFEST.MF")):
                continue
            data = old.read(info)
            if info.filename in edits:
                data = edits[info.filename](data)
            entry = zipfile.ZipInfo(info.filename, (2009, 1, 1, 0, 0, 0))
            entry.compress_type, entry.external_attr = info.compress_type, info.external_attr
            new.writestr(entry, data)


def remap(source, target, mapping, reviewed_methods=None, extra=None):
    """Rewrite IDs {old: new}. DEX constants are changed only in reviewed methods."""
    changes = []

    def dex(name):
        def edit(data):
            code = Code(data)
            for method, offset, value in list(code.framework_constants()):
                where = method[0] + "->" + method[1]
                if value in mapping and (reviewed_methods is None or (where, value) in reviewed_methods):
                    struct.pack_into("<I", code.data, offset, mapping[value])
                    changes.append((name, where, value, mapping[value]))
            if extra:
                changes.extend((name, *row) for row in extra(code))
            return code.finish()
        return edit

    def table(data):
        parsed = Table(data)
        for where, offset, value in parsed.references:
            if value in mapping:
                struct.pack_into("<I", parsed.data, offset, mapping[value])
                changes.append(("resources.arsc", where, value, mapping[value]))
        return parsed.finish()

    def xml(name):
        def edit(data):
            if not is_xml(name, data):
                return data
            found, attributes = xml_references(data)
            result = bytearray(data)
            for where, offset, value in found:
                if value in mapping:
                    struct.pack_into("<I", result, offset, mapping[value])
                    changes.append((name, where, value, mapping[value]))
            renamed = [mapping.get(a, a) for a in attributes]
            order = lambda ids: sorted(range(len(ids)), key=lambda i: ids[i])
            if order(renamed) != order(attributes):
                raise ValueError(f"Attribute order changes in {name}")
            return bytes(result)
        return edit

    with zipfile.ZipFile(source) as archive:
        edits = {}
        for name in archive.namelist():
            if name.startswith("classes") and name.endswith(".dex"):
                edits[name] = dex(name)
            elif name == "resources.arsc":
                edits[name] = table
            elif name.endswith(".xml"):
                edits[name] = xml(name)
    rewrite(source, target, edits)
    return changes


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def replace_field(code, owner, name, others):
    """Point static object reads of a missing field at another String of the same class.

    `others` is tried in order: first fields the DEX already refers to, then names
    whose string it already holds. In the second case the missing field's table
    entry is renamed, the owner's entries are put back in the order the DEX format
    requires, and every instruction that uses one of them follows its entry.
    No table grows.
    """
    dex, data, text = code.dex, code.data, "Ljava/lang/String;"
    reads = list(code.field_reads(owner, name))
    if not reads:
        return []
    fields = {f[1]: i for i, f in enumerate(dex.fields) if f[0] == owner and f[2] == text and i < 0x10000}
    if any(op != 0x62 for _, _, op in reads):
        raise ValueError(f"{owner}->{name} is not only read as a static object")
    choice = next((n for n in others if n in fields), None)
    if choice:
        for _, offset, _ in reads:
            struct.pack_into("<H", data, offset + 2, fields[choice])
    else:
        choice = next((n for n in others if n in dex.strings), None)
        if choice is None:
            raise ValueError(f"No replacement for {owner}->{name}; the DEX knows {sorted(fields)}")
        if owner in dex.classes:
            raise ValueError(f"{owner} is defined in this DEX")
        section = struct.unpack_from("<I", data, 0x54)[0]
        ours = [i for i, f in enumerate(dex.fields) if f[0] == owner]
        if ours != list(range(ours[0], ours[-1] + 1)):
            raise ValueError("The field table is not sorted")
        rows = {i: struct.unpack_from("<HHI", data, section + 8 * i) for i in ours}
        kind, target, _ = rows[fields[name]]
        rows[fields[name]] = (kind, target, dex.strings.index(choice))
        order = sorted(ours, key=lambda i: (rows[i][2], rows[i][1]))
        moved = dict(zip(order, ours))
        # Collected first: rewriting while walking could move one instruction twice.
        uses = [(offset, struct.unpack_from("<H", data, offset + 2)[0]) for _, offset, op in code.instructions()
                if op is not None and 0x52 <= op <= 0x6D]
        for offset, index in uses:
            if index in moved:
                struct.pack_into("<H", data, offset + 2, moved[index])
        for old, new in moved.items():
            struct.pack_into("<HHI", data, section + 8 * new, *rows[old])
    return [(method[0] + "->" + method[1], name, choice) for method, _, _ in reads]
