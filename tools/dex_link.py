"""Read-only DEX/CompactDex tables and platform API resolution. Nothing is executed."""
import struct
import zipfile
from pathlib import Path


class Dex:
    """Class, method and field tables of one DEX (035-039) or CompactDex (001) file."""

    def __init__(self, data):
        if data[:4] not in (b"dex\n", b"cdex"):
            raise ValueError("Not a DEX file")
        self.data = data
        self.base = struct.unpack_from("<I", data, 0x6C)[0] if data[:4] == b"cdex" else 0
        head = struct.unpack_from("<12I", data, 0x38)
        (strings, string_off, types, type_off, protos, proto_off,
         fields, field_off, methods, method_off, classes, class_off) = head
        u32 = lambda offset, count: struct.unpack_from(f"<{count}I", data, offset) if count else ()
        self.strings = [self._string(self.base + o) for o in u32(string_off, strings)]
        self.types = [self.strings[i] for i in u32(type_off, types)]
        self.protos = []
        for index in range(protos):
            _, returns, params = struct.unpack_from("<3I", data, proto_off + 12 * index)
            self.protos.append("(" + "".join(self._types(params)) + ")" + self.types[returns])
        self.fields = []
        for index in range(fields):
            owner, kind, name = struct.unpack_from("<HHI", data, field_off + 8 * index)
            self.fields.append((self.types[owner], self.strings[name], self.types[kind]))
        self.methods = []
        for index in range(methods):
            owner, proto, name = struct.unpack_from("<HHI", data, method_off + 8 * index)
            self.methods.append((self.types[owner], self.strings[name], self.protos[proto]))
        self.classes = {}
        for index in range(classes):
            kind, _, parent, interfaces, _, _, body, _ = struct.unpack_from(
                "<8I", data, class_off + 32 * index)
            own_fields, own_methods = self._members(body)
            self.classes[self.types[kind]] = (
                self.types[parent] if parent != 0xFFFFFFFF else None,
                self._types(interfaces), own_fields, own_methods)

    def _uleb(self, offset):
        value = shift = 0
        while True:
            byte = self.data[offset]
            offset += 1
            value |= (byte & 0x7F) << shift
            if not byte & 0x80:
                return value, offset
            shift += 7

    def _string(self, offset):
        _, offset = self._uleb(offset)
        return self.data[offset:self.data.index(b"\0", offset)].decode("utf-8", errors="replace")

    def _types(self, offset):
        if not offset:
            return ()
        offset += self.base
        count = struct.unpack_from("<I", self.data, offset)[0]
        return tuple(self.types[i] for i in struct.unpack_from(f"<{count}H", self.data, offset + 4))

    def _members(self, offset):
        fields, methods = set(), set()
        if not offset:
            return fields, methods
        offset += self.base
        counts = []
        for _ in range(4):
            value, offset = self._uleb(offset)
            counts.append(value)
        for position, count in enumerate(counts):
            index = 0
            for _ in range(count):
                step, offset = self._uleb(offset)
                index += step
                _, offset = self._uleb(offset)
                if position < 2:
                    fields.add(self.fields[index][1:])
                else:
                    _, offset = self._uleb(offset)
                    methods.add(self.methods[index][1:])
        return fields, methods


def embedded_dex(data):
    """DEX/CompactDex payloads stored in a VDEX container."""
    found, position = [], 0
    while True:
        candidates = [p for p in (data.find(b"dex\n03", position), data.find(b"cdex001\0", position)) if p >= 0]
        if not candidates:
            return found
        start = min(candidates)
        size, header, endian = struct.unpack_from("<III", data, start + 0x20) if start + 0x70 <= len(data) else (0, 0, 0)
        if endian == 0x12345678 and 0x70 <= header <= size <= len(data) - start:
            # CompactDex keeps shared data after the main sections, so keep the tail.
            found.append(data[start:] if data[start:start + 4] == b"cdex" else data[start:start + size])
            position = start + size
        else:
            position = start + 4


def load(path):
    """All DEX tables of an APK/JAR; falls back to a neighbouring VDEX when stripped."""
    path, result = Path(path), []
    with zipfile.ZipFile(path) as archive:
        names = sorted(n for n in archive.namelist() if n.startswith("classes") and n.endswith(".dex"))
        result = [Dex(archive.read(n)) for n in names]
    if result:
        return result, "embedded"
    for vdex in (path.parent / "oat/arm" / (path.stem + ".vdex"), path.parent / ("boot-" + path.stem + ".vdex"),
                 path.parent / "arm" / ("boot-" + path.stem + ".vdex"),
                 path.parent / ("boot.vdex" if path.stem == "core-oj" else "-"),
                 path.parent / "arm" / ("boot.vdex" if path.stem == "core-oj" else "-")):
        if vdex.is_file():
            return [Dex(d) for d in embedded_dex(vdex.read_bytes())], "vdex"
    return [], "missing"


class Platform:
    """Merged class table of framework JARs."""

    def __init__(self, dexes):
        self.classes = {}
        for dex in dexes:
            for name, value in dex.classes.items():
                self.classes.setdefault(name, value)

    def has(self, owner, member, kind):
        """True/False, or None when the hierarchy leaves the known classes."""
        seen, queue, unknown = set(), [owner], False
        while queue:
            name = queue.pop()
            if name in seen or name is None:
                continue
            seen.add(name)
            entry = self.classes.get(name)
            if entry is None:
                unknown = True
                continue
            if member in entry[2 if kind == "field" else 3]:
                return True
            queue += [entry[0], *entry[1]]
        return None if unknown else False


def missing_api(dexes, platform, baseline):
    """References that resolve on the baseline platform but not on `platform`."""
    own = {name for dex in dexes for name in dex.classes}
    classes, members = set(), set()
    for dex in dexes:
        for name in dex.types:
            name = name.lstrip("[")
            if name.startswith("L") and name not in own and name in baseline.classes and name not in platform.classes:
                classes.add(name)
        for kind, table in (("field", dex.fields), ("method", dex.methods)):
            for owner, name, signature in table:
                if owner in own or owner not in platform.classes or owner not in baseline.classes:
                    continue
                if platform.has(owner, (name, signature), kind) is False and \
                        baseline.has(owner, (name, signature), kind) is not False:
                    members.add(f"{owner}->{name}{':' if kind == 'field' else ''}{signature}")
    return {"classes": sorted(classes), "members": sorted(members)}


def framework_ids(apk):
    """Framework resource IDs (0x01TTEEEE) used by code, XML and resources of an APK."""
    ids = set()
    with zipfile.ZipFile(apk) as archive:
        for name in archive.namelist():
            if name.endswith(".dex"):
                data = archive.read(name)
                for offset in range(0x70, len(data) - 6, 2):  # const vAA, #+BBBBBBBB
                    if data[offset] == 0x14 and data[offset + 5] == 1:
                        ids.add(struct.unpack_from("<I", data, offset + 2)[0])
            elif name.endswith(".arsc") or name.endswith(".xml"):
                data = archive.read(name)
                for offset in range(0, len(data) - 8, 4):
                    size, zero, kind, value = struct.unpack_from("<HBBI", data, offset)
                    if size == 8 and not zero and kind in (1, 2) and value >> 24 == 1:
                        ids.add(value)
                position = data.find(b"\x80\x01\x08\x00")
                if name.endswith(".xml") and position >= 0:
                    size = struct.unpack_from("<I", data, position + 4)[0]
                    ids.update(v for v in struct.unpack_from(f"<{(size - 8) // 4}I", data, position + 8)
                               if v >> 24 == 1)
    return ids
