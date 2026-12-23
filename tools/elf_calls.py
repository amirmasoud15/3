"""Readable outline of 32-bit ARM ELF files: the calls and strings of every function."""
import bisect
import re
import struct

from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, Cs
from elftools.elf.elffile import ELFFile

IMMEDIATE = re.compile(r"#(-?(?:0x)?[0-9a-f]+)")


class Elf:
    def __init__(self, path):
        self.stream = path.open("rb")
        self.elf = ELFFile(self.stream)
        self.sections = {s.name: s for s in self.elf.iter_sections()}
        self.needed = [t.needed for t in self.sections[".dynamic"].iter_tags("DT_NEEDED")]
        self.functions, self.names, self.objects = {}, {}, {}
        for table in (".symtab", ".dynsym"):
            for symbol in self.sections[table].iter_symbols() if table in self.sections else ():
                address, kind = symbol["st_value"], symbol["st_info"]["type"]
                if address and kind == "STT_FUNC":
                    self.functions.setdefault(address & ~1, bool(address & 1))
                    self.names.setdefault(address & ~1, symbol.name)
                elif address and kind == "STT_OBJECT":
                    self.objects.setdefault(address, symbol.name)
        self.slots = {}
        for section in self.elf.iter_sections():
            if section["sh_type"] == "SHT_REL":
                symbols = self.elf.get_section(section["sh_link"])
                for relocation in section.iter_relocations():
                    name = symbols.get_symbol(relocation["r_info_sym"]).name if relocation["r_info_sym"] else ""
                    if name:
                        self.slots[relocation["r_offset"]] = name
        self.segments = [(s["p_vaddr"], s.data()) for s in self.elf.iter_segments("PT_LOAD")]
        self.stubs = self.plt()

    def read(self, address, size):
        for base, data in self.segments:
            if base <= address < base + len(data):
                return data[address - base:address - base + size]
        return b""

    def word(self, address):
        data = self.read(address, 4)
        return struct.unpack("<I", data)[0] if len(data) == 4 else None

    def text(self, address):
        data = self.read(address, 400).split(b"\0")[0]
        return data.decode() if len(data) > 1 and re.fullmatch(rb"[\x20-\x7e\n\t\r]+", data) else None

    def plt(self):
        """Stub address -> imported function, from `add ip, pc; add ip, ip; ldr pc, [ip]!`."""
        section, found, start, value = self.sections.get(".plt"), {}, None, 0
        if section is None:
            return found
        engine = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        engine.skipdata = True  # the header ends with a data word
        for i in engine.disasm(section.data(), section["sh_addr"]):
            numbers = [int(n, 0) for n in IMMEDIATE.findall(i.op_str)]
            if i.mnemonic == "add" and i.op_str.startswith("ip, pc") or i.mnemonic == "adr" and i.op_str.startswith("ip, #"):
                start, value = i.address, i.address + 8 + (numbers[0] if len(numbers) == 1 else ror(*numbers) if numbers else 0)
            elif start and i.mnemonic == "add" and i.op_str.startswith("ip, ip"):
                value += numbers[0] if len(numbers) == 1 else ror(*numbers)
            elif start and i.mnemonic == "ldr" and i.op_str.startswith("pc, [ip"):
                found[start] = self.slots.get(value + (numbers[0] if numbers else 0), "?")
                start = None
        return found

    def starts(self):
        """Known functions plus every Thumb `push {..., lr}`, which begins a nameless one."""
        text = self.sections[".text"]
        base, data, result = text["sh_addr"], text.data(), dict(self.functions)
        for offset in range(0, len(data) - 3, 2):
            half = struct.unpack_from("<H", data, offset)[0]
            wide = half == 0xE92D and struct.unpack_from("<H", data, offset + 2)[0] & 0x4000
            if (half & 0xFF00) == 0xB500 or wide:
                near = [a for a in (base + offset - 2, base + offset - 4) if a in self.functions]
                if not near:
                    result.setdefault(base + offset, True)
        return {a: t for a, t in result.items() if base <= a < base + len(data)}, base + len(data)

    def outline(self):
        starts, end = self.starts()
        order = sorted(starts)
        for index, address in enumerate(order):
            stop = order[index + 1] if index + 1 < len(order) else end
            lines = self.function(address, stop, starts[address], order)
            yield self.names.get(address, f"sub_{address:x}"), lines

    def name(self, target):
        target &= ~1
        for stub in (target, target + 4):  # a Thumb caller may enter through `bx pc; nop`
            if stub in self.stubs:
                return self.stubs[stub]
        return self.names.get(target, f"sub_{target:x}")

    def function(self, address, stop, thumb, order):
        engine, lines, loaded = Cs(CS_ARCH_ARM, CS_MODE_THUMB if thumb else CS_MODE_ARM), [], {}
        engine.skipdata = True
        for i in engine.disasm(self.read(address, stop - address), address):
            op, pc = i.op_str, (i.address + (4 if thumb else 8))
            if i.mnemonic in ("bl", "blx", "b", "b.w") and op.startswith("#"):
                target = int(op[1:], 0)
                if i.mnemonic.startswith("bl") or not address <= target < stop:
                    lines.append("call " + self.name(target))
            elif i.mnemonic in ("ldr", "ldr.w") and re.search(r", \[pc", op):
                offset = IMMEDIATE.search(op)
                loaded[op.split(",")[0]] = self.word((pc & ~3) + (int(offset[1], 0) if offset else 0))
            elif i.mnemonic == "add" and re.fullmatch(r"\w+, pc", op) and loaded.get(op.split(",")[0]) is not None:
                self.value(loaded[op.split(",")[0]] + pc & 0xFFFFFFFF, lines)
            elif i.mnemonic in ("cmp", "cmp.w") and "#" in op:
                lines.append("compare " + op)
            elif i.mnemonic in ("cbz", "cbnz", "beq", "bne", "beq.w", "bne.w"):
                lines.append("  " + i.mnemonic)
        return lines

    def value(self, address, lines):
        text = self.text(address)
        if text is not None:
            lines.append("text " + repr(text))
            return
        name = self.objects.get(address) or self.slots.get(address)
        if name:
            lines.append("data " + name)
            return
        for row in range(0, 64):  # a table of strings
            pointer = self.word(address + 4 * row)
            text = self.text(pointer) if pointer else None
            if text is None:
                break
            lines.append("table " + repr(text))


def ror(value, turn):
    return (value >> turn | value << (32 - turn)) & 0xFFFFFFFF
