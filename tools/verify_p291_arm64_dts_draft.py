#!/usr/bin/env python3
"""Validate the offline, source-derived P291 ARM64 DTS draft against factory FDT.

This validates tuple-aware cell conversions and explicitly allowed architecture
changes only. It does not validate GXLX2 hardware equivalence, bootability, or flash
readiness. No device is opened or modified.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from repack_android10_arm64_dtb import parse_fdt  # noqa: E402

FACTORY_FDT_SHA256 = "48efaa246e2b4d38c7954eff5ab34c4328dfd01ebb07a4cf82ec1f0ffce79c0a"
MEMORY_OLD = "/memory@00000000"
MEMORY_NEW = "/memory@100000"
GPIO_IRQ = "/soc/cbus@c1100000/interrupt-controller@9880"
CELL_WIDTHS = {
    "/": (2, 2),
    "/codec_io": (2, 2),
    "/cpu_iomap": (2, 2),
    "/cpus": (2, 0),
    "/hevc_enc": (2, 2),
    "/pinctrl@14": (2, 2),
    "/pinctrl@4b0": (2, 2),
    "/reserved-memory": (2, 2),
    "/soc": (2, 2),
    "/soc/aobus@c8100000": (2, 2),
    "/soc/cbus@c1100000": (2, 2),
    "/soc/hiubus@c883c000": (2, 2),
    "/soc/periphs@c8834000": (2, 2),
}
ARCH_PROPERTIES = {
    ("/timer", "compatible"), ("/timer", "interrupts"),
    ("/arm_pmu", "compatible"), ("/arm_pmu", "interrupts"),
    ("/arm_pmu", "reg"), ("/arm_pmu", "cpumasks"),
    ("/arm_pmu", "max-wait-cnt"), ("/arm_pmu", "relax-timer-ns"),
}


def fail(message):
    raise ValueError(message)


def cells(raw):
    if len(raw) % 4:
        fail("cell property has a non-word-aligned length")
    return [int.from_bytes(raw[i:i + 4], "big") for i in range(0, len(raw), 4)]


def uint(raw):
    if not raw or len(raw) % 4:
        fail("expected a nonempty sequence of 32-bit cells")
    value = 0
    for cell in cells(raw):
        value = (value << 32) | cell
    return value


def width(tree, path, prop, default):
    raw = tree.get(path, {}).get(prop)
    return int.from_bytes(raw, "big") if raw is not None else default


def parent(path):
    return path.rsplit("/", 1)[0] or "/"


def tuple_cells(raw, first_width, second_width, label):
    if raw is None:
        return None
    values = cells(raw)
    stride = first_width + second_width
    if stride == 0 or len(values) % stride:
        fail(f"{label}: invalid tuple width {first_width}+{second_width}")
    result = []
    for offset in range(0, len(values), stride):
        first = 0
        for item in values[offset:offset + first_width]:
            first = (first << 32) | item
        second = 0
        for item in values[offset + first_width:offset + stride]:
            second = (second << 32) | item
        result.append((first, second))
    return tuple(result)


def decode_reg(tree, path):
    p = parent(path)
    return tuple_cells(tree[path].get("reg"), width(tree, p, "#address-cells", 2),
                       width(tree, p, "#size-cells", 1), f"{path}:reg")


def decode_ranges(tree, path):
    raw = tree[path].get("ranges")
    if raw is None:
        return None
    if not raw:
        return ()
    p = parent(path)
    child_addr = width(tree, path, "#address-cells", 2)
    child_size = width(tree, path, "#size-cells", 1)
    parent_addr = width(tree, p, "#address-cells", 2)
    stride = child_addr + parent_addr + child_size
    values = cells(raw)
    if not stride or len(values) % stride:
        fail(f"{path}:ranges: invalid tuple width")
    result = []
    for i in range(0, len(values), stride):
        child = tuple_cells(struct.pack(">" + "I" * child_addr, *values[i:i + child_addr]),
                            child_addr, 0, f"{path}:ranges:child")[0][0]
        po = i + child_addr
        parent_addr_value = tuple_cells(
            struct.pack(">" + "I" * parent_addr, *values[po:po + parent_addr]),
            parent_addr, 0, f"{path}:ranges:parent")[0][0]
        so = po + parent_addr
        size = tuple_cells(struct.pack(">" + "I" * child_size, *values[so:so + child_size]),
                           child_size, 0, f"{path}:ranges:size")[0][0]
        result.append((child, parent_addr_value, size))
    return tuple(result)


def decode_alloc_ranges(tree, path):
    p = parent(path)
    return tuple_cells(tree[path].get("alloc-ranges"),
                       width(tree, p, "#address-cells", 2),
                       width(tree, p, "#size-cells", 1), f"{path}:alloc-ranges")


def normalized_path(path):
    return MEMORY_OLD if path == MEMORY_NEW else path


def verify(factory_data, draft_data):
    if hashlib.sha256(factory_data).hexdigest() != FACTORY_FDT_SHA256:
        fail("factory DTB hash does not match the pinned P291/2G FDT")
    factory = parse_fdt(factory_data)
    draft = parse_fdt(draft_data)
    inverse_rename = {MEMORY_NEW: MEMORY_OLD}

    if {normalized_path(p) for p in factory} != {normalized_path(p) for p in draft} - {GPIO_IRQ}:
        fail("draft node set differs from factory beyond memory rename and GPIO IRQ addition")
    expected_new_nodes = {GPIO_IRQ}
    actual_new_nodes = {p for p in draft if p not in factory and p not in inverse_rename}
    if actual_new_nodes != expected_new_nodes:
        fail(f"unexpected new node set: {sorted(actual_new_nodes)}")

    for path, target in CELL_WIDTHS.items():
        props = draft.get(path)
        if props is None:
            fail(f"missing expected bus/cell node {path}")
        for prop, value in zip(("#address-cells", "#size-cells"), target):
            if width(draft, path, prop, -1) != value:
                fail(f"{path}:{prop} does not match target width {value}")

    ordinary_changes = []
    checked_regs = checked_ranges = checked_alloc = checked_size = 0
    for original_path, old_props in factory.items():
        path = MEMORY_NEW if original_path == MEMORY_OLD else original_path
        new_props = draft.get(path)
        if new_props is None:
            fail(f"factory node disappeared: {original_path}")
        for key in set(old_props) | set(new_props):
            old = old_props.get(key)
            new = new_props.get(key)
            if key in ("#address-cells", "#size-cells") and original_path in CELL_WIDTHS:
                continue
            if key == "reg":
                if original_path == "/saradc":
                    expected = ((0xC1108680, 0x38),)
                    if decode_reg(draft, path) != expected:
                        fail("SARADC does not decode to its source-backed ARM64 register resource")
                    continue
                if old is not None and new is not None:
                    if decode_reg(factory, original_path) != decode_reg(draft, path):
                        fail(f"reg address/size changed at {original_path}")
                    checked_regs += 1
                elif old is None and (original_path, key) == (MEMORY_OLD, "reg"):
                    legacy = tuple_cells(old_props["linux,usable-memory"], 1, 1,
                                         f"{original_path}:linux,usable-memory")
                    if decode_reg(draft, path) != legacy:
                        fail("standard memory reg does not preserve the factory usable-memory tuple")
                elif old is None and original_path == "/arm_pmu":
                    if decode_reg(draft, path) != ((0xC8834680, 4),):
                        fail("PMU reg differs from the pinned ARM64 GXL reference")
                else:
                    fail(f"unexpected reg addition/removal at {original_path}")
                continue
            if key == "ranges":
                if decode_ranges(factory, original_path) != decode_ranges(draft, path):
                    fail(f"ranges mapping changed at {original_path}")
                checked_ranges += 1
                continue
            if key == "alloc-ranges":
                if decode_alloc_ranges(factory, original_path) != decode_alloc_ranges(draft, path):
                    fail(f"reserved allocation window changed at {original_path}")
                checked_alloc += 1
                continue
            if key in ("size", "alignment"):
                if old is None or new is None or uint(old) != uint(new):
                    fail(f"reserved pool {key} changed at {original_path}")
                checked_size += 1
                continue
            if key == "linux,usable-memory":
                old_tuple = tuple_cells(old, 1, 1, f"{original_path}:{key}")
                new_tuple = tuple_cells(new, 2, 2, f"{path}:{key}")
                if old_tuple != new_tuple:
                    fail("factory linux,usable-memory range changed")
                continue
            if old != new and (original_path, key) not in ARCH_PROPERTIES:
                ordinary_changes.append((original_path, key))

    if ordinary_changes:
        fail(f"unapproved raw property changes: {ordinary_changes[:12]}")

    memory = draft[MEMORY_NEW]
    if memory.get("device_type") != b"memory\0":
        fail("ARM64 memory node lost device_type=memory")
    if memory.get("linux,usable-memory") != memory.get("reg"):
        fail("memory reg and linux,usable-memory disagree")
    if decode_reg(draft, MEMORY_NEW) != ((0x100000, 0x7FF00000),):
        fail("draft memory reg is not the factory usable interval")

    timer = draft["/timer"]
    if timer.get("compatible") != b"arm,armv8-timer\0":
        fail("ARMv8 generic timer compatible is missing")
    if tuple(cells(timer["interrupts"])) != (1, 13, 0xFF08, 1, 14, 0xFF08,
                                                1, 11, 0xFF08, 1, 10, 0xFF08):
        fail("timer interrupts differ from pinned GXL ARM64 reference")

    pmu = draft["/arm_pmu"]
    if pmu.get("compatible") != b"arm,armv8-pmuv3\0":
        fail("ARMv8 PMU compatible is missing")
    if tuple(cells(pmu["interrupts"])) != (0, 137, 4):
        fail("PMU interrupt differs from pinned GXL ARM64 reference")
    if uint(pmu["cpumasks"]) != 0xF or uint(pmu["max-wait-cnt"]) != 10000 or uint(pmu["relax-timer-ns"]) != 10000000:
        fail("PMU tuning fields differ from pinned GXL ARM64 reference")

    gpio = draft.get(GPIO_IRQ)
    if gpio is None or gpio.get("compatible") != b"amlogic,meson-gpio-intc\0amlogic,meson-gxl-gpio-intc\0":
        fail("source-backed GXL GPIO IRQ controller node is missing")
    if decode_reg(draft, GPIO_IRQ) != ((0x9880, 0x10),):
        fail("GPIO IRQ controller register range is invalid")
    if tuple(cells(gpio.get("amlogic,channel-interrupts", b""))) != tuple(range(64, 72)):
        fail("GPIO interrupt channel map differs from pinned GXL ARM64 reference")
    if gpio.get("interrupt-controller") != b"" or uint(gpio.get("#interrupt-cells", b"")) != 2:
        fail("GPIO IRQ controller marker/cell count is invalid")
    if gpio.get("status") != b"okay\0":
        fail("GPIO IRQ controller is not enabled in the draft")

    # Ensure all phandle values in the final tree are unique and nonzero.
    handles = []
    for path, props in draft.items():
        for key in ("phandle", "linux,phandle"):
            if key in props:
                value = uint(props[key])
                if not value:
                    fail(f"zero phandle at {path}")
                handles.append(value)
    if len(handles) != len(set(handles)):
        fail("duplicate phandle values in draft")

    return {
        "factory_fdt_sha256": FACTORY_FDT_SHA256,
        "draft_fdt_sha256": hashlib.sha256(draft_data).hexdigest(),
        "draft_fdt_bytes": len(draft_data),
        "factory_nodes": len(factory),
        "draft_nodes": len(draft),
        "common_reg_tuples_preserved": checked_regs,
        "ranges_mappings_preserved": checked_ranges,
        "alloc_ranges_preserved": checked_alloc,
        "reserved_size_alignment_values_preserved": checked_size,
        "factory_memory_interval_preserved": True,
        "saradc_arm64_resource_verified": True,
        "gpio_irq_node_matches_source_profile": True,
        "device_tested": False,
        "ready_for_flash": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--factory-dtb", required=True, type=Path)
    parser.add_argument("--draft-dtb", required=True, type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = verify(args.factory_dtb.read_bytes(), args.draft_dtb.read_bytes())
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    print(text, end="")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(2)
