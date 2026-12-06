#!/usr/bin/env python3
"""Reject a candidate that changes the stock kernel/layout; NOT a bootability test."""
import argparse
import json
from pathlib import Path
from stock_boot_audit import audit


def preservation_errors(stock, candidate):
    errors = []
    for key in ("header_version", "page_size", "header_addresses", "second_sha256"):
        if stock[key] != candidate[key]:
            errors.append("Stock boot invariant changed: " + key)
    if stock["kernel"]["sha256"] != candidate["kernel"]["sha256"]:
        errors.append("Stock kernel payload changed")
    if candidate["boot_bytes"] > stock["boot_bytes"]:
        errors.append("Candidate exceeds the stock boot partition budget")
    if candidate["ramdisk"]["init"]["bits"] != 32 or candidate["ramdisk"]["init"]["machine"] != 40:
        errors.append("Ramdisk init must remain ELF32 ARM")
    return errors


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stock", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    args = parser.parse_args()
    stock, candidate = audit(args.stock), audit(args.candidate)
    errors = preservation_errors(stock, candidate)
    print(json.dumps({"stock_invariants_preserved": not errors, "errors": errors,
                      "boot_tested": False, "flashable_package_verified": False,
                      "warning": "A passing check does not establish Android 10 compatibility or hardware operation"}, indent=2))
    raise SystemExit(1 if errors else 0)
