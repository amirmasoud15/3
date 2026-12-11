#!/usr/bin/env python3
"""Hash-gated AO bitfield hardening for the ARM64 source stage, not power parity."""
import argparse
import hashlib
import json
import os
from pathlib import Path

from port_gxlx_clk_measure import source_path

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT / 'ports/android10-arm64/stock-first/p291-vpu-ao-profile.json'
SOURCE = 'drivers/amlogic/media/common/vpu/vpu_reg.c'
REPLACEMENT = '''void vpu_ao_setb(unsigned int _reg, unsigned int _value,
		unsigned int _start, unsigned int _len)
{
	unsigned int mask;

	/* AO register arguments are byte offsets of 32-bit registers.
	 * Reject malformed fields before either bus access or a C shift.
	 * Subtraction is safe only after checking _start.
	 */
	if ((_reg & 3U) || !_len || _start >= 32 || _len > 32 - _start)
		return;

	/* Also handles a full-width field without shifting by 32. */
	mask = (~0U >> (32 - _len)) << _start;
	vpu_ao_write(_reg, (vpu_ao_read(_reg) & ~mask) |
		     ((_value << _start) & mask));
}
'''


def transform(text):
    start = text.index('void vpu_ao_setb(')
    end = text.index('\nunsigned int vpu_cbus_read(', start)
    old = text[start:end]
    if old.count('void vpu_ao_setb(') != 1 or 'unsigned int mask;' in old:
        raise ValueError('Unexpected or already patched AO helper')
    return text[:start] + REPLACEMENT + '\n' + text[end:]


def prepare(kernel, output):
    kernel = kernel.expanduser().absolute(); output = output.expanduser().absolute()
    for path in (kernel, output):
        if any(p.is_symlink() for p in (path, *path.parents)):
            raise ValueError('Symlink work path forbidden')
    kernel = Path(os.path.abspath(kernel)); output = Path(os.path.abspath(output))
    for path in (kernel, output):
        if any(path.is_relative_to(Path(p)) for p in ('/dev', '/proc', '/sys', '/ddbr')):
            raise ValueError('Protected path forbidden')
        if any(p.is_symlink() for p in (path, *path.parents)):
            raise ValueError('Symlink work path forbidden')
    if output.exists(): raise FileExistsError('Output must be new')
    if output.is_relative_to(kernel): raise ValueError('Separate report directory required')
    profile = json.loads(PROFILE.read_text())
    path = source_path(kernel, SOURCE); original = path.read_bytes()
    if hashlib.sha256(original).hexdigest() != profile['reference_source_sha256']:
        raise ValueError('Pinned AO source mismatch')
    changed = transform(original.decode())
    output.mkdir(parents=True, exist_ok=False)
    path.write_text(changed)
    report = {'source': SOURCE, 'before_sha256': hashlib.sha256(original).hexdigest(),
              'after_sha256': hashlib.sha256(changed.encode()).hexdigest(),
              'scope': 'AO helper input validation and defined 32-bit masking only',
              'invalid_inputs_make_no_bus_calls': True,
              'stock_malformed_iso_rows_copied': False,
              'full_kernel_link_verified': False, 'hardware_tested': False, 'flash_approved': False}
    (output / 'preparation.json').write_text(json.dumps(report, indent=2) + '\n')
    return report


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args(); prepare(a.kernel, a.output)
