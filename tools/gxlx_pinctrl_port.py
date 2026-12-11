#!/usr/bin/env python3
"""Recover ONLY pinned stock pinctrl data and prepare a separate GXLX driver.

No code is executed or translated from ARM32. Tables are decoded as numeric
pinmux data, re-emitted as C initializers, and compiled by the ARM64 toolchain.
No DT compatibility string, GPIO ID, security key, firmware or image is replaced.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import zlib

ROOT = Path(__file__).resolve().parents[1]
BOARD = ROOT/'ports/android10-arm64/board'
CONFIG = 'AMLOGIC_PINCTRL_MESON_GXLX'
DRIVER = 'drivers/amlogic/pinctrl/pinctrl-meson-gxlx.c'
IDENT = re.compile(r'[A-Za-z_][A-Za-z0-9_-]{0,79}\Z')


def digest(data):
    return hashlib.sha256(data).hexdigest()


class StockMemory:
    def __init__(self, raw, base):
        self.raw, self.base = raw, base

    def read(self, address, size):
        offset = address-self.base
        if offset < 0 or not 0 < size <= 65536 or offset+size > len(self.raw):
            raise ValueError('Stock pointer out of bounded kernel data')
        return self.raw[offset:offset+size]

    def words(self, address, count):
        return struct.unpack('<'+str(count)+'I', self.read(address, count*4))

    def pointer(self, address):
        return self.words(address, 1)[0]

    def string(self, address):
        offset = address-self.base
        if not 0 <= offset < len(self.raw):
            raise ValueError('String pointer outside kernel')
        value = self.raw[offset:offset+81].split(b'\0', 1)[0].decode('ascii')
        if not IDENT.fullmatch(value):
            raise ValueError('Non-identifier stock pinctrl string')
        return value


def decode_controller(mem, address, counts):
    d = mem.words(address, 15)
    if tuple(d[7:11]) != tuple(counts) or any(d[i] for i in (5,12,13,14)):
        raise ValueError('Unexpected stock controller layout')
    npins, ngroups, nfuncs, nbanks = counts
    if not (1 <= npins <= 256 and 1 <= ngroups <= 512 and 1 <= nfuncs <= 64 and 1 <= nbanks <= 16):
        raise ValueError('Unbounded pinctrl count')
    pins, groups, funcs, banks = [], [], [], []
    for i in range(npins):
        number, name, drv = mem.words(d[2]+12*i, 3)
        if drv or number != i:
            raise ValueError('Unexpected pin numbering/layout')
        pins.append({'id': number, 'name': mem.string(name)})
    for i in range(ngroups):
        name, ptr, count, outer_gpio, data = mem.words(d[3]+20*i, 5)
        if not 1 <= count <= npins or outer_gpio:
            raise ValueError('Unexpected pin group layout')
        is_gpio, reg, bit = mem.words(data, 3)
        if is_gpio not in (0,1) or reg > 32 or bit > 31:
            raise ValueError('Invalid pinmux data')
        numbers = list(mem.words(ptr, count))
        if not set(numbers).issubset(range(npins)):
            raise ValueError('Group pin outside controller')
        groups.append({'name': mem.string(name), 'pins': numbers, 'is_gpio': bool(is_gpio), 'reg': reg, 'bit': bit})
    for i in range(nfuncs):
        name, ptr, count = mem.words(d[4]+12*i, 3)
        if not 1 <= count <= ngroups:
            raise ValueError('Invalid function group count')
        funcs.append({'name': mem.string(name), 'groups': [mem.string(p) for p in mem.words(ptr, count)]})
    for i in range(nbanks):
        b = mem.words(d[6]+56*i, 14)
        name, first, last, irq = b[:4]
        if first > last or last >= npins or any(n > 31 for n in b[5::2]):
            raise ValueError('Invalid GPIO bank data')
        banks.append({'name': mem.string(name), 'first': first, 'last': last,
                      'irq': irq if irq < 2**31 else irq-2**32, 'regs': list(b[4:])})
    result = {'name': mem.string(d[0]), 'pins': pins, 'groups': groups, 'functions': funcs, 'banks': banks}
    validate_tables(result)
    return result


def validate_tables(data):
    ids = [p['id'] for p in data['pins']]
    if ids != list(range(len(ids))):
        raise ValueError('Pin IDs must preserve exact stock numbering')
    for key in ('pins', 'groups', 'functions', 'banks'):
        names = [r['name'] for r in data[key]]
        if len(set(names)) != len(names) or not all(IDENT.fullmatch(n) for n in names):
            raise ValueError('Duplicate or invalid table identifiers')
    covered = [pin for bank in data['banks'] for pin in range(bank['first'], bank['last']+1)]
    if sorted(covered) != ids:
        raise ValueError('GPIO banks overlap or fail to cover pins')
    for group in data['groups']:
        if not group['pins'] or not set(group['pins']).issubset(ids):
            raise ValueError('Pinmux group references invalid pins')
    # Preserve inherited orphan JTAG/PDM function names as evidence, NOT as
    # invented mux groups or a reason to enable debug interfaces.
    names = {g['name'] for g in data['groups']}
    data['inherited_unresolved_function_groups'] = [
        {'function': f['name'], 'group': g} for f in data['functions'] for g in f['groups'] if g not in names]


def recover(boot):
    profile = json.loads((BOARD/'stock-layout.json').read_text())
    if boot.is_symlink() or not boot.is_file() or boot.stat().st_size != 16777216:
        raise ValueError('Expected exact regular stock boot')
    image = boot.read_bytes()
    if digest(image) != profile['stock_boot_sha256']:
        raise ValueError('Stock boot SHA256 mismatch')
    size, page = struct.unpack_from('<I', image, 8)[0], struct.unpack_from('<I', image, 36)[0]
    payload = image[page+64:page+size]
    offset = payload.find(b'\x1f\x8b\x08')
    if offset < 0:
        raise ValueError('Stock compression signature absent')
    dec = zlib.decompressobj(31)
    raw = dec.decompress(payload[offset:], profile['raw_kernel_bytes']+1)
    if not dec.eof or len(raw) != profile['raw_kernel_bytes'] or digest(raw) != profile['raw_kernel_sha256']:
        raise ValueError('Stock raw kernel SHA256/size mismatch')
    mem = StockMemory(raw, profile['raw_virtual_base'])
    return {name: decode_controller(mem, item['data_address'], item['counts'])
            for name, item in profile['controllers'].items()}


def generate(tables, reference):
    # Reuse the GPL reference driver's initializers, not ARM32 executable code.
    # Their TEST_N SMC command and XTAL clock mask were checked in stock
    # disassembly. Failure cleanup is tightened without changing register values.
    start = reference.index('static int meson_gxl_periphs_init(')
    end = reference.index('static struct meson_pinctrl_data ', start)
    initializers = reference[start:end].replace('meson_gxl_', 'meson_gxlx_')
    old = '\t\tdev_err(pc->dev, "could not remap register memory\\n");\n\t\treturn -ENOMEM;'
    new = '\t\tdev_err(pc->dev, "could not remap register memory\\n");\n\t\trelease_mem_region(HHI_XTAL_DIVN_CNTL_GPIO, 4);\n\t\treturn -ENOMEM;'
    if initializers.count(old) != 1:
        raise ValueError('Reference initializer precondition mismatch')
    initializers = initializers.replace(old, new)
    license_header = reference[:reference.index('#include')]
    out = [license_header, '/* GXLX tables reconstructed from the hash-pinned stock kernel. */\n',
           '/* Generated by tools/gxlx_pinctrl_port.py; reference-only, NOT board-qualified. */\n',
           '#include "pinctrl-meson.h"\n#include <linux/arm-smccc.h>\n#include "pinctrl-meson8-pmx.h"\n',
           '#define HHI_XTAL_DIVN_CNTL_GPIO (0xc883c000 + (0x2f << 2))\n\n', initializers]
    for domain, data in tables.items():
        validate_tables(data)
        prefix = 'meson_gxlx_'+domain
        out.append('static const struct pinctrl_pin_desc '+prefix+'_pins[] = {\n')
        for pin in data['pins']:
            out.append('\tPINCTRL_PIN('+str(pin['id'])+', "'+pin['name']+'"),\n')
        out.append('};\nstatic struct meson_pmx_group '+prefix+'_groups[] = {\n')
        for g in data['groups']:
            out.append('\t{ .name = "'+g['name']+'", .pins = (const unsigned int[]){ '+', '.join(map(str,g['pins']))+' }, .num_pins = '+str(len(g['pins']))+',\n')
            out.append('\t  .data = (const struct meson8_pmx_data[]){ PMX_DATA('+str(g['reg'])+', '+str(g['bit'])+', '+str(g['is_gpio']).lower()+') } },\n')
        out.append('};\nstatic struct meson_pmx_func '+prefix+'_functions[] = {\n')
        for f in data['functions']:
            out.append('\t{ .name = "'+f['name']+'", .groups = (const char * const[]){ '+', '.join('"'+g+'"' for g in f['groups'])+' }, .num_groups = '+str(len(f['groups']))+' },\n')
        out.append('};\nstatic struct meson_bank '+prefix+'_banks[] = {\n')
        for b in data['banks']:
            out.append('\tBANK("'+b['name']+'", '+', '.join(map(str,[b['first'],b['last'],b['irq']]+b['regs']))+'),\n')
        out.append('};\nstatic struct meson_pinctrl_data '+prefix+'_pinctrl_data = {\n')
        out.append('\t.name = "'+data['name']+'", .init = '+prefix+'_init,\n')
        for field in ('pins','groups','banks'):
            out.append('\t.'+field+' = '+prefix+'_'+field+', .num_'+field+' = ARRAY_SIZE('+prefix+'_'+field+'),\n')
        out.append('\t.funcs = '+prefix+'_functions, .num_funcs = ARRAY_SIZE('+prefix+'_functions),\n\t.pmx_ops = &meson8_pmx_ops,\n};\n\n')
    out.append('static const struct of_device_id meson_gxlx_pinctrl_dt_match[] = {\n')
    for domain in tables:
        out.append('\t{ .compatible = "amlogic,meson-gxlx-'+domain+'-pinctrl", .data = &meson_gxlx_'+domain+'_pinctrl_data },\n')
    out.append('''\t{ }
};
static struct platform_driver meson_gxlx_pinctrl_driver = {
    .probe = meson_pinctrl_probe,
    .driver = { .name = "meson-gxlx-pinctrl", .of_match_table = meson_gxlx_pinctrl_dt_match },
};
static int __init gxlx_pmx_init(void)
{
    return platform_driver_register(&meson_gxlx_pinctrl_driver);
}
static void __exit gxlx_pmx_exit(void)
{
    platform_driver_unregister(&meson_gxlx_pinctrl_driver);
}
arch_initcall(gxlx_pmx_init);
module_exit(gxlx_pmx_exit);
MODULE_DESCRIPTION("Stock-data GXLX pin control reference port");
MODULE_LICENSE("GPL v2");
''')
    return ''.join(out)


def prepare(kernel, boot, tables, profile_path=None):
    recovered = recover(boot)
    if recovered != tables:
        raise ValueError('Recovered stock tables differ from reviewed manifest')
    for relative in (DRIVER, 'drivers/amlogic/pinctrl/pinctrl-meson-gxl.c',
                     'drivers/amlogic/pinctrl/Kconfig', 'drivers/amlogic/pinctrl/Makefile'):
        p = kernel/relative
        if p.is_symlink() or not p.resolve().is_relative_to(kernel.resolve()):
            raise ValueError('Source path escapes regular kernel tree')
    reference_file = kernel/'drivers/amlogic/pinctrl/pinctrl-meson-gxl.c'
    profile = json.loads(Path(profile_path or BOARD/'port.json').read_text())
    if digest(reference_file.read_bytes()) != profile['reference_gxl_source_sha256']:
        raise ValueError('Reference source changed; review before generating')
    target = kernel/DRIVER
    if target.exists():
        raise FileExistsError('GXLX driver already exists; use a fresh source tree')
    updates = {target: generate(tables, reference_file.read_text())}
    for edit in profile['source_edits']:
        p = kernel/edit['file']
        old = p.read_text()
        if old.count(edit['old']) != edit['count']:
            raise ValueError('Kernel integration precondition mismatch: '+edit['file'])
        updates[p] = old.replace(edit['old'], edit['new'])
    for p, content in updates.items():
        p.write_text(content)
    return {'state':'gxlx-source-reconstructed-not-yet-compiled', 'stock_tables_recovered_and_matched':True,
            'driver_sha256':digest(target.read_bytes()),'gpio_numbering_replaced_with_gxl':False,
            'hardware_tested':False,'board_install_approved':False,'dtb_modified':False}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock-boot',type=Path,required=True)
    parser.add_argument('--kernel',type=Path)
    parser.add_argument('--profile',type=Path,
                        help='reference profile; defaults to ports/android10-arm64/board/port.json')
    parser.add_argument('--output',type=Path,required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError('Report/manifest output must be new')
    if args.kernel:
        result = prepare(args.kernel,args.stock_boot,json.loads((BOARD/'stock-tables.json').read_text()),args.profile)
    else:
        result = recover(args.stock_boot)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(result,indent=2)+'\n')
