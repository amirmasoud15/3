#!/usr/bin/env python3
"""Check every stock pinctrl state against recovered tables, without editing DTBs."""
import argparse
import json
from pathlib import Path
import re
import struct

from audit_stock_arm64_board import parse_fdt, stock_components, strings
from gxlx_pinctrl_port import BOARD, ROOT, recover


def enabled(nodes, path):
    components = path.strip('/').split('/')
    ancestors = ['/']+['/'+('/'.join(components[:i])) for i in range(1,len(components)+1)]
    return all(strings(nodes[p].get('status',b'okay\0')) in (['okay'],['ok']) for p in ancestors if p in nodes)


def check_nodes(nodes, tables):
    domains = {}
    for path, props in nodes.items():
        for domain in tables:
            if 'amlogic,meson-gxlx-'+domain+'-pinctrl' in strings(props.get('compatible',b'')):
                domains[path] = domain
    if set(domains.values()) != set(tables):
        raise ValueError('Stock GXLX controllers absent or unexpected')
    handles = {int.from_bytes(props['phandle'],'big'):path for path,props in nodes.items() if len(props.get('phandle',b'')) == 4}
    consumers = {}
    for path, props in nodes.items():
        for key,value in props.items():
            if re.fullmatch(r'pinctrl-[0-9]+',key):
                if len(value)%4:
                    raise ValueError('Malformed pinctrl reference array')
                for (handle,) in struct.iter_unpack('>I',value):
                    target = handles.get(handle)
                    if target:
                        consumers.setdefault(target,[]).append({'path':path,'enabled_in_this_dtb':enabled(nodes,path)})
    states = []
    for path, props in nodes.items():
        controller = next((p for p in domains if path.startswith(p+'/')),None)
        if controller is None:
            continue
        groups, function = strings(props.get('groups',b'')), strings(props.get('function',b''))
        if not groups and not function:
            continue
        table = tables[domains[controller]]
        known = {g['name'] for g in table['groups']}
        functions = {f['name']:f['groups'] for f in table['functions']}
        issues = []
        if set(groups)-known:
            issues.append('group-not-in-stock-driver')
        if len(function) != 1 or function[0] not in functions:
            issues.append('function-not-in-stock-driver')
        elif not set(groups).issubset(functions[function[0]]):
            issues.append('group-not-in-selected-function')
        owners = [owner for state,items in consumers.items() if path == state or path.startswith(state+'/') for owner in items]
        states.append({'path':path,'controller':domains[controller],'groups':groups,'function':function,
                       'stock_table_issues':issues,'referencing_consumers':owners,
                       'referenced_by_enabled_consumer':any(c['enabled_in_this_dtb'] for c in owners)})
    return {'state_count':len(states),'states_matching_stock_tables':sum(not s['stock_table_issues'] for s in states),
            'inherited_stock_issues':[s for s in states if s['stock_table_issues']],
            'enabled_consumer_issue_count':sum(bool(s['stock_table_issues']) and s['referenced_by_enabled_consumer'] for s in states),
            'states':states}


def audit(boot):
    tables = recover(boot)
    if tables != json.loads((BOARD/'stock-tables.json').read_text()):
        raise ValueError('Tables differ from reviewed stock manifest')
    expected = json.loads((ROOT/'config/stock-boot-profile.json').read_text())
    _,dtbs,_ = stock_components(boot,expected)
    return {'scope':'All stock pinmux state names checked against exact recovered stock tables; NOT device testing',
            'stock_boot_sha256':expected['boot_sha256'],
            'dtbs':[{'identifiers':r['identifiers'],'sha256':r['sha256'],**check_nodes(parse_fdt(data),tables)} for r,data in dtbs],
            'dtb_modified':False,'active_dtb_identified':False,'hardware_tested':False,'flash_approved':False}


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock-boot',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.output.exists():raise FileExistsError('Audit output must be new')
    report=audit(args.stock_boot)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(report,indent=2)+'\n')
