#!/usr/bin/env python3
"""Offline, allowlisted summary of private Android network logs. No device changes.

Raw inputs, addresses, SSIDs, passwords and arbitrary log lines are never emitted.
The summary does not establish firmware health or a working fix.
"""
import argparse
import json
from pathlib import Path
import re

FILES = ('driver-info.txt', 'module-status.txt', 'config-paths.txt', 'hotspot-log.txt',
         'wifi-after.txt', 'connectivity-after.txt', 'ethernet-after.txt')
MODE_SHAPE = ('availableModes=[{.id = 0, .availableCombinations = [{.limits = '
              '[{.types = [0], .maxIfaces = 1}, {.types = [2], .maxIfaces = 1}]}]}, '
              '{.id = 1, .availableCombinations = [{.limits = [{.types = [1], .maxIfaces = 1}]}]}]')
MODULE_WARNING = 'mtk7668 need change the module arg to support softap'


def analyze(texts):
    driver = texts.get('driver-info.txt', '')
    module = texts.get('module-status.txt', '')
    log = texts.get('hotspot-log.txt', '')
    wifi = texts.get('wifi-after.txt', '')
    connectivity = texts.get('connectivity-after.txt', '')
    ethernet = texts.get('ethernet-after.txt', '')
    result = {'scope': 'Allowlisted offline observations, not an automatic diagnosis or firmware patch',
              'active_module': None, 'module_arg_softap_warning_observed': MODULE_WARNING in log,
              'advertised_wifi_modes': 'unknown', 'sta_ap_concurrency_hardware_impossible': False,
              'ethernet_link_up_in_snapshot': None, 'active_default_transport': 'unknown',
              'softap_hostapd_setup_failures': None, 'hostapd_crashes': None,
              'hostapd_1_0_initialization_observed': 'Completed initialization of IHostapd.' in log,
              'stream_stops_during_sta_removal': False,
              'ap0_ignored_by_tethering_observed': 'ap0 is not a tetherable iface, ignoring' in connectivity,
              'missing_runtime_config_reported': [], 'firmware_failure_proven': False,
              'fix_verified': False, 'raw_logs_emitted': False}
    if ('/sys/module/wlan_mt76x8_sdio' in module and
            re.search(r'^wlan_mt76x8_sdio\s+\d+', driver, re.M)):
        result['active_module'] = 'wlan_mt76x8_sdio'
    if MODE_SHAPE in log:
        result['advertised_wifi_modes'] = 'STA+P2P or AP, not simultaneous STA+AP'
    if re.search(r'eth0:NetworkInterfaceState\{[^\n]*up: false', ethernet):
        result['ethernet_link_up_in_snapshot'] = False
    elif re.search(r'eth0:NetworkInterfaceState\{[^\n]*up: true', ethernet):
        result['ethernet_link_up_in_snapshot'] = True
    # Select the actual default network id, not just any connected network.
    default = re.search(r'^Active default network:\s*(\d+)\s*$', connectivity, re.M)
    if default:
        for line in connectivity.splitlines():
            if 'NetworkAgentInfo{' in line and ('network{'+default[1]+'}') in line:
                if '[type: WIFI[' in line:
                    result['active_default_transport'] = 'WIFI'
                elif '[type: Ethernet[' in line:
                    result['active_default_transport'] = 'ETHERNET'
                break
    for field, name in (('softap_hostapd_setup_failures', 'numSetupSoftApInterfaceFailureDueToHostapd'),
                        ('hostapd_crashes', 'numHostapdCrashes')):
        match = re.search(r'\bmWifiLogProto\.'+name+r'=(\d+)\b', wifi)
        if match:
            result[field] = int(match[1])
    end = '\n'.join(log.splitlines()[-12:])
    result['stream_stops_during_sta_removal'] = ('removeIfaceInternal: iface(name)=wlan0, type=0' in end and
                                                 not re.search(r'hostapd.*(?:failed|FAIL|AP-ENABLED)', end))
    for path in ('/data/misc/wifi/wifi.cfg', '/data/misc/wifi/TxPwrLimit_MT76x8.dat',
                 '/data/vendor/wifi/wifi.cfg', '/data/vendor/wifi/TxPwrLimit_MT76x8.dat'):
        if any('ls: '+path+': No such file or directory' in text for text in texts.values()):
            result['missing_runtime_config_reported'].append(path)
    return result


def read_inputs(directory):
    texts = {}
    for name in FILES:
        path = directory/name
        if not path.exists():
            continue
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 8*1024**2:
            raise ValueError('Expected a bounded regular diagnostic text file')
        texts[name] = path.read_text(encoding='utf-8-sig', errors='replace')
    return texts


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    print(json.dumps(analyze(read_inputs(args.directory)), indent=2))
