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
         'wifi-after.txt', 'connectivity-after.txt', 'ethernet-after.txt',
         'hotspot-buffered.txt', 'kernel-after.txt', 'mt7668-params.txt', 'hostapd-state.txt',
         'wifi-capabilities.txt')
MODE_SHAPE = ('availableModes=[{.id = 0, .availableCombinations = [{.limits = '
              '[{.types = [0], .maxIfaces = 1}, {.types = [2], .maxIfaces = 1}]}]}, '
              '{.id = 1, .availableCombinations = [{.limits = [{.types = [1], .maxIfaces = 1}]}]}]')
MODULE_WARNING = 'mtk7668 need change the module arg to support softap'


def analyze(texts):
    driver = texts.get('driver-info.txt', '')
    module = texts.get('module-status.txt', '')
    log = texts.get('hotspot-log.txt', '')
    buffered = texts.get('hotspot-buffered.txt', '')
    kernel = texts.get('kernel-after.txt', '')
    hostapd_state = texts.get('hostapd-state.txt', '')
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
    result['buffered_hostapd_wlan0_add_observed'] = "hostapd : Add interface 'wlan0'" in buffered
    result['buffered_hostapd_driver_mode_failure_count'] = buffered.count(
        'hostapd : nl80211: Could not configure driver mode')
    result['ignored_module_parameters'] = [name for name in ('ap', 'sta', 'p2p')
        if "wlan_mt76x8_sdio: unknown parameter '"+name+"' ignored" in kernel]
    result['kernel_manufacture_data_load_failure_observed'] = (
        'wlanAdapterStart: load manufacture data fail' in kernel)
    result['kernel_bss_index_out_of_bound_observed'] = (
        'wlanBindBssIdxToNetInterface:(INIT ERROR) Array index out of bound' in kernel)
    result['hostapd_config_filename_observed'] = (
        'hostapd_wlan0.conf' in hostapd_state)
    result['hostapd_stopped_in_snapshot'] = any(
        line.strip() == 'stopped' for line in hostapd_state.splitlines())
    result['iw_interface_roles'] = parse_iw_roles(texts.get('wifi-capabilities.txt', ''))
    return result


def parse_iw_roles(text):
    """Only known interface names/roles; associate capabilities with its own wiphy.

    Never echo SSIDs/MACs or mistake TX/RX frame type support for interface modes.
    Multiple reported wiphys do not imply multiple physical radios.
    """
    devices, modes = {}, {}
    phy = iface = None
    in_modes = False
    for line in text.splitlines():
        match = re.fullmatch(r'phy#(\d+)', line.strip())
        if match:
            phy, iface, in_modes = match[1], None, False
            continue
        match = re.fullmatch(r'Wiphy phy(\d+)', line.strip())
        if match:
            phy, iface, in_modes = match[1], None, False
            modes[phy] = []
            continue
        match = re.fullmatch(r'Interface (ap0|wlan0|p2p0)', line.strip())
        if match:
            iface = match[1]
            devices[iface] = {'phy': phy, 'type': 'unknown'}
            continue
        match = re.fullmatch(r'type (AP|managed|P2P-client|P2P-GO|P2P-device|IBSS)', line.strip())
        if match and iface:
            devices[iface]['type'] = match[1]
        if line.strip() == 'Supported interface modes:':
            in_modes = True
            continue
        if in_modes:
            match = re.fullmatch(r'\s*\* (AP|managed|P2P-client|P2P-GO|P2P-device|IBSS)', line)
            if match and phy in modes:
                modes[phy].append(match[1])
            else:
                in_modes = False
    return {name: {'type': data['type'], 'supported_interface_modes': modes.get(data['phy'], [])}
            for name, data in sorted(devices.items())}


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
