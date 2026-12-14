#!/usr/bin/env python3
"""Discover a public, unofficial ARM32/Binder64 A-only LineageOS 17.1 base.

Only publisher catalog pages are read. No firmware or scripts are executed.
"""
import argparse
from html import unescape
from html.parser import HTMLParser
import json
from pathlib import Path
import re
from urllib.parse import unquote, urlparse
import urllib.request
import xml.etree.ElementTree as ET

PROJECT = 'andyyan-gsi'
FOLDER = '/lineage-17.x'
BASE = 'https://sourceforge.net/projects/andyyan-gsi/files'
PATTERNS = {
    'a64': re.compile(r'lineage-17\.1-(\d{8})-UNOFFICIAL-treble_a64_av([NS])\.img\.xz'),
    'arm64': re.compile(r'lineage-17\.1-(\d{8})-UNOFFICIAL-treble_arm64_av([NS])\.img\.xz'),
}
CATALOGS = (
    BASE + FOLDER + '/',
    'https://sourceforge.net/projects/andyyan-gsi/rss?path=/lineage-17.x',
    BASE + FOLDER + '/json',
)
MAX_PAGE = 4 * 1024 * 1024


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []

    def handle_starttag(self, tag, attrs):
        if tag == 'a':
            self.links.extend(v for k, v in attrs if k == 'href' and v)


def valid_candidate(link, arch='a64'):
    if arch not in PATTERNS:
        return None
    parsed = urlparse(unescape(link))
    if parsed.scheme and parsed.scheme != 'https':
        return None
    if parsed.netloc and parsed.hostname != 'sourceforge.net':
        return None
    path = unquote(parsed.path)
    prefix = '/projects/' + PROJECT + '/files' + FOLDER + '/'
    if not path.startswith(prefix):
        return None
    relative = path[len(prefix):].removesuffix('/download').rstrip('/')
    if '/' in relative:
        return None
    match = PATTERNS[arch].fullmatch(relative)
    if not match:
        return None
    return {'filename': relative, 'date': match[1], 'variant': match[2],
            'url': BASE + FOLDER + '/' + relative + '/download',
            'architecture': 'AArch64 userspace' if arch == 'arm64' else 'ARM32 with Binder64',
            'userspace_arch': arch, 'layout': 'A-only',
            'root_variant': 'upstream S (superuser included)' if match[2] == 'S' else 'upstream N (no superuser)'}


def publisher_metadata(text, filename):
    result = {}
    for match in re.finditer(r'net\.sf\.files\s*=\s*', text):
        try:
            table, _ = json.JSONDecoder().raw_decode(text[match.end():])
        except ValueError:
            continue
        if not isinstance(table, dict):
            continue
        item = table.get(filename)
        if not isinstance(item, dict):
            item = next((v for v in table.values() if isinstance(v, dict) and v.get('name') == filename), None)
        if not item:
            continue
        for key, length in (('md5', 32), ('sha1', 40), ('sha256', 64)):
            value = item.get(key, '')
            if isinstance(value, str) and re.fullmatch('[0-9a-fA-F]{' + str(length) + '}', value):
                result[key] = value.lower()
        if type(item.get('size')) is int and 0 < item['size'] < 2 * 1024**3:
            result['size'] = item['size']
    return result


def candidates_from_page(text, arch='a64'):
    if arch not in PATTERNS:
        raise ValueError('Unsupported Lineage userspace architecture')
    parser = Links()
    parser.feed(text)
    links = list(parser.links)
    # RSS links and embedded JSON URLs are inert data; never eval publisher JS.
    links.extend(re.findall(r'https://sourceforge\.net/projects/andyyan-gsi/files/[^\s"<>]+', text))
    filename_re = re.compile(r'lineage-17\.1-\d{8}-UNOFFICIAL-treble_' + re.escape(arch) + r'_av[NS]\.img\.xz')
    for filename in set(filename_re.findall(text)):
        links.append(BASE + FOLDER + '/' + filename + '/download')
    result = {}
    for link in links:
        candidate = valid_candidate(link.replace('\\/', '/'), arch=arch)
        if candidate:
            candidate['publisher_metadata'] = publisher_metadata(text, candidate['filename'])
            result[candidate['filename']] = candidate
    return list(result.values())

def fetch_catalog(url):
    request = urllib.request.Request(url, headers={'User-Agent': 'StockFirmwareCompatibilityAudit/1.0'})
    with urllib.request.urlopen(request, timeout=45) as response:
        data = response.read(MAX_PAGE + 1)
        if len(data) > MAX_PAGE:
            raise ValueError('Catalog too large')
        return response.status, data.decode('utf-8', errors='replace')


def discover(arch='a64'):
    if arch not in PATTERNS:
        raise ValueError('Unsupported Lineage userspace architecture')
    found, attempts = {}, []
    for url in CATALOGS:
        try:
            status, text = fetch_catalog(url)
            candidates = candidates_from_page(text, arch=arch)
            attempts.append({'catalog': url, 'status': status, 'matches': len(candidates)})
            for candidate in candidates:
                previous = found.get(candidate['filename'])
                if previous and previous.get('publisher_metadata') and not candidate.get('publisher_metadata'):
                    candidate['publisher_metadata'] = previous['publisher_metadata']
                found[candidate['filename']] = candidate
        except Exception as error:
            # Catalog URLs contain no secrets; exception bodies/HTML are not emitted.
            attempts.append({'catalog': url, 'error_type': type(error).__name__,
                             'http_status': getattr(error, 'code', None)})
    ordered = sorted(found.values(), key=lambda item: (item['date'], item['variant'] == 'N'), reverse=True)
    return {'project': PROJECT, 'userspace_arch': arch, 'candidates': ordered, 'attempts': attempts,
            'selected': ordered[0] if ordered else None,
            'scope': 'Public unofficial upstream catalog discovery, NOT device compatibility or image authenticity proof'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--arch', choices=tuple(PATTERNS), default='a64')
    args = parser.parse_args()
    result = discover(arch=args.arch)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('x') as output:
        json.dump(result, output, indent=2)
        output.write('\n')
    public = {'selected': result['selected'],
              'candidate_count': len(result['candidates']), 'attempts': result['attempts']}
    message = json.dumps(public, separators=(',', ':'))
    print('::notice title=Lineage base discovery::' + message)
    if not result['selected']:
        raise SystemExit('No matching publisher catalog entry found; no filename or download URL was guessed.')
