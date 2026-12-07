#!/usr/bin/python3
"""Measure public IPv4 region from the node, only when requested by its panel."""
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import sys
from urllib.request import build_opener, HTTPRedirectHandler, Request

GOOGLE = 'https://www.google.com/?hl=en'
YOUTUBE = 'https://www.youtube.com/'
TRACE = 'https://www.cloudflare.com/cdn-cgi/trace'
UA = ('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 '
      '(KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36')
INTERFACE = ['--noproxy', '*', '--interface', 'if!warp']


class GoogleFooter(HTMLParser):
    def __init__(self):
        super().__init__()
        self.country = ''
        self.capture = False

    def handle_starttag(self, tag, attrs):
        classes = dict(attrs).get('class', '').split()
        if tag == 'div' and {'O3yKUb', 'uU7dJb'}.intersection(classes):
            self.capture = True

    def handle_endtag(self, tag):
        if tag == 'div':
            self.capture = False

    def handle_data(self, text):
        value = text.strip()
        if self.capture and 1 < len(value) < 70 and all(c.isalpha() or c in " .,'’&()-" for c in value):
            self.country = value


def fetch(url, route):
    args = ['/usr/bin/curl', '-q', '-4', '-fsS', '--compressed', '--proto', '=https',
            '--connect-timeout', '3', '--max-time', '7', '--max-filesize', '4000000',
            '-A', UA, '-H', 'Accept-Language: en-US,en;q=0.9', *route, url]
    try:
        proc = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=9)
    except (OSError, subprocess.TimeoutExpired):
        return ''
    return proc.stdout.decode('utf-8', 'replace') if proc.returncode == 0 else ''


def proxy(port):
    return ['--noproxy', '', '--proxy', 'socks5h://127.0.0.1:' + str(port)]


def trace(route):
    data = dict(line.split('=', 1) for line in fetch(TRACE, route).splitlines() if '=' in line)
    try:
        addr = ipaddress.ip_address(data['ip'])
        if not addr.is_global:
            return {}
    except (ValueError, KeyError):
        return {}
    return {'ip': str(addr), 'cloudflare': data.get('loc', '') if re.fullmatch('[A-Z]{2}', data.get('loc', '')) else '',
            'warp': data.get('warp', '') if data.get('warp') in ('on', 'off', 'plus') else ''}


def measure(mode):
    route = {'direct': ['--noproxy', '*'], 'warp': INTERFACE, 'psiphon': proxy(1080)}[mode]
    evidence = trace(route)
    if mode == 'warp' and evidence.get('warp') not in ('on', 'plus'):
        route = proxy(40000)
        evidence = trace(route)
        if evidence.get('warp') not in ('on', 'plus'):
            return {'mode': mode}
    with ThreadPoolExecutor(max_workers=2) as pool:
        google, youtube = pool.map(lambda url: fetch(url, route), (GOOGLE, YOUTUBE))
    footer = GoogleFooter()
    footer.feed(google)
    match = re.search(r'"INNERTUBE_CONTEXT_GL"\s*:\s*"([A-Z]{2})"', youtube)
    return dict(mode=mode, **evidence, google=footer.country, youtube=match[1] if match else '')


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def listener_owned(address):
    # The helper is deliberately restricted to an existing Xray TCP listener.
    match = re.fullmatch(r'(?:\[::1\]|127\.0\.0\.1):([0-9]{1,5})', address)
    if not match or not 1 <= int(match[1]) <= 65535:
        return False
    result = subprocess.run(['/usr/bin/ss', '-H', '-ltnp', 'sport', '=', ':' + match[1]],
                            capture_output=True, text=True, timeout=3, check=True)
    for line in result.stdout.splitlines():
        fields = line.split(None, 5)
        if len(fields) == 6 and fields[3] == address:
            owners = re.findall(r'\("([^"]+)",pid=', fields[5])
            return bool(owners) and all(n in ('rw-core','xray') for n in owners)
    return False


def poll_reality(client, url, headers):
    with client.open(Request(url, headers=headers), timeout=5) as response:
        if response.status == 204:
            return
        job = json.loads(response.read(2048))
    if not re.fullmatch(r'[0-9a-f]{32}', job.get('id', '')):
        return
    target = job['target']
    report = {'status': 'worker_missing'}
    binary = Path(__file__).resolve().with_name('reality-probe')
    try:
        if not listener_owned(target['address']):
            report = {'status': 'listener_missing'}
        elif binary.is_file():
            proc = subprocess.run([str(binary)], input=json.dumps(target), capture_output=True,
                                  text=True, timeout=11, check=True)
            report = json.loads(proc.stdout)
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    payload = json.dumps({'id': job['id'], **report}).encode()
    with client.open(Request(url, data=payload, headers=headers), timeout=6):
        pass


def poll():
    # The installer owns both modules. Isolated Python excludes cwd and user packages.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import update
    endpoint, _, _ = update.identity()
    identity = json.loads((update.STATE / 'state.json').read_text())
    aid = identity.get('agent_id') or identity['id']
    url = endpoint.split('/agent-policy/v1/')[0] + '/agent-policy/v1/region/' + aid
    headers = {'Authorization': 'Bearer ' + identity['auth_token'], 'Content-Type': 'application/json'}
    client = build_opener(NoRedirect)
    try:
        poll_reality(client, url.replace('/v1/region/', '/v1/local-reality/'), headers)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        pass  # Older panels still serve ordinary region checks.
    with client.open(Request(url, headers=headers), timeout=8) as response:
        if response.status == 204:
            return
        job = json.loads(response.read(300))
    if not re.fullmatch(r'[0-9a-f]{32}', job.get('id', '')):
        return
    with ThreadPoolExecutor(max_workers=3) as pool:
        rows = list(pool.map(measure, ('direct', 'warp', 'psiphon')))
    payload = json.dumps({'id': job['id'], 'rows': rows}).encode()
    with client.open(Request(url, data=payload, headers=headers), timeout=8):
        pass


if __name__ == '__main__':
    poll()
