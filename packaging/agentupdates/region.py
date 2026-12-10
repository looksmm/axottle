#!/usr/bin/python3
"""Collect service-specific region evidence from the selected node on demand."""
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import urljoin, urlsplit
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
        self.depth = 0
        self.skip = 0
        self.parts = []
        self.labels = set()

    @property
    def country(self):
        return next(iter(self.labels)) if len(self.labels) == 1 else ''

    def handle_starttag(self, tag, attrs):
        if tag == 'div':
            if self.depth:
                self.depth += 1
            elif {'O3yKUb', 'uU7dJb'}.intersection((dict(attrs).get('class') or '').split()):
                self.depth = 1
                self.parts = []
        if self.depth and tag in ('a', 'script', 'style', 'form'):
            self.skip += 1

    def handle_endtag(self, tag):
        if not self.depth:
            return
        if tag in ('a', 'script', 'style', 'form'):
            self.skip = max(0, self.skip - 1)
        if tag == 'div':
            self.depth -= 1
            if not self.depth:
                value = ' '.join(''.join(self.parts).split())
                if 1 < len(value) < 70 and all(c.isalpha() or c in " .,'’&()-" for c in value):
                    self.labels.add(value)
                self.skip = 0

    def handle_data(self, text):
        if self.depth and not self.skip:
            self.parts.append(text)


def fetch(url, route):
    origin = urlsplit(url).netloc
    for attempt in range(2):
        args = ['/usr/bin/curl', '-q', '-4', '-sS', '--compressed', '--proto', '=https',
                '--connect-timeout', '3', '--max-time', '7', '--max-filesize', '4000000',
                '-A', UA, '-H', 'Accept-Language: en-US,en;q=0.9', *route,
                '--write-out', r'\n%{http_code}\t%{redirect_url}', url]
        try:
            proc = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=9)
        except subprocess.TimeoutExpired:
            return '', 'timeout'
        except OSError:
            return '', 'connection'
        if proc.returncode:
            return '', {5:'dns', 6:'dns', 28:'timeout', 35:'tls', 60:'tls', 63:'too_large'}.get(proc.returncode, 'connection')
        body, _, meta = proc.stdout.rpartition(b'\n')
        code, _, location = meta.partition(b'\t')
        if not re.fullmatch(rb'[1-5][0-9]{2}', code):
            return '', 'unrecognized'
        status = int(code)
        if 300 <= status < 400:
            try:
                to = urlsplit(urljoin(url, location.decode('utf-8', 'replace')))
                if to.hostname in ('consent.google.com','consent.youtube.com'):
                    return '', 'consent'
                if to.hostname == 'www.google.com' and to.path.startswith('/sorry'):
                    return '', 'challenge'
                if attempt == 0 and location and to.scheme == 'https' and to.netloc == origin:
                    url = to.geturl()
                    continue
            except ValueError:
                pass
            return '', 'redirect'
        if status != 200:
            return '', 'http_'+str(status) if status >= 400 else 'unrecognized'
        return body.decode('utf-8', 'replace'), ''
    return '', 'redirect'


def proxy(port):
    return ['--noproxy', '', '--proxy', 'socks5h://127.0.0.1:' + str(port)]


def trace(route):
    page, issue = fetch(TRACE, route)
    if issue:
        return {'trace_issue':issue}
    data = dict(line.split('=', 1) for line in page.splitlines() if '=' in line)
    try:
        addr = ipaddress.ip_address(data['ip'])
        if not addr.is_global or addr.is_multicast:
            raise ValueError('not public')
    except (ValueError, KeyError):
        return {'trace_issue':'unrecognized'}
    loc = data.get('loc', '')
    result = {'ip': str(addr), 'warp': data.get('warp', '') if data.get('warp') in ('on', 'off', 'plus') else ''}
    if re.fullmatch('[A-Z]{2}', loc) and loc != 'XX':
        result['cloudflare'] = loc
    else:
        result['trace_issue'] = 'unrecognized'
    return result


def page_region(url, route):
    html, issue = fetch(url, route)
    if issue:
        return '', issue
    if re.search(r'<title[^>]*>\s*Before you continue', html, re.I):
        return '', 'consent'
    if re.search(r'<form[^>]+(?:id=["\']captcha-form["\']|action=["\'][^"\']*/sorry/)', html, re.I):
        return '', 'challenge'
    if url == GOOGLE:
        footer = GoogleFooter()
        footer.feed(html)
        value = footer.country
    else:
        values = set(re.findall(r'"INNERTUBE_CONTEXT_GL"\s*:\s*"([A-Z]{2})"', html))
        value = next(iter(values)) if len(values) == 1 else ''
    return value, '' if value else 'unrecognized'


def measure(mode):
    route = {'direct': ['--noproxy', '*'], 'warp': INTERFACE, 'psiphon': proxy(1080)}[mode]
    evidence = trace(route)
    if mode == 'warp' and evidence.get('warp') not in ('on', 'plus'):
        route = proxy(40000)
        evidence = trace(route)
        if evidence.get('warp') not in ('on', 'plus'):
            return {'mode': mode, 'trace_issue':evidence.get('trace_issue','warp_unconfirmed'),
                    'google_issue':'warp_unconfirmed', 'youtube_issue':'warp_unconfirmed'}
    row = dict(mode=mode, **evidence)
    with ThreadPoolExecutor(max_workers=2) as pool:
        for name, (value, issue) in zip(('google','youtube'), pool.map(lambda url: page_region(url, route), (GOOGLE, YOUTUBE))):
            row[name+'_issue' if issue else name] = issue or value
    return row


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def listener_owned(address):
    # The helper is deliberately restricted to an existing Xray TCP listener on loopback.
    match = re.fullmatch(r'(?:\[::1\]|(127(?:\.[0-9]{1,3}){3})):([0-9]{1,5})', address)
    if not match or not 1 <= int(match[2]) <= 65535:
        return False
    if match[1] and any(int(o) > 255 for o in match[1].split('.')):
        return False
    result = subprocess.run(['/usr/bin/ss', '-H', '-ltnp', 'sport', '=', ':' + match[2]],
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
        live = listener_owned(target['address'])
        if not live and not job.get('planned_site_ip'):
            report = {'status': 'listener_missing'}
        elif binary.is_file():
            if not live:
                target = dict(target, planned_site_ip=job['planned_site_ip'])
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
    if not job.get('report_issues'):
        rows = [{k:v for k,v in row.items() if not k.endswith('_issue')} for row in rows]
    payload = json.dumps({'id': job['id'], 'rows': rows}).encode()
    with client.open(Request(url, data=payload, headers=headers), timeout=8):
        pass


if __name__ == '__main__':
    poll()
