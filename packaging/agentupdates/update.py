#!/usr/bin/python3
"""Check this enrolled node's opt-in and upgrade only a verified official Agent."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, Request

STATE = Path('/var/lib/axottle-agent')
LOCAL = Path('/var/lib/axottle-agent-schedule')
BINARY = Path('/opt/axottle-agent/bin/axottle-agent')
SERVICE = 'axottle-agent.service'
MANAGER_VERSION = '2026.12.14'
RUNTIME = 'v1.3.23'
RUNTIME_SHA256 = {
    'amd64':'c73b2e64113e5d5b755dded567aeb508f60775497c32629e1f9dd8f46e8afdb2',
    'arm64':'c4277e7500f94a8ec416f470230f2b6d7b3013400b2b00e3a4e61283dfaa09f5',
}
FORK_RELEASES = 'https://github.com/looksmm/axottle/releases/download/'
PUBLIC_KEY = '/etc/axottle-agent/looksmm-release.pub'
REPO = 'Axottle/axottle-agent-releases'
API = 'https://api.github.com/repos/' + REPO + '/releases/'
GITHUB = {'api.github.com', 'github.com', 'release-assets.githubusercontent.com', 'objects.githubusercontent.com'}
MAX = 160 << 20
VERSION = re.compile(r'v?(0|[1-9]\d{0,7})\.(0|[1-9]\d{0,7})\.(0|[1-9]\d{0,7})')
ARCH = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())


class ScheduleError(RuntimeError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def version(s):
    m = VERSION.fullmatch(s or '')
    if not m:
        raise ValueError('unsupported Agent version')
    return tuple(map(int, m.groups()))


def download(url, hosts, state=None, proof=None):
    def allowed(u):
        a = urlsplit(u)
        return a.scheme == 'https' and a.hostname in hosts and not a.username and not a.password
    class Redirect(HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            if not allowed(newurl) or (proof and newurl != url):
                raise ValueError('unexpected redirect')
            return super().redirect_request(req, fp, code, msg, headers, newurl)
    if not allowed(url):
        raise ValueError('unexpected download source')
    headers = {'User-Agent':'Axottle-node-update/1'}
    if state: headers['X-Axottle-Update-State'] = state
    if proof:
        headers['X-Axottle-Update-Proof'] = proof
        headers['X-Axottle-Manager-Version'] = MANAGER_VERSION
        if Path('/etc/systemd/system/timers.target.wants/axottle-region.timer').is_file(): headers['X-Axottle-Region-Check']='1'
        if WARP_HOOK.is_file(): headers['X-Axottle-Warp-Hook']='1'
    return build_opener(Redirect).open(Request(url,headers=headers),timeout=20)


def document(url, hosts, proof=None, state=None):
    with download(url, hosts, state, proof) as response:
        data = response.read((1 << 20) + 1)
    if len(data) > 1 << 20:
        raise ValueError('metadata too large')
    return json.loads(data)


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def release(tag):
    part = 'tags/v' + '.'.join(map(str, version(tag or RUNTIME)))
    data = document(API + part, GITHUB)
    v = data['tag_name']
    version(v)
    if data['draft'] or data['prerelease'] or version(tag or RUNTIME) != version(v):
        raise ValueError('not the requested stable release')
    name = 'axottle-agent-linux-' + ARCH
    url = 'https://github.com/' + REPO + '/releases/download/' + v + '/' + name
    asset, = [a for a in data['assets'] if a['name'] == name and a['browser_download_url'] == url]
    checksum = asset.get('digest') or ''
    if not re.fullmatch(r'sha256:[a-f0-9]{64}', checksum) or not 0 < asset['size'] <= MAX:
        raise ValueError('missing release integrity metadata')
    if v == RUNTIME and RUNTIME_SHA256.get(ARCH) != checksum[7:]:
        raise ScheduleError('integrity','runtime checksum differs from fork approval')
    return v, checksum[7:], url, asset['size']


def identity():
    state = json.loads((STATE / 'state.json').read_text())
    aid = state.get('agent_id') or state.get('id')
    if not isinstance(aid,str) or not re.fullmatch(r'ag_[a-zA-Z0-9_-]{1,70}',aid):
        raise ValueError('node enrollment missing')
    env = Path('/etc/axottle-agent/agent.env').read_text().splitlines()
    base, = [x.partition('=')[2].strip().strip('"').strip("'").rstrip('/') for x in env if x.startswith('AXE_URL=')]
    u = urlsplit(base)
    if u.scheme != 'https' or not u.hostname or u.username or u.password or u.query or u.fragment or u.path:
        raise ValueError('invalid panel URL')
    node, token = state.get('node_id',''), state.get('auth_token','')
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,80}',node) or len(token)<12:
        raise ValueError('incomplete node identity')
    key = hashlib.sha256(('/'.join(('axottle-agent-policy-v1',aid,node,token[:12]))).encode()).hexdigest()
    proof = hashlib.sha256(('/'.join(('axottle-agent-poll-v1',aid,node,token[:12]))).encode()).hexdigest()
    return base + '/agent-policy/v1/' + key, {u.hostname}, proof


def system(*args, check=True):
    return subprocess.run(['systemctl', *args], check=check, capture_output=True, text=True, timeout=30)


def running_binary():
    value = system('show', SERVICE, '--property=MainPID', '--value').stdout.strip()
    if not value.isdecimal() or int(value) <= 1:
        return False
    try:
        return int(value) if os.path.samefile('/proc/' + value + '/exe', BINARY) else False
    except FileNotFoundError:
        return False


def native_busy():
    return (any((STATE / n).exists() for n in ('update.ready.json','update.lock')) or
            system('is-active', '--quiet', 'axottle-agent-updater.service', check=False).returncode == 0)


def atomic_json(path, value):
    with tempfile.NamedTemporaryFile('w', dir=path.parent, delete=False) as f:
        json.dump(value, f); f.flush(); os.fsync(f.fileno())
    os.replace(f.name, path)


def verify_process():
    pid=running_binary()
    for _ in range(15):
        if not pid or pid!=running_binary():
            return False
        time.sleep(1)
    return True


def recover(journal, backup):
    job = json.loads(journal.read_text())
    current = digest(BINARY)
    if current == job['next'] and verify_process():
        atomic_json(LOCAL / 'version.json', job['version'])
    elif current == job['next'] and digest(backup) == job['old'] and not native_busy():
        system('stop', SERVICE)
        os.replace(backup, BINARY)
        system('start', SERVICE)
        if not verify_process():
            raise RuntimeError('previous Agent failed its service check')
        atomic_json(LOCAL / 'failed.json', job['version'])
        print('Previous Agent restored after a failed start.', flush=True)
    elif current == job['old']:
        if not running_binary():
            system('start', SERVICE)
    else:
        raise RuntimeError('Agent changed during update; inspect pending journal')
    backup.unlink(missing_ok=True)
    journal.unlink()


def update_manager(policy):
    target = policy.get('manager_target')
    if not target or version(target) <= version(MANAGER_VERSION):
        return False
    tag = policy.get('manager_tag', '')
    if not re.fullmatch(r'flow-[1-9][0-9]{0,5}', tag):
        raise ValueError('unsupported manager release tag')
    base = FORK_RELEASES + tag + '/looksmm-agent-manager.py'
    installed = Path(__file__).resolve()
    with tempfile.TemporaryDirectory(dir=installed.parent) as temp:
        staged = Path(temp) / 'update.py'
        signature = Path(temp) / 'update.sig'
        for path, url, limit in ((staged, base, 256 << 10), (signature, base + '.sig', 1024)):
            with download(url, GITHUB) as response:
                raw = response.read(limit + 1)
            if not raw or len(raw)>limit: raise ValueError('invalid manager asset size')
            path.write_bytes(raw)
        subprocess.run(['/usr/bin/openssl','dgst','-sha256','-verify',PUBLIC_KEY,
                        '-signature',str(signature),str(staged)],check=True,capture_output=True,timeout=10)
        source = staged.read_text()
        if ("MANAGER_VERSION = '" + target + "'") not in source.splitlines():
            raise ValueError('signed manager version mismatch')
        compile(source,str(installed),'exec')
        current = document(*identity())
        if current.get('manager_target') != target or current.get('manager_tag') != tag:
            return False
        staged.chmod(0o644)
        os.replace(staged,installed)
    return True


# wg-quick's Table=off deliberately preserves the node's main default route.
# Strict reverse-path filtering would therefore reject replies received on warp.
WARP_HOOK = Path('/etc/systemd/system/wg-quick@.service.d/60-axottle-managed-warp.conf')


def prepare_warp_interface(name, config=Path('/etc/wireguard'), proc=Path('/proc/sys/net/ipv4/conf')):
    if not re.fullmatch(r'[a-zA-Z0-9_=+.-]{1,15}', name) or name in ('.','..','all','default'):
        return
    conf = config / (name + '.conf')
    try:
        mode = conf.lstat()
        if not stat.S_ISREG(mode.st_mode) or mode.st_uid != 0 or mode.st_mode & 0o022:
            return
        lines = conf.read_text().splitlines()
    except FileNotFoundError:
        return
    if '# axottle-managed-warp-native-v1' not in lines or not any(re.fullmatch(r'\s*Table\s*=\s*off\s*',line) for line in lines):
        return
    setting = proc / name / 'rp_filter'
    try:
        current = int(setting.read_text().strip())
        global_mode = int((proc/'all'/'rp_filter').read_text().strip())
        if max(current,global_mode) == 1:
            setting.write_text('2\n')
            if setting.read_text().strip() != '2':
                raise RuntimeError('WARP interface filter write did not persist')
            print('Set loose reverse path validation on managed WireGuard interface '+name,flush=True)
    except FileNotFoundError:
        return  # Interface disappeared while the system was changing.


def reconcile_active_warp():
    config = Path('/etc/wireguard')
    if not config.is_dir():
        return
    for interface in Path('/proc/sys/net/ipv4/conf').iterdir():
        prepare_warp_interface(interface.name)


# File hashes travel in the signed manager. Old installations with a region
# timer gain the same diagnostic on their next selected manager update.
REALITY_TAG = 'flow-97'
REALITY_HASHES = {
    'amd64':'cefd4bb1a784091be14f61a2fc9b6656ba6ce96ee20782c3f0af39b0a8266b84',
    'arm64':'ed081437794644e0d8ba6c3312fef0bb55300a12f420b8a3dd7ca8ecd113a789',
}
REGION_TAG = 'flow-30'
REGION_WORKER_SHA = '8bcda41ab4ddd8f04300f6e59380eb514e4ea28ef7515fd4343cfe440bc3ba34'


def setup_reality():
    directory = Path(__file__).resolve().parent
    worker = directory / 'region.py'
    if directory != Path('/usr/local/lib/axottle-agent-schedule') or ARCH not in REALITY_HASHES or not worker.is_file():
        return
    for tag, name, local, expected, limit, mode in (
        (REALITY_TAG, 'axottle-reality-probe-linux-' + ARCH, directory/'reality-probe', REALITY_HASHES[ARCH], 12 << 20, 0o755),
        (REGION_TAG, 'looksmm-region-worker.py', worker, REGION_WORKER_SHA, 64 << 10, 0o644),
    ):
        if local.is_file() and digest(local) == expected:
            continue
        with tempfile.TemporaryDirectory(dir=directory) as tmp:
            stage = Path(tmp)/'download'
            with download(FORK_RELEASES + tag + '/' + name, GITHUB) as res, stage.open('wb') as out:
                data = res.read(limit + 1)
                if len(data) > limit or hashlib.sha256(data).hexdigest() != expected:
                    raise ValueError('invalid signed diagnostic asset')
                out.write(data)
            stage.chmod(mode)
            os.replace(stage, local)


LISTENER_TAG = 'flow-42'
LISTENER_SERVICE = 'axottle-listener-worker.service'


def start_listener(worker, replace=False):
    load = system('show', LISTENER_SERVICE, '-p', 'LoadState', '--value').stdout.strip()
    if load != 'not-found':
        transient = system('show', LISTENER_SERVICE, '-p', 'Transient', '--value').stdout.strip()
        command = system('show', LISTENER_SERVICE, '-p', 'ExecStart', '--value').stdout
        if transient != 'yes' or 'path='+str(worker)+' ;' not in command:
            raise ValueError('socket inventory unit has a different owner')
        if replace or system('is-active', '--quiet', LISTENER_SERVICE, check=False).returncode:
            system('restart', LISTENER_SERVICE)
        return
    endpoint, _, _ = identity()
    origin = endpoint.split('/agent-policy/v1/')[0]
    # The existing scheduler is enabled at boot and recreates the transient
    # read-only service. Nothing writes to the host's /etc from this scheduler.
    subprocess.run(['/usr/bin/systemd-run','--quiet','--collect','--unit='+LISTENER_SERVICE,
                    '--property=Restart=always','--property=RestartSec=5s','--property=UMask=0077',
                    '--property=ProtectSystem=strict','--property=ProtectHome=yes','--property=PrivateTmp=yes',
                    '--property=NoNewPrivileges=yes','--property=ProtectKernelTunables=yes',
                    '--property=ProtectKernelModules=yes','--property=RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6',
                    '--property=CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE',
                    '--setenv=AXE_URL='+origin,str(worker),'serve-listener-inspection'],
                   check=True,capture_output=True,timeout=15)


def setup_listener():
    directory = Path(__file__).resolve().parent
    if directory != Path('/usr/local/lib/axottle-agent-schedule') or ARCH not in RUNTIME_SHA256:
        return
    worker = directory/'listener-worker'
    receipt = directory/'listener-release'
    # Only the legacy scheduler calls this function. The source Agent already
    # collects the same per-socket evidence inside its normal task handler.
    if not running_binary():
        return
    if receipt.is_file() and receipt.read_text().strip() == LISTENER_TAG and worker.is_file():
        start_listener(worker)
        return
    base = FORK_RELEASES + LISTENER_TAG + '/'
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        tmp = Path(tmp)
        for name, limit in [('fork-manifest.json', 8192), ('fork-manifest.sig', 2048)]:
            with download(base+name, GITHUB) as res:
                raw = res.read(limit+1)
            if not raw or len(raw)>limit: raise ValueError('invalid signed manifest')
            (tmp/name).write_bytes(raw)
        subprocess.run(['/usr/bin/openssl','dgst','-sha256','-verify',PUBLIC_KEY,'-signature',str(tmp/'fork-manifest.sig'),str(tmp/'fork-manifest.json')],check=True,capture_output=True,timeout=10)
        m = json.loads((tmp/'fork-manifest.json').read_bytes())
        if m.get('repository')!='looksmm/axottle' or 'flow-'+str(m.get('sequence'))!=LISTENER_TAG:
            raise ValueError('wrong signed release')
        expected = m['native_agent'][ARCH]
        if not re.fullmatch('[a-f0-9]{64}',expected): raise ValueError('invalid worker digest')
        stage=tmp/'worker'
        with download(base+'looksmm-agent-linux-'+ARCH,GITHUB) as res,stage.open('wb') as out:
            size=0
            while chunk:=res.read(256 << 10):
                size+=len(chunk)
                if size>64 << 20: raise ValueError('oversized worker')
                out.write(chunk)
        if digest(stage)!=expected: raise ValueError('worker digest mismatch')
        stage.chmod(0o755)
        os.replace(stage,worker)
        start_listener(worker, replace=True)
        (tmp/'release').write_text(LISTENER_TAG+'\n');os.replace(tmp/'release',receipt)


def run():
    journal, backup = LOCAL / 'pending.json', BINARY.with_name('.axottle-scheduled-previous')
    if journal.exists():
        recover(journal, backup)
        return
    pair = identity()
    policy = document(*pair,state='checking')
    if update_manager(policy):
        return 'manager_staged'
    try:
        setup_reality()
    except (OSError, ValueError):
        print('Local TLS diagnostic package unavailable; will retry next check.', flush=True)
    setup_listener()
    if policy.get('enabled') is not True:
        return 'disabled'
    if not ARCH or native_busy() or not running_binary():
        return 'busy'
    latest, checksum, asset, size = release(None)
    old = digest(BINARY)
    if old == checksum:
        atomic_json(LOCAL / 'version.json', latest)
        return 'current'
    failed = LOCAL / 'failed.json'
    if failed.exists() and json.loads(failed.read_text()) == latest:
        raise ScheduleError('previous_failure','this Agent release previously failed its start check')
    known = LOCAL / 'version.json'
    versions = [policy.get('baseline')]
    if known.exists():
        versions.insert(0,json.loads(known.read_text()))
    if not any(version(v) < version(latest) and release(v)[1] == old for v in dict.fromkeys(versions) if v):
        raise ScheduleError('unverified_local','installed binary is not a verified older official release')
    if shutil.disk_usage(BINARY.parent).free < size + (32 << 20):
        raise ScheduleError('disk_space','insufficient disk space for staging')
    mode = BINARY.lstat()
    if not stat.S_ISREG(mode.st_mode) or mode.st_uid != 0 or mode.st_mode & 0o022:
        raise RuntimeError('unexpected permissions on Agent binary')
    with tempfile.TemporaryDirectory(dir=BINARY.parent) as temp:
        staged = Path(temp) / 'agent'
        with download(asset,GITHUB) as src, staged.open('xb') as f:
            remaining = size
            while remaining:
                chunk = src.read(min(1<<20,remaining))
                if not chunk: raise ValueError('incomplete Agent download')
                f.write(chunk); remaining -= len(chunk)
            if src.read(1): raise ValueError('unexpected Agent size')
            f.flush(); os.fsync(f.fileno())
        if digest(staged) != checksum: raise ScheduleError('integrity','Agent checksum mismatch')
        if document(*pair).get('enabled') is not True or native_busy() or not running_binary() or digest(BINARY) != old:
            return
        os.chmod(staged, stat.S_IMODE(mode.st_mode) & 0o755)
        if backup.exists(): raise RuntimeError('previous rollback file still exists')
        atomic_json(journal,{'old':old,'next':checksum,'version':latest})
        os.link(BINARY,backup)
        try:
            system('stop',SERVICE)
            if native_busy() or digest(BINARY) != old:
                raise RuntimeError('native update in progress')
            os.replace(staged,BINARY)
            # The journal owns recovery even when systemd rejects the new start.
            system('start',SERVICE,check=False)
        finally:
            recover(journal,backup)
        return 'updated' if digest(BINARY)==checksum else 'restored'


if __name__ == '__main__':
    if sys.argv[1:] == ['--setup-reality']:
        setup_reality()
        sys.exit(0)
    if len(sys.argv)==3 and sys.argv[1]=='--warp-up':
        prepare_warp_interface(sys.argv[2])
        sys.exit(0)
    if len(sys.argv)==2 and sys.argv[1]=='--active-warp':
        reconcile_active_warp()
        sys.exit(0)
    if len(sys.argv)!=1:
        sys.exit('unexpected arguments')
    with (LOCAL/'schedule.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        result = 'failed'
        try:
            # Older signed package installs may still lack the wg-quick start hook.
            if not WARP_HOOK.is_file():
                reconcile_active_warp()
            result = run() or 'busy'
        except ScheduleError as e:
            result=e.code
            raise
        except URLError:
            result='network_error'
            raise
        finally:
            try: document(*identity(), state=result)
            except (OSError,ValueError): pass
