#!/usr/bin/python3
"""Install one signed Agent binary on an enrolled node. Run from the systemd timer."""

import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError
from urllib.request import build_opener, HTTPRedirectHandler, Request

BASE = Path('/usr/local/lib/axottle-source')
CURRENT = BASE / 'current'
JOURNAL = BASE / 'update-state.json'
INSTALL_LOCK = Path('/run/lock/axottle-source-install.lock')
SERVICE = 'axottle-source-agent.service'
USER = 'axottle-source-agent'
ARCH = {'aarch64': 'arm64', 'x86_64': 'amd64'}.get(platform.machine())
VERSION = r'source-[a-f0-9]{12}'
REFERENCE = rf'(?:releases/{VERSION}|agent-releases/{VERSION}/{VERSION})'
WORKER = Path(__file__).resolve()
LIMIT = 64 << 20


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def rpc(action, payload):
    """Only this subprocess reads enrollment state. It runs under the Agent account."""
    state = json.loads(Path('/var/lib/axottle-source-agent/agent.json').read_text())
    origin = (BASE / 'panel-origin').read_text().strip()
    if state['panel'].rstrip('/') != origin:
        raise ValueError('panel identity changed')
    req = Request(
        origin + '/agent/v1/update/' + action,
        data=json.dumps(payload).encode(),
        headers={'Authorization': 'Bearer ' + state['key'], 'Content-Type': 'application/json'},
    )
    with build_opener(NoRedirect).open(req, timeout=12) as res:
        if res.status == 204:
            return {}
        if res.status != 200:
            raise ValueError('unexpected update response')
        return json.loads(res.read(4096))


def call(action, payload):
    res = subprocess.run(
        ['runuser', '-u', USER, '--', '/usr/bin/python3', '-I', str(WORKER), action],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        timeout=18,
    )
    if res.returncode:
        raise RuntimeError('panel did not acknowledge ' + action)
    return json.loads(res.stdout)


def sync_dir(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_json(data):
    with tempfile.NamedTemporaryFile('w', dir=BASE, delete=False) as out:
        json.dump(data, out)
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name, JOURNAL)
    sync_dir(BASE)


def select(ref):
    if not re.fullmatch(REFERENCE, ref):
        raise ValueError('unknown installation reference')
    with tempfile.TemporaryDirectory(dir=BASE) as td:
        link = Path(td) / 'current'
        link.symlink_to(ref)
        link.replace(CURRENT)
        sync_dir(BASE)


def command(*args, timeout=15):
    return subprocess.check_output(
        args, timeout=timeout, stderr=subprocess.DEVNULL, text=True
    ).strip()


def binary_label(binary):
    return command('runuser', '-u', USER, '--', str(binary), 'version')


def running(binary):
    pid = command('systemctl', 'show', '-p', 'MainPID', '--value', SERVICE)
    if not pid.isdecimal() or int(pid) <= 1:
        return None
    try:
        return pid if os.path.samefile('/proc/' + pid + '/exe', binary) else None
    except FileNotFoundError:
        return None  # The service exited between MainPID and /proc.


def healthy(binary, label):
    end = time.monotonic() + 55
    observed = None
    while time.monotonic() < end:
        try:
            pid = running(binary)
            observation = command(
                'runuser',
                '-u',
                USER,
                '--',
                'head',
                '-c',
                '128',
                '/run/axottle-source-agent/heartbeat',
                timeout=2,
            )
            if pid and observation == pid + ' ' + label:
                if observed == pid:
                    return True
                observed = pid
            else:
                observed = None
        except (OSError, subprocess.SubprocessError):
            observed = None
        time.sleep(2)
    return False


def fetch(url, dest, limit):
    with build_opener(NoRedirect).open(url, timeout=20) as res, dest.open('xb') as out:
        if res.status != 200:
            raise ValueError('release unavailable')
        remaining = limit
        while chunk := res.read(min(remaining + 1, 1 << 20)):
            remaining -= len(chunk)
            if remaining < 0:
                raise ValueError('release exceeds size limit')
            out.write(chunk)
        out.flush()
        os.fsync(out.fileno())


def digest(path):
    with path.open('rb') as src:
        h = hashlib.sha256()
        for block in iter(lambda: src.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


class IntegrityError(ValueError):
    pass


def prepare(target):
    origin = (BASE / 'panel-origin').read_text().strip()
    url = f'{origin}/agent/v1/releases/{target}/'
    full = (CURRENT / 'systemd').resolve().parent
    if full.parent != BASE / 'releases' or not re.fullmatch(VERSION, full.name):
        raise ValueError('full installation missing')
    parent = BASE / 'agent-releases' / full.name
    parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    name = f'axottle-{target}-agent-linux-{ARCH}'
    final = parent / target
    with tempfile.TemporaryDirectory(dir=parent) as tmp:
        stage = Path(tmp)
        for file, limit in [('SHA256SUMS', 16384), ('SHA256SUMS.sig', 1024)]:
            fetch(url + file, stage / file, limit)
        try:
            command(
                'openssl',
                'dgst',
                '-sha256',
                '-verify',
                str(full / 'release.pub'),
                '-signature',
                str(stage / 'SHA256SUMS.sig'),
                str(stage / 'SHA256SUMS'),
            )
        except subprocess.CalledProcessError as e:
            raise IntegrityError('invalid signature') from e
        hashes = [
            line[:64]
            for line in (stage / 'SHA256SUMS').read_text().splitlines()
            if re.fullmatch('[a-f0-9]{64}  ' + re.escape(name), line)
        ]
        if len(hashes) != 1:
            raise IntegrityError('missing or ambiguous checksum')
        if final.exists():
            if digest(final / 'axottle-agent') != hashes[0]:
                raise IntegrityError('cached binary checksum mismatch')
        else:
            binary = stage / 'axottle-agent'
            fetch(url + name, binary, LIMIT)
            if digest(binary) != hashes[0]:
                raise IntegrityError('binary checksum mismatch')
            binary.chmod(0o755)
            # Keep systemd units, the Xray executable and updater from the full
            # installation. Existing custom ExecStart flags continue to work.
            for f in ('systemd', 'xray', 'release.pub', 'update.py'):
                (stage / f).symlink_to(full / f)
            stage.chmod(0o755)
            if binary_label(binary) != target:
                raise IntegrityError('binary reports a different build')
            sync_dir(stage)
            stage.rename(final)
            sync_dir(parent)
    return str(final.relative_to(BASE))


def restart():
    command('systemctl', 'restart', SERVICE, timeout=45)


def result(j, state, reason):
    j.update(state=state, reason=reason)
    atomic_json(j)


def reconcile(j):
    old, new = j['old'], j['new']
    ref = os.readlink(CURRENT)
    if ref not in (old, new):
        result(j, 'failed', 'local_state')
        return
    if j['state'] == 'switching':
        if ref == old:
            select(new)
        try:
            if not running(CURRENT / 'axottle-agent'):
                restart()
            if healthy(CURRENT / 'axottle-agent', j['target']):
                result(j, 'done', '')
                return
        except (OSError, subprocess.SubprocessError):
            pass
        result(j, 'restoring', 'health')
    # A failed restart or interrupted rollback always restores the same origin.
    select(old)
    try:
        restart()
        restored = healthy(CURRENT / 'axottle-agent', j['previous'])
    except (OSError, subprocess.SubprocessError):
        restored = False
    result(j, 'rolled_back' if restored else 'rollback_failed', 'health')


def run():
    if not ARCH:
        raise ValueError('unsupported architecture')
    with INSTALL_LOCK.open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        if JOURNAL.exists():
            j = json.loads(JOURNAL.read_text())
        else:
            job = call('poll', {'arch': ARCH})
            if not job:
                return
            if not re.fullmatch(r'[A-Za-z0-9_-]{20,96}', job['id']) or not all(
                re.fullmatch(VERSION, job[k]) for k in ('previous', 'target')
            ):
                raise ValueError('invalid update assignment')
            j = {k: job[k] for k in ('id', 'previous', 'target')}
            try:
                j['old'] = os.readlink(CURRENT)
                if (
                    not re.fullmatch(REFERENCE, j['old'])
                    or binary_label(CURRENT / 'axottle-agent') != j['previous']
                    or not running(CURRENT / 'axottle-agent')
                ):
                    raise ValueError('installed version changed')
                j['new'] = prepare(j['target'])
                result(j, 'switching', '')
            except IntegrityError:
                result(j, 'failed', 'integrity')
            except (HTTPError, OSError):
                result(j, 'failed', 'download')
            except (ValueError, subprocess.SubprocessError):
                result(j, 'failed', 'local_state')
        if j['state'] in ('switching', 'restoring'):
            reconcile(j)
        receipt = {k: j[k] for k in ('id', 'state', 'reason')}
        try:
            call('result', receipt)
        except RuntimeError:
            # The acknowledgement may have arrived just before a disconnect.
            # Only discard our receipt if the panel explicitly has no matching job.
            assigned = call('poll', {'arch': ARCH})
            if assigned.get('id') == j['id']:
                raise
        JOURNAL.unlink()
        sync_dir(BASE)


if __name__ == '__main__':
    if len(sys.argv) == 2 and sys.argv[1] in ('poll', 'result') and os.geteuid() != 0:
        print(json.dumps(rpc(sys.argv[1], json.load(sys.stdin))))
    elif len(sys.argv) == 1 and os.geteuid() == 0:
        run()
    else:
        sys.exit(2)
