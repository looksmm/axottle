#!/usr/bin/python3
"""Root-owned updater for the signed Core of looksmm/axottle. The installed Engine is a pinned dependency."""
import stat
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
from urllib.request import urlopen, Request

LIB = Path("/usr/local/lib/axottle-fork")
STATE = Path("/var/lib/axottle-fork")
TRIGGER = Path("/run/axottle-fork/request")
BASE = "v2.0.5"
RELEASES = "https://github.com/looksmm/axottle/releases"
ARCH = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine())

def local_address():
    env_file = Path("/etc/axottle/axottle.env")
    if env_file.is_file():
        for line in env_file.read_text().splitlines():
            if line.startswith("AXOTTLE_PORT="):
                port = line.partition("=")[2].strip().strip(chr(34) + chr(39))
                if port.isdecimal() and 0 < int(port) <= 65535:
                    return "http://127.0.0.1:" + port
    return "http://127.0.0.1:8080"

ADDRESS = local_address()

def atomic(path, content):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(content.encode())
        f.flush()
        os.fsync(f.fileno())
    os.chmod(f.name, 0o644)
    os.replace(f.name, path)

def state(latest, status):
    atomic(STATE / "status.json", json.dumps(dict(latest=latest, status=status, base=BASE)))

def download(url, destination, limit):
    subprocess.run(["curl","--fail","--silent","--show-error","--location","--proto","=https",
                    "--proto-redir","=https","--max-filesize",str(limit),"--max-time","90",
                    "--retry","2","--output",str(destination),url], check=True)

def manifest(work):
    data, sig = work / "manifest.json", work / "manifest.sig"
    # Fetch the signature for the exact tag announced by the untrusted head.
    # A release replacement or mismatched signature fails verification.
    download(RELEASES+"/latest/download/fork-manifest.json",data,8192)
    item = json.loads(data.read_bytes())
    number = item["sequence"]
    if type(number) is not int or not 1 <= number <= 999999:
        raise ValueError("invalid sequence")
    tag = "flow-"+str(number)
    download(RELEASES+"/download/"+tag+"/fork-manifest.sig",sig,1024)
    subprocess.run(["openssl","dgst","-sha256","-verify",str(LIB/"release.pub"),
                    "-signature",str(sig),str(data)], stdout=subprocess.DEVNULL, check=True)
    if item["repository"]!="looksmm/axottle" or item["base"]!=BASE:
        raise ValueError("incompatible release")
    digest=item["linux-"+ARCH]
    if not re.fullmatch(r"[a-f0-9]{64}",digest):
        raise ValueError("invalid digest")
    return number,tag,digest

def switch(target):
    tmp=STATE/"next"
    tmp.unlink(missing_ok=True)
    tmp.symlink_to(target)
    os.replace(tmp, STATE/"current")

def restart():
    subprocess.run(["systemctl","restart","axottle.service"],check=True,timeout=100)

def healthy(number):
    for attempt in range(40):
        try:
            with urlopen(ADDRESS+"/api/v1/core/status",timeout=2) as r:
                value=json.load(r)
            with urlopen(Request(ADDRESS+"/axottle-assets/flow-tools.js",method="HEAD"),timeout=2) as r:
                version=r.headers.get("X-Axottle-Flow-Build")
            if value.get("status")=="ok" and value.get("version")==BASE and version==str(number):
                return True
        except (OSError,ValueError):
            pass
        time.sleep(1)
    return False

def installed():
    target=os.readlink(STATE/"current")
    # Existing installations may link to the same build by its absolute path.
    prefix = str(STATE) + "/"
    if target.startswith(prefix):
        target = target[len(prefix):]
    if not re.fullmatch(r"core-[1-9][0-9]{0,5}",target):
        raise ValueError("unexpected installed Core")
    return int(target[5:])

def finish(number,previous):
    if not healthy(number):
        switch("core-"+str(previous));restart()
        if not healthy(previous):
            raise RuntimeError("previous Core failed readiness")
        state(number,"rolled_back")
    else:
        state(number,"current")
    (STATE/"transaction.json").unlink()

def requested_build():
    try:
        fd = os.open(TRIGGER, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None  # An explicit administrator CLI apply targets latest.
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("invalid update request")
        data = os.read(fd, 16)
        if not data:
            return None  # Compatibility with the build 1/2 button.
        if not re.fullmatch(rb"[1-9][0-9]{0,5}", data):
            raise ValueError("invalid target build")
        return int(data)
    finally:
        os.close(fd)

def main(action):
    with (STATE/"lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        requested = None
        if action=="apply":
            try:
                requested = requested_build()
            finally:
                TRIGGER.unlink(missing_ok=True)
        tx=STATE/"transaction.json"
        if tx.exists():
            rec=json.loads(tx.read_bytes())
            finish(rec["next"],rec["previous"])
            return
        current=installed()
        with tempfile.TemporaryDirectory(dir=STATE) as folder:
            work=Path(folder)
            try:
                number,tag,digest=manifest(work)
            except Exception:
                state(current,"offline")
                raise
            if number<=current:
                state(current,"current")
                return
            if requested is not None and requested != number:
                state(number, "available")
                return
            if action=="check":
                state(number,"available");return
            state(number,"updating")
            try:
                exe=work/"core"
                download(RELEASES+"/download/"+tag+"/axottle-core-linux-"+ARCH,exe,128<<20)
                checksum=hashlib.sha256()
                with exe.open("rb") as stream:
                    for block in iter(lambda: stream.read(256 * 1024), b""):
                        checksum.update(block)
                if checksum.hexdigest()!=digest:
                    raise ValueError("Core checksum mismatch")
                os.chmod(exe,0o755)
                os.replace(exe,STATE/("core-"+str(number)))
                atomic(tx,json.dumps(dict(previous=current,next=number)))
                switch("core-"+str(number));restart()
                finish(number,current)
            except Exception:
                if tx.exists():
                    switch("core-"+str(current));restart()
                    if healthy(current):
                        state(number,"rolled_back");tx.unlink()
                else:
                    state(number,"failed")
                raise

if __name__=="__main__":
    if len(sys.argv)!=2 or sys.argv[1] not in ("check","apply") or not ARCH:
        sys.exit(2)
    main(sys.argv[1])
