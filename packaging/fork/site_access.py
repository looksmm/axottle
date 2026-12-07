#!/usr/bin/python3
"""Check published files with the credentials of a local Nginx worker (Linux)."""
import errno
import json
import os
from pathlib import Path
import re
import signal
import stat
import sys

BASE = Path("/var/lib/axottle/decoy-sites")
SLUG = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,95}")
FILE = re.compile(r"[a-zA-Z0-9_.-]{1,128}")


def inputs(request):
    slug = request.get("slug", "")
    files = request.get("files", [])
    if not isinstance(slug, str) or (slug and not SLUG.fullmatch(slug)):
        raise ValueError()
    if not isinstance(files, list) or len(files) > 128:
        raise ValueError()
    for name in files:
        if not isinstance(name, str) or len(name) > 240 or any(
            part in (".", "..") or not FILE.fullmatch(part) for part in name.split("/")
        ):
            raise ValueError()
    return slug, list(dict.fromkeys(["index.html", *files]))


def worker():
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            title = (proc / "cmdline").read_bytes().split(b"\0", 1)[0].rstrip()
            if title != b"nginx: worker process":
                continue
            exe = proc / "exe"
            if exe.resolve().name != "nginx" or exe.stat().st_uid != 0:
                continue
            if (proc / "ns/mnt").stat().st_ino != Path("/proc/self/ns/mnt").stat().st_ino:
                continue
            if not os.path.samefile(proc / "root", "/"):
                continue
            fields = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines() if ":" in line)
            uid = int(fields["Uid"].split()[3])
            gid = int(fields["Gid"].split()[3])
            if uid:
                return uid, gid, list(map(int, fields["Groups"].split()))
        except (OSError, KeyError, ValueError):
            continue


def inspect(slug, files):
    # This function only runs after irrevocably dropping the root identity.
    current = BASE / slug / "current"
    path = BASE
    try:
        # Test traversal, even for an x-only parent and a symlinked version.
        for parent in (*reversed(BASE.parents), BASE, *((BASE / slug,) if slug else ())):
            path = parent
            path.stat()
            if not os.access(path, os.X_OK):
                raise PermissionError(errno.EACCES, "search")
        if not slug:
            return {"state": "parent_accessible"}
        path = current
        # The agent publishes a symlink to a direct child of versions.
        target = Path(os.readlink(current))
        resolved = Path(os.path.normpath(current.parent / target))
        if resolved.parent != BASE / slug / "versions":
            return {"state": "unexpected_layout"}
        for path in (resolved.parent, resolved):
            if path.resolve(strict=True) != path:
                return {"state": "unexpected_layout"}
            if not os.access(path, os.X_OK):
                raise PermissionError(errno.EACCES, "search")
        for name in files:
            path = current / name
            resolved_file = path.resolve(strict=True)
            if resolved not in resolved_file.parents:
                return {"state": "unexpected_layout"}
            fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    return {"state": "unexpected_layout"}
            finally:
                os.close(fd)
        return {"state": "readable", "count": len(files)}
    except OSError as err:
        state = {errno.EACCES: "denied", errno.EPERM: "denied", errno.ENOENT: "missing"}.get(err.errno, "unchecked")
        return {"state": state, "path": str(path)}


def main():
    if os.getuid() != 0:
        return {"state": "unchecked"}
    raw = sys.stdin.buffer.read(32769)
    if len(raw) > 32768:
        raise ValueError()
    slug, files = inputs(json.loads(raw))
    credentials = worker()
    if not credentials:
        return {"state": "no_worker"}
    uid, gid, groups = credentials
    os.setgroups(groups)
    os.setresgid(gid, gid, gid)
    os.setresuid(uid, uid, uid)
    answer = inspect(slug, files)
    answer["uid"] = uid
    return answer


if __name__ == "__main__":
    signal.alarm(6)
    try:
        result = main()
    except (ValueError, KeyError, TypeError, AttributeError, OSError, RuntimeError):
        result = {"state": "unchecked"}
    print(json.dumps(result))
