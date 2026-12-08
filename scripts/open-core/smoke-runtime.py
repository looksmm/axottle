#!/usr/bin/env python3
"""Exercise a Linux source build on loopback with an isolated PostgreSQL cluster."""
import argparse
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request


def wait(action, timeout=45):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if result := action():
            return result
        time.sleep(0.25)
    raise RuntimeError("Timed out waiting for the local runtime")


def stop(proc):
    if proc is not None and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=12)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()


def exercise(binaries, root, dsn):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    origin = f"http://127.0.0.1:{port}"
    web = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    def api(path, method="GET", body=None, headers=None, status=200):
        if body is not None and not isinstance(body, bytes):
            body = json.dumps(body).encode()
        request = urllib.request.Request(origin + path, method=method, data=body,
                  headers={"Origin": origin, "Content-Type": "application/json", **(headers or {})})
        try:
            response = web.open(request, timeout=5)
        except urllib.error.HTTPError as err:
            response = err
        with response:
            if response.status != status:
                raise RuntimeError(f"{method} {path}: HTTP {response.status}, expected {status}")
            return response.read()

    env = dict(os.environ, AXOTTLE_HOST="127.0.0.1", AXOTTLE_PORT=str(port), AXOTTLE_PUBLIC_URL=origin,
               AXOTTLE_DB_URL=dsn, AXOTTLE_DATA_DIR=str(root / "state"), AXOTTLE_SECRET_KEY=secrets.token_hex(32),
               AXOTTLE_ENGINE_PATH="/no-external-engine", AXOTTLE_ENGINE_SOCKET="/no-external-socket")
    with (root / "log").open("wb") as log:
        def start(args):
            return subprocess.Popen(args, cwd=binaries, env=env, stdout=log, stderr=log, start_new_session=True)
        core = start([binaries / "axottle-core", "serve"])
        agent = None
        try:
            def ready():
                if core.poll() is not None:
                    raise RuntimeError("Core exited during startup")
                try:
                    return json.loads(api("/health")).get("status") == "ok"
                except (OSError, RuntimeError):
                    return False
            wait(ready, 15)
            login = {"username": "stage", "password": secrets.token_hex(24)}
            token = (root / "state/bootstrap.token").read_text().strip()
            api("/api/v1/setup/admin", "POST", login, {"X-Axottle-Setup-Token": token}, 201)
            api("/api/v1/auth/login", "POST", login)
            project = json.loads(api("/api/v1/projects", "POST", {"name": "Stage"}, status=201))["id"]
            base = "/api/v1/projects/" + project
            graph = b'{"blocks":[{"id":"a","extension":{"sample":1}},{"id":"b"}],"edges":[{"id":"edge","source_block_id":"a","target_block_id":"b"}]}\n'
            path = base + "/flow-archives?name=Bridge"
            revision = json.loads(api(path, "POST", graph, {"X-Axottle-Base-Revision":"0"}, 201))
            api(path, "POST", graph, {"X-Axottle-Base-Revision":"0"}, 200)
            api(path, "POST", graph + b" ", {"X-Axottle-Base-Revision":"1"}, 201)
            api(path, "POST", graph, {"X-Axottle-Base-Revision":"1"}, 409)
            if api(base + "/flow-archives/" + revision["id"] + "/1") != graph:
                raise RuntimeError("Flow export differs from the original bytes")

            invite = json.loads(api(base + "/nodes", "POST", {"name":"Fixture"}, status=201))
            node = base + "/nodes/" + invite["id"]
            state = root / "node.json"
            subprocess.run([binaries / "axottle-agent", "enroll", "--panel", origin, "--state", state],
                           input=invite["enrollment_token"].encode(), env=env, check=True, stdout=log, stderr=log, timeout=15)
            config = root / "xray.json"
            config.write_text('{"log":{"loglevel":"none"},"outbounds":[{"protocol":"freedom","tag":"direct"}]}')
            agent_args = [binaries / "axottle-agent", "serve", "--state", state, "--xray-config", config]
            agent = start(agent_args)
            def current():
                return json.loads(api(base + "/nodes"))["nodes"][0]
            wait(lambda: current()["can_check_xray"])
            for expected in ("valid", "invalid"):
                if expected == "invalid":
                    config.write_text('{"outbounds":[{"protocol":"not-a-real-transport"}]}')
                api(node + "/xray-check", "POST", status=202)
                check = wait(lambda: (v if (v := current().get("xray_check", {})).get("state") == "done" else None))
                if check["result"] != expected or check["sha256"] != hashlib.sha256(config.read_bytes()).hexdigest():
                    raise RuntimeError("Incorrect Xray check result or digest")
            stop(agent)
            stop(core)
            core = start([binaries / "axottle-core", "serve"])
            wait(ready, 15)
            if json.loads(api(base + "/flow-archives"))["flows"][0]["revision"] != 2 or current()["xray_check"]["result"] != "invalid":
                raise RuntimeError("Recorded state did not survive restart")
            print("Passed: Flow import, two revisions, conflict, exact export, agent enrollment, Xray acceptance and rejection, persistence after restart")
        finally:
            stop(agent)
            stop(core)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", type=Path, help="directory with the four Linux binaries")
    args = parser.parse_args()
    binaries = args.binaries.resolve(strict=True)
    if os.getuid() == 0:
        parser.error("run as an ordinary Linux user")
    os.umask(0o077)
    pg = Path(subprocess.check_output(["pg_config", "--bindir"], text=True).strip())
    with tempfile.TemporaryDirectory(prefix="axottle-smoke-") as work:
        root = Path(work)
        pgdata, sock = root / "pgdata", root / "socket"
        sock.mkdir()
        subprocess.run([pg / "initdb", "-D", pgdata, "-A", "trust", "--no-locale"], check=True, stdout=subprocess.DEVNULL)
        ctl = [pg / "pg_ctl", "-D", pgdata, "-w"]
        subprocess.run([*ctl, "-l", root / "pg.log", "-o", f"-h '' -p 19864 -k {sock} -c shared_buffers=24MB", "start"], check=True)
        try:
            exercise(binaries, root, f"postgresql:///postgres?host={sock}&port=19864")
        finally:
            subprocess.run([*ctl, "-m", "fast", "stop"], check=True)


if __name__ == "__main__":
    main()
