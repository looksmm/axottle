#!/usr/bin/env python3
"""Collect only the Go and npm artifacts named by the source checkout's lockfiles."""
import argparse
import base64
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import urllib.parse
import urllib.request

root = Path(__file__).resolve().parents[2]


def npm_asset(entry, target, cache):
    integrity = entry["integrity"]
    name, encoded = integrity.split("-", 1)
    if name != "sha512" or urllib.parse.urlsplit(entry["resolved"]).netloc != "registry.npmjs.org" or not entry["resolved"].startswith("https://"):
        raise ValueError("unexpected npm registry or checksum")
    raw = base64.b64decode(encoded, validate=True).hex()
    if len(raw) != 128:
        raise ValueError("invalid npm SHA-512")
    local = cache / "_cacache" / "content-v2" / "sha512" / raw[:2] / raw[2:4] / raw[4:]
    path = target / (raw + ".tgz")
    with (local.open("rb") if local.is_file() else urllib.request.urlopen(entry["resolved"], timeout=90)) as src, path.open("xb") as dst:
        shutil.copyfileobj(src, dst)
    with path.open("rb") as src:
        if hashlib.file_digest(src, "sha512").hexdigest() != raw:
            raise ValueError("incorrect npm archive integrity")


def go_proxy(target, workspace):
    for name in ("go.mod", "go.sum"):
        shutil.copyfile(root / name, workspace / name)
    env = dict(os.environ, GOWORK="off")
    cache = Path(subprocess.check_output(["go", "env", "GOMODCACHE"], cwd=workspace, env=env, text=True).strip()) / "cache/download"
    # Go verifies the module hashes against this checkout's go.sum.
    modules = {}
    for line in (workspace / "go.sum").read_text().splitlines():
        module, version, checksum = line.split()
        version, suffix, _ = version.partition("/go.mod")
        modules.setdefault((module, version), {})["GoModSum" if suffix else "Sum"] = checksum
    for (module, version), sums in modules.items():
        cmd = ["go", "mod", "download", "-json", module + "@" + version]
        info = json.loads(subprocess.check_output(cmd, cwd=workspace, env=env))
        if any(sums[key] != info.get(key) for key in sums):
            raise ValueError("Go checksum mismatch for " + module)
        fields = ("Info", "GoMod", "Zip") if "Sum" in sums else ("Info", "GoMod")
        for field in fields:
            item = Path(info[field])
            destination = target / item.relative_to(cache)
            destination.parent.mkdir(exist_ok=True, parents=True)
            shutil.copyfile(item, destination)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    output = parser.parse_args().output.resolve()
    if output.exists():
        parser.error("output already exists")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        work = Path(tmp)
        stage = work / "inputs"
        (stage / "npm").mkdir(parents=True)
        cache = Path(subprocess.check_output(["npm", "config", "get", "cache"], text=True).strip())
        entries = json.loads((root / "web/admin/package-lock.json").read_text())["packages"]
        packages = {v["integrity"]: v for k,v in entries.items() if k and not v.get("inBundle")}
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(lambda entry: npm_asset(entry, stage / "npm", cache), packages.values()))
        go_proxy(stage / "go", work)
        stage.rename(output)
    print("Saved pinned panel npm packages and Go modules to", output)


if __name__ == "__main__":
    main()
