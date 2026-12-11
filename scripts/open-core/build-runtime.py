#!/usr/bin/env python3
"""Build a test distribution of Core, Engine and Agent from a single Git commit."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import urllib.request
import sys
import tarfile
import tempfile

XRAY_DIGEST = "0b1b532714d140b251c1ac8b10c138cfc4e8614ebdd78ea8589371d81113d2fb"
XRAY_URL = "https://github.com/looksmm/axottle/releases/download/source-xray-v2.0.5/axottle-xray-source-v2.0.5.tar.gz"


def xray_source(work, local):
    archive = local or work / "xray.tar.gz"
    if local is None:
        with urllib.request.urlopen(XRAY_URL, timeout=90) as response, archive.open("xb") as target:
            shutil.copyfileobj(response, target)
    with archive.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != XRAY_DIGEST:
            raise SystemExit("Incorrect Xray source archive SHA-256")
        stream.seek(0)
        with tarfile.open(fileobj=stream) as files:
            files.extractall(work, filter="data")
    return work / "xray-runtime-source"


root = Path(__file__).resolve().parents[2]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("output", type=Path, help="new directory for Linux binaries")
parser.add_argument("--arch", choices=("amd64", "arm64", "both"), default="both")
parser.add_argument("--xray-source", type=Path, help="local copy of the pinned Xray source archive for an offline build")
parser.add_argument("--xray-go", help="path to the exact Go binary specified in the Xray archive")
parser.add_argument("--inputs", type=Path, help="directory made by mirror-inputs.py for a registry-independent build")
args = parser.parse_args()
if args.inputs and not args.xray_source:
    parser.error("--inputs requires a local --xray-source")
out = args.output.resolve()
if out.exists():
    parser.error("output already exists")
out.parent.mkdir(parents=True, exist_ok=True)
revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
label = "source-" + revision[:12]
with tempfile.TemporaryDirectory(prefix="axottle-src-") as work, tempfile.TemporaryDirectory(dir=out.parent) as stage:
    source = Path(work)
    xray = xray_source(Path(stage), args.xray_source)
    build = Path(stage, "build")
    build.mkdir()
    with tempfile.TemporaryFile() as archive:
        subprocess.run(["git", "archive", revision], cwd=root, stdout=archive, check=True)
        archive.seek(0)
        with tarfile.open(fileobj=archive) as files:
            files.extractall(source, filter="data")
    env = dict(os.environ, GOWORK="off", CGO_ENABLED="0")
    goroot = subprocess.check_output(["go", "env", "GOROOT"], cwd=source, text=True).strip()
    go = str(Path(goroot, "bin/go"))
    if args.inputs:
        inputs = args.inputs.resolve(strict=True)
        env.update(AXOTTLE_BUILD_INPUTS=str(inputs), PATH=str(Path(go).parent) + os.pathsep + env["PATH"],
                   GOTOOLCHAIN="local", GOENV="off", GOFLAGS="", GOSUMDB="off", GONOPROXY="", GOPRIVATE="",
                   GOPROXY=(inputs / "go").as_uri(), GOMODCACHE=str(Path(stage, "panel-modules")))
    subprocess.run([sys.executable, "scripts/open-core/build-ui.py"], cwd=source, env=env, check=True)
    info = json.loads((xray / "build-info.json").read_text())
    xenv = dict(env, GOENV="off", GOFLAGS="", GOTOOLCHAIN="local", GOSUMDB="off", GOPROXY=(xray / "proxy").as_uri(),
                GOPRIVATE="", GONOPROXY="", GOMODCACHE=str(Path(stage, "xray-modules")))
    xgo = str(Path(args.xray_go).resolve(strict=True)) if args.xray_go else go
    if not args.xray_go:
        # Go selects the pinned toolchain from its local cache or downloads it online.
        select_env = dict(os.environ, GOWORK="off", GOTOOLCHAIN="go" + info["go"])
        if args.inputs:
            select_env["GOPROXY"] = "off"
        xroot = subprocess.check_output([go, "env", "GOROOT"], cwd=xray, env=select_env, text=True).strip()
        xgo = str(Path(xroot, "bin/go"))
    if subprocess.check_output([xgo, "env", "GOVERSION"], cwd=xray, env=xenv, text=True).strip() != "go" + info["go"]:
        raise SystemExit("Xray requires Go " + info["go"])
    shutil.copytree(xray / "licenses", build / "licenses" / "xray")
    metadata = {"commit": revision, "version": label, "xray": {"module": info["xray_module"], "source": XRAY_URL,
                "source_sha256": XRAY_DIGEST, "go": info["go"]}, "sha256": {}}
    for arch in (("amd64", "arm64") if args.arch == "both" else (args.arch,)):
        target = build / ("linux-" + arch)
        target.mkdir()
        subprocess.run([xgo, "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-o", str(target / "xray"),
                        "github.com/xtls/xray-core/main"], cwd=xray, env=dict(xenv, GOOS="linux", GOARCH=arch), check=True)
        for cmd in ("axottle-core", "axottle-engine", "axottle-agent"):
            pkg = "github.com/looksmm/axottle/internal/version."
            flags = f"-X {pkg}Version={label} -X {pkg}Commit={revision}"
            if cmd == "axottle-core":
                flags += f" -X {pkg}EngineRequired=source"
            binary = target / cmd
            subprocess.run(
                ["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags", flags, "-o", str(binary), "./cmd/" + cmd],
                cwd=source, env=dict(env, GOOS="linux", GOARCH=arch), check=True,
            )
        for binary in sorted(target.iterdir()):
            with binary.open("rb") as stream:
                metadata["sha256"][str(binary.relative_to(build))] = hashlib.file_digest(stream, "sha256").hexdigest()
    (build / "build.json").write_text(json.dumps(metadata, indent=2) + "\n")
    build.rename(out)
print(f"{label} → {out}")
