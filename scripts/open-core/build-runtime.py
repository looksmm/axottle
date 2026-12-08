#!/usr/bin/env python3
"""Build a test distribution of Core, Engine and Agent from a single Git commit."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

root = Path(__file__).resolve().parents[2]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("output", type=Path, help="new directory for Linux binaries")
parser.add_argument("--arch", choices=("amd64", "arm64", "both"), default="both")
args = parser.parse_args()
out = args.output.resolve()
if out.exists():
    parser.error("output already exists")
out.parent.mkdir(parents=True, exist_ok=True)
revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
label = "source-" + revision[:12]
with tempfile.TemporaryDirectory(prefix="axottle-src-") as work, tempfile.TemporaryDirectory(dir=out.parent) as stage:
    source = Path(work)
    build = Path(stage, "build")
    build.mkdir()
    with tempfile.TemporaryFile() as archive:
        subprocess.run(["git", "archive", revision], cwd=root, stdout=archive, check=True)
        archive.seek(0)
        with tarfile.open(fileobj=archive) as files:
            files.extractall(source, filter="data")
    env = dict(os.environ, GOWORK="off", CGO_ENABLED="0")
    subprocess.run([sys.executable, "scripts/open-core/build-ui.py"], cwd=source, env=env, check=True)
    metadata = {"commit": revision, "version": label, "sha256": {}}
    for arch in (("amd64", "arm64") if args.arch == "both" else (args.arch,)):
        target = build / ("linux-" + arch)
        target.mkdir()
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
            with binary.open("rb") as stream:
                metadata["sha256"][str(binary.relative_to(build))] = hashlib.file_digest(stream, "sha256").hexdigest()
    (build / "build.json").write_text(json.dumps(metadata, indent=2) + "\n")
    build.rename(out)
print(f"{label} → {out}")
