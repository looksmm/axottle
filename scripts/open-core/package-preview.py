#!/usr/bin/env python3
"""Package a tested source distribution and its rebuild inputs for the fork's preview channel."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile

root = Path(__file__).resolve().parents[2]


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def add(tar, source, name):
    if source.is_symlink() or not source.is_file():
        raise ValueError(f"Expected regular file {name}")
    item = tar.gettarinfo(str(source), arcname=name)
    item.uid = item.gid = item.mtime = 0
    item.uname = item.gname = ""
    with source.open("rb") as stream:
        tar.addfile(item, stream)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("build", "inputs", "xray_source", "output"):
        parser.add_argument(key, type=Path)
    args = parser.parse_args()
    meta = json.loads((args.build / "build.json").read_text())
    branch = "refs/heads/axottle/independent-source"
    revision = subprocess.check_output(["git", "rev-parse", branch], cwd=root, text=True).strip()
    if revision != meta["commit"] or subprocess.check_output(["git","rev-parse","HEAD"], cwd=root,text=True).strip() != revision:
        raise ValueError("Build and branch revisions differ")
    if digest(args.xray_source) != meta["xray"]["source_sha256"]:
        raise ValueError("Unexpected Xray source digest")
    if args.output.exists():
        parser.error("output already exists")
    args.output.parent.mkdir(exist_ok=True, parents=True)
    label = "axottle-" + meta["version"]
    with tempfile.TemporaryDirectory(dir=args.output.parent) as tmp:
        stage = Path(tmp) / "publish"
        stage.mkdir()
        bundle = Path(tmp) / "axottle.bundle"
        subprocess.run(["git", "bundle", "create", str(bundle.resolve()), branch], cwd=root, check=True)
        subprocess.run(["git", "bundle", "verify", str(bundle.resolve())], cwd=root, check=True, stdout=subprocess.DEVNULL)
        with tarfile.open(stage / (label + "-rebuild.tar.gz"), "w:gz", compresslevel=1) as archive:
            add(archive, bundle, "axottle.bundle")
            add(archive, args.xray_source, "axottle-xray-source-v2.0.5.tar.gz")
            add(archive, root / "docs/source-runtime.md", "README.md")
            for file in sorted(args.inputs.rglob("*")):
                if file.is_dir() and not file.is_symlink():
                    continue
                rel = file.relative_to(args.inputs)
                if not ((rel.parts[0] == "go" and file.suffix in {".info", ".mod", ".zip"}) or
                        (len(rel.parts) == 2 and rel.parts[0] == "npm" and re.fullmatch(r"[a-f0-9]{128}\.tgz", file.name))):
                    raise ValueError("Unexpected file in dependency mirror: " + str(rel))
                add(archive, file, str(Path("inputs") / rel))
        for arch in ("linux-amd64", "linux-arm64"):
            # Per-node updates transfer only the Agent. It is covered by the same signed manifest.
            standalone = stage / (label + "-agent-" + arch)
            shutil.copyfile(args.build / arch / "axottle-agent", standalone)
            if digest(standalone) != meta["sha256"][arch + "/axottle-agent"]:
                raise ValueError("Standalone Agent does not match the build manifest")
            with tarfile.open(stage / (label + "-" + arch + ".tar.gz"), "w:gz", compresslevel=5) as archive:
                for binary in ("axottle-core", "axottle-engine", "axottle-agent", "xray"):
                    file = args.build / arch / binary
                    if digest(file) != meta["sha256"][arch + "/" + binary]:
                        raise ValueError("Binary does not match build manifest")
                    add(archive, file, binary)
                for file in sorted((args.build / "licenses").rglob("*")):
                    if file.is_file():
                        add(archive, file, str(file.relative_to(args.build)))
                add(archive, root / "packaging/source-agent/install.sh", "install-agent.sh")
                add(archive, root / "packaging/source-agent/update.py", "update.py")
                add(archive, root / "packaging/fork/release.pub", "release.pub")
                for unit in ("network-locks.conf", "axottle-source-update.service", "axottle-source-update.timer", "axottle-source-agent.service", "axottle-source-health.timer", "axottle-source-health.service", "axottle-source-network.service"):
                    add(archive, root / "packaging/source-agent" / unit, "systemd/" + unit)
                add(archive, args.build / "build.json", "build.json")
                add(archive, root / "LICENSE", "LICENSE")
                add(archive, root / "docs/source-runtime.md", "README.md")
        sums = "".join(f"{digest(file)}  {file.name}\n" for file in sorted(stage.iterdir()))
        (stage / "SHA256SUMS").write_text(sums)
        stage.rename(args.output)


if __name__ == "__main__":
    main()
