#!/usr/bin/env python3
"""Build a release payload and sign it with the maintainer's local Keychain identity."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tarfile
import keyring
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

parser=argparse.ArgumentParser()
parser.add_argument("sequence", type=int)
parser.add_argument("output", type=Path)
args=parser.parse_args()
if not 1<=args.sequence<=999999:
    parser.error("sequence out of range")
args.output.mkdir(exist_ok=True,parents=True)
base="v2.0.5"
rev=subprocess.check_output(["git","rev-parse","HEAD"],text=True).strip()
manifest=dict(repository="looksmm/axottle",sequence=args.sequence,base=base,commit=rev)
package="github.com/looksmm/axottle/internal/"
for arch in ("amd64","arm64"):
    name="axottle-core-linux-"+arch
    binary=args.output/name
    flags=f"-s -w -X {package}version.Version={base} -X {package}version.EngineRequired=true -X {package}version.Commit={rev} -X {package}flowtools.Build={args.sequence}"
    if args.sequence == 1:
        flags += f" -X {package}flowtools.ChannelOnly=true"
    subprocess.run(["go","build","-mod=readonly","-trimpath","-ldflags",flags,"-o",str(binary),"./cmd/axottle-core"],
                   env={**os.environ,"CGO_ENABLED":"0","GOOS":"linux","GOARCH":arch},check=True)
    manifest["linux-"+arch]=hashlib.sha256(binary.read_bytes()).hexdigest()
native_version='looksmm-'+rev[:12]
native=dict(version=native_version)
for arch in ('amd64','arm64'):
    binary=args.output/('looksmm-agent-linux-'+arch)
    flags=f"-s -w -X {package}version.Version={native_version} -X {package}version.Commit={rev}"
    subprocess.run(['go','build','-mod=readonly','-trimpath','-ldflags',flags,'-o',str(binary),'./cmd/axottle-agent'],
                   env={**os.environ,'CGO_ENABLED':'0','GOOS':'linux','GOARCH':arch},check=True)
    native[arch]=hashlib.sha256(binary.read_bytes()).hexdigest()
tools=subprocess.check_output(['go','run','./cmd/axottle-agent-package','node-tools'])
(args.output/'looksmm-node-tools.sh').write_bytes(tools)
native['tools']=hashlib.sha256(tools).hexdigest()
manifest['native_agent']=native
archive=args.output/"fork-bootstrap.tar.gz"
with tarfile.open(archive, "w:gz") as target:
    for name in ("install.sh", "channel.py", "start.sh", "upgrade.sh"):
        target.add(Path(__file__).with_name(name), arcname=name)
manifest["bootstrap_sha256"]=hashlib.sha256(archive.read_bytes()).hexdigest()
agent_dir=Path(__file__).resolve().parents[1]/"agentupdates"
agent_release=json.loads((agent_dir/"release.json").read_text())
agent=(agent_dir/"update.py").read_bytes()
if ("MANAGER_VERSION = '"+agent_release["version"]+"'").encode() not in agent.splitlines() or ("RUNTIME = '"+agent_release["runtime"]+"'").encode() not in agent.splitlines():
    raise ValueError("node package metadata does not match the manager")
installer=subprocess.check_output(["go","run","./cmd/axottle-agent-package"])
manifest["agent_manager"]=dict(**agent_release, sha256=hashlib.sha256(agent).hexdigest(),
                               installer_sha256=hashlib.sha256(installer).hexdigest())
raw=(json.dumps(manifest,sort_keys=True)+"\n").encode()
pem=keyring.get_password("looksmm/axottle release signing","stable-v1")
key=serialization.load_pem_private_key(pem.encode(),password=None)
public=Path(__file__).with_name("release.pub").read_bytes()
if key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)!=public:
    raise ValueError("release key does not match pinned public key")
(args.output/"fork-manifest.json").write_bytes(raw)
(args.output/"fork-manifest.sig").write_bytes(key.sign(raw,padding.PKCS1v15(),hashes.SHA256()))

if agent_release["tag"] == "flow-"+str(args.sequence):
    (args.output/"looksmm-agent-manager.py").write_bytes(agent)
    (args.output/"looksmm-agent-manager.py.sig").write_bytes(key.sign(agent,padding.PKCS1v15(),hashes.SHA256()))
    (args.output/"looksmm-agent-install.sh").write_bytes(installer)

    # The signed node manager pins the exact bytes it installs.
    if ("REGION_TAG = 'flow-" + str(args.sequence) + "'").encode() in agent.splitlines():
        worker=(agent_dir/'region.py').read_bytes()
        if hashlib.sha256(worker).hexdigest().encode() not in agent: raise ValueError('unpinned node worker')
        (args.output/'looksmm-region-worker.py').write_bytes(worker)
    if ("REALITY_TAG = 'flow-" + str(args.sequence) + "'").encode() in agent.splitlines():
        for arch in ('amd64','arm64'):
            output=(args.output/('axottle-reality-probe-linux-'+arch)).resolve()
            subprocess.run(['go','build','-mod=readonly','-trimpath','-buildvcs=false','-ldflags=-s -w -buildid=','-o',str(output),'.'],
                           cwd='cmd/axottle-reality-probe',env={**os.environ,'CGO_ENABLED':'0','GOOS':'linux','GOARCH':arch},check=True)
            if hashlib.sha256(output.read_bytes()).hexdigest().encode() not in agent: raise ValueError('unpinned probe for '+arch)
