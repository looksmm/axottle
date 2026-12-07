#!/usr/bin/env bash
# The fork's public key is part of this bootstrap's trust root.
axottle_install() (
  set -euo pipefail
  local repository='https://github.com/looksmm/axottle'
  local key_sha='8bd1c225b4dbe11f440fdc90641152d424094a27415cbdc7e7a3bfdccfe64823'
  local installer_sha='3a4934311444337f4595b1694f305567c930648b709983a219edec2336a111b7'
  local artifact= base_installer= arch asset_dir
  local -a options=() elevate=()
  while (( $# )); do
    case "$1" in
      -h|--help)
        cat <<'HELP'
Install the signed looksmm/axottle panel channel on Linux.
Existing Axottle v2.0.5: bash install.sh
Fresh host: bash install.sh --artifact /path/axottle-release-v2.0.5-ARCH.tar.gz
Keep the signed .sha256 and .sha256.sig alongside the archive, and axottle-installer-r1.sh in the same directory (or specify --base-installer PATH).
Other base installer options can follow --. Panel releases come from https://github.com/looksmm/axottle/releases.
HELP
        exit 0 ;;
      --artifact) artifact="${2:?Missing local signed base archive}"; shift 2 ;;
      --base-installer) base_installer="${2:?Missing local base installer}"; shift 2 ;;
      --) shift; options+=("$@"); break ;;
      *) options+=("$1"); shift ;;
    esac
  done
  [[ "$(uname -s)" == Linux ]] || { echo 'Linux with systemd is required.' >&2; exit 1; }
  case "$(uname -m)" in x86_64|amd64) arch=amd64;; aarch64|arm64) arch=arm64;; *) exit 2;; esac
  if (( EUID != 0 )); then elevate=(sudo); fi
  local base=/opt/axottle/bin/axottle
  if ! "${elevate[@]}" test -x "$base"; then
    artifact=${artifact:-"$PWD/axottle-release-v2.0.5-$arch.tar.gz"}
    base_installer=${base_installer:-"$(dirname -- "$artifact")/axottle-installer-r1.sh"}
    for f in "$artifact" "$artifact.sha256" "$artifact.sha256.sig" "$base_installer"; do
      [[ -f "$f" ]] || { echo "Missing base package file: $f (see --help)." >&2; exit 1; }
    done
    # Keep an explicit offline base installation offline, even with extra installer flags.
    for arg in "${options[@]}"; do
      case "$arg" in --artifact*|--repo*|--release*) echo "Cannot override release source." >&2; exit 2;; esac
    done
    [[ "$(sha256sum < "$base_installer" | cut -d' ' -f1)" == "$installer_sha" ]] || { echo 'Base installer checksum mismatch.' >&2; exit 1; }
    local expected
    case "$arch" in amd64) expected=79b0162ded3a48730b7fd364dc0cd91378484948917ced1faf407530d657dbb7;; arm64) expected=57a88e7e1e212f95c47052b271011984e365109d09ba2effb9008b75819a8456;; esac
    [[ "$(sha256sum < "$artifact" | cut -d' ' -f1)" == "$expected" ]] || { echo 'This channel requires the v2.0.5 base for this architecture.' >&2; exit 1; }
    if [[ -t 0 ]] || ( : </dev/tty ) 2>/dev/null; then
      "${elevate[@]}" bash "$base_installer" --artifact "$artifact" "${options[@]}" </dev/tty
    else
      "${elevate[@]}" bash "$base_installer" --artifact "$artifact" "${options[@]}" </dev/null
    fi
  elif (( ${#options[@]} )) || [[ -n "$artifact" || -n "$base_installer" ]]; then
    echo 'Base already installed. Run install.sh without base installer options.' >&2; exit 2
  fi
  if "${elevate[@]}" test -L /var/lib/axottle-fork/current; then
    "${elevate[@]}" systemctl start axottle-fork-check.service
    echo "Channel is active: $repository. Install available releases in Settings → Updates."
    exit 0
  fi
  local temp
  temp=$(mktemp -d)
  trap 'rm -rf -- "$temp"' EXIT
  fetch() { curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-filesize "$3" --connect-timeout 10 --max-time 180 "$1" -o "$2"; }
  fetch "https://raw.githubusercontent.com/looksmm/axottle/flow-3/packaging/fork/release.pub" "$temp/release.pub" 2048
  [[ "$(sha256sum < "$temp/release.pub" | cut -d' ' -f1)" == "$key_sha" ]] || { echo 'Release key mismatch.' >&2; exit 1; }
  fetch "$repository/releases/latest/download/fork-manifest.json" "$temp/fork-manifest.json" 8192
  local seq
  seq=$(python3 - "$temp/fork-manifest.json" <<'PY'
import json,sys
m=json.load(open(sys.argv[1]));n=m["sequence"]
if type(n) is not int or not 3 <= n <= 999999 or m["repository"]!="looksmm/axottle" or m["base"]!="v2.0.5":raise SystemExit("Incompatible release")
print(n)
PY
)
  asset_dir="$repository/releases/download/flow-$seq"
  fetch "$asset_dir/fork-manifest.sig" "$temp/fork-manifest.sig" 1024
  openssl dgst -sha256 -verify "$temp/release.pub" -signature "$temp/fork-manifest.sig" "$temp/fork-manifest.json"
  fetch "$asset_dir/fork-bootstrap.tar.gz" "$temp/bootstrap.tar.gz" 131072
  fetch "$asset_dir/axottle-core-linux-$arch" "$temp/axottle-core-linux-$arch" 134217728
  # The privileged installer consumes a private, root-owned copy and independently
  # verifies the signed Core. Unpack only the four fixed helper files and key.
  "${elevate[@]}" python3 - "$temp" "$arch" "$key_sha" <<'PY'
import hashlib,json,os,shutil,subprocess,sys,tarfile,tempfile
from pathlib import Path
src=Path(sys.argv[1]);arch=sys.argv[2]
with tempfile.TemporaryDirectory() as output:
    root=Path(output)
    for name in ("fork-manifest.json","fork-manifest.sig","release.pub","bootstrap.tar.gz","axottle-core-linux-"+arch):
        shutil.copyfile(src/name,root/name)
    def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
    if digest(root/"release.pub")!=sys.argv[3]:raise SystemExit("Invalid release key")
    subprocess.run(["openssl","dgst","-sha256","-verify",str(root/"release.pub"),"-signature",str(root/"fork-manifest.sig"),str(root/"fork-manifest.json")],check=True)
    m=json.loads((root/"fork-manifest.json").read_bytes())
    if digest(root/"bootstrap.tar.gz")!=m["bootstrap_sha256"]:raise SystemExit("Invalid bootstrap digest")
    with tarfile.open(root/"bootstrap.tar.gz","r:gz") as t:
        for name in ("install.sh","channel.py","start.sh","upgrade.sh"):
            entry=t.getmember(name)
            if not entry.isfile() or entry.size>65536:raise SystemExit("Invalid bootstrap file")
            (root/name).write_bytes(t.extractfile(entry).read())
    subprocess.run(["/bin/sh",str(root/"install.sh"),str(root)],check=True)
PY
)
axottle_install "$@"
