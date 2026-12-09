#!/usr/bin/env bash
# Install or update the fork's node Agent from the signed stable distribution.
set -euo pipefail
umask 077
invitation=${AXE_TOKEN:-}
unset AXE_TOKEN
[[ $EUID = 0 ]] || { echo "Run the node installer as root." >&2; exit 1; }
mode=${1:-install}
order=${2:-}
tag_request=""
if [[ -n "$order" ]]; then
 [[ $mode == --update && $order =~ ^(flow-[1-9][0-9]{0,5})(-(auto|[0-9a-f]{1,16}))?$ ]] || exit 2
 tag_request=${BASH_REMATCH[1]}
fi
case "$mode" in install|--update|--rollback) ;; *) exit 2;; esac
for cmd in curl python3 openssl sha256sum flock systemctl; do command -v "$cmd" >/dev/null || { echo "Missing dependency: $cmd" >&2; exit 1; }; done
case $(uname -sm) in 'Linux x86_64') arch=amd64;; 'Linux aarch64') arch=arm64;; *) echo 'Unsupported operating system or architecture' >&2; exit 1;; esac
base=/opt/axottle-looksmm/native
cfg=/etc/axottle-agent
state=/var/lib/axottle-agent
unit=/etc/systemd/system/axottle-agent.service
ready=/run/axottle-looksmm-agent/ready.json
repo=https://github.com/looksmm/axottle/releases
if [[ -e "$unit" || -L "$unit" ]]; then
 [[ $(readlink "$unit" || :) == "$base/current/axottle-agent.service" ]] || { echo 'Existing Agent service is owned by a different installation.' >&2; exit 1; }
else
 systemctl show --property=Version --value >/dev/null
 loaded=$(systemctl show --property=LoadState --value axottle-agent.service) || [[ $loaded == not-found ]]
 [[ $loaded == not-found ]] || { echo 'An existing system service owns axottle-agent.service.' >&2; exit 1; }
fi
if [[ ! -d "$base" && ( -e "$state/state.json" || -e "$cfg/source-policy.json" ) ]]; then
 echo 'An existing Agent enrollment requires a migration.' >&2; exit 1
fi
install -d -m 0755 "$base" "$base/releases"
work=$(mktemp -d "$base/.install-XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
exec 8>"$base/install.lock"; flock -n 8 || { echo 'Another Agent installation is running.' >&2; exit 1; }
key="$work/release.pub"
cat > "$key" <<'KEY'
@PUBLIC_KEY@
KEY
fetch(){ curl --proto '=https' --proto-redir '=https' -fsSL --retry 2 --connect-timeout 8 --max-time 150 --max-filesize "${3:-65536}" -o "$2" "$1"; }
read_link(){ if [[ -L "$base/$1" ]]; then readlink "$base/$1"; elif [[ -e "$base/$1" ]]; then return 1; fi; }
valid_release(){ [[ $1 =~ ^releases/flow-[1-9][0-9]{0,5}$ && -x "$base/$1/axottle-agent" && -f "$base/$1/SHA256" ]]; }
switch_link(){ ln -s "$2" "$work/link"; mv -Tf "$work/link" "$base/$1"; }
confirm(){
 local target=$1 pid actual
 valid_release "$target" || return 1
 for _ in {1..25}; do
  pid=$(systemctl show -p MainPID --value axottle-agent.service) || return 1
  if [[ $pid =~ ^[1-9][0-9]*$ && -r "$ready" && -e /proc/$pid/exe && /proc/$pid/exe -ef "$base/$target/axottle-agent" ]]; then
   actual=$(sha256sum "/proc/$pid/exe"); actual=${actual%% *}
   if [[ $actual == "$(cat "$base/$target/SHA256")" ]] && python3 - "$pid" "$ready" "$base/$target/VERSION" "$state/state.json" <<'PY'
import json,sys
from pathlib import Path
pid,ready,version,state=sys.argv[1:]
a=json.loads(Path(ready).read_bytes());s=json.loads(Path(state).read_bytes())
raise SystemExit(0 if a['pid']==int(pid) and a['version']==Path(version).read_text().strip() and a['node']==s['node_id'] else 1)
PY
   then return 0; fi
  fi
  sleep 1
 done
 return 1
}
start_release(){ systemctl daemon-reload && systemctl restart axottle-agent.service && confirm "$1"; }
recover(){
 local allow_commit=${1:-yes}
 local target old cur
 read -r target old < "$base/pending"
 valid_release "$target" || return 1; [[ $old == none ]] || valid_release "$old" || return 1
 cur=$(read_link current)
 if [[ $allow_commit == yes && $cur == "$target" ]] && confirm "$target"; then
  if [[ $old != none ]];then switch_link previous "$old";fi
 elif [[ $old != none ]];then
  [[ $cur == "$old" || $cur == "$target" ]] || return 1
  switch_link current "$old" || return 1
  systemctl daemon-reload && systemctl enable axottle-agent.service >/dev/null && start_release "$old" || return 1
 else
  [[ -z "$cur" || $cur == "$target" ]] || return 1
  systemctl disable --now axottle-agent.service >/dev/null 2>&1 || :
  [[ ! -L "$unit" ]] || rm "$unit"
  [[ ! -L "$base/current" ]] || rm "$base/current"
  systemctl daemon-reload
 fi
 rm "$base/pending"
}
if [[ -f "$base/pending" ]]; then recover || { echo 'Previous transaction needs recovery.' >&2; exit 1; }; fi
current=$(read_link current)
[[ -z "$current" ]] || valid_release "$current"
if [[ $mode == --rollback ]];then
 target=$(read_link previous);valid_release "$target" || { echo 'No previous release is installed.' >&2; exit 1; }
else
 if [[ $mode == install ]];then
  [[ ${AXE_URL:-} =~ ^https://[a-zA-Z0-9.-]+(:[0-9]+)?/?$ && ${AXE_NODE_ID:-} =~ ^[a-zA-Z0-9_-]{1,128}$ ]] || { echo 'Use the command from the selected node.' >&2; exit 1; }
  manifest="$repo/download/flow-@SEQUENCE@"
 else
  [[ -n "$current" ]] || { echo 'Agent is not installed.' >&2;exit 1; };manifest="$repo/latest/download"
  if [[ -n "$tag_request" ]];then manifest="$repo/download/$tag_request";fi
 fi
 fetch "$manifest/fork-manifest.json" "$work/manifest"
 tag=$(python3 - "$work/manifest" <<'PYTAG'
import json,sys
n=json.load(open(sys.argv[1]))['sequence']
if type(n)!=int or not 1<=n<=999999: raise SystemExit('Invalid sequence')
print('flow-'+str(n))
PYTAG
 )
 fetch "$repo/download/$tag/fork-manifest.sig" "$work/sig" 4096
 openssl dgst -sha256 -verify "$key" -signature "$work/sig" "$work/manifest" >/dev/null
 python3 - "$work/manifest" "$arch" "$mode" > "$work/metadata" <<'PY'
import json,re,sys
m=json.load(open(sys.argv[1]));a=sys.argv[2];n=m['sequence'];rev=m['commit'];agent=m['native_agent']
if m['repository']!='looksmm/axottle' or type(n)!=int or not 1<=n<=999999 or not re.fullmatch('[a-f0-9]{40}',rev):raise SystemExit('Invalid signed release')
if sys.argv[3]=='install' and (str(n)!='@SEQUENCE@' or rev!='@REVISION@'):raise SystemExit('Release differs from the panel')
digest=agent[a]; tools=agent['tools'];v=agent['version']
if not all(re.fullmatch('[a-f0-9]{64}',s) for s in (digest,tools)) or v!='looksmm-'+rev[:12]:raise SystemExit('Invalid signed Agent metadata')
print(n,digest,tools,v)
PY
 read -r sequence digest tools_digest label < "$work/metadata"
 [[ -z "$tag_request" || $tag_request == "flow-$sequence" ]] || exit 1
 target="releases/flow-$sequence"
 if [[ -n "$current" && ${current##*-} -gt $sequence ]];then echo 'Use explicit rollback to select an older release.' >&2;exit 1; fi
 if ! valid_release "$target"; then
  [[ ! -e "$base/$target" ]] || { echo 'Incomplete existing release.' >&2; exit 1; }
  stage="$work/stage";mkdir "$stage"
  fetch "$repo/download/flow-$sequence/looksmm-agent-linux-$arch" "$stage/axottle-agent" 67108864
  fetch "$repo/download/flow-$sequence/looksmm-node-tools.sh" "$stage/node-tools.sh" 2097152
  printf '%s  %s\n' "$digest" "$stage/axottle-agent" "$tools_digest" "$stage/node-tools.sh" | sha256sum --status -c
  chmod 0755 "$stage/axottle-agent"
  [[ $("$stage/axottle-agent" version) == "$label" ]]
  printf '%s\n' "$digest" > "$stage/SHA256";printf '%s\n' "$tools_digest" > "$stage/TOOLS_SHA256";printf '%s\n' "$label" > "$stage/VERSION"
  cat > "$stage/axottle-agent.service" <<'UNIT'
[Unit]
Description=Axottle Node Agent (looksmm)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/axottle-agent/agent.env
Environment=AXOTTLE_NATIVE_READY=/run/axottle-looksmm-agent/ready.json
RuntimeDirectory=axottle-looksmm-agent
RuntimeDirectoryMode=0700
UMask=0077
ExecStart=/opt/axottle-looksmm/native/current/axottle-agent run
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
  chmod 0755 "$stage";chmod 0644 "$stage/axottle-agent.service";mv -T "$stage" "$base/$target"
 fi
 printf '%s  %s\n' "$digest" "$base/$target/axottle-agent" "$tools_digest" "$base/$target/node-tools.sh" | sha256sum --status -c
 if [[ $mode == install ]];then
  install -d -m 0700 "$cfg" "$state" "$state/receipts"
  extra=()
  if [[ -n ${AXE_SITES:-} ]];then
   printf '%s' "$AXE_SITES" | base64 -d > "$work/sites.json";extra+=(--sites "$work/sites.json")
  fi
  if [[ -f "$cfg/agent.env" ]] && ! grep -Fxq "AXE_URL=${AXE_URL%/}" "$cfg/agent.env";then echo 'Prior enrollment uses another panel.' >&2;exit 1;fi
  printf '%s' "$invitation" | "$base/$target/axottle-agent" enroll-native --panel "$AXE_URL" --node "$AXE_NODE_ID" "${extra[@]}"
  unset invitation
  printf 'AXE_URL=%s\n' "${AXE_URL%/}" > "$work/env"; install -m 0600 "$work/env" "$cfg/agent.env"
 fi
fi
if [[ $current != "$target" ]];then
 printf '%s %s\n' "$target" "${current:-none}" > "$work/pending"; mv -T "$work/pending" "$base/pending"
 switch_link current "$target"
 if [[ ! -L "$unit" ]];then ln -s "$base/current/axottle-agent.service" "$unit"; fi
 systemctl daemon-reload
 systemctl enable axottle-agent.service >/dev/null
 if ! start_release "$target";then
  recover no || { echo 'Agent start failed; rollback needs attention.' >&2;exit 1; }
  if [[ -n "$order" ]];then printf '%s\n' "$order" > "$work/failed";mv -T "$work/failed" "$base/failed-order";fi
  echo 'New Agent did not confirm startup with the panel.' >&2;exit 1
 fi
 [[ -z "$current" ]] || switch_link previous "$current"
 rm "$base/pending"
elif ! confirm "$current";then start_release "$current" || exit 1
fi
if [[ $mode == install ]];then
 # The local driver can only move to an artifact signed by the fork or to a previously installed release.
 if [[ -f "${BASH_SOURCE[0]}" ]];then install -m 0700 "${BASH_SOURCE[0]}" "$work/driver";mv -T "$work/driver" "$base/install.sh";fi
fi
# Schedule updates outside the restricted permissions of the diagnostics timer.
cat > "$work/update.service" <<'UPDATE'
[Unit]
Description=Apply the signed looksmm Agent release
After=network-online.target
[Service]
Type=oneshot
ExecStart=/opt/axottle-looksmm/native/install.sh --update %i
TimeoutStartSec=10min
UPDATE
install -m 0644 "$work/update.service" /etc/systemd/system/axottle-looksmm-update@.service
systemctl daemon-reload
expected_tools=$(cat "$base/current/TOOLS_SHA256")
if [[ ! -f "$base/installed-tools" || $(cat "$base/installed-tools") != "$expected_tools" ]]; then
 printf '%s  %s\n' "$expected_tools" "$base/current/node-tools.sh" | sha256sum --status -c
 bash "$base/current/node-tools.sh" || { echo 'Agent online; node tools incomplete. Rerun the installer.' >&2; exit 1; }
 printf '%s\n' "$expected_tools" > "$work/tools";mv -T "$work/tools" "$base/installed-tools"
fi
printf 'Agent %s confirmed by the panel.\n' "$(cat "$base/current/VERSION")"
