#!/usr/bin/env bash
# Run from the extracted, signature-verified Linux release.
set -euo pipefail
umask 077
if [[ $EUID != 0 || $# != 1 ]]; then
    echo 'Usage as root: ./install-agent.sh https://panel.example.org < invitation' >&2
    exit 2
fi
panel=$1
bundle=$(cd -- "$(dirname -- "$0")" && pwd -P)
base=/usr/local/lib/axottle-source
state=/var/lib/axottle-source-agent
user=axottle-source-agent
units=(axottle-source-agent.service axottle-source-health.service axottle-source-health.timer axottle-source-network.service axottle-source-update.service axottle-source-update.timer)
unit_files=("${units[@]}" network-locks.conf)
exec 9>/run/lock/axottle-source-install.lock
flock -n 9 || { echo 'Another source-agent installation is in progress' >&2; exit 1; }
version=$(python3 - "$bundle" "$panel" <<'PY'
import hashlib, ipaddress, json, platform, re, sys, urllib.parse
from pathlib import Path
src=Path(sys.argv[1])
u=urllib.parse.urlsplit(sys.argv[2])
try: local=ipaddress.ip_address(u.hostname or "").is_loopback
except ValueError: local=False
if not u.hostname or u.scheme not in (("http","https") if local else ("https",)) or u.username or u.password or u.path not in ("","/") or u.query or u.fragment:
    sys.exit("Invalid panel origin")
arch={"x86_64":"amd64","aarch64":"arm64"}.get(platform.machine())
m=json.loads((src/"build.json").read_text())
if not arch or not re.fullmatch(r"[a-f0-9]{40}",m["commit"]) or m["version"]!="source-"+m["commit"][:12]:
    sys.exit("Unexpected release metadata or architecture")
for name in ("axottle-agent","xray"):
    p=src/name
    h=hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""):h.update(chunk)
    if h.hexdigest()!=m["sha256"]["linux-"+arch+"/"+name]:sys.exit("Release binary checksum mismatch: "+name)
print(m["version"])
PY
)
install -d -m 0755 "$base" "$base/releases"
origin=${panel%/}
if [[ -f $base/panel-origin && $(cat "$base/panel-origin") != "$origin" ]]; then
    echo "Installation belongs to another panel" >&2; exit 1
fi
declare -A previous_links
for unit in "${units[@]}"; do
    dest=/etc/systemd/system/$unit
    if [[ -e $dest || -L $dest ]]; then
        previous_links[$unit]=1
        [[ $(readlink "$dest") == "$base/current/systemd/$unit" ]] || { echo "Existing unmanaged unit: $unit" >&2; exit 1; }
    fi
done
getent group "$user" >/dev/null || groupadd --system "$user"
id "$user" >/dev/null 2>&1 || useradd --system --gid "$user" --home-dir "$state" --shell /usr/sbin/nologin "$user"
[[ $(id -u "$user") != 0 && $(id -gn "$user") == "$user" && $(getent passwd "$user" | cut -d: -f6) == "$state" ]] || exit 1
[[ ! -L "$state" ]] || exit 1
install -d -o "$user" -g "$user" -m 0700 "$state"
tmp=$(mktemp -d "$base/.install.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
dst="$base/releases/$version"
if [[ ! -d $dst ]]; then
    install -d -m 0755 "$tmp/build/systemd"
    install -m 0644 "$bundle/update.py" "$bundle/release.pub" "$tmp/build/"
    install -m 0755 "$bundle/axottle-agent" "$bundle/xray" "$tmp/build/"
    for unit in "${unit_files[@]}"; do install -m 0644 "$bundle/systemd/$unit" "$tmp/build/systemd/$unit"; done
    chmod 0755 "$tmp/build"
    mv -T "$tmp/build" "$dst"
else
    for f in axottle-agent xray update.py release.pub; do cmp -s "$bundle/$f" "$dst/$f" || { echo "Installed release differs: $f" >&2; exit 1; }; done
    for unit in "${unit_files[@]}"; do cmp -s "$bundle/systemd/$unit" "$dst/systemd/$unit" || exit 1; done
fi
# Probe with the existing credential on upgrades. Only enroll if a credential has not yet been accepted.
if ! runuser -u "$user" -- "$dst/axottle-agent" ping --panel "$panel" --state "$state/agent.json" </dev/null >/dev/null 2>&1; then
    runuser -u "$user" -- "$dst/axottle-agent" enroll --panel "$panel" --state "$state/agent.json"
fi
previous=$(readlink "$base/current" || true)
if [[ -e $base/current && -z $previous ]]; then echo "Unmanaged installation: $base/current" >&2; exit 1; fi
if [[ -n $previous && ! $previous =~ ^(releases/source-[0-9a-f]{12}|agent-releases/source-[0-9a-f]{12}/source-[0-9a-f]{12})$ ]]; then echo "Unmanaged current reference" >&2; exit 1; fi
if [[ -e $base/update-state.json ]]; then echo "Agent update awaiting reconciliation" >&2; exit 1; fi
active=0; timer=0; update_active=0; update_enabled=0; enabled=0; timer_enabled=0
systemctl is-active --quiet axottle-source-update.timer && update_active=1
systemctl is-enabled --quiet axottle-source-update.timer && update_enabled=1
systemctl is-active --quiet axottle-source-agent.service && active=1
systemctl is-active --quiet axottle-source-health.timer && timer=1
systemctl is-enabled --quiet axottle-source-agent.service && enabled=1
systemctl is-enabled --quiet axottle-source-health.timer && timer_enabled=1
restore() {
    set +e
    if [[ -n $previous ]]; then
        ln -s "$previous" "$tmp/rollback"; mv -Tf "$tmp/rollback" "$base/current"
        for unit in "${units[@]}"; do
            if [[ ! -e $base/current/systemd/$unit && -L /etc/systemd/system/$unit ]]; then
                systemctl stop "$unit"
                rm -f "/etc/systemd/system/$unit"
            fi
        done
    else
        systemctl stop axottle-source-agent.service axottle-source-health.timer axottle-source-health.service axottle-source-network.service
    fi
    ((update_active)) || systemctl stop axottle-source-update.timer
    ((update_enabled)) || systemctl disable axottle-source-update.timer
    ((enabled)) || systemctl disable axottle-source-agent.service
    ((timer_enabled)) || systemctl disable axottle-source-health.timer
    if [[ -z $previous ]]; then
        rm -f "$base/current"
        for unit in "${units[@]}"; do rm -f "/etc/systemd/system/$unit"; done
    fi
    # systemctl disable may unlink a linked unit as well as its target wants.
    for unit in "${units[@]}"; do
        dest=/etc/systemd/system/$unit
        if [[ ${previous_links[$unit]:-} && ! -L $dest && ! -e $dest ]]; then
            ln -s "$base/current/systemd/$unit" "$dest"
        fi
    done
    systemctl daemon-reload
    if ((enabled)); then systemctl enable --force axottle-source-agent.service; fi
    if ((timer_enabled)); then systemctl enable --force axottle-source-health.timer; fi
    if ((update_enabled)); then systemctl enable --force axottle-source-update.timer; fi
    if ((active)); then systemctl restart axottle-source-agent.service; else systemctl stop axottle-source-agent.service; fi
    if ((update_active)); then systemctl start axottle-source-update.timer; fi
    if ((timer)); then systemctl restart axottle-source-health.timer; else systemctl stop axottle-source-health.timer; fi
    echo "Installation failed. Previous unit state restored." >&2
    exit 1
}
trap restore ERR
ln -s "releases/$version" "$tmp/current"
mv -Tf "$tmp/current" "$base/current"
for unit in "${units[@]}"; do
    dest=/etc/systemd/system/$unit
    [[ -L $dest ]] || ln -s "$base/current/systemd/$unit" "$dest"
done
systemctl daemon-reload
systemctl enable --force axottle-source-agent.service axottle-source-health.timer
systemctl restart axottle-source-agent.service
systemctl start axottle-source-health.timer axottle-source-health.service axottle-source-network.service
systemctl is-active --quiet axottle-source-agent.service
# Only the serving process writes this receipt after an acknowledged heartbeat.
pid=$(systemctl show --property=MainPID --value axottle-source-agent.service)
confirmed=0
for attempt in {1..25}; do
    stamp=$(runuser -u "$user" -- timeout 1 head -c 128 /run/axottle-source-agent/heartbeat 2>/dev/null || true)
    if [[ $pid =~ ^[1-9][0-9]*$ && $stamp == "$pid $version" && /proc/$pid/exe -ef $dst/axottle-agent ]]; then confirmed=1; break; fi
    sleep 2
done
(( confirmed )) || { echo "No heartbeat from the running Agent" >&2; false; }
printf '%s\n' "$origin" > "$tmp/panel-origin"
chmod 0644 "$tmp/panel-origin"
mv -Tf "$tmp/panel-origin" "$base/panel-origin"
systemctl enable --force --now axottle-source-update.timer
echo "Source Agent $version is active"
