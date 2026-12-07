#!/bin/sh
# One-time bootstrap. Run from a reviewed checkout with the signed release assets.
set -eu
[ "$(id -u)" = 0 ]
[ "$#" = 1 ] || { echo "usage: install.sh SIGNED_ASSETS_DIRECTORY" >&2; exit 2; }
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
dest=/usr/local/lib/axottle-fork
state=/var/lib/axottle-fork
drop=/etc/systemd/system/axottle.service.d/80-signed-core.conf
[ ! -e "$drop" ] && [ ! -e "$state/current" ] || { echo "channel already installed" >&2; exit 1; }
[ "$(runuser -u axottle -- /opt/axottle/bin/axottle version)" = v2.0.5 ]
case "$(uname -m)" in x86_64) arch=amd64;; aarch64) arch=arm64;; *) exit 2;; esac
openssl dgst -sha256 -verify "$here/release.pub" -signature "$1/fork-manifest.sig" "$1/fork-manifest.json"
seq=$(python3 - "$1" "$arch" <<'PY'
import hashlib,json,sys
from pathlib import Path
p=Path(sys.argv[1]); m=json.loads((p/"fork-manifest.json").read_bytes()); a=sys.argv[2]
n=m["sequence"]
if m["repository"]!="looksmm/axottle" or type(n) is not int or not 3<=n<=999999 or m["base"]!="v2.0.5":raise SystemExit("Unexpected release")
if hashlib.sha256((p/("axottle-core-linux-"+a)).read_bytes()).hexdigest()!=m["linux-"+a]:raise SystemExit("Invalid Core checksum")
print(n)
PY
)
install -d -m 755 "$dest" "$state" /etc/systemd/system/axottle.service.d
install -m 644 "$here/release.pub" "$dest/release.pub"
install -m 755 "$here/channel.py" "$here/start.sh" "$here/upgrade.sh" "$dest"
install -m 755 "$1/axottle-core-linux-$arch" "$state/core-$seq"
ln -s "core-$seq" "$state/current"
printf '{"latest":%s,"status":"current","base":"v2.0.5"}\n' "$seq" > "$state/status.json"
echo 'd /run/axottle-fork 0770 root axottle -' > /etc/tmpfiles.d/axottle-fork.conf
systemd-tmpfiles --create /etc/tmpfiles.d/axottle-fork.conf
for action in check apply; do
    cat > "/etc/systemd/system/axottle-fork-$action.service" <<UNIT
[Unit]
Description=Axottle signed Core $action
[Service]
Type=oneshot
ExecStart=$dest/channel.py $action
UMask=0022
UNIT
done
cat > /etc/systemd/system/axottle-fork-apply.path <<'UNIT'
[Path]
PathExists=/run/axottle-fork/request
[Install]
WantedBy=multi-user.target
UNIT
cat > /etc/systemd/system/axottle-fork-check.timer <<'UNIT'
[Timer]
OnBootSec=2min
OnUnitActiveSec=15min
RandomizedDelaySec=1min
[Install]
WantedBy=timers.target
UNIT
# Cover native CLI invocations as well as requests from the service. Unmounting
# restores the original vendor file; the package on disk is never overwritten.
mount_unit=opt-axottle-installer-upgrade.sh.mount
cat > "/etc/systemd/system/$mount_unit" <<UNIT
[Unit]
Description=Pin Axottle panel upgrades to the signed fork channel
[Mount]
What=$dest/upgrade.sh
Where=/opt/axottle/installer/upgrade.sh
Type=none
Options=bind,ro
UNIT
cat > "$drop" <<UNIT
[Unit]
Requires=$mount_unit
After=$mount_unit
[Service]
ExecStart=
ExecStart=$dest/start.sh
UNIT
systemctl daemon-reload
if systemctl restart axottle.service && python3 -c 'import sys;sys.path.insert(0,"/usr/local/lib/axottle-fork");import channel;sys.exit(not channel.healthy(int(sys.argv[1])))' "$seq"; then
    systemctl enable --now axottle-fork-apply.path axottle-fork-check.timer
else
    rm -f "$drop" "$state/current"
    systemctl stop "$mount_unit" || true
    systemctl daemon-reload
    systemctl restart axottle.service
    echo "Bootstrap failed readiness. Restored original service." >&2
    exit 1
fi
