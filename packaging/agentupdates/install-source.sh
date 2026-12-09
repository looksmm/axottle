#!/bin/sh
set -eu
[ "$(id -u)" = 0 ]
[ "$(readlink /etc/systemd/system/axottle-agent.service)" = /opt/axottle-looksmm/native/current/axottle-agent.service ]
test -x /opt/axottle-looksmm/native/install.sh
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
lib=/usr/local/lib/axottle-agent-schedule
install -d -m 755 "$lib"
install -m 644 "$here/release.pub" /etc/axottle-agent/looksmm-release.pub
for file in update.py source-schedule.py region.py; do
    temp=$(mktemp "$lib/.install.XXXXXXXX")
    install -m 644 "$here/$file" "$temp"
    mv -f "$temp" "$lib/$file"
done
for kind in region agent-schedule; do
    case "$kind" in region) script=region.py; interval=20s;; agent-schedule) script=source-schedule.py; interval=60s;; esac
    cat >"/etc/systemd/system/axottle-$kind.service" <<UNIT
[Unit]
Description=Axottle node $kind
After=network-online.target axottle-agent.service
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I $lib/$script
StateDirectory=axottle-$kind
StateDirectoryMode=0700
UMask=0077
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
ReadWritePaths=$lib
TimeoutStartSec=90
UNIT
    cat >"/etc/systemd/system/axottle-$kind.timer" <<UNIT
[Unit]
Description=Check Axottle node $kind
[Timer]
OnBootSec=15s
OnUnitInactiveSec=$interval
AccuracySec=3s
RandomizedDelaySec=3s
[Install]
WantedBy=timers.target
UNIT
done
install -d -m 755 /etc/systemd/system/wg-quick@.service.d
cat >/etc/systemd/system/wg-quick@.service.d/60-axottle-managed-warp.conf <<UNIT
[Service]
ExecStartPost=-/usr/bin/python3 -I $lib/update.py --warp-up %i
UNIT
systemctl daemon-reload
systemctl enable --now axottle-agent-schedule.timer axottle-region.timer
systemctl is-active --quiet axottle-agent-schedule.timer
systemctl is-active --quiet axottle-region.timer
