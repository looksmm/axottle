#!/bin/sh
set -eu
[ "$(id -u)" = 0 ]
test -f /var/lib/axottle-agent/installer-owner-v1
grep -qx 'axottle-agent-installer-v1' /var/lib/axottle-agent/installer-owner-v1
test -x /opt/axottle-agent/bin/axottle-agent
test -x /usr/bin/python3
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
install -d -m 755 /usr/local/lib/axottle-agent-schedule
install -m 644 "$here/update.py" /usr/local/lib/axottle-agent-schedule/update.py
cat >/etc/systemd/system/axottle-agent-schedule.service <<'UNIT'
[Unit]
Description=Check updates selected for this Axottle node
After=network-online.target axottle-agent.service
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I /usr/local/lib/axottle-agent-schedule/update.py
StateDirectory=axottle-agent-schedule
StateDirectoryMode=0700
UMask=0077
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
ReadWritePaths=/opt/axottle-agent/bin
TimeoutStartSec=10min
UNIT
cat >/etc/systemd/system/axottle-agent-schedule.timer <<'UNIT'
[Unit]
Description=Check this node's Axottle opt-in schedule
[Timer]
OnBootSec=45s
OnUnitInactiveSec=15min
RandomizedDelaySec=45s
[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
systemctl enable --now axottle-agent-schedule.timer
systemctl is-active --quiet axottle-agent-schedule.timer
