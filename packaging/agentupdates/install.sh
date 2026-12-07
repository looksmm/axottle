#!/bin/sh
set -eu
[ "$(id -u)" = 0 ]
test -f /var/lib/axottle-agent/installer-owner-v1
grep -qx 'axottle-agent-installer-v1' /var/lib/axottle-agent/installer-owner-v1
test -x /opt/axottle-agent/bin/axottle-agent
test -x /usr/bin/python3
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
install -d -m 755 /usr/local/lib/axottle-agent-schedule
test -x /usr/bin/openssl
install -m 644 -o root -g root "$here/release.pub" /etc/axottle-agent/looksmm-release.pub
staged=$(mktemp /usr/local/lib/axottle-agent-schedule/.install.XXXXXXXX)
trap 'rm -f -- "$staged"' EXIT
install -m 644 -o root -g root "$here/update.py" "$staged"
mv -f "$staged" /usr/local/lib/axottle-agent-schedule/update.py
region=$(mktemp /usr/local/lib/axottle-agent-schedule/.region.XXXXXXXX)
install -m 644 -o root -g root "$here/region.py" "$region"
mv -f "$region" /usr/local/lib/axottle-agent-schedule/region.py
cat >/etc/systemd/system/axottle-region.service <<'UNIT'
[Unit]
Description=Handle a requested Axottle node region check
After=network-online.target axottle-agent.service
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I /usr/local/lib/axottle-agent-schedule/region.py
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
TimeoutStartSec=45
UNIT
cat >/etc/systemd/system/axottle-region.timer <<'UNIT'
[Unit]
Description=Receive on-demand node region checks
[Timer]
OnBootSec=12s
OnUnitInactiveSec=20s
AccuracySec=3s
RandomizedDelaySec=3s
[Install]
WantedBy=timers.target
UNIT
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
ReadWritePaths=/opt/axottle-agent/bin /usr/local/lib/axottle-agent-schedule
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
# Only marked Axottle Table=off interfaces are changed by the helper.
hook_dir=/etc/systemd/system/wg-quick@.service.d
install -d -m 755 "$hook_dir"
hook=$(mktemp "$hook_dir/.axottle-warp.XXXXXXXX")
trap 'rm -f -- "$staged" "$hook"' EXIT
cat >"$hook" <<'UNIT'
[Service]
ExecStartPost=-/usr/bin/python3 -I /usr/local/lib/axottle-agent-schedule/update.py --warp-up %i
UNIT
chmod 644 "$hook"
mv -f "$hook" "$hook_dir/60-axottle-managed-warp.conf"
systemctl daemon-reload
/usr/bin/python3 -I /usr/local/lib/axottle-agent-schedule/update.py --active-warp
systemctl enable --now axottle-agent-schedule.timer axottle-region.timer
systemctl is-active --quiet axottle-agent-schedule.timer
systemctl start --no-block axottle-agent-schedule.service
