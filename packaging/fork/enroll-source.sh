#!/bin/sh
# Run on a source node with a public probe key and inventory prepared by the operator.
set -eu
[ "$(id -u)" = 0 ]
[ "$#" = 3 ] || { echo "usage: enroll-source.sh PANEL_IP PROBE_KEY.pub allowed-targets.json" >&2; exit 2; }
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
origin=$(python3 -c 'import ipaddress,sys; print(ipaddress.ip_address(sys.argv[1]))' "$1")
key=$(awk 'NR==1 && $1=="ssh-ed25519" && $2 ~ /^[A-Za-z0-9+\/=]+$/ {print $1" "$2}' "$2")
[ -n "$key" ]
ssh-keygen -lf "$2" >/dev/null
python3 - "$3" <<'PY'
import json,sys,ipaddress
targets=json.load(open(sys.argv[1]))
assert isinstance(targets,dict) and len(targets)<=512
for v in targets.values():
    assert ipaddress.ip_address(v["ip"]).is_global and type(v["port"]) is int and 0<v["port"]<65536 and isinstance(v["sni"],str)
PY
home=/var/lib/axottle-flow-probe
if ! id axo-probe >/dev/null 2>&1; then
    useradd --system --no-create-home --home-dir "$home" --shell /bin/sh axo-probe
fi
[ "$(getent passwd axo-probe | cut -d: -f6)" = "$home" ]
install -d -o root -g root -m 755 "$home" "$home/.ssh" /usr/local/lib/axottle-flow-probe
install -m 755 "$here/measure.py" /usr/local/lib/axottle-flow-probe/measure.py
install -m 644 "$3" /etc/axottle-flow-targets.json.new
mv -f /etc/axottle-flow-targets.json.new /etc/axottle-flow-targets.json
printf 'from="%s",restrict,command="/usr/bin/python3 -I /usr/local/lib/axottle-flow-probe/measure.py" %s\n' "$origin" "$key" > "$home/.ssh/authorized_keys.new"
chmod 644 "$home/.ssh/authorized_keys.new"
mv -f "$home/.ssh/authorized_keys.new" "$home/.ssh/authorized_keys"
