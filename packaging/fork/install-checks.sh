#!/bin/sh
# Install read-only diagnostics on an already enrolled source.
set -eu
[ "$(id -u)" = 0 ]
id axo-probe >/dev/null
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
lib=/usr/local/lib/axottle-flow-probe
install -d -o root -g root -m 755 "$lib"
install -o root -g root -m 644 "$here/site_access.py" "$lib/site_access.py.new"
mv -f "$lib/site_access.py.new" "$lib/site_access.py"
if command -v visudo >/dev/null 2>&1 && [ -x /usr/bin/sudo ]; then
    tmp=$(mktemp /etc/sudoers.d/.axo-site-XXXXXX)
    trap 'rm -f "$tmp"' EXIT
    printf '%s\n' 'axo-probe ALL=(root) NOPASSWD: /usr/bin/python3 -I /usr/local/lib/axottle-flow-probe/site_access.py' > "$tmp"
    chmod 440 "$tmp"
    visudo -cf "$tmp" >/dev/null
    mv -f "$tmp" /etc/sudoers.d/axottle-flow-site-check
else
    echo "Local Nginx permission checks require sudo and visudo." >&2
fi
install -o root -g root -m 755 "$here/measure.py" "$lib/measure.py.new"
mv -f "$lib/measure.py.new" "$lib/measure.py"
