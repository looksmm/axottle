#!/bin/sh
# Runs as the existing unprivileged axottle service user. On upstream upgrades
# the newly installed matching official Core/Engine pair takes precedence.
set -eu
official=/opt/axottle/bin/axottle
if [ "$("$official" version)" = "v2.0.5" ] && [ -x /var/lib/axottle-fork/current ]; then
    export AXOTTLE_ENGINE_PATH=/opt/axottle/install_static/axottle-engine
    exec /var/lib/axottle-fork/current serve
fi
exec "$official" serve
