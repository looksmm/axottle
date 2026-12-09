#!/bin/sh
# The signed fork Core checks the installed Engine's protocol and version at startup.
set -eu
export AXOTTLE_ENGINE_PATH=/opt/axottle/install_static/axottle-engine
export GOGC="${GOGC:-50}"
export GOMEMLIMIT="${GOMEMLIMIT:-256MiB}"
exec /var/lib/axottle-fork/current serve
