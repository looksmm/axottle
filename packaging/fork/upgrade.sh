#!/bin/sh
set -eu
case "$#:${1:-}" in
  0:|1:--check) action=check ;;
  1:--apply) action=apply ;;
  1:--help|1:-h) echo 'looksmm/axottle: upgrade.sh [--check | --apply]'; exit 0 ;;
  *) echo 'Use Settings → Updates or upgrade.sh --apply for a signed looksmm/axottle release.' >&2; exit 2 ;;
esac
[ "$(id -u)" = 0 ] || { echo 'Use Settings → Updates in Axottle.' >&2; exit 1; }
exec systemctl start "axottle-fork-$action.service"
