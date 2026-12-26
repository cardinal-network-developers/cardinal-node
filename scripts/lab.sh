#!/bin/sh
# Runs the network lab (lab.py) on a debug build. With no arguments it runs
# `punch` and `people`; `trace` adds a packet capture of the easiest case,
# `mapped` a device named only by the port its router gave it (D72), on a
# network marked as its person's (D76), `unmarked` the same device on a
# network nobody marked, whose router is never asked, and `cousin` is two
# people where only one has a host, who call each other, and `hosted` Daniel's
# nuc hosting Grandma, whom Ben reaches through it (D87).
#
#   cargo build -p cardinal && scripts/lab.sh people
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=${CARDINAL2_BIN:-$HERE/../target/debug/cardinal}
HOMES=$(mktemp -d)
trap 'rm -rf "$HOMES"' EXIT
unshare -Urnm --pid --fork --kill-child --mount-proc sh -c '
  mount -t tmpfs none /run
  mkdir -p /run/netns
  exec python3 -I "$0" "$@"
' "$HERE/lab.py" "$BIN" "$HOMES" "$@"
