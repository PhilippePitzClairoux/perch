#!/usr/bin/env bash
# Checks that perch reports sensitive files however they are reached: relative
# paths, links, mounts, chroot, io_uring, 32-bit calls, failed attempts, ...
# Needs root, gcc and a built bin/perch, and no perch running.
#
# usage: sudo scripts/file-paths-test.sh [perch flags, such as -lsm=false]
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")/.."
[ "$(id -u)" = 0 ] || { echo "run it as root" >&2; exit 1; }
if pgrep -x perch >/dev/null; then echo "perch is running; stop it first" >&2; exit 1; fi

tmp=$(mktemp -d /var/tmp/perch-files.XXXXXX)
shm=/dev/shm/evh
pid=
trap '[ -z "$pid" ] || kill -INT "$pid" 2>/dev/null; wait; rm -rf "${tmp:?}" "${shm:?}"' EXIT
gcc -w -o "$tmp/cases" scripts/file-paths-test.c

bin/perch run -config '' -state-dir "$tmp/state" -paths "$tmp/sens/,$shm/" -events file "$@" >"$tmp/out" 2>"$tmp/err" &
pid=$!
until grep -q 'perch running' "$tmp/err"; do
	kill -0 "$pid" 2>/dev/null || { tail -5 "$tmp/err" >&2; exit 1; }
	sleep 0.1
done
"$tmp/cases" "$tmp" >"$tmp/results"
sleep 0.5

missed=0
while read -r name result; do
	who=$name
	[ "$name" != uringasync ] || who='iou-wrk-[0-9]*' # done by a kernel worker
	n=$(grep -a 'FILE  ' "$tmp/out" | grep -ac "comm=\"$who\"" || true)
	printf '%-12s %-20s %s\n' "$name" "$result" "$([ "$n" -gt 0 ] && echo reported || echo MISSED)"
	[ "$n" -gt 0 ] || missed=$((missed + 1))
done <"$tmp/results"
echo "$(wc -l <"$tmp/results") cases, $missed missed"
[ "$missed" = 0 ]
