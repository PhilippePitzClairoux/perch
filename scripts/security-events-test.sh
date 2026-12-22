#!/usr/bin/env bash
# Checks the events that come from LSM hooks (see also file-paths-test.sh):
# each is triggered for real, next to harmless calls that must not be reported.
# Needs root, gcc and a built bin/perch, and no perch running.
#
# usage: sudo scripts/security-events-test.sh [perch flags, such as -lsm=false]
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")/.."
[ "$(id -u)" = 0 ] || { echo "run it as root" >&2; exit 1; }
if pgrep -x perch >/dev/null; then echo "perch is running; stop it first" >&2; exit 1; fi

tmp=$(mktemp -d /var/tmp/perch-sec.XXXXXX)
pid=
trap '[ -z "$pid" ] || kill -INT "$pid" 2>/dev/null; wait; rm -rf "${tmp:?}"' EXIT
gcc -w -o "$tmp/cases" scripts/security-events-test.c

bin/perch run -config '' -state-dir "$tmp/state" -events security,net,syscall "$@" >"$tmp/out" 2>"$tmp/err" &
pid=$!
until grep -q 'perch running' "$tmp/err"; do
	kill -0 "$pid" 2>/dev/null || { tail -5 "$tmp/err" >&2; exit 1; }
	sleep 0.1
done
grep -o 'lsm_hooks=[0-9]* trace_hooks=[0-9]*' "$tmp/err"
"$tmp/cases" "$tmp" >"$tmp/results"
sleep 1

# what must be in the event of each case; "-" for no event at all
declare -A want=(
	[procmem]='process_access target=victim' [getfd]='process_access target=victim' [ptrace]='process_access target=victim'
	[procstat]=- [disk]='device_open .*innocent (7:0)' [physmem]='device_open .*memory (1:1)' [devnull]=-
	[packet]='raw_socket family=packet' [rawip]='raw_socket family=inet ' [tcpsock]=-
	[dockersock]='socket_access .*docker.sock' [dockerlink]='socket_access .*docker.sock'
	[unshare]=userns_create [cloneuser]=userns_create [plainfork]=-
	[bpfprog]='prog_type=socket_filter, prog_name="evprog"' [module]='evil\.ko'
	[listen4]='listen' [listenunix]=- [udp4]=':7001' [udp4conn]=':7002' [udp6]=':7003' [udpmapped]=':7004' [udp4on6]=':7005'
	[udpmapconn]=':7006')
bad=0
while read -r name result; do
	n=$(grep -aE '^\S* *(SECURITY|NET|SYSCALL) |SECURITY|NET  |SYSCALL' "$tmp/out" | grep -a "comm=\"$name\"" |
		{ [ "${want[$name]}" = - ] && cat || grep -a -- "${want[$name]}"; } | wc -l || true)
	verdict=reported
	if [ "${want[$name]}" = - ]; then
		verdict='not reported, as expected'
		[ "$n" = 0 ] || verdict="WRONGLY REPORTED"
	elif [ "$n" = 0 ] && [[ $name =~ ^(disk|physmem)$ ]] && [ "$result" != ok ]; then
		verdict='not tested: devices cannot be opened here'
	elif [ "$n" = 0 ]; then
		verdict=MISSED
	elif [ "$n" != 1 ]; then
		verdict="REPORTED $n TIMES"
	fi
	case $verdict in [A-Z]*) bad=$((bad + 1)) ;; esac
	printf '%-11s %-13s %s\n' "$name" "$result" "$verdict"
done <"$tmp/results"
echo "$(wc -l <"$tmp/results") cases, $bad wrong"
[ -z "${KEEP:-}" ] || cp "$tmp/out" "$tmp/err" "$KEEP/"
[ "$bad" = 0 ]
