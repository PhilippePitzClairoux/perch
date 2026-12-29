#!/usr/bin/env bash
# Installs perch: the binary, the directories it uses, the detection rules, the
# configuration file and a systemd service, which it starts now and at every
# boot. Safe to run again to upgrade: your configuration, recorded data and own
# rules stay, a shipped rule you edited is kept as FILE.bak next to the new
# version, and the service is updated and restarted. A service you disabled
# stays off.
#
# usage: sudo scripts/install.sh [--clamav] [--no-sigma] [--no-start | --no-service]
#   --clamav      also download the ClamAV signatures (several hundred MB); perch then keeps them up to date
#   --no-sigma    do not install the SigmaHQ rules
#   --no-start    do not start the service yet, for example to edit the
#                 configuration first
#   --no-service  leave systemd alone
#
# DESTDIR=/some/dir installs below that directory instead (for packaging).
set -euo pipefail

SIGMA_URL=https://github.com/SigmaHQ/sigma.git
clamav=0 sigma=1 start=1 service=1
for a in "$@"; do
	case "$a" in
	--clamav) clamav=1 ;;
	--no-sigma) sigma=0 ;;
	--no-start) start=0 ;;
	--no-service) service=0 ;;
	-h | --help) sed -n '2,/^set /{/^#/s/^# \{0,1\}//p}' "$0"; exit 0 ;;
	*) echo "install.sh: unknown option $a (see --help)" >&2; exit 2 ;;
	esac
done

cd "$(dirname "$(readlink -f "$0")")/.."
dest=${DESTDIR:-}
bin=$dest/usr/local/bin/perch
state=$dest/var/lib/perch
config=$dest/etc/perch/perch.yml

say() { printf '%s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }

[ -n "$dest" ] || [ "$(id -u)" = 0 ] || die "run it as root: sudo scripts/install.sh"
[ -x bin/perch ] || die "bin/perch is missing; run \"make build\" first"

# systemd is only asked to do something if it runs here.
unit=$dest/etc/systemd/system/perch.service
systemd=0
if [ "$service" = 1 ] && [ -z "$dest" ] && [ -d /run/systemd/system ]; then systemd=1; fi
[ -e "$unit" ] && new=0 || new=1

# With "protect" on, a running perch blocks changes to its own files.
resume=0
if [ -z "$dest" ]; then
	if [ "$systemd" = 1 ] && systemctl -q is-active perch.service; then
		say "stopping perch for the upgrade"
		resume=1
		systemctl stop perch.service
	fi
	if pgrep -x perch >/dev/null; then
		die "perch is running; stop it first with: sudo perch stop"
	fi
fi

tmp=
finish() {
	[ -z "$tmp" ] || rm -rf "$tmp"
	# Do not leave the computer unwatched if something above failed.
	if [ "$resume" = 1 ]; then
		warn "the upgrade did not finish; starting perch again"
		systemctl start perch.service || true
	fi
}
trap finish EXIT

# Files are installed as the caller, which is root unless DESTDIR is used, and
# never writable by others: whoever can change them controls perch.
umask 022

# put SRC DST: copy a file, keeping an edited old version as DST.bak.
put() {
	if [ -e "$2" ]; then
		cmp -s "$1" "$2" && return
		cp -p "$2" "$2.bak"
		say "  updated $2 (old version in $(basename "$2").bak)"
	fi
	install -D -m 0644 "$1" "$2"
}

# put_tree SRC DST: put every file below SRC.
put_tree() {
	local f
	while IFS= read -r -d '' f; do
		put "$1/$f" "$2/$f"
	done < <(cd "$1" && find . -type f ! -name '*.bak' -printf '%P\0')
}

say "directories in $state"
install -d -m 0700 "$state"
install -d -m 0755 "$state"/{rules,rules/yara,sigma,clamav,applications}
install -d -m 0700 "$state"/{db,intel,quarantine,vulndb}

say "binary $bin"
install -d -m 0755 "$(dirname "$bin")"
install -m 0755 bin/perch "$bin.new"
mv -f "$bin.new" "$bin"

say "rules"
put_tree rules "$state/rules"

if [ "$sigma" = 1 ]; then
	say "Sigma rules"
	src=sigma/sigma
	if [ ! -d "$src/rules/linux" ]; then
		tmp=$(mktemp -d)
		say "  downloading from $SIGMA_URL"
		if git clone -q --depth 1 --filter=blob:none --sparse "$SIGMA_URL" "$tmp/sigma" &&
			git -C "$tmp/sigma" sparse-checkout set rules/linux; then
			src=$tmp/sigma
		else
			src=
			warn "could not download the Sigma rules; perch works without them. Run this script again later."
		fi
	fi
	if [ -n "$src" ]; then
		put_tree "$src/rules/linux" "$state/sigma/sigma/rules/linux"
		[ ! -f "$src/LICENSE" ] || put "$src/LICENSE" "$state/sigma/sigma/LICENSE"
	fi
fi

say "configuration"
"$bin" config init -config "$config" | sed 's/^/  /'

if [ "$clamav" = 1 ]; then
	say "ClamAV signatures"
	"$bin" clamav update -state-dir "$state" || warn "the ClamAV download failed; try again with: sudo perch clamav update"
fi

# The service has no user, so perch could not tell who may sign in to the web
# console. perch takes that from SUDO_UID, as when it is started with sudo.
console_owner() {
	local uid=${SUDO_UID:-} conf=$unit.d/console.conf
	[ ! -e "$conf" ] || return 0
	[ -n "$uid" ] || uid=$(cat /proc/self/loginuid 2>/dev/null) || uid=
	case "$uid" in '' | 0 | 4294967295 | *[!0-9]*)
		say "  only root can sign in to the web console; set gui-user in $config to change that"
		return 0 ;;
	esac
	install -d -m 0755 "$unit.d"
	printf '%s\n' "# Who can sign in to the web console, unless gui-user is set in perch.yml." \
		"[Service]" "Environment=SUDO_UID=$uid" >"$conf"
	say "  $(id -nu "$uid" 2>/dev/null || echo "user $uid") can sign in to the web console"
}

running=0
if [ "$service" = 1 ] && { [ "$systemd" = 1 ] || [ -n "$dest" ]; }; then
	say "service $unit"
	install -D -m 0644 scripts/perch.service "$unit"
	if [ "$systemd" = 1 ]; then
		console_owner
		systemctl daemon-reload
		[ "$new" = 0 ] || systemctl -q enable perch.service
		if [ "$start" = 0 ]; then
			resume=0
		elif [ "$resume" = 1 ] || systemctl -q is-enabled perch.service 2>/dev/null; then
			resume=0
			systemctl restart perch.service || true
			# Most mistakes, such as a bad setting, show within seconds.
			for _ in 1 2 3 4 5 6 7 8; do
				sleep 1
				systemctl -q is-active perch.service || break
			done
			if ! systemctl -q is-active perch.service; then
				journalctl -u perch.service -n 15 --no-pager -o cat >&2 || true
				die "perch is installed but does not start; see the messages above"
			fi
			running=1
		else
			say "  it is disabled, so it stays off"
		fi
	fi
elif [ "$service" = 1 ]; then
	warn "systemd does not run here, so no service was installed"
fi

say
if [ "$running" = 1 ]; then
	say "Done. perch is running, and starts with the computer."
	say "Messages: journalctl -u perch    Stop: sudo systemctl stop perch"
elif [ "$systemd" = 1 ]; then
	say "Done. Start it with: sudo systemctl start perch"
else
	say "Done. Start it with: sudo perch"
fi
say "Settings: $config, or the Settings tab of the web console at https://perch.local:7117"
say "(if the browser warns about the certificate, see HTTPS and Trust in docs/reference.md)"
say "(perch adds that name to /etc/hosts when it starts; https://127.0.0.1:7117 works too)"
if [ "$clamav" = 0 ] && [ -z "$(ls -A "$state/clamav")" ]; then
	say "No ClamAV signatures yet. To download them: sudo perch clamav update"
fi
