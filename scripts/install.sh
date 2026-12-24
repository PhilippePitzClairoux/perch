#!/usr/bin/env bash
# Installs perch: the binary, the directories it uses, the detection rules and
# the configuration file. Safe to run again to upgrade: your configuration,
# recorded data and own rules stay, and a shipped rule you edited is kept as
# FILE.bak next to the new version. Stop perch before upgrading.
#
# usage: sudo scripts/install.sh [--clamav] [--no-sigma]
#   --clamav     also download the ClamAV signatures (several hundred MB)
#   --no-sigma   do not install the SigmaHQ rules
#
# DESTDIR=/some/dir installs below that directory instead (for packaging).
set -euo pipefail

SIGMA_URL=https://github.com/SigmaHQ/sigma.git
clamav=0 sigma=1
for a in "$@"; do
	case "$a" in
	--clamav) clamav=1 ;;
	--no-sigma) sigma=0 ;;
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
# With "protect" on, a running perch blocks changes to its own files.
if [ -z "$dest" ] && pgrep -x perch >/dev/null; then
	die "perch is running; stop it first with: sudo perch stop"
fi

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
install -d -m 0755 "$state"/{rules,rules/yara,sigma,clamav}
install -d -m 0700 "$state"/{db,intel,quarantine,vulndb}

say "binary $bin"
install -d -m 0755 "$(dirname "$bin")"
install -m 0755 bin/perch "$bin.new"
mv -f "$bin.new" "$bin"

say "rules"
put_tree rules "$state/rules"

if [ "$sigma" = 1 ]; then
	say "Sigma rules"
	src=sigma/sigma tmp=
	if [ ! -d "$src/rules/linux" ]; then
		tmp=$(mktemp -d)
		trap 'rm -rf "$tmp"' EXIT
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

say
say "Done. Start it with: sudo perch"
say "Settings: $config, or the Settings tab of the web console at http://perch.local:7117"
say "(perch adds that name to /etc/hosts when it starts; http://127.0.0.1:7117 works too)"
if [ "$clamav" = 0 ] && [ -z "$(ls -A "$state/clamav")" ]; then
	say "No ClamAV signatures yet. To download them: sudo perch clamav update"
fi
