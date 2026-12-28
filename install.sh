#!/bin/sh
# Installs sneechbot on a server with systemd, or updates it:
#
#   curl -fsSL https://github.com/moyaicloud/sneechbot/releases/latest/download/install.sh | sudo sh
#
# This only downloads the program for your server and checks it. The program
# itself does the rest (`sneechbot setup`): it asks a few questions first and
# never replaces settings that exist already.
#
# Without a terminal, take the recommended answers: ... | sudo sh -s -- -yes
set -eu

VERSION=latest # in a release, this is the version of that release
REPO=https://github.com/moyaicloud/sneechbot

fail() {
	echo "sneechbot was not installed: $1" >&2
	exit 1
}

fetch() {
	if command -v curl >/dev/null; then
		curl -fsSL --retry 3 -o "$2" "$1"
	else
		wget -q -O "$2" "$1"
	fi || fail "couldn't download $1"
}

# The whole script is in a function, so that half a script does nothing.
main() {
	[ "$(id -u)" = 0 ] || fail "it needs root. Write \"sudo sh\" instead of \"sh\"."
	case "$(uname -s) $(uname -m)" in
	"Linux x86_64" | "Linux amd64") file=sneechbot-linux-amd64 ;;
	"Linux aarch64" | "Linux arm64") file=sneechbot-linux-arm64 ;;
	*) fail "there is no download for $(uname -s) on $(uname -m). See $REPO/blob/main/docs/SETUP.md" ;;
	esac
	if [ "$VERSION" = latest ]; then
		from=$REPO/releases/latest/download
	else
		from=$REPO/releases/download/$VERSION
	fi
	from=${SNEECHBOT_DOWNLOAD:-$from}

	# Not in /tmp, because many servers don't let programs run from there.
	mkdir -p /usr/local/bin
	dir=$(mktemp -d /usr/local/bin/.sneechbot-XXXXXX)
	trap 'rm -rf "$dir"' EXIT
	trap 'exit 130' HUP INT TERM

	echo "Downloading sneechbot ..."
	fetch "$from/$file" "$dir/sneechbot"
	fetch "$from/SHA256SUMS" "$dir/SHA256SUMS"
	want=$(grep " $file\$" "$dir/SHA256SUMS" | cut -d ' ' -f 1)
	got=$(sha256sum "$dir/sneechbot" | cut -d ' ' -f 1)
	if [ -z "$want" ] || [ "$want" != "$got" ]; then
		fail "the download is damaged (its checksum is wrong). Please try again."
	fi
	chmod 755 "$dir/sneechbot"

	# With "curl ... | sh", the input is this script: the answers have to
	# come from the terminal.
	if [ ! -t 0 ] && (: </dev/tty) 2>/dev/null; then
		"$dir/sneechbot" setup "$@" </dev/tty
	else
		"$dir/sneechbot" setup "$@"
	fi
}

main "$@"
