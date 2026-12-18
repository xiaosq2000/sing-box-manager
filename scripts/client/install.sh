#!/bin/sh
# Install sbc from a subscription link:
#
#   curl -fsSL https://<portal>/install.sh | sh
#
# The link is a bearer credential. This bootstrapper reads it from the terminal
# without echo and passes it to curl/wget and `sbc install` only on standard
# input, keeping it out of shell history and process arguments.
#
# Everything runs from main at the end so sh reads the entire script before
# executing when piped on standard input.
set -eu

usage() {
	cat <<'USAGE'
Usage: install.sh [--shell bash|zsh] [--no-rc] [--auth auto|on|off] [--route ROUTE] [-p PROTOCOL]

  --shell SHELL        Add 'sbc init' to this shell's rc file (bash or zsh)
  --no-rc              Leave shell rc files untouched
  --auth MODE          Local proxy password policy (auto, on, or off)
  --route ROUTE        Start with this routing strategy instead of the default
  -p, --protocol NAME  Start with this outbound protocol instead of the default
USAGE
}

fail() {
	format=$1
	shift
	# shellcheck disable=SC2059 # Format string is always a constant from this script.
	printf "install.sh: $format\n" "$@" >&2
	exit 1
}

say() {
	format=$1
	shift
	# shellcheck disable=SC2059 # Format string is always a constant from this script.
	printf "$format\n" "$@" >&2
}

ask_link() {
	# Tests point SBC_INSTALL_TTY at a file; interactive users answer on /dev/tty.
	tty=${SBC_INSTALL_TTY:-/dev/tty}
	printf '%s' 'Subscription link: ' >&2
	if [ -c "$tty" ]; then
		stty -echo <"$tty" || fail 'could not disable terminal echo'
		trap 'stty echo <"$tty" 2>/dev/null || true' INT TERM
	else
		stty -echo <"$tty" 2>/dev/null || true
	fi
	answer=""
	IFS= read -r answer <"$tty" || true
	stty echo <"$tty" 2>/dev/null || true
	if [ -c "$tty" ]; then
		trap - INT TERM
	fi
	printf '\n' >&2
	printf '%s' "$answer"
}

download_sbc() {
	url="$link/files/sbc/$os-$arch/sbc.tar.gz"
	say 'Downloading sbc for %s...' "$os-$arch"
	if command -v curl >/dev/null 2>&1; then
		set -- -sS
		if [ -t 2 ]; then
			set -- -S --progress-bar
		fi
		if [ "${link#https://}" != "$link" ]; then
			set -- "$@" --proto '=https'
		fi
		status=$(printf 'url = "%s"\n' "$url" | curl "$@" --max-redirs 0 --noproxy '*' -w '%{http_code}' -K - -o "$archive") ||
			fail 'the download failed; check the link'
		[ "$status" = "200" ] || fail 'the download failed; check the link'
	elif command -v wget >/dev/null 2>&1; then
		set -- -q
		if [ -t 2 ] && wget --help 2>&1 | grep -q -- --show-progress; then
			set -- -q --show-progress
		fi
		printf '%s\n' "$url" | wget "$@" --max-redirect=0 --no-proxy -O "$archive" -i - ||
			fail 'the download failed; check the link'
	else
		fail 'curl or wget is needed'
	fi
	tar -xOzf "$archive" sbc >"$sbc" || fail 'the download failed; check the link'
	[ -s "$sbc" ] || fail 'the download failed; check the link'
	chmod +x "$sbc"
}

main() {
	shell_name=""
	no_rc=""
	auth_mode=""
	route_name=""
	protocol=""

	while [ $# -gt 0 ]; do
		case "$1" in
		--shell)
			[ $# -ge 2 ] || fail '--shell needs bash or zsh'
			shell_name=$2
			shift 2
			;;
		--no-rc)
			no_rc=1
			shift
			;;
		--auth)
			[ $# -ge 2 ] || fail '--auth needs auto, on, or off'
			auth_mode=$2
			shift 2
			;;
		--route)
			[ $# -ge 2 ] || fail '--route needs a strategy'
			route_name=$2
			shift 2
			;;
		-p | --protocol)
			[ $# -ge 2 ] || fail '%s needs a protocol' "$1"
			protocol=$2
			shift 2
			;;
		-h | --help)
			usage
			exit 0
			;;
		*)
			usage >&2
			exit 2
			;;
		esac
	done

	case "$(uname -s)" in
	Linux) os=linux ;;
	Darwin) os=darwin ;;
	*) fail 'sbc runs on Linux and macOS' ;;
	esac
	case "$(uname -m)" in
	x86_64 | amd64) arch=amd64 ;;
	aarch64 | arm64) arch=arm64 ;;
	*) fail 'sbc runs on amd64 and arm64' ;;
	esac

	link=$(ask_link)
	link=$(printf '%s' "$link" | tr -d '[:space:]')
	link=${link%/}
	case "$link" in
	https://*/sub/*)
		rest=${link#https://}
		authority=${rest%%/*}
		path_part="/${rest#*/}"
		case "$authority" in
		"" | *@* | *\?* | *#*) fail 'that is not a subscription link' ;;
		esac
		;;
	http://*/sub/*)
		rest=${link#http://}
		authority=${rest%%/*}
		path_part="/${rest#*/}"
		case "$authority" in
		127.0.0.1 | localhost | "[::1]") ;;
		127.0.0.1:* | localhost:* | "[::1]":*)
			port=${authority#127.0.0.1:}
			port=${port#localhost:}
			port=${port#"[::1]":}
			case "$port" in
			"" | *[!0-9]*) fail 'that is not a subscription link' ;;
			esac
			;;
		*) fail 'that is not a subscription link' ;;
		esac
		;;
	*) fail 'that is not a subscription link' ;;
	esac
	# Require exact /sub/<22-character base64url token> with no extra path, query, or fragment.
	token=${path_part#/sub/}
	case "$token" in
	"" | */* | *\?* | *#* | *[!A-Za-z0-9_-]*) fail 'that is not a subscription link' ;;
	esac
	[ "${#token}" -eq 22 ] || fail 'that is not a subscription link'

	work=$(mktemp -d)
	trap 'rm -rf "$work"' EXIT HUP INT TERM
	command -v tar >/dev/null 2>&1 || fail 'tar is needed'
	archive="$work/sbc.tar.gz"
	sbc="$work/sbc"
	download_sbc

	set --
	if [ -n "$shell_name" ]; then
		set -- --shell "$shell_name"
	fi
	if [ -n "$no_rc" ]; then
		set -- "$@" --no-rc
	fi
	if [ -n "$auth_mode" ]; then
		set -- "$@" --auth "$auth_mode"
	fi
	if [ -n "$route_name" ]; then
		set -- "$@" --route "$route_name"
	fi
	if [ -n "$protocol" ]; then
		set -- "$@" --protocol "$protocol"
	fi
	printf '%s\n' "$link" | "$sbc" install --archive "$archive" "$@"
}

main "$@"
