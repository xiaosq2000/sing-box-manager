#!/bin/sh
# Install sbc, the sing-box client, from a subscription link:
#
#   curl -fsSL https://<portal>/install.sh | sh
#
# The link is a credential. This script reads it from the terminal and hands it
# to curl or wget on standard input, so it reaches neither shell history nor
# any process's arguments. The sbc it downloads relies on TLS; sbc checks every
# later download against the release's signed manifest.
#
# Messages are in Simplified Chinese by the rule sbc follows: SBC_LANG=zh, or a
# locale of zh_CN or zh_SG in the first of LC_ALL, LC_MESSAGES and LANG that is
# set.
#
# Everything runs from main at the end, so sh has read the whole script before
# anything starts, even when the script arrives on standard input.
set -eu

chinese=""
if [ -n "${SBC_LANG:-}" ]; then
	case "$SBC_LANG" in
	zh*) chinese=1 ;;
	esac
else
	for locale in "${LC_ALL:-}" "${LC_MESSAGES:-}" "${LANG:-}"; do
		if [ -n "$locale" ]; then
			case "$locale" in
			zh_CN* | zh_SG*) chinese=1 ;;
			esac
			break
		fi
	done
fi

usage() {
	if [ -n "$chinese" ]; then
		cat <<'USAGE'
用法：install.sh [--shell bash|zsh] [--no-rc] [-p PROTOCOL]

  --shell SHELL        在这个 shell 的 rc 文件中加入 'sbc init'
  --no-rc              不改动 rc 文件
  -p, --protocol NAME  用这个协议代替订阅的默认协议
USAGE
	else
		cat <<'USAGE'
Usage: install.sh [--shell bash|zsh] [--no-rc] [-p PROTOCOL]

  --shell SHELL        Add 'sbc init' to this shell's rc file
  --no-rc              Leave rc files alone
  -p, --protocol NAME  Start with this protocol instead of the subscription's
USAGE
	fi
}

t() {
	if [ -n "$chinese" ]; then
		case "$1" in
		"Subscription link: ") printf '%s' "订阅链接：" && return ;;
		"Downloading sbc for %s...") printf '%s' "正在下载 sbc（%s）……" && return ;;
		"the download failed; check the link") printf '%s' "下载失败，请检查链接" && return ;;
		"curl or wget is needed") printf '%s' "需要 curl 或 wget" && return ;;
		"--shell needs bash or zsh") printf '%s' "--shell 需要 bash 或 zsh" && return ;;
		"%s needs a protocol") printf '%s' "%s 需要一个协议" && return ;;
		"sbc runs on Linux and macOS") printf '%s' "sbc 只能在 Linux 和 macOS 上运行" && return ;;
		"sbc runs on amd64 and arm64") printf '%s' "sbc 只能在 amd64 和 arm64 上运行" && return ;;
		"that is not a subscription link") printf '%s' "这不是订阅链接" && return ;;
		esac
	fi
	printf '%s' "$1"
}

fail() {
	format=$1
	shift
	# shellcheck disable=SC2059 # The format is one of this script's messages.
	printf "install.sh: $(t "$format")\n" "$@" >&2
	exit 1
}

say() {
	format=$1
	shift
	# shellcheck disable=SC2059 # The format is one of this script's messages.
	printf "$(t "$format")\n" "$@" >&2
}

ask_link() {
	# Tests point this at a file; people answer on the terminal.
	tty=${SBC_INSTALL_TTY:-/dev/tty}
	t 'Subscription link: ' >&2
	stty -echo <"$tty" 2>/dev/null || true
	answer=""
	IFS= read -r answer <"$tty" || true
	stty echo <"$tty" 2>/dev/null || true
	printf '\n' >&2
	printf '%s' "$answer"
}

download_sbc() {
	url="$link/files/sbc/$os-$arch/sbc"
	say 'Downloading sbc for %s...' "$os-$arch"
	if command -v curl >/dev/null 2>&1; then
		if [ "${link#https://}" != "$link" ]; then
			status=$(printf 'url = "%s"\n' "$url" | curl -sS --max-redirs 0 --proto '=https' --noproxy '*' -w '%{http_code}' -K - -o "$sbc") ||
				fail "the download failed; check the link"
		else
			status=$(printf 'url = "%s"\n' "$url" | curl -sS --max-redirs 0 --noproxy '*' -w '%{http_code}' -K - -o "$sbc") ||
				fail "the download failed; check the link"
		fi
		[ "$status" = "200" ] || fail "the download failed; check the link"
	elif command -v wget >/dev/null 2>&1; then
		printf '%s\n' "$url" | wget -q --max-redirect=0 --no-proxy -O "$sbc" -i - ||
			fail "the download failed; check the link"
	else
		fail "curl or wget is needed"
	fi
	[ -s "$sbc" ] || fail "the download failed; check the link"
	chmod +x "$sbc"
}

main() {
	shell_name=""
	no_rc=""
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
	*) fail "sbc runs on Linux and macOS" ;;
	esac
	case "$(uname -m)" in
	x86_64 | amd64) arch=amd64 ;;
	aarch64 | arm64) arch=arm64 ;;
	*) fail "sbc runs on amd64 and arm64" ;;
	esac

	link=$(ask_link)
	link=$(printf '%s' "$link" | tr -d '[:space:]')
	link=${link%/}
	case "$link" in
	https://*/sub/*)
		authority=${link#https://}
		authority=${authority%%/*}
		case "$authority" in
		"" | *@*) fail "that is not a subscription link" ;;
		esac
		;;
	http://*/sub/*)
		authority=${link#http://}
		authority=${authority%%/*}
		case "$authority" in
		127.0.0.1 | localhost | "[::1]") ;;
		127.0.0.1:* | localhost:* | "[::1]":*)
			port=${authority#127.0.0.1:}
			port=${port#localhost:}
			port=${port#"[::1]":}
			case "$port" in
			"" | *[!0-9]*) fail "that is not a subscription link" ;;
			esac
			;;
		*) fail "that is not a subscription link" ;;
		esac
		;;
	*) fail "that is not a subscription link" ;;
	esac

	work=$(mktemp -d)
	trap 'rm -rf "$work"' EXIT HUP INT TERM
	sbc="$work/sbc"
	download_sbc

	set --
	if [ -n "$shell_name" ]; then
		set -- --shell "$shell_name"
	fi
	if [ -n "$no_rc" ]; then
		set -- "$@" --no-rc
	fi
	if [ -n "$protocol" ]; then
		set -- "$@" --protocol "$protocol"
	fi
	printf '%s\n' "$link" | "$sbc" install "$@"
}

main "$@"
