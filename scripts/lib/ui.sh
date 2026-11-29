#!/usr/bin/env bash
# Minimal output helpers for server install/uninstall scripts (bash 3.2+ safe).

_is_chinese() {
	local locale=""
	if [[ -n "${SBC_LANG:-}" ]]; then
		[[ "$SBC_LANG" == zh* ]]
		return
	fi
	for locale in "${LC_ALL:-}" "${LC_MESSAGES:-}" "${LANG:-}"; do
		if [[ -n "$locale" ]]; then
			[[ "$locale" == zh_CN* || "$locale" == zh_SG* ]]
			return
		fi
	done
	return 1
}

_t() {
	local text="$1"
	if _is_chinese && declare -F _translate_zh >/dev/null 2>&1; then
		local translated
		if translated=$(_translate_zh "$text"); then
			printf '%s\n' "$translated"
			return 0
		fi
	fi
	printf '%s\n' "$text"
}

info() {
	printf '%s\n' "$*"
}

error() {
	printf 'Error: %s\n' "$*" >&2
}
