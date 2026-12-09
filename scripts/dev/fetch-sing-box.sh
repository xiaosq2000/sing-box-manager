#!/usr/bin/env bash
# Fetch and SHA-256 verify the pinned official sing-box binary for local/CI tests.
set -euo pipefail
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ftp_proxy FTP_PROXY socks_proxy SOCKS_PROXY all_proxy ALL_PROXY

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
INVENTORY="$ROOT/config/inventory/example.yaml"
BIN_DIR="$ROOT/.cache/sing-box-manager/bin"
UPSTREAM_CACHE="$ROOT/.cache/sing-box-manager/upstream"

version=$(awk '/^sing_box_version:/ { gsub(/["'\''[:space:]]/, "", $2); print $2; exit }' "$INVENTORY")
[ -n "$version" ] || {
	echo "missing sing_box_version in $INVENTORY" >&2
	exit 1
}

case "$(uname -s)" in
Linux) os=linux ;;
Darwin) os=darwin ;;
*)
	echo "unsupported host OS: $(uname -s)" >&2
	exit 1
	;;
esac
case "$(uname -m)" in
x86_64 | amd64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*)
	echo "unsupported host arch: $(uname -m)" >&2
	exit 1
	;;
esac

plat="${os}-${arch}"
archive="sing-box-${version}-${plat}.tar.gz"
tag="v${version}"
cache_dir="$UPSTREAM_CACHE/SagerNet/sing-box/$tag"
cached_archive="$cache_dir/$archive"
sidecar="$cached_archive.sha256"

tmp_part=""
tmp_sidecar=""
tmp_extract=""
staged_bin=""
# shellcheck disable=SC2329 # Invoked by EXIT trap.
cleanup() {
	[ -n "$tmp_part" ] && rm -f "$tmp_part" || true
	[ -n "$tmp_sidecar" ] && rm -f "$tmp_sidecar" || true
	[ -n "$tmp_extract" ] && rm -rf "$tmp_extract" || true
	[ -n "$staged_bin" ] && rm -rf "$staged_bin" || true
}
trap cleanup EXIT

sha256_of() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | awk '{print $1}'
	else
		shasum -a 256 "$1" | awk '{print $1}'
	fi
}

write_sidecar_atomic() {
	tmp_sidecar=$(mktemp "$cache_dir/.sidecar.XXXXXX")
	printf '%s\n' "$1" >"$tmp_sidecar"
	mv -f "$tmp_sidecar" "$sidecar"
	tmp_sidecar=""
}

mkdir -p "$cache_dir" "$ROOT/.cache/sing-box-manager"

need_api=1
if [ -f "$cached_archive" ] && [ ! -L "$cached_archive" ] && [ -f "$sidecar" ] && [ ! -L "$sidecar" ]; then
	expected=$(tr -d '[:space:]' <"$sidecar")
	if [ "${#expected}" -eq 64 ] && [ "$(sha256_of "$cached_archive")" = "$expected" ]; then
		need_api=0
	else
		rm -f "$sidecar"
	fi
fi

if [ "$need_api" -eq 1 ]; then
	api_url="https://api.github.com/repos/SagerNet/sing-box/releases/tags/$tag"
	# Pass Authorization strictly via curl stdin config (-K -) so GITHUB_TOKEN never appears in argv.
	meta=$(
		{
			printf 'header = "User-Agent: sing-box-manager"\n'
			printf 'header = "Accept: application/vnd.github+json"\n'
			if [ -n "${GITHUB_TOKEN:-}" ]; then
				printf 'header = "Authorization: Bearer %s"\n' "$GITHUB_TOKEN"
			fi
			printf 'url = "%s"\n' "$api_url"
		} | curl -fsSL --connect-timeout 15 --max-time 60 -K -
	)
	parsed=$(python3 -c '
import json, sys
name = sys.argv[1]
data = json.load(sys.stdin)
for asset in data.get("assets", []):
    if asset.get("name") == name:
        digest = asset.get("digest") or ""
        if not digest.startswith("sha256:"):
            raise SystemExit(f"asset {name} missing sha256 digest")
        print(digest[7:].strip().lower())
        print(asset["browser_download_url"])
        raise SystemExit(0)
raise SystemExit(f"asset {name} not found in GitHub release")
' "$archive" <<<"$meta")
	expected=$(printf '%s\n' "$parsed" | sed -n '1p')
	dl_url=$(printf '%s\n' "$parsed" | sed -n '2p')

	# Recover from missing/damaged sidecar by verifying existing archive bytes before downloading.
	if [ -f "$cached_archive" ] && [ ! -L "$cached_archive" ] && [ "$(sha256_of "$cached_archive")" = "$expected" ]; then
		write_sidecar_atomic "$expected"
	else
		tmp_part=$(mktemp "$cache_dir/.${archive}.XXXXXX")
		curl -fsSL --connect-timeout 15 --max-time 600 -H "User-Agent: sing-box-manager" "$dl_url" -o "$tmp_part"
		actual=$(sha256_of "$tmp_part")
		if [ "$actual" != "$expected" ]; then
			echo "SHA-256 mismatch for $archive: expected $expected, got $actual" >&2
			exit 1
		fi
		mv -f "$tmp_part" "$cached_archive"
		tmp_part=""
		write_sidecar_atomic "$expected"
	fi
fi

# Reject symlinks, hardlinks, device nodes, absolute paths, and parent-dir traversal before extracting.
tar -tvzf "$cached_archive" | awk '
{
    mode = $1
    type = substr(mode, 1, 1)
    if (type != "-" && type != "d") {
        printf("unsafe archive member type (%s): %s\n", mode, $0) > "/dev/stderr"
        exit 1
    }
    path = $NF
    if (path ~ /^\// || path ~ /(^|\/)\.\.(\/|$)/) {
        printf("unsafe archive member path: %s\n", path) > "/dev/stderr"
        exit 1
    }
}
'

tmp_extract=$(mktemp -d)
tar -xzf "$cached_archive" -C "$tmp_extract"
payload_dir="$tmp_extract/sing-box-${version}-${plat}"
[ -d "$payload_dir" ] && [ ! -L "$payload_dir" ] || {
	echo "archive $cached_archive missing payload directory" >&2
	exit 1
}
[ -f "$payload_dir/sing-box" ] && [ ! -L "$payload_dir/sing-box" ] || {
	echo "archive $cached_archive missing regular sing-box binary" >&2
	exit 1
}

staged_bin=$(mktemp -d "$ROOT/.cache/sing-box-manager/.bin.XXXXXX")
for entry in "$payload_dir"/*; do
	[ -f "$entry" ] && [ ! -L "$entry" ] || continue
	cp "$entry" "$staged_bin/"
done
chmod 0755 "$staged_bin/sing-box"
# Publish into BIN_DIR without leaving a missing-directory gap for concurrent readers.
mkdir -p "$BIN_DIR"
for entry in "$staged_bin"/*; do
	[ -f "$entry" ] || continue
	name=$(basename "$entry")
	mv -f "$entry" "$BIN_DIR/$name"
done
echo "sing-box $version for $plat: $BIN_DIR/sing-box"
