#!/usr/bin/env bash
# Boot a disposable Ubuntu Noble KVM/TCG guest to verify Rust `sbc` Linux TUN.
# The host's services and network stay completely unchanged.
set -euo pipefail
umask 077
if [ "$#" -ne 0 ]; then
	echo "Usage: $0" >&2
	exit 2
fi
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ftp_proxy FTP_PROXY socks_proxy SOCKS_PROXY all_proxy ALL_PROXY
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
CACHE=${SBC_TUN_E2E_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/sbc-tun-e2e}
IMAGE=${SBC_TUN_E2E_IMAGE:-$CACHE/noble-server-cloudimg-amd64.img}
BINARY=${SBC_TUN_E2E_SING_BOX:-$ROOT/.cache/sing-box-manager/bin/sing-box}
mkdir -p "$CACHE/runs"
WORK=$(mktemp -d "$CACHE/runs/run-XXXXXXXX")
ASSETS=$WORK/assets
mkdir -m 700 "$ASSETS"
# shellcheck disable=SC2329 # Called by the EXIT trap.
cleanup() {
	if [ -n "${fixture_pid:-}" ]; then kill "$fixture_pid" 2>/dev/null || true; fi
	if [ -n "${vm_pid:-}" ]; then kill "$vm_pid" 2>/dev/null || true; fi
	echo "TUN test artifacts: $WORK"
}
trap cleanup EXIT
for tool in cargo python3 curl openssl qemu-system-x86_64 qemu-img nc; do
	command -v "$tool" >/dev/null || {
		echo "missing $tool" >&2
		exit 1
	}
done
if [ ! -f "$IMAGE" ]; then
	echo "Missing cloud image: $IMAGE. Run: bash scripts/dev/fetch-tun-image.sh" >&2
	exit 1
fi
if [ ! -x "$BINARY" ]; then
	echo "Missing sing-box: run pixi run fetch-sing-box first." >&2
	exit 1
fi
BINARY=$(realpath "$BINARY")

# Ephemeral Ed25519 signing key baked ONLY into disposable guest test binaries.
openssl genpkey -algorithm ED25519 -out "$WORK/signing.key"
openssl pkey -in "$WORK/signing.key" -pubout -outform DER -out "$WORK/signing-public.der"
pub_b64=$(python3 -c 'import base64,pathlib,sys; print(base64.b64encode(pathlib.Path(sys.argv[1]).read_bytes()[-32:]).decode())' "$WORK/signing-public.der")

# Build static x86_64-unknown-linux-musl disposable `sbc` binaries (old & new)
# trusting the ephemeral key and offline guest fixture CA path.
build_guest_sbc() {
	ver=$1
	dest=$2
	target_dir="$ROOT/target/tun-e2e-build"
	mkdir -p "$(dirname "$dest")"
	if command -v pixi >/dev/null 2>&1; then
		SBC_E2E_TRUSTED_PUBLIC_KEY="$pub_b64" \
			SBC_E2E_CA_CERT_PATH="/opt/tun-e2e/ca.crt" \
			SBC_VERSION="$ver" \
			CARGO_ENCODED_RUSTFLAGS="-C$(printf '\x1f')target-feature=+crt-static" \
			pixi run -e rust-cross cargo zigbuild --release --locked -p sbc \
			--features e2e-test-hooks \
			--target x86_64-unknown-linux-musl --target-dir "$target_dir"
	else
		SBC_E2E_TRUSTED_PUBLIC_KEY="$pub_b64" \
			SBC_E2E_CA_CERT_PATH="/opt/tun-e2e/ca.crt" \
			SBC_VERSION="$ver" \
			CARGO_ENCODED_RUSTFLAGS="-C$(printf '\x1f')target-feature=+crt-static" \
			cargo zigbuild --release --locked -p sbc \
			--features e2e-test-hooks \
			--target x86_64-unknown-linux-musl --target-dir "$target_dir"
	fi
	install -m 755 "$target_dir/x86_64-unknown-linux-musl/release/sbc" "$dest"
}

echo "Building disposable static Rust sbc binaries for Ubuntu Noble guest..."
build_guest_sbc "1.0.0-tun.1" "$ASSETS/sbc"
build_guest_sbc "1.0.0-tun.2" "$WORK/sbc-tun-2/sbc"
mkdir -p "$ASSETS/release/sbc/linux-amd64"
tar -czf "$ASSETS/release/sbc/linux-amd64/sbc.tar.gz" -C "$WORK/sbc-tun-2" sbc

install -m 755 "$BINARY" "$ASSETS/sing-box"
if [ -f "$(dirname "$BINARY")/libcronet.so" ]; then
	install -m 644 "$(dirname "$BINARY")/libcronet.so" "$ASSETS/libcronet.so"
fi
sb_ver=$("$BINARY" version | awk 'NR == 1 {print $3}')
printf '%s\n' "$sb_ver" >"$ASSETS/sing-box.version"

# Package pinned sing-box into a standard archive for ClientManifest.
mkdir -p "$ASSETS/release/sing-box"
sb_stage="$WORK/sb-pkg/sing-box-${sb_ver}-linux-amd64"
mkdir -p "$sb_stage"
install -m 755 "$ASSETS/sing-box" "$sb_stage/sing-box"
if [ -f "$ASSETS/libcronet.so" ]; then
	install -m 644 "$ASSETS/libcronet.so" "$sb_stage/libcronet.so"
fi
tar -C "$WORK/sb-pkg" -czf "$ASSETS/release/sing-box/sing-box-${sb_ver}-linux-amd64.tar.gz" "sing-box-${sb_ver}-linux-amd64"

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=TUN-Fixture-CA \
	-addext 'basicConstraints=critical,CA:TRUE' \
	-addext 'keyUsage=critical,keyCertSign,cRLSign' \
	-keyout "$ASSETS/ca.key" -out "$ASSETS/ca.crt" >"$WORK/certificate.log" 2>&1
cat >"$WORK/leaf.ext" <<'EXT'
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:dns.google,IP:8.8.8.8,DNS:portal.fixture.test,IP:10.0.2.100,DNS:www.baidu.com,DNS:www.gstatic.com,DNS:ai.fixture.test,DNS:gfw.fixture.test,DNS:china.fixture.test,DNS:ordinary.fixture.test,DNS:api.ipify.org,DNS:api6.ipify.org,DNS:4.ident.me,DNS:6.ident.me,DNS:ipwho.is,DNS:speed.cloudflare.com
EXT
openssl req -newkey rsa:2048 -nodes -subj /CN=portal.fixture.test \
	-keyout "$ASSETS/server.key" -out "$WORK/server.csr" >>"$WORK/certificate.log" 2>&1
openssl x509 -req -in "$WORK/server.csr" -CA "$ASSETS/ca.crt" -CAkey "$ASSETS/ca.key" \
	-CAcreateserial -days 1 -extfile "$WORK/leaf.ext" \
	-out "$ASSETS/server.crt" >>"$WORK/certificate.log" 2>&1

python3 "$ROOT/scripts/dev/tun-vm/fixtures.py" host "$ASSETS" --sing-box "$BINARY" >"$WORK/host-fixture.log" 2>&1 &
fixture_pid=$!
for _ in $(seq 100); do
	if [ -f "$ASSETS/ports.json" ]; then break; fi
	kill -0 "$fixture_pid" || {
		echo "host fixtures failed" >&2
		cat "$WORK/host-fixture.log" >&2 || true
		exit 1
	}
	sleep 0.1
done
[ -f "$ASSETS/ports.json" ] || {
	echo "host fixtures timed out creating ports.json" >&2
	cat "$WORK/host-fixture.log" >&2 || true
	exit 1
}

python3 "$ROOT/scripts/dev/tun-vm/prepare.py" "$ASSETS" "$BINARY"
python3 "$ROOT/scripts/dev/tun-vm/release.py" "$ASSETS" --choice changed
python3 "$ROOT/scripts/dev/tun-vm/release.py" "$ASSETS" --choice good

portal=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["portal"])' "$ASSETS/ports.json")
trojan=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["trojan"])' "$ASSETS/ports.json")
snell=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["snell"])' "$ASSETS/ports.json")

cp "$ROOT/scripts/dev/tun-vm/fixtures.py" "$ASSETS/fixtures.py"
cp "$ROOT/scripts/dev/tun-vm/test.sh" "$ASSETS/test.sh"
cp "$ROOT/scripts/dev/tun-vm/snapshot.py" "$ASSETS/snapshot.py"

python3 - "$ASSETS" "$portal" <<'PY'
import json, secrets, sys
from pathlib import Path
assets, port = Path(sys.argv[1]), sys.argv[2]
(assets / "run-id").write_text(secrets.token_hex(16))
config = {
    "package_update": False,
    "runcmd": [
        ["sh", "-c", f"mkdir -p /opt/tun-e2e; curl --noproxy '*' -fsS http://10.0.2.100:{port}/assets.tar | tar -x -C /opt/tun-e2e; chown -R ubuntu:ubuntu /opt/tun-e2e"],
        ["su", "-", "ubuntu", "-c", "bash /opt/tun-e2e/test.sh"],
        ["poweroff"],
    ],
}
(assets / "user-data").write_text("#cloud-config\n" + json.dumps(config))
(assets / "meta-data").write_text("instance-id: tun-" + (assets / "run-id").read_text() + "\nlocal-hostname: tun-fixture\n")
PY

tar -C "$ASSETS" --exclude=assets.tar -cf "$ASSETS/assets.tar" .
qemu-img create -f qcow2 -F qcow2 -b "$(realpath "$IMAGE")" "$WORK/disk.qcow2"
qemu-img resize "$WORK/disk.qcow2" 8G

accel=${SBC_TUN_E2E_ACCEL:-tcg}
if [ -z "${SBC_TUN_E2E_ACCEL:-}" ] && [ -r /dev/kvm ] && [ -w /dev/kvm ]; then accel=kvm; fi
case "$accel" in kvm | tcg) ;; *)
	echo "SBC_TUN_E2E_ACCEL must be kvm or tcg" >&2
	exit 1
	;;
esac

serial=$WORK/serial.log
trace=$WORK/network.pcap
echo "Booting disposable guest ($accel); serial log: $serial"
timeout 1800 qemu-system-x86_64 \
	-machine "accel=$accel" -cpu max -m 2048 -smp 2 \
	-drive "file=$WORK/disk.qcow2,if=virtio,format=qcow2" \
	-smbios "type=1,serial=ds=nocloud-net;s=http://10.0.2.100:$portal/" \
	-netdev "user,id=net0,restrict=on,guestfwd=tcp:10.0.2.100:$portal-cmd:nc -N 127.0.0.1 $portal,guestfwd=tcp:10.0.2.100:$trojan-cmd:nc -N 127.0.0.1 $trojan,guestfwd=tcp:10.0.2.100:$snell-cmd:nc -N 127.0.0.1 $snell" -device virtio-net-pci,netdev=net0 \
	-object "filter-dump,id=trace,netdev=net0,file=$trace" \
	-display none -serial "file:$serial" -monitor none -no-reboot &
vm_pid=$!
status=0
wait "$vm_pid" || status=$?
vm_pid=
run_id=$(<"$ASSETS/run-id")
if [ "$status" -eq 0 ] && grep -Fq "TUN_E2E_RESULT=${run_id}:PASS" "$serial"; then
	grep -F "TUN_E2E_RESULT=${run_id}:PASS" "$serial"
	exit 0
fi
echo "TUN acceptance failed (QEMU status $status)." >&2
grep -E '=== |sbc|TUN fixture failure|TUN_E2E_RESULT|Error:|Traceback|curl:' "$serial" >&2 || true
tail -n 120 "$serial" >&2
exit 1
