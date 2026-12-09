#!/usr/bin/env bash
# Runs inside the disposable Ubuntu Noble KVM/TCG guest to validate Rust `sbc 2.0` Linux TUN.
set -euo pipefail
ASSETS=/opt/tun-e2e
if [ "$(hostname)" != tun-fixture ] || [ ! -f "$ASSETS/run-id" ] || ! systemd-detect-virt --vm --quiet; then
	echo "Refusing to change a system outside the disposable TUN guest." >&2
	exit 2
fi
umask 077
export PATH="$HOME/.local/bin:$PATH"
export NO_COLOR=1
export XDG_CONFIG_HOME="$HOME/.config"
export XDG_DATA_HOME="$HOME/.local/share"
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY
result=FAIL
background=()
cleanup() {
	set +e
	if [ "$result" != PASS ]; then
		df -h /
		cat "$HOME/tun-on.log" 2>/dev/null
		cat "$HOME/diagnostic-ip.json" 2>/dev/null
		cat "$HOME/diagnostic-download.json" 2>/dev/null
		sudo /usr/bin/systemctl status sbc-tun.service --no-pager
		sudo journalctl -u sbc-tun.service --no-pager -n 50
		resolvectl status
	fi
	sbc off >/dev/null 2>&1
	for pid in "${background[@]}"; do kill "$pid" 2>/dev/null; done
	printf 'TUN_E2E_RESULT=%s:%s\n' "$(<"$ASSETS/run-id")" "$result"
}
trap cleanup EXIT
trap 'printf "TUN fixture failure at line %s\n" "$LINENO" >&2' ERR
step() { printf '\n=== %s ===\n' "$*"; }
absent() { if "$@"; then
	echo "unexpected success: $*" >&2
	return 1
fi; }

assert_off() {
	absent /usr/bin/systemctl is-active --quiet sbc-tun.service
	absent ip link show sbc-tun0
	absent test -e /run/sbc-tun/active
	[ "$(/usr/bin/systemctl show -p UnitFileState --value sbc-tun.service)" = disabled ]
	sudo nft -j list ruleset | python3 -c 'import json,sys; assert not any(x.get("table",{}).get("name")=="sing-box" for x in json.load(sys.stdin)["nftables"])'
}

assert_modes() {
	test -e /run/sbc-tun/active
	sudo python3 - <<'PY'
import glob, grp, os, pwd, stat
uid = pwd.getpwnam("sbc-tun").pw_uid
gid = grp.getgrnam("sbc-tun").gr_gid
for path, mode, owner, group in [
    ("/etc/sbc", 0o755, 0, 0),
    ("/etc/sbc/tun-control", 0o755, 0, 0),
    ("/usr/local/lib/sbc-tun", 0o755, 0, 0),
    ("/usr/local/lib/sbc-tun/sing-box", 0o755, 0, 0),
    ("/etc/sbc/tun", 0o750, 0, gid),
    ("/etc/sbc/tun/config.json", 0o640, 0, gid),
    ("/etc/sbc/tun/rules", 0o750, 0, gid),
    ("/var/lib/sbc-tun", 0o700, uid, gid),
]:
    info = os.stat(path)
    assert (stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid) == (mode, owner, group), (path, oct(stat.S_IMODE(info.st_mode)), info.st_uid, info.st_gid)
for leftover in ("/etc/sbc/tun.backup", "/usr/local/lib/sbc-tun.backup", "/etc/sbc/tun.prev-*"):
    assert not glob.glob(leftover), leftover
PY
}

step "strict umask for the guest user and privileged publisher"
printf 'Defaults:ubuntu umask=0077,umask_override\n' >"$HOME/sudo-umask"
sudo install -m 440 "$HOME/sudo-umask" /etc/sudoers.d/sbc-fixture-umask
sudo visudo -cf /etc/sudoers.d/sbc-fixture-umask
root_umask=$(sudo sh -c umask)
printf 'user umask=%s; root umask=%s\n' "$(umask)" "$root_umask"
[ "$root_umask" = 0077 ]

step "prepare an isolated router, direct target, and offline direct DNS (223.5.5.5)"
for tool in ip nft dig curl python3 update-ca-certificates; do command -v "$tool" >/dev/null; done
iface=$(ip -4 -o addr show | awk '$4 == "10.0.2.15/24" {print $2; exit}')
[ -n "$iface" ]
sudo ip netns add sbc-fixture
sudo ip link set "$iface" netns sbc-fixture
sudo ip -n sbc-fixture addr replace 10.0.2.15/24 dev "$iface"
sudo ip -n sbc-fixture link set "$iface" up
sudo ip -n sbc-fixture route replace default via 10.0.2.2 dev "$iface"
sudo ip link add sbcf-main type veth peer name sbcf-site
sudo ip link set sbcf-site netns sbc-fixture
sudo ip addr add 10.77.0.1/30 dev sbcf-main
sudo ip link set sbcf-main up
sudo ip -n sbc-fixture addr add 10.77.0.2/30 dev sbcf-site
sudo ip -n sbc-fixture link set sbcf-site up
sudo ip -n sbc-fixture link set lo up
sudo ip -n sbc-fixture addr add 198.18.0.10/32 dev lo
sudo ip -n sbc-fixture addr add 223.5.5.5/32 dev lo
sudo ip -n sbc-fixture route add blackhole 198.18.0.20/32
sudo ip -6 addr add 2001:db8:77::1/126 dev sbcf-main nodad
sudo ip -n sbc-fixture -6 addr add 2001:db8:77::2/126 dev sbcf-site nodad
sudo ip -n sbc-fixture -6 addr add 2001:db8:100::10/128 dev lo nodad
sudo ip -6 route add 2001:db8:100::10/128 via 2001:db8:77::2 dev sbcf-main
sudo ip route replace default via 10.77.0.2 dev sbcf-main
sudo ip netns exec sbc-fixture sysctl -q -w net.ipv4.ip_forward=1
printf 'table ip fixture_nat {\n chain post {\n type nat hook postrouting priority srcnat;\n ip saddr 10.77.0.0/30 oifname "%s" masquerade;\n }\n}\n' "$iface" | sudo ip netns exec sbc-fixture nft -f -
# shellcheck disable=SC2024
sudo ip netns exec sbc-fixture python3 "$ASSETS/fixtures.py" direct "$ASSETS" --ipv6 >"$HOME/direct.log" 2>&1 &
background+=("$!")
# shellcheck disable=SC2024
sudo ip netns exec sbc-fixture python3 "$ASSETS/fixtures.py" guest-dns "$ASSETS" --bind 10.77.0.2 --port 53 --baseline >"$HOME/baseline.log" 2>&1 &
background+=("$!")
# shellcheck disable=SC2024
sudo ip netns exec sbc-fixture python3 "$ASSETS/fixtures.py" guest-dns "$ASSETS" --bind 223.5.5.5 --port 53 >"$HOME/aliyun-dns.log" 2>&1 &
background+=("$!")
sudo resolvectl dns sbcf-main 10.77.0.2
sudo resolvectl default-route sbcf-main yes
sudo install -m 644 "$ASSETS/ca.crt" /usr/local/share/ca-certificates/sbc-tun-fixture.crt
sudo update-ca-certificates >/dev/null
sudo chmod 0644 /etc/ssl/certs/ca-certificates.crt
for _ in $(seq 30); do
	if curl --noproxy '*' --resolve www.baidu.com:443:198.18.0.10 -fsS --max-time 2 https://www.baidu.com/control | grep 'direct /control' >/dev/null; then break; fi
	sleep 1
done
curl --noproxy '*' --resolve www.baidu.com:443:198.18.0.10 -fsS --max-time 3 https://www.baidu.com/control | grep 'direct /control' >/dev/null
[ "$(dig +short +time=2 +tries=1 dns-path.fixture.test A)" = 198.18.0.99 ]
absent curl --noproxy '*' --resolve ai.fixture.test:443:198.18.0.20 -fsS --max-time 3 https://ai.fixture.test/control

step "stage Rust sbc 2.0 and enable Linux TUN"
portal_port=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["portal"])' "$ASSETS/ports.json")
python3 - "$portal_port" >"$HOME/portal-relay.log" 2>&1 <<'PY' &
import socket, socketserver, sys, threading
port = int(sys.argv[1])
def pump(src, dst):
    try:
        while chunk := src.recv(65536):
            dst.sendall(chunk)
    except OSError:
        pass
    finally:
        try: dst.shutdown(socket.SHUT_WR)
        except OSError: pass
class Relay(socketserver.BaseRequestHandler):
    def handle(self):
        with socket.create_connection(("10.0.2.100", port), timeout=15) as up:
            t = threading.Thread(target=pump, args=(self.request, up), daemon=True)
            t.start()
            pump(up, self.request)
            t.join(timeout=5)
class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True
Server(("127.0.0.1", port), Relay).serve_forever()
PY
background+=("$!")
for _ in $(seq 30); do
	if python3 -c 'import socket,sys; socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=1).close()' "$portal_port" 2>/dev/null; then break; fi
	sleep 0.2
done

install -d -m 700 "$HOME/.local/bin" "$XDG_CONFIG_HOME/sbc" "$XDG_DATA_HOME/sbc/bin" "$XDG_DATA_HOME/sbc/rules" "$XDG_DATA_HOME/sbc/cli"
install -m 755 "$ASSETS/sbc" "$XDG_DATA_HOME/sbc/cli/sbc"
ln -s "$XDG_DATA_HOME/sbc/cli/sbc" "$HOME/.local/bin/sbc"
install -m 600 "$ASSETS/config.toml" "$XDG_CONFIG_HOME/sbc/config.toml"
install -m 600 "$ASSETS/credentials.json" "$XDG_CONFIG_HOME/sbc/credentials.json"
install -m 600 "$ASSETS/state.json" "$XDG_CONFIG_HOME/sbc/state.json"
install -m 755 "$ASSETS/sing-box" "$XDG_DATA_HOME/sbc/bin/sing-box"
if [ -f "$ASSETS/libcronet.so" ]; then install -m 644 "$ASSETS/libcronet.so" "$XDG_DATA_HOME/sbc/bin/libcronet.so"; fi
cp "$ASSETS"/rules/*.srs "$XDG_DATA_HOME/sbc/rules/"
portal=$(sed 's,/sub/.*$,,' "$ASSETS/subscription")

# Ensure user systemd unit exists so `sbc mode tun` can transition cleanly.
sudo loginctl enable-linger ubuntu
runtime_dir="/run/user/$(id -u)"
export XDG_RUNTIME_DIR="$runtime_dir"
for _ in $(seq 30); do
	if systemctl --user show-environment >/dev/null 2>&1; then break; fi
	sleep 0.5
done
mkdir -p "$XDG_CONFIG_HOME/systemd/user"
cat >"$XDG_CONFIG_HOME/systemd/user/sbc.service" <<EOF
[Unit]
Description=sbc user supervisor
After=network-online.target

[Service]
ExecStart="$XDG_DATA_HOME/sbc/cli/sbc" run
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=default.target
EOF
systemctl --user daemon-reload

step "Mixed env cleanup and enable Linux TUN (sbc mode tun)"
sbc env on >"$XDG_CONFIG_HOME/sbc/env.sh"
# shellcheck disable=SC1091
. "$XDG_CONFIG_HOME/sbc/env.sh"
sbc mode tun --json >"$HOME/tun-on.log" 2>&1
assert_modes
test ! -e "$XDG_CONFIG_HOME/sbc/env.sh"
eval "$(sbc init bash)"
set -a
_sbc_apply
python3 - <<'PY'
import os, subprocess
assert not [name for name in os.environ if name.lower().endswith("_proxy")], [n for n in os.environ if n.lower().endswith("_proxy")]
assert not [name for name in os.environ if "_sbc_" in name]
probe = subprocess.run(["curl", "-fsS", "--max-time", "10", "https://china.fixture.test/environment-clean"], capture_output=True, text=True, check=True)
assert probe.stdout == "direct /environment-clean\n"
PY
set +a

set_mode() {
	sbc route "$1" --json | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["route"]==sys.argv[1] and d["hot_switched"], d' "$1"
	sudo resolvectl flush-caches
}

assert_path() {
	name=$1
	expected=$2
	nonce=$(python3 -c 'import secrets; print(secrets.token_hex(8))')
	answer=$(curl --noproxy '*' -fsS --max-time 10 "https://$name/$nonce")
	[ "$answer" = "$expected /$nonce" ] || {
		echo "$name: expected $expected, got $answer"
		return 1
	}
}

step "switch all 5 route strategies and verify DNS, IPv6 block, and active-route diagnostics"
switch_pid=$(/usr/bin/systemctl show -p MainPID --value sbc-tun.service)
for mode in direct ai-only china-direct gfw-proxy global; do
	set_mode "$mode"
	expected_dns=198.18.0.10
	case "$mode" in china-direct | global) expected_dns=198.18.0.20 ;; esac
	[ "$(dig +short +time=2 +tries=1 dns-path.fixture.test A)" = "$expected_dns" ]
	v6_dns=$(dig +time=2 +tries=1 +noall +comments www.baidu.com AAAA)
	printf '%s\n' "$v6_dns" | grep 'status: NOERROR' >/dev/null
	printf '%s\n' "$v6_dns" | grep 'ANSWER: 0' >/dev/null
	absent curl --noproxy '*' -6 --resolve 'china.fixture.test:443:[2001:db8:100::10]' -fsS --max-time 5 https://china.fixture.test/ipv6-blocked
	case "$mode" in
	direct)
		assert_path ai.fixture.test direct
		assert_path ordinary.fixture.test direct
		;;
	ai-only)
		assert_path ai.fixture.test proxy
		assert_path ordinary.fixture.test direct
		;;
	gfw-proxy)
		assert_path gfw.fixture.test proxy
		assert_path ordinary.fixture.test direct
		;;
	china-direct)
		assert_path china.fixture.test direct
		assert_path ordinary.fixture.test proxy
		;;
	global)
		assert_path china.fixture.test proxy
		assert_path ordinary.fixture.test proxy
		;;
	esac
	assert_path portal.fixture.test direct
done

HTTPS_PROXY=http://127.0.0.1:1 sbc ip --dual-stack --json >"$HOME/diagnostic-ip.json"
sbc speed --size 1MB --json >"$HOME/diagnostic-download.json"
python3 - "$HOME/diagnostic-ip.json" "$HOME/diagnostic-download.json" <<'PY'
import json, sys
ip = json.load(open(sys.argv[1]))
assert ip["schema_version"] == 2 and ip["ipv4"] == "93.184.216.34", ip
assert ip["ipv6"] is None, ip
spd = json.load(open(sys.argv[2]))
assert spd["schema_version"] == 2 and spd["ok"] is True, spd
sample = spd["sample"]
assert sample["payload_bytes"] == 1_000_000 and sample["mbit_per_second"] > 0, sample
assert sample["stop_reason"] == "payload-complete", sample
PY

step "hot-switch protocols (trojan <-> snell v6) without restarting sbc-tun.service"
set_mode gfw-proxy
sbc protocol trojan --json | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["protocol"]=="trojan" and d["hot_switched"], d'
assert_path gfw.fixture.test proxy
sbc protocol snell --json | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["protocol"]=="snell" and d["hot_switched"], d'
assert_path gfw.fixture.test proxy-alt
[ "$(/usr/bin/systemctl show -p MainPID --value sbc-tun.service)" = "$switch_pid" ]

step "signed maintenance: tampered rejection, upgrade, refresh, and TUN re-apply"
curl -fsS --max-time 5 -X POST "$portal/fixture/manifest/tampered"
absent sbc upgrade --json
[ "$(/usr/bin/systemctl show -p MainPID --value sbc-tun.service)" = "$switch_pid" ]

curl -fsS --max-time 5 -X POST "$portal/fixture/manifest/valid"
sbc upgrade --json | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["upgraded"] and d["sbc_version"]=="2.0.0-tun.2" and d["tun_reapply_needed"], d'
[ "$(sbc version)" = 'sbc 2.0.0-tun.2' ]
sbc mode tun --json >/dev/null
assert_modes
assert_path gfw.fixture.test proxy-alt

curl -fsS --max-time 5 -X POST "$portal/fixture/sub/changed"
sbc refresh --json | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["updated"] and d["tun_reapply_needed"], d'
sbc status --json | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["active_tun"]["tun_update_available"], d'
sbc mode tun --json >/dev/null
assert_modes
# Changed GFWList now routes ordinary.fixture.test through proxy-alt (snell)!
assert_path ordinary.fixture.test proxy-alt

curl -fsS --max-time 5 -X POST "$portal/fixture/sub/failed"
absent sbc refresh --json
assert_modes
curl -fsS --max-time 5 -X POST "$portal/fixture/sub/good"

step "post-swap TUN verification failure rolls back cleanly"
prev_bin_sha=$(sudo sha256sum /usr/local/lib/sbc-tun/sing-box | awk '{print $1}')
prev_cfg_sha=$(sudo sha256sum /etc/sbc/tun/config.json | awk '{print $1}')
cp -a "$XDG_DATA_HOME/sbc/bin/sing-box" /tmp/real-sing-box.bak
cat >"$XDG_DATA_HOME/sbc/bin/sing-box" <<'WRAP'
#!/bin/sh
if [ "${1:-}" = "check" ]; then
	exec /opt/tun-e2e/sing-box "$@"
fi
exit 1
WRAP
chmod 0755 "$XDG_DATA_HOME/sbc/bin/sing-box"
absent sbc mode tun --json
mv -f /tmp/real-sing-box.bak "$XDG_DATA_HOME/sbc/bin/sing-box"
[ "$(sudo sha256sum /usr/local/lib/sbc-tun/sing-box | awk '{print $1}')" = "$prev_bin_sha" ]
[ "$(sudo sha256sum /etc/sbc/tun/config.json | awk '{print $1}')" = "$prev_cfg_sha" ]
[ ! -e /usr/local/lib/sbc-tun.backup ] && [ ! -e /etc/sbc/tun.backup ]
[ ! -e /usr/local/lib/sbc-tun.next ] && [ ! -e /etc/sbc/tun.next ]
assert_modes
assert_path ordinary.fixture.test proxy-alt

step "disable TUN (sbc off) and confirm full cleanup"
sbc off --json | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["capture_mode"]=="off" and not d["active"], d'
assert_off
result=PASS
