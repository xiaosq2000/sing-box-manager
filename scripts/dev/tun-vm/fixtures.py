"""Bounded, allowlisted offline network fixtures for disposable Rust `sbc 2.0` TUN tests.

Host mode serves:
- Two real upstream `sing-box` servers (`trojan` -> `"proxy"`, `snell` v6 -> `"proxy-alt"`)
- Offline TLS HTTPS targets + offline DoT (`8.8.8.8:853`) server
- Offline v2 Portal HTTP server (`/sub/<token>?format=sbc-v2`, `/usage`, `/files/...`)

Guest mode serves offline direct DNS (`223.5.5.5:53` & baseline `10.77.0.2:53`).
Direct mode runs inside the isolated `sbc-fixture` guest namespace.
Zero traffic ever leaves to the public internet.
"""
# ruff: noqa: INP001

import argparse
import hashlib
import http.server
import json
import signal
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

DIRECT = "198.18.0.10"
PROXY = "198.18.0.20"
DIRECT_V6 = "2001:db8:100::10"
PROXY_V6 = "2001:db8:100::20"
NAMES = {
    "www.baidu.com",
    "www.gstatic.com",
    "ai.fixture.test",
    "gfw.fixture.test",
    "china.fixture.test",
    "ordinary.fixture.test",
    "portal.fixture.test",
    "dns-path.fixture.test",
    "api.ipify.org",
    "api6.ipify.org",
    "4.ident.me",
    "6.ident.me",
    "ipwho.is",
    "speed.cloudflare.com",
}


def pick_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def dns_answer(query: bytes, *, proxied: bool, baseline: bool = False) -> bytes:
    offset, labels = 12, []
    while query[offset]:
        length = query[offset]
        offset += 1
        labels.append(query[offset : offset + length].decode("ascii"))
        offset += length
    name = ".".join(labels).lower()
    end = offset + 5
    qtype = struct.unpack(">H", query[offset + 1 : offset + 3])[0]
    found = name in NAMES and qtype in {1, 28}
    direct = not proxied or name in {
        "www.baidu.com",
        "china.fixture.test",
        "portal.fixture.test",
    }
    address = (
        (DIRECT if direct else PROXY)
        if qtype != 28
        else (DIRECT_V6 if direct else PROXY_V6)
    )
    if baseline:
        address = "198.18.0.99" if qtype != 28 else "2001:db8:100::99"
    header = query[:2] + struct.pack(">HHHHH", 0x8180, 1, int(found), 0, 0)
    packed = (
        socket.inet_pton(socket.AF_INET6, address)
        if qtype == 28
        else socket.inet_aton(address)
    )
    record = b"\xc0\x0c" + struct.pack(">HHIH", qtype, 1, 1, len(packed)) + packed
    return header + query[12:end] + (record if found else b"")


def exact(stream: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        part = stream.recv(size - len(data))
        if not part:
            raise EOFError
        data += part
    return data


class TCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def start(server: socketserver.BaseServer) -> None:
    threading.Thread(target=server.serve_forever, daemon=True).start()


def context(assets: Path) -> ssl.SSLContext:
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(assets / "server.crt", assets / "server.key")
    return tls


def download_response(handler: http.server.BaseHTTPRequestHandler, query: str) -> None:
    try:
        size = int(parse_qs(query).get("bytes", ["0"])[0])
    except ValueError:
        size = 0
    if not 1 <= size <= 1_000_000:
        handler.send_error(400)
        return
    handler.send_response(200)
    handler.send_header("Content-Length", str(size))
    handler.end_headers()
    while size:
        count = min(size, 32768)
        handler.wfile.write(b"x" * count)
        handler.wfile.flush()
        size -= count
        time.sleep(0.002)


def target(
    assets: Path, address: str, identity: str
) -> http.server.ThreadingHTTPServer:
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            parsed = urlsplit(self.path)
            name = self.headers.get("Host", "").split(":")[0]
            if parsed.path == "/diagnostic-empty":
                self.send_response(204)
                self.end_headers()
                return
            if parsed.path == "/diagnostic-slow":
                time.sleep(0.05)
            if name in {"api.ipify.org", "4.ident.me"}:
                time.sleep(0.05)
                body = (
                    b"93.184.216.34"
                    if identity.startswith("proxy")
                    else b"93.184.216.35"
                )
            elif name in {"api6.ipify.org", "6.ident.me"}:
                body = b"2001:db8::7"
            elif name == "ipwho.is":
                body = json.dumps(
                    {"success": True, "ip": parsed.path.lstrip("/")}
                ).encode()
            elif name == "speed.cloudflare.com" and parsed.path == "/__down":
                download_response(self, parsed.query)
                return
            else:
                body = (identity + " " + self.path + "\n").encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *_args: object) -> None:  # noqa: A002
            pass

    class IPv6Server(http.server.ThreadingHTTPServer):
        address_family = socket.AF_INET6

    server_type = IPv6Server if ":" in address else http.server.ThreadingHTTPServer
    server = server_type(
        (address, 443 if address in {DIRECT, DIRECT_V6} else 0), Handler
    )
    server.socket = context(assets).wrap_socket(server.socket, server_side=True)
    start(server)
    return server


def start_upstream_sing_box(
    sing_box: Path,
    cfg_path: Path,
    inbound: dict,
    site_port: int,
    dot_port: int,
) -> subprocess.Popen[bytes]:
    config = {
        "log": {"level": "info"},
        "inbounds": [inbound],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {
            "rules": [
                {
                    "ip_cidr": ["8.8.8.8/32"],
                    "port": [853],
                    "action": "route-options",
                    "override_address": "127.0.0.1",
                    "override_port": dot_port,
                },
                {
                    "port": [443],
                    "action": "route-options",
                    "override_address": "127.0.0.1",
                    "override_port": site_port,
                },
                {
                    "network": "tcp",
                    "ip_cidr": ["127.0.0.1/32"],
                    "port": [site_port, dot_port],
                    "action": "route",
                    "outbound": "direct",
                },
                {"action": "reject"},
            ],
        },
    }
    cfg_path.write_text(json.dumps(config, indent=2))
    log_file = cfg_path.with_suffix(".log").open("wb")
    proc = subprocess.Popen(
        [str(sing_box), "run", "-c", str(cfg_path)],
        stdout=log_file,
        stderr=subprocess.STDOUT,
    )
    listen_port = int(inbound["listen_port"])
    for _ in range(100):
        try:
            with socket.create_connection(("127.0.0.1", listen_port), timeout=0.5):
                return proc
        except OSError as exc:
            if proc.poll() is not None:
                raise RuntimeError(
                    f"upstream sing-box exited ({proc.returncode})"
                ) from exc
            time.sleep(0.1)
    raise RuntimeError(f"upstream sing-box did not listen on {listen_port}")


def host(assets: Path, sing_box: Path) -> None:  # noqa: C901 -- nested fixture handlers
    site = target(assets, "127.0.0.1", "proxy")
    alternate = target(assets, "127.0.0.1", "proxy-alt")
    tls = context(assets)

    class TLSStream(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            try:
                with tls.wrap_socket(self.request, server_side=True) as stream:
                    stream.settimeout(10)
                    while True:
                        size = struct.unpack(">H", exact(stream, 2))[0]
                        answer = dns_answer(exact(stream, size), proxied=True)
                        stream.sendall(struct.pack(">H", len(answer)) + answer)
            except (EOFError, OSError, ValueError, IndexError):
                return

    dot = TCPServer(("127.0.0.1", 0), TLSStream)
    start(dot)
    dot_port = int(dot.server_address[1])

    trojan_port = pick_port()
    snell_port = pick_port()
    procs: list[subprocess.Popen[bytes]] = []

    def _stop_on_signal(_signum: int, _frame: object) -> None:
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, _stop_on_signal)
    signal.signal(signal.SIGINT, _stop_on_signal)

    try:
        procs.append(
            start_upstream_sing_box(
                sing_box,
                assets.parent / "upstream-trojan.json",
                {
                    "type": "trojan",
                    "tag": "trojan-in",
                    "listen": "127.0.0.1",
                    "listen_port": trojan_port,
                    "users": [
                        {"name": "fixture", "password": "fixture-trojan-password"}
                    ],
                    "tls": {
                        "enabled": True,
                        "certificate_path": str(assets / "server.crt"),
                        "key_path": str(assets / "server.key"),
                    },
                },
                int(site.server_address[1]),
                dot_port,
            )
        )
        procs.append(
            start_upstream_sing_box(
                sing_box,
                assets.parent / "upstream-snell.json",
                {
                    "type": "snell",
                    "tag": "snell-in",
                    "listen": "127.0.0.1",
                    "listen_port": snell_port,
                    "version": 6,
                    "mode": "default",
                    "psk": "fixture-snell-psk-value",
                    "users": [{"name": "fixture", "userkey": "fixture-snell-user-key"}],
                },
                int(alternate.server_address[1]),
                dot_port,
            )
        )

        class Assets(http.server.SimpleHTTPRequestHandler):
            release_choice = "good"

            def do_GET(self) -> None:
                parsed = urlsplit(self.path)
                path = parsed.path
                query = parse_qs(parsed.query)
                if path.startswith("/sub/"):
                    subscription = next((assets / "sub").iterdir())
                    prefix = "/sub/" + subscription.name
                    if path == prefix and query.get("format") == ["sbc-v2"]:
                        body = subscription.read_bytes()
                        etag = '"' + hashlib.sha256(body).hexdigest()[:16] + '"'
                        if self.headers.get("If-None-Match") == etag:
                            self.send_response(304)
                            self.send_header("ETag", etag)
                            self.end_headers()
                            return
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("ETag", etag)
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    if path == prefix + "/usage":
                        body = (assets / "usage.json").read_bytes()
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    if path.startswith(prefix + "/files/"):
                        relative = path[len(prefix + "/files/") :]
                        allowed = {
                            "manifest.json",
                            "manifest.json.sig",
                            "sbc/linux-amd64/sbc",
                        }
                        allowed.update(
                            "rules/" + p.name
                            for p in (assets / "release/rules").glob("*.srs")
                        )
                        allowed.update(
                            "sing-box/" + p.name
                            for p in (assets / "release/sing-box").glob(
                                "sing-box-*-linux-amd64.tar.gz"
                            )
                        )
                        if relative not in allowed:
                            self.send_error(404)
                            return
                        self.path = "/release/" + relative
                super().do_GET()

            def do_POST(self) -> None:
                choices = {
                    "/fixture/sub/good": "good-sub.json",
                    "/fixture/sub/failed": "failed-sub.json",
                    "/fixture/sub/changed": "changed-sub.json",
                }
                if self.path in choices:
                    type(self).release_choice = (
                        "changed" if self.path.endswith("/changed") else "good"
                    )
                elif self.path not in {
                    "/fixture/manifest/tampered",
                    "/fixture/manifest/valid",
                }:
                    self.send_error(404)
                    return
                subprocess.run(
                    [
                        sys.executable,
                        str(Path(__file__).with_name("release.py")),
                        str(assets),
                        "--choice",
                        self.release_choice,
                    ],
                    check=True,
                )
                if self.path in choices:
                    target_sub = next((assets / "sub").iterdir())
                    target_sub.write_bytes((assets / choices[self.path]).read_bytes())
                if self.path.endswith("/tampered"):
                    (assets / "release/manifest.json.sig").write_text(
                        "invalid-fixture-signature\n"
                    )
                self.send_response(204)
                self.end_headers()

            def __init__(
                self,
                request: socket.socket,
                client_address: tuple[str, int],
                server: socketserver.BaseServer,
            ) -> None:
                super().__init__(request, client_address, server, directory=str(assets))

            def log_message(self, format: str, *_args: object) -> None:  # noqa: A002
                pass

        portal = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Assets)
        (assets / "ports.json").write_text(
            json.dumps(
                {
                    "trojan": trojan_port,
                    "snell": snell_port,
                    "portal": int(portal.server_address[1]),
                }
            )
        )
        portal.serve_forever()
    finally:
        for proc in procs:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


def guest_dns(address: str, port: int, baseline: bool) -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind((address, port))
    while True:
        query, peer = server.recvfrom(4096)
        try:
            server.sendto(dns_answer(query, proxied=False, baseline=baseline), peer)
        except (ValueError, IndexError, struct.error):
            continue


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["host", "guest-dns", "direct"])
    parser.add_argument("assets", type=Path)
    parser.add_argument("--sing-box", type=Path, default=None)
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5353)
    parser.add_argument("--baseline", action="store_true")
    parser.add_argument("--ipv6", action="store_true")
    args = parser.parse_args()
    if args.mode == "host":
        if args.sing_box is None:
            raise SystemExit("--sing-box is required in host mode")
        host(args.assets, args.sing_box.resolve())
    elif args.mode == "guest-dns":
        guest_dns(args.bind, args.port, args.baseline)
    else:
        server = target(args.assets, DIRECT, "direct")
        if args.ipv6:
            target(args.assets, DIRECT_V6, "direct-v6")
        threading.Event().wait()
        server.server_close()


if __name__ == "__main__":
    main()
