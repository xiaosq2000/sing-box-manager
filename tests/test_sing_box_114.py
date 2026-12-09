"""Binary checks for server configs using generated certificates and local fixtures.

Client desktop/mobile/TUN profile checks live in Rust (`crates/sbm-config` and `crates/sbc`).
"""

import contextlib
import json
import os
import shutil
import socket
import socketserver
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from sing_box_manager.release.profiles import ServerRoster, build_server_config
from sing_box_manager.settings import (
    DeploymentConfig,
    Hysteria2Inventory,
    Hysteria2User,
    NaiveUser,
    RuntimeInventory,
    TlsConfig,
    TrafficStatsSettings,
    TrojanUser,
)
from tests.fetch_sing_box import TEST_BINARY, pinned_version


@pytest.fixture(scope="module")
def binary() -> Path:
    value = os.environ.get("SBM_TEST_SING_BOX")
    if value:
        path = Path(value).resolve()
    elif TEST_BINARY.is_file():
        path = TEST_BINARY
    else:
        if os.environ.get("SBM_REQUIRE_SING_BOX"):
            pytest.fail("CI must fetch the pinned sing-box binary")
        pytest.skip("Run `pixi run fetch-sing-box` or set SBM_TEST_SING_BOX")
    result = subprocess.run(
        [str(path), "version"], check=True, capture_output=True, text=True
    )
    version = pinned_version()
    assert result.stdout.startswith(f"sing-box version {version}\n"), (
        f"{path} is not sing-box {version}; run `pixi run fetch-sing-box`"
    )
    return path


@pytest.fixture(scope="module")
def deployment(tmp_path_factory: pytest.TempPathFactory) -> DeploymentConfig:
    root = tmp_path_factory.mktemp("tls-fixture")
    openssl = shutil.which("openssl")
    if not openssl:
        pytest.skip("openssl is not installed")
    subprocess.run(
        [
            openssl,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=vpn.example.com",
            "-addext",
            "subjectAltName=DNS:vpn.example.com",
            "-keyout",
            str(root / "key.pem"),
            "-out",
            str(root / "cert.pem"),
        ],
        check=True,
        capture_output=True,
    )
    return DeploymentConfig(
        host="vpn.example.com",
        ip="127.0.0.1",
        trojan_port=18443,
        hysteria2_port=14443,
        naive_port=19443,
        tls=TlsConfig(
            enabled=True,
            key_path=str(root / "key.pem"),
            certificate_path=str(root / "cert.pem"),
        ),
    )


def _read_exact(connection: socket.socket, length: int) -> bytes:
    data = b""
    while len(data) < length:
        chunk = connection.recv(length - len(data))
        if not chunk:
            raise EOFError("Fixture connection closed")
        data += chunk
    return data


class _SocksHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        try:
            header = _read_exact(self.request, 2)
            if header[0] != 5 or header[1] == 0:
                return
            if 0 not in _read_exact(self.request, header[1]):
                return
            self.request.sendall(b"\x05\x00")
            request = _read_exact(self.request, 4)
            if request[:3] != b"\x05\x01\x00":
                return
            if request[3] == 3:
                host = _read_exact(
                    self.request, _read_exact(self.request, 1)[0]
                ).decode()
            elif request[3] == 1:
                host = socket.inet_ntoa(_read_exact(self.request, 4))
            elif request[3] == 4:
                host = socket.inet_ntop(socket.AF_INET6, _read_exact(self.request, 16))
            else:
                return
            _read_exact(self.request, 2)
            self.server.targets.append(host)
            self.request.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x01")
            self.request.recv(4096)
            self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nproxied")
        except (OSError, EOFError):
            pass


@contextlib.contextmanager
def _server(handler, *, udp=False):
    cls = socketserver.ThreadingUDPServer if udp else socketserver.ThreadingTCPServer
    with cls(("127.0.0.1", 0), handler) as server:
        server.daemon_threads = True
        server.targets = []
        server.connections = server.queries = server.requests = 0
        server.answer = "127.0.0.1"
        server.ttl = 3
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        )
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(timeout=2)


def test_socks_fixture_ignores_non_socks_traffic() -> None:
    with _server(_SocksHandler) as server:
        with socket.create_connection(server.server_address, timeout=5) as stream:
            stream.sendall(
                b"GET /" + b"fixture" * 16 + b" HTTP/1.1\r\nConnection: close\r\n\r\n"
            )
            stream.shutdown(socket.SHUT_WR)
            with contextlib.suppress(OSError):
                while stream.recv(4096):
                    pass
        assert server.targets == []


def _port() -> int:
    """Return a loopback port that is free for both TCP and UDP."""
    while True:
        with (
            socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp,
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp,
        ):
            tcp.bind(("127.0.0.1", 0))
            port = tcp.getsockname()[1]
            try:
                udp.bind(("127.0.0.1", port))
            except OSError:
                continue
            return port


@contextlib.contextmanager
def _running(binary: Path, root: Path, config: dict):
    path = root / "config.json"
    path.write_text(json.dumps(config))
    with (root / "process.log").open("a+") as log:
        log_start = log.tell()
        process = subprocess.Popen(
            [str(binary), "run", "-D", str(root), "-c", str(path)],
            stdout=log,
            stderr=log,
        )
        try:
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    log.seek(0)
                    pytest.fail(log.read())
                try:
                    with socket.create_connection(
                        ("127.0.0.1", config["inbounds"][0]["listen_port"]), timeout=0.1
                    ):
                        log.seek(log_start)
                        if "sing-box started" in log.read():
                            break
                except OSError:
                    pass
                time.sleep(0.02)
            else:
                pytest.fail("Fixture engine did not finish startup")
            yield
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


def test_running_waits_for_current_process_startup(tmp_path: Path) -> None:
    binary = tmp_path / "delayed-engine"
    binary.write_text(
        f"#!{sys.executable}\n"
        "import json, socket, sys, time\n"
        'config = json.load(open(sys.argv[sys.argv.index("-c") + 1]))\n'
        "listener = socket.socket()\n"
        'listener.bind(("127.0.0.1", config["inbounds"][0]["listen_port"]))\n'
        "listener.listen()\n"
        "time.sleep(0.3)\n"
        'print("sing-box started (fixture)", flush=True)\n'
        "time.sleep(30)\n"
    )
    binary.chmod(0o700)
    (tmp_path / "process.log").write_text("sing-box started (old process)\n")
    config = {"inbounds": [{"listen_port": _port()}]}
    with _running(binary, tmp_path, config):
        assert "sing-box started (fixture)" in (tmp_path / "process.log").read_text()


def _connect(port: int, host: str, destination_port: int) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as connection:
        connection.sendall(
            f"CONNECT {host}:{destination_port} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode()
        )
        assert b"200" in connection.recv(1024).split(b"\r\n")[0]
        try:
            connection.sendall(
                f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
            )
            return connection.recv(4096)
        except (ConnectionResetError, BrokenPipeError):
            return b""


@pytest.mark.parametrize("stats_enabled", [False, True])
@pytest.mark.parametrize("naive_roster", ["enabled", "empty", "disabled"])
def test_single_server_config_accepts_v114(
    tmp_path: Path,
    binary: Path,
    deployment: DeploymentConfig,
    stats_enabled: bool,
    naive_roster: str,
) -> None:
    selected_binary = str(binary)
    inventory = RuntimeInventory(
        deployment=deployment,
        hysteria2=Hysteria2Inventory(obfs_password="fixture-obfs"),
    )
    roster = ServerRoster(
        trojan=(TrojanUser(username="alice", password="fixture"),),
        hysteria2=(Hysteria2User(username="alice", password="fixture"),)
        if naive_roster == "enabled"
        else (),
        naive=()
        if naive_roster == "empty"
        else (
            NaiveUser(
                username="alice",
                password="fixture",
                enabled=naive_roster == "enabled",
            ),
        ),
    )
    config = build_server_config(
        inventory, roster, TrafficStatsSettings(enabled=stats_enabled)
    )
    path = tmp_path / "config.json"
    path.write_text(json.dumps(config))
    result = subprocess.run(
        [selected_binary, "check", "-D", str(tmp_path), "-c", str(path)],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert "deprecated" not in result.stderr.lower()
    expected_protocols = ["trojan", "hysteria2"]
    if naive_roster == "enabled":
        expected_protocols.append("naive")
    assert [inbound["type"] for inbound in config["inbounds"]] == expected_protocols
    if stats_enabled:
        assert len(config["services"]) == 1
        assert "experimental" not in config
