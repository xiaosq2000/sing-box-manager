"""Real Snell v6 server authentication checks against the pinned sing-box binary."""

from contextlib import contextmanager

import pytest

from sing_box_manager.release.profiles import build_server_config
from tests.snell_fixtures import with_snell
from tests.test_m3_profiles import profile_inventory, profile_roster
from tests.test_sing_box_114 import (
    _connect,
    _port,
    _running,
    _server,
    _SocksHandler,
)
from tests.test_sing_box_114 import binary as binary


@contextmanager
def _destination(config):
    with _server(_SocksHandler) as destination:
        config["outbounds"] = [
            {
                "type": "socks",
                "tag": "direct",
                "server": "127.0.0.1",
                "server_port": destination.server_address[1],
            }
        ]
        yield destination


def _snell_outbound(inventory, username: str) -> dict:
    roster = profile_roster(include_snell=True)
    user = next(u for u in roster.snell if u.username == username)
    return {
        "type": "snell",
        "tag": "snell",
        "server": inventory.deployment.ip,
        "server_port": inventory.deployment.snell_port,
        "version": 6,
        "psk": inventory.snell.psk,
        "userkey": user.password,
        "mode": "default",
        "reuse": False,
    }


@contextmanager
def snell_node(binary, tmp_path):
    inventory = with_snell(profile_inventory())
    inventory.deployment.ip = "127.0.0.1"
    inventory.deployment.snell_port = _port()
    server = build_server_config(inventory, profile_roster(include_snell=True))
    server["inbounds"] = [
        dict(i, listen="127.0.0.1") for i in server["inbounds"] if i["type"] == "snell"
    ]
    root = tmp_path / "node"
    root.mkdir()
    with _destination(server) as origin, _running(binary, root, server):
        yield inventory, origin


@pytest.mark.parametrize("user", ["alice", "bob"])
def test_each_user_authenticates_with_its_own_key(tmp_path, binary, user):
    with snell_node(binary, tmp_path) as (inventory, origin):
        outbound = _snell_outbound(inventory, user)
        port = _port()
        config = {
            "inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": port}],
            "outbounds": [outbound],
            "route": {"final": "snell"},
        }
        root = tmp_path / "client"
        root.mkdir()
        with _running(binary, root, config):
            assert b"proxied" in _connect(port, "192.0.2.10", 18080)
        assert origin.targets == ["192.0.2.10"]


@pytest.mark.parametrize(
    "invalid", ["psk", "userkey", "missing-userkey", "disabled-user"]
)
def test_shared_psk_does_not_bypass_user_authentication(tmp_path, binary, invalid):
    with snell_node(binary, tmp_path) as (inventory, origin):
        outbound = _snell_outbound(inventory, "alice")
        if invalid == "psk":
            outbound["psk"] = "synthetic-incorrect-psk"
        elif invalid == "userkey":
            outbound["userkey"] = "synthetic-incorrect-key"
        elif invalid == "disabled-user":
            outbound["userkey"] = "synthetic-snell-disabled"
        else:
            outbound.pop("userkey")
        port = _port()
        config = {
            "inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": port}],
            "outbounds": [outbound],
            "route": {"final": "snell"},
        }
        root = tmp_path / "client"
        root.mkdir()
        with _running(binary, root, config):
            try:
                response = _connect(port, "192.0.2.10", 18080)
            except (OSError, AssertionError):
                response = b""
            assert b"proxied" not in response
        assert origin.targets == []
