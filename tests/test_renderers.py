"""Tests for shared renderer helpers and server config rendering."""

import pytest

from sing_box_manager.release.profiles import ServerRoster, build_server_config
from sing_box_manager.release.renderers import (
    API_SERVICE_TAG,
    _apply_api_service_settings,
    apply_tls_settings,
    bundled_remote_rule_set,
    system_dns_server,
)
from sing_box_manager.release.rule_sets import (
    AI_ANTHROPIC_RULE_SET_TAG,
    AI_RULE_SET_URLS,
)
from sing_box_manager.settings import (
    DeploymentConfig,
    Hysteria2Config,
    Hysteria2User,
    NaiveUser,
    RuntimeInventory,
    TlsConfig,
    TrojanUser,
)


def _build_inventory() -> RuntimeInventory:
    return RuntimeInventory(
        deployment=DeploymentConfig(
            host="vpn.example.com",
            ip="203.0.113.42",
            trojan_port=8443,
            hysteria2_port=58080,
            naive_port=9443,
            tls=TlsConfig(
                enabled=True,
                key_path="/etc/letsencrypt/live/vpn.example.com/privkey.pem",
                certificate_path="/etc/letsencrypt/live/vpn.example.com/fullchain.pem",
            ),
        ),
        hysteria2=Hysteria2Config(obfs_password="shared-obfs-secret"),
    )


def _build_roster() -> ServerRoster:
    return ServerRoster(
        trojan=(
            TrojanUser(username="alice", password="alice-trojan-secret", enabled=True),
            TrojanUser(username="carol", password="carol-trojan-secret", enabled=False),
        ),
        hysteria2=(
            Hysteria2User(
                username="bob", password="bob-hysteria2-secret", enabled=True
            ),
            Hysteria2User(
                username="carol", password="carol-hysteria2-secret", enabled=False
            ),
        ),
        naive=(
            NaiveUser(username="alice", password="alice-naive-secret", enabled=True),
            NaiveUser(username="carol", password="carol-naive-secret", enabled=False),
        ),
    )


def test_bundled_remote_rule_set_uses_named_http_client_and_snapshot_path() -> None:
    assert AI_RULE_SET_URLS[AI_ANTHROPIC_RULE_SET_TAG] == (
        "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/"
        "sing/geo/geosite/anthropic.srs"
    )
    for tag, url in AI_RULE_SET_URLS.items():
        rule = bundled_remote_rule_set(
            {
                "type": "remote",
                "tag": tag,
                "format": "binary",
                "url": url,
                "download_detour": "legacy",
            }
        )
        assert rule["type"] == "remote"
        assert rule["format"] == "binary"
        assert rule["http_client"] == "rule-downloads"
        assert rule["update_interval"] == "1d"
        assert "download_detour" not in rule
        assert rule["initial_path"].startswith("rules/")
        assert rule["initial_path"].endswith(".srs")


@pytest.mark.parametrize(
    ("os_name", "expected"),
    [
        ("linux", {"server": "127.0.0.53", "tag": "system", "type": "udp"}),
        ("darwin", {"tag": "system", "type": "local"}),
        ("windows", {"tag": "system", "type": "local"}),
    ],
)
def test_system_dns_server_avoids_privileged_bind_on_linux(
    os_name: str, expected: dict
) -> None:
    assert system_dns_server(os_name) == expected


def test_apply_tls_settings_handles_server_client_and_disabled_modes() -> None:
    inventory = _build_inventory()

    server_tls = {"certificate": ["stale"], "key": ["stale"]}
    apply_tls_settings(server_tls, inventory.deployment, include_server_paths=True)
    assert server_tls == {
        "enabled": True,
        "server_name": "vpn.example.com",
        "key_path": "/etc/letsencrypt/live/vpn.example.com/privkey.pem",
        "certificate_path": "/etc/letsencrypt/live/vpn.example.com/fullchain.pem",
    }

    client_tls = {
        "key_path": "/tmp/stale.key",
        "certificate_path": "/tmp/stale.crt",
        "certificate": ["stale"],
        "key": ["stale"],
    }
    apply_tls_settings(client_tls, inventory.deployment, include_server_paths=False)
    assert client_tls == {"enabled": True, "server_name": "vpn.example.com"}

    inventory.deployment.tls.enabled = False
    disabled_tls = {
        "enabled": True,
        "key_path": "/tmp/stale.key",
        "certificate_path": "/tmp/stale.crt",
    }
    apply_tls_settings(disabled_tls, inventory.deployment, include_server_paths=True)
    assert disabled_tls == {"enabled": False, "server_name": "vpn.example.com"}

    server = build_server_config(inventory, _build_roster())
    for inbound in server["inbounds"]:
        assert inbound["tls"]["enabled"] is False
        assert "key_path" not in inbound["tls"]
        assert "certificate_path" not in inbound["tls"]


def test_apply_api_helpers_configure_and_replace_stats_services() -> None:
    rendered: dict = {}
    _apply_api_service_settings(
        rendered, listen_address="127.0.0.1:19090", secret="first"
    )
    _apply_api_service_settings(rendered, listen_address="[::1]:19091", secret="second")
    assert rendered["services"] == [
        {
            "type": "api",
            "tag": API_SERVICE_TAG,
            "listen": "::1",
            "listen_port": 19091,
            "secret": "second",
            "dashboard": {"enabled": False},
        }
    ]
