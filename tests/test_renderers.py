"""Tests for shared renderer helpers and client/server config rendering."""

import pytest

from sing_box_manager.desktop_config import (
    DIRECT_SYSTEM_TAG,
    DIRECT_TAG,
    UserProtocols,
    build_desktop_config,
)
from sing_box_manager.release.platforms import ROUTE_STRATEGIES
from sing_box_manager.release.profiles import ServerRoster, build_server_config
from sing_box_manager.release.renderers import (
    ADGUARD_RULE_SET_TAG,
    AI_ANTHROPIC_RULE_SET_TAG,
    AI_GEOSITE_RULE_SET_TAG,
    AI_RULE_SET_URLS,
    API_SERVICE_TAG,
    _apply_api_service_settings,
    _apply_v2ray_api_settings,
    apply_tls_settings,
    bundled_remote_rule_set,
    system_dns_server,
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


def _build_protocols(
    hysteria2_settings: Hysteria2Config | None = None,
) -> UserProtocols:
    return UserProtocols(
        trojan=TrojanUser(username="alice", password="alice-trojan-secret"),
        hysteria2=Hysteria2User(username="bob", password="bob-hysteria2-secret"),
        naive=NaiveUser(username="alice", password="alice-naive-secret"),
        hysteria2_settings=hysteria2_settings
        or Hysteria2Config(obfs_password="shared-obfs-secret"),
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


def test_desktop_config_uses_named_rule_download_client_and_ai_precedence() -> None:
    inventory = _build_inventory()
    config = build_desktop_config(
        inventory.deployment,
        _build_protocols(inventory.hysteria2),
        os_name="linux",
        default_protocol="trojan",
        default_route="china-direct",
    )
    cache = config["experimental"]["cache_file"]
    assert cache["enabled"] and cache["store_dns"]
    assert config["dns"]["optimistic"] is False
    assert not config["dns"].get("disable_expire", False)
    assert config["http_clients"] == [{"tag": "rule-downloads", "detour": "proxy"}]
    assert config["route"]["default_http_client"] == "rule-downloads"

    rule_sets = {rule["tag"]: rule for rule in config["route"]["rule_set"]}
    assert {
        AI_ANTHROPIC_RULE_SET_TAG,
        AI_GEOSITE_RULE_SET_TAG,
        ADGUARD_RULE_SET_TAG,
    } <= set(rule_sets)
    for rule_set in rule_sets.values():
        assert rule_set["type"] == "remote"
        assert rule_set["format"] == "binary"
        assert rule_set["http_client"] == "rule-downloads"
        assert rule_set["update_interval"] == "1d"
        assert "download_detour" not in rule_set
        assert rule_set["initial_path"].startswith("rules/")

    rules = config["route"]["rules"]
    quic = next(
        i
        for i, rule in enumerate(rules)
        if rule.get("action") == "reject" and rule.get("type") == "logical"
    )
    adguard = next(
        i
        for i, rule in enumerate(rules)
        if rule.get("action") == "reject"
        and rule.get("rule_set") == [ADGUARD_RULE_SET_TAG]
        and "clash_mode" not in rule
    )
    ai_proxy = next(
        i
        for i, rule in enumerate(rules)
        if rule.get("outbound") == "proxy"
        and rule.get("rule_set") == list(AI_RULE_SET_URLS)
    )
    # Ahead of AdGuard so a filtered feature-flag host still reaches the vendor,
    # but behind the DNS hijack and the QUIC reject so neither is bypassed.
    assert quic < ai_proxy < adguard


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
    _apply_v2ray_api_settings(
        rendered, listen_address="127.0.0.1:19080", usernames=["trojan:alice"]
    )
    assert rendered["experimental"]["v2ray_api"] == {
        "listen": "127.0.0.1:19080",
        "stats": {"enabled": True, "users": ["trojan:alice"]},
    }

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


def test_hysteria2_outbound_enables_port_hopping_and_bandwidth_only_when_configured() -> (
    None
):
    inventory = _build_inventory()
    plain = build_desktop_config(
        inventory.deployment,
        _build_protocols(inventory.hysteria2),
        os_name="linux",
        default_protocol="hysteria2",
        default_route="china-direct",
    )
    plain_hy2 = next(o for o in plain["outbounds"] if o["tag"] == "hysteria2")
    assert plain_hy2["server"] == "203.0.113.42"
    assert plain_hy2["server_port"] == 58080
    assert plain_hy2["password"] == "bob-hysteria2-secret"
    assert plain_hy2["obfs"] == {"type": "salamander", "password": "shared-obfs-secret"}
    assert "server_ports" not in plain_hy2
    assert "hop_interval" not in plain_hy2
    assert "up_mbps" not in plain_hy2
    assert "down_mbps" not in plain_hy2

    deployment = inventory.deployment.model_copy(
        update={"hysteria2_port_range": "20000:50000"}
    )
    hysteria2 = Hysteria2Config(
        obfs_password="shared-obfs-secret", up_mbps=50, down_mbps=200
    )
    tuned = build_desktop_config(
        deployment,
        _build_protocols(hysteria2),
        os_name="linux",
        default_protocol="hysteria2",
        default_route="china-direct",
    )
    tuned_hy2 = next(o for o in tuned["outbounds"] if o["tag"] == "hysteria2")
    assert tuned_hy2["server_ports"] == ["20000:50000"]
    assert tuned_hy2["hop_interval"] == "30s"
    assert tuned_hy2["up_mbps"] == 50
    assert tuned_hy2["down_mbps"] == 200
    assert tuned_hy2["server_port"] == 58080


@pytest.mark.parametrize("route", ROUTE_STRATEGIES)
def test_direct_exceptions_appear_ahead_of_rule_sets_in_desktop_config(
    route: str,
) -> None:
    deployment = DeploymentConfig(
        host=".Portal.Example.NET.",
        ip="192.0.2.1",
        trojan_port=443,
        hysteria2_port=443,
        naive_port=443,
        tls=TlsConfig(enabled=False),
        direct_domain_suffixes=[".Example.COM.", "example.com"],
    )
    config = build_desktop_config(
        deployment,
        _build_protocols(),
        os_name="linux",
        default_protocol="trojan",
        default_route=route,
    )
    rules = config["route"]["rules"]
    exception = next(
        rule
        for rule in rules
        if rule.get("domain") == ["portal.example.net"] and "clash_mode" not in rule
    )
    assert exception == {
        "domain": ["portal.example.net"],
        "domain_suffix": ["example.com"],
        "outbound": DIRECT_TAG,
    }
    index = rules.index(exception)
    assert all(index < i for i, rule in enumerate(rules) if "rule_set" in rule)
    assert all(
        i < index
        for i, rule in enumerate(rules)
        if rule.get("action") == "hijack-dns"
        or (rule.get("action") == "reject" and rule.get("type") == "logical")
    )
    assert {
        "clash_mode": "ai-only",
        "domain": ["portal.example.net"],
        "domain_suffix": ["example.com"],
        "outbound": DIRECT_SYSTEM_TAG,
    } in rules
    assert {
        "domain": ["portal.example.net"],
        "domain_suffix": ["example.com"],
        "server": "aliyun",
    } in config["dns"]["rules"]


@pytest.mark.parametrize(
    ("host", "cidr"),
    [("192.0.2.8", "192.0.2.8/32"), ("2001:db8::8", "2001:db8::8/128")],
)
def test_ip_host_is_an_exact_direct_exception(host: str, cidr: str) -> None:
    deployment = DeploymentConfig(
        host=host,
        ip="192.0.2.1",
        trojan_port=443,
        hysteria2_port=443,
        naive_port=443,
        tls=TlsConfig(enabled=False),
    )
    config = build_desktop_config(
        deployment,
        _build_protocols(),
        os_name="linux",
        default_protocol="trojan",
        default_route="china-direct",
    )
    assert {"ip_cidr": [cidr], "outbound": DIRECT_TAG} in config["route"]["rules"]
    assert not any("domain" in rule for rule in config["dns"]["rules"])


@pytest.mark.parametrize(
    "suffix",
    [
        "",
        ".",
        "..example.com",
        "example..com",
        "example.com..",
        "https://example.com",
        "*.example.com",
        "example.com/path",
        "bad_name.com",
        "-bad.com",
        "bad-.com",
        "192.0.2.1",
        "2001:db8::1",
        "a" * 64 + ".com",
    ],
)
def test_invalid_direct_suffix_is_rejected(suffix: str) -> None:
    with pytest.raises(ValueError):
        DeploymentConfig(
            host="portal.example.com",
            ip="192.0.2.1",
            trojan_port=443,
            hysteria2_port=443,
            naive_port=443,
            tls=TlsConfig(enabled=False),
            direct_domain_suffixes=[suffix],
        )


def test_normalized_host_keeps_matching_tls_name() -> None:
    deployment = DeploymentConfig(
        host="Portal.Example.COM.",
        ip="192.0.2.1",
        trojan_port=443,
        hysteria2_port=443,
        naive_port=443,
        tls=TlsConfig(
            enabled=True,
            server_name="portal.example.com",
            key_path="fixture.key",
            certificate_path="fixture.crt",
        ),
    )
    assert deployment.host == deployment.tls.server_name == "portal.example.com"


@pytest.mark.parametrize("os_name", ["linux", "darwin", "windows"])
def test_client_mixed_inbounds_listen_on_loopback_only(os_name: str) -> None:
    """An unauthenticated mixed inbound on a public or LAN address is an open relay."""
    inventory = _build_inventory()
    config = build_desktop_config(
        inventory.deployment,
        _build_protocols(inventory.hysteria2),
        os_name=os_name,
        default_protocol="trojan",
        default_route="china-direct",
    )

    mixed = [inbound for inbound in config["inbounds"] if inbound["type"] == "mixed"]

    assert mixed
    assert all(inbound["listen"] == "127.0.0.1" for inbound in mixed)
