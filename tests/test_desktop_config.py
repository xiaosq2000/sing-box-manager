"""The one-config desktop client matches the per-route configs it replaces.

The structural tests compare each Clash mode's view of the config with the
single-route config for that route. The runtime tests run sing-box and skip
without it; `pixi run fetch-sing-box` provides it.
"""

import http.client
import json
import subprocess
import time
from pathlib import Path

import pytest

from sing_box_manager.desktop_config import (
    AI_TAGS,
    CHINA_DOMAIN_TAGS,
    CHINA_IP_TAG,
    DIRECT_SYSTEM_TAG,
    DIRECT_TAG,
    GFWLIST_TAG,
    LINUX_TUN_ADDRESSES,
    LINUX_TUN_INTERFACE,
    UserProtocols,
    build_desktop_config,
    build_linux_tun_config,
)
from sing_box_manager.release.platforms import ROUTE_ALIASES, ROUTE_STRATEGIES
from sing_box_manager.release.renderers import ADGUARD_RULE_SET_TAG, system_dns_server
from sing_box_manager.settings import (
    DeploymentConfig,
    Hysteria2Inventory,
    Hysteria2User,
    NaiveUser,
    TlsConfig,
    TrojanUser,
)
from tests.test_sing_box_114 import (
    _connect,
    _port,
    _query_dns,
    _running,
    _server,
    _SocksHandler,
    assert_desktop_routing,
    routing_fixtures,
    use_routing_fixtures,
)
from tests.test_sing_box_114 import binary as binary
from tests.test_sing_box_114 import deployment as deployment

ROOT = Path(__file__).resolve().parents[1]
PROTOCOLS = ("trojan", "hysteria2", "naive")
HYSTERIA2 = Hysteria2Inventory(obfs_password="fixture-obfs", up_mbps=50, down_mbps=200)
ALL_PROTOCOLS = UserProtocols(
    trojan=TrojanUser(username="alice", password="trojan-secret"),
    hysteria2=Hysteria2User(username="alice", password="hysteria2-secret"),
    naive=NaiveUser(username="alice", password="naive-secret"),
    hysteria2_settings=HYSTERIA2,
)
DEPLOYMENT = DeploymentConfig(
    host="vpn.example.com",
    direct_domain_suffixes=["portal.example.org"],
    ip="203.0.113.10",
    trojan_port=443,
    hysteria2_port=8443,
    hysteria2_port_range="20000:30000",
    naive_port=9443,
    # Client configs never read these; only a self-signed certificate is embedded.
    tls=TlsConfig(
        enabled=True,
        server_name="vpn.example.com",
        key_path="/fixture/key.pem",
        certificate_path="/fixture/cert.pem",
    ),
)


def _mode_view(rules: list[dict], mode: str, target: str) -> tuple[list[dict], str]:
    """The rules one mode can reach, in order, and where its catch-all sends.

    A rule gated on another mode never matches, and a rule whose conditions an
    earlier routing rule already took is unreachable.
    """
    view: list[dict] = []
    taken: list[dict] = []
    for rule in rules:
        gate = rule.get("clash_mode")
        if gate is not None and mode not in (
            gate if isinstance(gate, list) else [gate]
        ):
            continue
        rule = {key: value for key, value in rule.items() if key != "clash_mode"}
        conditions = {key: value for key, value in rule.items() if key != target}
        if target in rule and not conditions:
            return view, rule[target]
        if target in rule:
            if conditions in taken:
                continue
            taken.append(conditions)
        view.append(rule)
    raise AssertionError(f"mode {mode} has no catch-all rule")


def _resolvers(config: dict) -> dict[str, str]:
    return {
        outbound["tag"]: outbound["domain_resolver"]["server"]
        for outbound in config["outbounds"]
        if outbound["type"] == "direct"
    }


def _with_resolver(rules: list[dict], resolvers: dict[str, str]) -> list[dict]:
    """Name direct outbounds by the resolver they use for domain destinations.

    A rule that matches only IP addresses never needs a resolver, so it names
    just the outbound type.
    """
    named = []
    for rule in rules:
        outbound = rule.get("outbound")
        if outbound in resolvers:
            ip_only = set(rule) - {"outbound"} <= {"ip_is_private", "ip_cidr"}
            label = "direct" if ip_only else f"direct via {resolvers[outbound]}"
            rule = {**rule, "outbound": label}
        named.append(rule)
    return named


def _by_tag(entries: list[dict]) -> dict[str, dict]:
    return {entry["tag"]: entry for entry in entries}


@pytest.mark.parametrize("os_name", ["linux", "darwin", "windows"])
@pytest.mark.parametrize(
    ("route", "expected_final", "expected_dns_final"),
    [
        ("direct", "direct via system", "system"),
        ("ai-only", "direct via system", "system"),
        ("gfw-proxy", "direct via aliyun", "aliyun"),
        ("china-direct", "proxy", "google"),
        ("global", "proxy", "google"),
    ],
)
@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_each_mode_view_enforces_expected_route_and_dns_policy(
    protocol: str,
    route: str,
    expected_final: str,
    expected_dns_final: str,
    os_name: str,
) -> None:
    config = build_desktop_config(
        DEPLOYMENT,
        ALL_PROTOCOLS,
        os_name=os_name,
        default_protocol=protocol,
        default_route="china",
    )

    resolvers = _resolvers(config)
    rules, final = _mode_view(config["route"]["rules"], route, "outbound")
    resolved_rules = _with_resolver(rules, resolvers)
    actual_final = f"direct via {resolvers[final]}" if final in resolvers else final
    assert actual_final == expected_final
    assert {"ip_is_private": True, "outbound": "direct"} in resolved_rules
    assert any(rule.get("action") == "hijack-dns" for rule in resolved_rules)
    assert any(
        rule.get("action") == "reject"
        and rule.get("rule_set") == [ADGUARD_RULE_SET_TAG]
        for rule in resolved_rules
    )
    ai_rule = next(rule for rule in resolved_rules if rule.get("rule_set") == AI_TAGS)
    assert ai_rule["outbound"] == (
        "direct via system" if route == "direct" else "proxy"
    )
    if route == "china-direct":
        assert {"rule_set": [GFWLIST_TAG], "outbound": "proxy"} in resolved_rules
        assert {
            "rule_set": CHINA_DOMAIN_TAGS,
            "outbound": "direct via aliyun",
        } in resolved_rules
        assert {
            "rule_set": [CHINA_IP_TAG],
            "outbound": "direct via aliyun",
        } in resolved_rules
    elif route == "gfw-proxy":
        assert {"rule_set": [GFWLIST_TAG], "outbound": "proxy"} in resolved_rules
        assert not any(
            rule.get("rule_set") == CHINA_DOMAIN_TAGS for rule in resolved_rules
        )

    dns_rules, dns_final = _mode_view(config["dns"]["rules"], route, "server")
    assert dns_final == expected_dns_final
    if route == "direct":
        assert dns_rules == []
    else:
        assert {"rule_set": AI_TAGS, "server": "google"} in dns_rules
    servers = _by_tag(config["dns"]["servers"])
    assert servers["system"] == system_dns_server(os_name)
    assert servers["aliyun"] == {
        "type": "udp",
        "tag": "aliyun",
        "server": "223.5.5.5",
    }
    assert servers["google"] == {
        "type": "tls",
        "tag": "google",
        "server": "8.8.8.8",
        "detour": "proxy",
    }

    assert config["outbounds"][0]["default"] == protocol
    assert protocol in _by_tag(config["outbounds"])
    assert config["inbounds"] == [
        {
            "type": "mixed",
            "tag": "mixed",
            "listen": "127.0.0.1",
            "listen_port": 1080,
            "set_system_proxy": False,
        }
    ]
    assert config["http_clients"] == [{"tag": "rule-downloads", "detour": "proxy"}]
    assert config["route"]["default_http_client"] == "rule-downloads"
    assert config["dns"]["optimistic"] is False


def test_selector_holds_the_enabled_protocols_in_order() -> None:
    protocols = UserProtocols(
        trojan=TrojanUser(username="alice", password="secret"),
        naive=NaiveUser(username="alice", password="secret", enabled=False),
        hysteria2=Hysteria2User(username="alice", password="secret"),
        hysteria2_settings=HYSTERIA2,
    )
    config = build_desktop_config(
        DEPLOYMENT,
        protocols,
        os_name="linux",
        default_protocol="hysteria2",
        default_route="gfw",
    )
    selector = config["outbounds"][0]
    assert selector["tag"] == "proxy"
    assert selector["outbounds"] == ["trojan", "hysteria2"]
    assert selector["default"] == "hysteria2"
    assert "naive" not in _by_tag(config["outbounds"])
    assert config["experimental"]["clash_api"] == {"default_mode": "gfw-proxy"}


def test_linux_tun_config_replaces_the_mixed_inbound_and_resolved_stub() -> None:
    config = build_linux_tun_config(
        DEPLOYMENT,
        ALL_PROTOCOLS,
        default_protocol="trojan",
        default_route="china-direct",
    )
    assert config["inbounds"] == [
        {
            "type": "tun",
            "tag": "tun-in",
            "interface_name": LINUX_TUN_INTERFACE,
            "address": list(LINUX_TUN_ADDRESSES),
            "auto_route": True,
            "strict_route": True,
            "auto_redirect": True,
            "dns_mode": "hijack",
        }
    ]
    assert config["route"]["auto_detect_interface"] is True
    assert config["outbounds"][0]["tag"] == "proxy"
    outbounds = _by_tag(config["outbounds"])
    assert DIRECT_SYSTEM_TAG not in outbounds
    assert outbounds[DIRECT_TAG]["domain_resolver"] == {"server": "aliyun"}

    dns = config["dns"]
    assert dns["strategy"] == "ipv4_only"
    assert set(_by_tag(dns["servers"])) == {"google", "aliyun"}
    assert all(rule.get("server") != "system" for rule in dns["rules"])
    assert config["experimental"]["clash_api"] == {"default_mode": "china-direct"}

    rules = config["route"]["rules"]
    assert all(rule.get("outbound") != DIRECT_SYSTEM_TAG for rule in rules)
    hijack = next(
        index for index, rule in enumerate(rules) if rule.get("action") == "hijack-dns"
    )
    private = next(
        index for index, rule in enumerate(rules) if rule.get("ip_is_private") is True
    )
    assert hijack < private
    assert rules[private + 1] == {"ip_version": 6, "action": "reject"}
    assert rules[private + 2] == {
        "network": "udp",
        "port": 123,
        "outbound": DIRECT_TAG,
    }
    assert rules[private + 3] == {"network": "udp", "action": "reject"}
    assert all(
        "clash_mode" not in rule
        and "domain" not in rule
        and "domain_suffix" not in rule
        and "ip_cidr" not in rule
        for rule in rules[: private + 2]
    )
    assert any(rule.get("clash_mode") == "china-direct" for rule in rules)

    # The mixed config keeps the mixed inbound and the system resolver.
    mixed = build_desktop_config(
        DEPLOYMENT,
        ALL_PROTOCOLS,
        os_name="linux",
        default_protocol="trojan",
        default_route="china-direct",
    )
    assert mixed["inbounds"][0]["type"] == "mixed"
    assert "system" in _by_tag(mixed["dns"]["servers"])
    assert "strategy" not in mixed["dns"]
    assert not any(rule.get("ip_version") == 6 for rule in mixed["route"]["rules"])


def test_linux_tun_config_passes_sing_box_check(
    tmp_path: Path,
    binary: Path,
    deployment: DeploymentConfig,
) -> None:
    config = build_linux_tun_config(
        deployment,
        ALL_PROTOCOLS,
        default_protocol="naive",
        default_route="gfw",
    )
    path = tmp_path / "linux-tun.json"
    path.write_text(json.dumps(config))
    result = subprocess.run(
        [str(binary), "check", "-D", str(tmp_path), "-c", str(path)],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert "deprecated" not in result.stderr.lower()


def test_ai_mode_sends_direct_traffic_through_the_system_resolver() -> None:
    config = build_desktop_config(
        DEPLOYMENT,
        ALL_PROTOCOLS,
        os_name="linux",
        default_protocol="trojan",
        default_route="ai",
    )
    resolvers = _resolvers(config)
    assert resolvers == {DIRECT_TAG: "aliyun", DIRECT_SYSTEM_TAG: "system"}
    _, final = _mode_view(config["route"]["rules"], "ai-only", "outbound")
    assert resolvers[final] == "system"


def test_an_ip_host_is_a_direct_ip_exception_without_a_dns_rule() -> None:
    deployment = DEPLOYMENT.model_copy(
        update={"host": "203.0.113.10", "direct_domain_suffixes": []}
    )
    config = build_desktop_config(
        deployment,
        ALL_PROTOCOLS,
        os_name="linux",
        default_protocol="trojan",
        default_route="china",
    )
    exceptions = [rule for rule in config["route"]["rules"] if "ip_cidr" in rule]
    assert [rule["ip_cidr"] for rule in exceptions] == [["203.0.113.10/32"]] * 4
    assert not any(
        "domain" in rule or "domain_suffix" in rule for rule in config["dns"]["rules"]
    )


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"os_name": "freebsd"}, "Unsupported client OS"),
        ({"default_route": "cn"}, "Unsupported route strategy"),
        ({"default_protocol": "vless"}, "does not hold the default protocol"),
    ],
)
def test_rejects_unknown_choices(changes: dict, message: str) -> None:
    arguments = {
        "os_name": "linux",
        "default_protocol": "trojan",
        "default_route": "china",
    }
    with pytest.raises(ValueError, match=message):
        build_desktop_config(DEPLOYMENT, ALL_PROTOCOLS, **{**arguments, **changes})


def test_rejects_a_user_without_protocols_or_hysteria2_settings() -> None:
    with pytest.raises(ValueError, match="holds no enabled protocol"):
        build_desktop_config(
            DEPLOYMENT,
            UserProtocols(),
            os_name="linux",
            default_protocol="trojan",
            default_route="china",
        )
    with pytest.raises(ValueError, match="Hysteria2 needs the shared settings"):
        build_desktop_config(
            DEPLOYMENT,
            UserProtocols(hysteria2=Hysteria2User(username="alice", password="x")),
            os_name="linux",
            default_protocol="hysteria2",
            default_route="china",
        )


# Runtime checks against the real binary.


def _fixture_config(deployment: DeploymentConfig, route: str = "china") -> dict:
    return build_desktop_config(
        deployment.model_copy(
            update={"direct_domain_suffixes": ["portal.fixture.invalid"]}
        ),
        UserProtocols(
            trojan=TrojanUser(username="alice", password="fixture"),
            hysteria2=Hysteria2User(username="alice", password="fixture"),
            naive=NaiveUser(username="alice", password="fixture"),
            hysteria2_settings=Hysteria2Inventory(obfs_password="fixture"),
        ),
        os_name="linux",
        default_protocol="trojan",
        default_route=route,
    )


def _proxy_through(config: dict, ports: dict[str, int]) -> None:
    """Send each protocol's traffic to a local SOCKS fixture instead."""
    for outbound in config["outbounds"]:
        if outbound["tag"] in ports:
            tag = outbound["tag"]
            outbound.clear()
            outbound.update(
                type="socks", tag=tag, server="127.0.0.1", server_port=ports[tag]
            )


def _enable_api(config: dict) -> tuple[int, str]:
    port = _port()
    secret = "fixture-secret"
    config["experimental"]["clash_api"].update(
        external_controller=f"127.0.0.1:{port}", secret=secret
    )
    return port, secret


def _api(port: int, secret: str, method: str, path: str, body: dict | None = None):
    """Call the Clash API, waiting briefly for it to start listening."""
    deadline = time.monotonic() + 5
    while True:
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            connection.request(
                method,
                path,
                body=None if body is None else json.dumps(body),
                headers={"Authorization": f"Bearer {secret}"},
            )
            response = connection.getresponse()
            payload = response.read()
        except ConnectionRefusedError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.05)
            continue
        finally:
            connection.close()
        assert response.status < 300, (response.status, payload)
        return json.loads(payload) if payload else None


def test_served_config_passes_sing_box_check_on_every_os(
    tmp_path: Path,
    binary: Path,
    deployment: DeploymentConfig,
) -> None:
    for os_name in ("linux", "darwin", "windows"):
        config = build_desktop_config(
            deployment,
            ALL_PROTOCOLS,
            os_name=os_name,
            default_protocol="naive",
            default_route="gfw",
        )
        path = tmp_path / f"{os_name}.json"
        path.write_text(json.dumps(config))
        result = subprocess.run(
            [str(binary), "check", "-D", str(tmp_path), "-c", str(path)],
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, result.stderr
        assert "deprecated" not in result.stderr.lower()


@pytest.mark.parametrize("proxy_available", [True, False])
def test_each_mode_routes_like_its_single_route_config(
    tmp_path: Path,
    binary: Path,
    deployment: DeploymentConfig,
    proxy_available: bool,
) -> None:
    config = _fixture_config(deployment)
    with routing_fixtures() as fixtures:
        proxy_port = fixtures.proxy.server_address[1] if proxy_available else _port()
        _proxy_through(config, dict.fromkeys(PROTOCOLS, proxy_port))
        api_port, secret = _enable_api(config)
        use_routing_fixtures(config, tmp_path, binary, fixtures)
        with _running(binary, tmp_path, config):
            for mode in (*ROUTE_STRATEGIES, *ROUTE_ALIASES):
                _api(api_port, secret, "PATCH", "/configs", {"mode": mode})
                assert _api(api_port, secret, "GET", "/configs")["mode"] == mode
                fixtures.reset_counters()
                assert_desktop_routing(
                    config["inbounds"][0]["listen_port"],
                    mode,
                    fixtures,
                    proxy_available=proxy_available,
                )


def test_selector_switches_protocol_without_a_restart(
    tmp_path: Path,
    binary: Path,
    deployment: DeploymentConfig,
) -> None:
    config = _fixture_config(deployment, route="global")
    with (
        routing_fixtures() as fixtures,
        _server(_SocksHandler) as hysteria2,
        _server(_SocksHandler) as naive,
    ):
        _proxy_through(
            config,
            {
                "trojan": fixtures.proxy.server_address[1],
                "hysteria2": hysteria2.server_address[1],
                "naive": naive.server_address[1],
            },
        )
        api_port, secret = _enable_api(config)
        use_routing_fixtures(config, tmp_path, binary, fixtures)
        port = config["inbounds"][0]["listen_port"]
        destination = fixtures.direct.server_address[1]
        with _running(binary, tmp_path, config):
            assert b"proxied" in _connect(port, "first.fixture.invalid", destination)
            _api(api_port, secret, "PUT", "/proxies/proxy", {"name": "hysteria2"})
            assert b"proxied" in _connect(port, "second.fixture.invalid", destination)
            assert _api(api_port, secret, "GET", "/proxies/proxy")["now"] == "hysteria2"
    assert fixtures.proxy.targets == ["first.fixture.invalid"]
    assert hysteria2.targets == ["second.fixture.invalid"]
    assert naive.targets == []


def test_a_mode_switch_drops_dns_answers_from_the_last_mode(
    tmp_path: Path,
    binary: Path,
    deployment: DeploymentConfig,
) -> None:
    config = _fixture_config(deployment)
    with routing_fixtures() as fixtures:
        _proxy_through(
            config, dict.fromkeys(PROTOCOLS, fixtures.proxy.server_address[1])
        )
        api_port, secret = _enable_api(config)
        use_routing_fixtures(config, tmp_path, binary, fixtures)
        fixtures.google_dns.answer = "192.0.2.1"
        fixtures.dns.answer = "192.0.2.2"
        host = "unlisted.fixture.invalid"
        with _running(binary, tmp_path, config):
            # china resolves unlisted names remotely, gfw through a Chinese
            # resolver, and global remotely again.
            assert _query_dns(fixtures.dns_port, host) == "192.0.2.1"
            _api(api_port, secret, "PATCH", "/configs", {"mode": "gfw"})
            assert _query_dns(fixtures.dns_port, host) == "192.0.2.2"
            _api(api_port, secret, "PATCH", "/configs", {"mode": "global"})
            assert _query_dns(fixtures.dns_port, host) == "192.0.2.1"
    assert fixtures.google_dns.queries == 2
    assert fixtures.dns.queries == 1


def test_mode_and_protocol_survive_a_restart(
    tmp_path: Path,
    binary: Path,
    deployment: DeploymentConfig,
) -> None:
    config = _fixture_config(deployment)
    with routing_fixtures() as fixtures:
        _proxy_through(
            config, dict.fromkeys(PROTOCOLS, fixtures.proxy.server_address[1])
        )
        api_port, secret = _enable_api(config)
        use_routing_fixtures(config, tmp_path, binary, fixtures)
        with _running(binary, tmp_path, config):
            _api(api_port, secret, "PATCH", "/configs", {"mode": "ai"})
            _api(api_port, secret, "PUT", "/proxies/proxy", {"name": "naive"})
        with _running(binary, tmp_path, config):
            assert _api(api_port, secret, "GET", "/configs")["mode"] == "ai"
            assert _api(api_port, secret, "GET", "/proxies/proxy")["now"] == "naive"
