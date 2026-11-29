"""Golden profiles, fail-closed release validation and shared-stream accounting."""

import json
import subprocess
from pathlib import Path

import pytest

from sing_box_manager import connection_stats, traffic_stats
from sing_box_manager.desktop_config import (
    UserProtocols,
    build_desktop_config,
    build_mobile_config,
)
from sing_box_manager.proto import sing_box_api_pb2 as pb
from sing_box_manager.release.profiles import ServerRoster, build_server_config
from sing_box_manager.release.validation import check_config
from sing_box_manager.settings import (
    Hysteria2User,
    NaiveUser,
    Settings,
    SnellConfig,
    TrafficStatsSettings,
    TrojanUser,
    load_settings,
)
from tests.fetch_sing_box import EXAMPLE_INVENTORY, TEST_BINARY
from tests.snell_fixtures import SNELL_USERS, with_snell
from tests.traffic_fixtures import NOW, new, update, usage_rows

GOLDENS = Path(__file__).parent / "fixtures/profiles"


def profile_inventory() -> Settings:
    inventory = load_settings(EXAMPLE_INVENTORY)
    # Keep a pre-Snell inventory for legacy compatibility checks.
    inventory.deployment.snell_port = None
    inventory.snell = SnellConfig()
    inventory.default_protocol = "trojan"
    inventory.deployment.direct_domain_suffixes = ["portal.example.net"]
    return inventory


def profile_roster(*, include_snell: bool = False) -> ServerRoster:
    """In-memory roster matching the profile goldens, including disabled users."""
    return ServerRoster(
        trojan=(
            TrojanUser(username="alice", password="change-me"),
            TrojanUser(username="disabled-user", password="change-me", enabled=False),
        ),
        hysteria2=(
            Hysteria2User(username="alice", password="change-me"),
            Hysteria2User(
                username="disabled-user", password="change-me", enabled=False
            ),
        ),
        naive=(
            NaiveUser(username="alice", password="change-me"),
            NaiveUser(username="disabled-user", password="change-me", enabled=False),
        ),
        snell=SNELL_USERS if include_snell else (),
    )


def roster_user_protocols(
    inventory: Settings, roster: ServerRoster, username: str
) -> UserProtocols:
    """Project one user's enabled credentials from an in-memory ServerRoster."""

    def _find(users):
        return next(
            (user for user in users if user.username == username and user.enabled),
            None,
        )

    return UserProtocols(
        trojan=_find(roster.trojan),
        hysteria2=_find(roster.hysteria2),
        naive=_find(roster.naive),
        hysteria2_settings=inventory.hysteria2,
        snell=_find(roster.snell) if inventory.snell.psk else None,
        snell_settings=inventory.snell,
    )


def golden_profiles() -> dict[str, dict]:
    inventory = profile_inventory()
    roster = profile_roster()
    protocols = roster_user_protocols(inventory, roster, "alice")
    configs = {
        f"desktop-{os_name}": build_desktop_config(
            inventory.deployment,
            protocols,
            os_name=os_name,
            default_protocol="trojan",
            default_route="china",
        )
        for os_name in ("linux", "darwin", "windows")
    }
    configs["mobile"] = build_mobile_config(
        inventory.deployment, protocols, default_protocol="trojan"
    )
    for enabled in (False, True):
        configs[f"server-stats-{str(enabled).lower()}"] = build_server_config(
            inventory, roster, TrafficStatsSettings(enabled=enabled)
        )
    # Keep the legacy goldens too: optional Snell must not change old profiles.
    inventory = with_snell(inventory)
    snell_roster = profile_roster(include_snell=True)
    protocols = roster_user_protocols(inventory, snell_roster, "alice")
    for os_name in ("linux", "darwin", "windows"):
        configs[f"desktop-snell-{os_name}"] = build_desktop_config(
            inventory.deployment,
            protocols,
            os_name=os_name,
            default_protocol="snell",
            default_route="china-direct",
        )
    configs["mobile-snell"] = build_mobile_config(
        inventory.deployment, protocols, default_protocol="snell"
    )
    for enabled in (False, True):
        configs[f"server-snell-stats-{str(enabled).lower()}"] = build_server_config(
            inventory, snell_roster, TrafficStatsSettings(enabled=enabled)
        )
    return configs


@pytest.mark.parametrize("name", list(golden_profiles()))
def test_profile_matches_golden_output(name: str) -> None:
    assert golden_profiles()[name] == json.loads((GOLDENS / f"{name}.json").read_text())


def test_golden_profiles_cover_every_fixture_file() -> None:
    assert set(golden_profiles()) == {path.stem for path in GOLDENS.glob("*.json")}


def test_server_keeps_wire_credentials_and_qualifies_only_auth_labels() -> None:
    inventory = profile_inventory()
    original = inventory.model_dump()
    config = build_server_config(
        inventory, profile_roster(), TrafficStatsSettings(enabled=True)
    )
    assert inventory.model_dump() == original
    assert [entry["tag"] for entry in config["inbounds"]] == [
        "trojan",
        "hysteria2",
        "naive",
    ]
    assert [entry["users"] for entry in config["inbounds"]] == [
        [{"name": "trojan:alice", "password": "change-me"}],
        [{"name": "hysteria2:alice", "password": "change-me"}],
        [{"username": "alice", "password": "change-me"}],
    ]
    assert config["experimental"]["v2ray_api"]["stats"]["users"] == [
        "trojan:alice",
        "hysteria2:alice",
        "alice",
    ]
    assert len(config["services"]) == 1
    for inbound in config["inbounds"]:
        assert inbound["listen_port"] == getattr(
            inventory.deployment, f"{inbound['type']}_port"
        )
        assert inbound["tls"]["server_name"] == inventory.deployment.tls.server_name
        assert inbound["tls"]["key_path"] == inventory.deployment.tls.key_path
        assert (
            inbound["tls"]["certificate_path"]
            == inventory.deployment.tls.certificate_path
        )
    assert config["inbounds"][0]["multiplex"] == {"enabled": True}
    assert config["inbounds"][1]["obfs"] == {
        "type": "salamander",
        "password": inventory.hysteria2.obfs_password,
    }
    assert config["inbounds"][2]["network"] == "tcp"


@pytest.mark.parametrize("enabled", [False, True])
def test_server_uses_one_configured_api_pair_only_when_enabled(enabled: bool) -> None:
    config = build_server_config(
        profile_inventory(),
        profile_roster(),
        TrafficStatsSettings(
            enabled=enabled,
            api_listen="127.0.0.1:19180",
            connection_api_listen="[::1]:19190",
            connection_api_secret="fixture-secret",
        ),
    )
    if not enabled:
        assert "services" not in config
        assert "experimental" not in config
        return
    assert config["experimental"]["v2ray_api"]["listen"] == "127.0.0.1:19180"
    assert config["services"] == [
        {
            "type": "api",
            "tag": "connection-api",
            "listen": "::1",
            "listen_port": 19190,
            "secret": "fixture-secret",
            "dashboard": {"enabled": False},
        }
    ]


def test_validation_never_changes_the_rendered_config_and_checks_features(
    tmp_path: Path,
) -> None:
    if not TEST_BINARY.exists():
        pytest.skip("Run pixi run fetch-sing-box")
    config = build_server_config(profile_inventory(), profile_roster())
    original = json.dumps(config, sort_keys=True)
    check_config(TEST_BINARY, config, label="fixture", server=True)
    assert json.dumps(config, sort_keys=True) == original
    config["unsupported-secret-field"] = "must-not-be-logged"
    with pytest.raises(ValueError, match="sing-box check failed") as error:
        check_config(TEST_BINARY, config, label="fixture", server=True)
    assert "must-not-be-logged" not in str(error.value)


def test_failed_checker_output_is_not_logged(monkeypatch, capsys) -> None:
    def fail(*args, **kwargs):
        return subprocess.CompletedProcess(
            args[0], 1, b"private-password", b"private-key"
        )

    monkeypatch.setattr(subprocess, "run", fail)
    with pytest.raises(ValueError, match="fixture"):
        check_config(Path("/unused/binary"), {}, label="fixture")
    assert "private" not in str(capsys.readouterr())


def test_node_stream_partitions_new_updates_closed_and_replay(tmp_path: Path) -> None:
    collector = connection_stats.ConnectionStreamCollector(
        settings=Settings(), database_path=tmp_path / "stats.db", clock=lambda: NOW
    )
    events = []
    for index, protocol in enumerate(("trojan", "hysteria2", "naive"), start=1):
        event = new(
            protocol,
            user="alice" if protocol == "naive" else f"{protocol}:alice",
            up=index * 10,
            down=index * 20,
        )
        event.connection.inboundType = protocol
        event.connection.inbound = protocol
        events.append(event)
    opening = pb.ConnectionEvents(reset=True, events=events)
    collector._apply_node_frame(opening, now=NOW)
    collector._flush()
    collector._apply_node_frame(opening, now=NOW)
    collector._flush()
    collector._apply_node_frame(
        pb.ConnectionEvents(events=[update("hysteria2", up=3, down=4)]), now=NOW
    )
    closed = pb.ConnectionEvent(type=pb.CONNECTION_EVENT_CLOSED, id="hysteria2")
    closed.connection.CopyFrom(events[1].connection)
    closed.connection.uplinkTotal = 25
    closed.connection.downlinkTotal = 46
    collector._apply_node_frame(pb.ConnectionEvents(events=[closed]), now=NOW)
    collector._flush()
    rows = usage_rows(collector._store)
    assert {
        (
            row["protocol"],
            row["username"],
            row["upload_bytes"],
            row["download_bytes"],
            row["connection_count"],
        )
        for row in rows
    } == {
        ("trojan", "alice", 10, 20, 1),
        ("hysteria2", "alice", 25, 46, 1),
        ("naive", "alice", 30, 60, 1),
    }
    # An empty complete replay clears the live view without recounting usage.
    collector._apply_node_frame(pb.ConnectionEvents(reset=True), now=NOW)
    collector._flush()
    assert not collector._store.read_live_connections(now=NOW)


@pytest.mark.parametrize(
    "protocol,wire_name",
    [("trojan", "trojan:alice"), ("hysteria2", "hysteria2:alice"), ("naive", "alice")],
)
def test_shared_counter_api_queries_only_the_protocols_wire_names(
    monkeypatch, protocol: str, wire_name: str
) -> None:
    import grpc

    request_type, response_type, _, sys_response_type = (
        traffic_stats._v2ray_api_message_types()
    )
    requested = []

    class Channel:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def unary_unary(self, method, **kwargs):
            def call(request, **options):
                if method == traffic_stats._GET_SYS_STATS_METHOD:
                    return sys_response_type(Uptime=100)
                assert isinstance(request, request_type)
                requested.extend(request.patterns)
                response = response_type()
                response.stat.add(
                    name=f"user>>>{wire_name}>>>traffic>>>uplink", value=10
                )
                response.stat.add(
                    name=f"user>>>{wire_name}>>>traffic>>>downlink", value=20
                )
                response.stat.add(name="user>>>foreign>>>traffic>>>downlink", value=999)
                return response

            return call

    monkeypatch.setattr(grpc, "insecure_channel", lambda address: Channel())
    snapshot = traffic_stats._query_service_snapshot(
        traffic_stats._ServiceTarget(protocol, "127.0.0.1:19080", ("alice",))
    )
    assert requested == [f"user>>>{wire_name}>>>traffic>>>"]
    assert snapshot.counters == {"alice": traffic_stats.UserTrafficCounters(10, 20)}
