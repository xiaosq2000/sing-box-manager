"""Tests for structured settings parsing."""

from pathlib import Path

import pytest
from pydantic import ValidationError

from sing_box_manager.settings import (
    DEFAULT_TRAFFIC_STATS_DATABASE_PATH,
    Settings,
    WebSettings,
    split_listen_address,
)


def test_traffic_stats_database_defaults_outside_the_deploy_root() -> None:
    """An unset database_path must not land inside the disposable deploy root.

    The remote root can be wiped and reprovisioned, so a relative default would
    quietly take the usage history with it on the next redeploy.
    """
    settings = Settings.from_dict(
        {"sing_box_version": "1.12.24", "traffic_stats": {"enabled": True}}
    )

    assert settings.traffic_stats.database_path == DEFAULT_TRAFFIC_STATS_DATABASE_PATH
    assert settings.traffic_stats.database_path.is_absolute()
    assert Path("/var/lib/sing-box-manager") in (
        settings.traffic_stats.database_path.parents
    )


def test_settings_from_dict_parses_traffic_stats_block() -> None:
    settings = Settings.from_dict(
        {
            "sing_box_version": "1.14.3",
            "traffic_stats": {
                "enabled": True,
                "database_path": "data/sbm.db",
                "timezone": "Asia/Shanghai",
                "billing_day": 15,
                "relay_multiplier": 2.1,
                "plan_total_bytes": 1024 * 1024 * 1024,
                "record_domains": True,
            },
        }
    )

    assert settings.traffic_stats.enabled is True
    assert settings.traffic_stats.database_path == Path("data/sbm.db")
    assert settings.traffic_stats.timezone == "Asia/Shanghai"
    assert settings.traffic_stats.billing_day == 15
    assert settings.traffic_stats.relay_multiplier == 2.1
    assert settings.traffic_stats.plan_total_bytes == 1024 * 1024 * 1024
    assert settings.traffic_stats.record_domains is True


def test_settings_from_dict_rejects_legacy_v2ray_api_key() -> None:
    with pytest.raises(ValidationError, match="api_listen"):
        Settings.from_dict(
            {
                "sing_box_version": "1.14.3",
                "traffic_stats": {"api_listen": "127.0.0.1:19080"},
            }
        )


def test_settings_from_dict_parses_connection_api_block() -> None:
    settings = Settings.from_dict(
        {
            "sing_box_version": "1.14.0",
            "traffic_stats": {
                "enabled": True,
                "connection_api_listen": "127.0.0.1:29090",
                "connection_api_secret": "  s3cr3t  ",
                "domain_top_n": 25,
                "show_user_domains": True,
            },
        }
    )

    stats = settings.traffic_stats
    assert stats.connection_api_listen == "127.0.0.1:29090"
    assert stats.connection_api_secret == "s3cr3t"
    assert stats.domain_top_n == 25
    assert stats.show_user_domains is True


def test_connection_api_secret_defaults_to_empty() -> None:
    """Empty disables auth in sing-box, which is safe only on loopback."""
    stats = Settings.from_dict({"sing_box_version": "1.14.0"}).traffic_stats

    assert stats.connection_api_secret == ""
    assert stats.connection_api_listen.startswith("127.0.0.1:")


def test_traffic_stats_rejects_exposed_unauthenticated_listener() -> None:
    with pytest.raises(ValidationError, match="required off loopback"):
        Settings.from_dict(
            {
                "sing_box_version": "1.14.0",
                "traffic_stats": {"connection_api_listen": "0.0.0.0:19090"},
            }
        )


@pytest.mark.parametrize("value", [0, -1, True, "10", 2.5])
def test_settings_from_dict_rejects_invalid_domain_top_n(value: object) -> None:
    with pytest.raises(ValueError, match="traffic_stats.domain_top_n"):
        Settings.from_dict(
            {
                "sing_box_version": "1.14.0",
                "traffic_stats": {"domain_top_n": value},
            }
        )


def test_settings_from_dict_rejects_invalid_connection_api_listen() -> None:
    with pytest.raises(ValueError, match="traffic_stats.connection_api_listen"):
        Settings.from_dict(
            {
                "sing_box_version": "1.14.0",
                "traffic_stats": {"connection_api_listen": "127.0.0.1"},
            }
        )


def test_split_listen_address_drops_the_ipv6_brackets() -> None:
    """The brackets exist to keep the combined form unambiguous, nothing else.

    sing-box's `listen` field wants a bare address, so carrying them through
    would render a services block the binary rejects.
    """
    assert split_listen_address("[::1]:19090") == ("::1", 19090)
    assert split_listen_address("127.0.0.1:19090") == ("127.0.0.1", 19090)


def test_relay_multiplier_defaults_to_two_for_bidirectional_billing() -> None:
    """A relayed byte crosses the VPS interface twice.

    Hosts that bill inbound plus outbound therefore charge about double what the
    per-user counters record, and that is the common case, so the default has to
    be 2.0 rather than a no-op 1.0.
    """
    settings = Settings.from_dict({"sing_box_version": "1.12.24"})

    assert settings.traffic_stats.relay_multiplier == 2.0


@pytest.mark.parametrize("value", [0, 0.5, -2, "2", True, float("inf")])
def test_settings_from_dict_rejects_invalid_relay_multiplier(value: object) -> None:
    """Below 1.0 would report less traffic than sing-box actually measured.

    An egress-only host bills each relayed byte exactly once, which is the floor;
    anything under that describes no real billing model.
    """
    with pytest.raises(ValueError, match="traffic_stats.relay_multiplier"):
        Settings.from_dict(
            {
                "sing_box_version": "1.12.24",
                "traffic_stats": {"relay_multiplier": value},
            }
        )


def test_settings_from_dict_parses_default_protocol() -> None:
    settings = Settings.from_dict(
        {
            "sing_box_version": "1.12.24",
            "default_protocol": "naive",
        }
    )

    assert settings.default_protocol == "naive"


def test_settings_from_dict_parses_client_upgrade_policy() -> None:
    settings = Settings.from_dict(
        {
            "sing_box_version": "1.12.24",
            "client_upgrade": {
                "policy": "required",
                "message": "Routing format changed",
            },
        }
    )

    assert settings.client_upgrade.policy == "required"
    assert settings.client_upgrade.message == "Routing format changed"


def test_client_upgrade_defaults_to_suggested() -> None:
    settings = Settings.from_dict({"sing_box_version": "1.12.24"})

    assert settings.client_upgrade.policy == "suggested"


@pytest.mark.parametrize("policy", ["recommended", "mandatory", ""])
def test_settings_rejects_invalid_client_upgrade_policy(policy: str) -> None:
    with pytest.raises(ValueError, match="client_upgrade.policy"):
        Settings.from_dict(
            {
                "sing_box_version": "1.12.24",
                "client_upgrade": {"policy": policy},
            }
        )


def test_settings_rejects_multiline_client_upgrade_message() -> None:
    with pytest.raises(ValueError, match="client_upgrade.message"):
        Settings.from_dict(
            {
                "sing_box_version": "1.12.24",
                "client_upgrade": {"message": "line one\nline two"},
            }
        )


def test_settings_from_dict_rejects_invalid_default_protocol() -> None:
    with pytest.raises(ValueError, match="default_protocol"):
        Settings.from_dict(
            {
                "sing_box_version": "1.12.24",
                "default_protocol": "vmess",
            }
        )


def test_settings_from_dict_rejects_invalid_traffic_stats_timezone() -> None:
    with pytest.raises(ValueError, match="traffic_stats.timezone"):
        Settings.from_dict(
            {
                "sing_box_version": "1.12.24",
                "traffic_stats": {"timezone": "Mars/Olympus_Mons"},
            }
        )


def test_require_config_path_returns_configured_path() -> None:
    config_path = Path("config/inventory/runtime.yaml")
    settings = Settings(sing_box_version="1.12.24", config_path=config_path)

    assert settings.require_config_path() == config_path


def test_require_config_path_rejects_missing_path() -> None:
    settings = Settings(sing_box_version="1.12.24")

    with pytest.raises(ValueError, match="config path is required"):
        settings.require_config_path()


def test_subscription_secret_is_unset_unless_configured() -> None:
    assert WebSettings.from_dict({}).subscription_secret is None
    web = WebSettings.from_dict({"subscription_secret": " kept "})
    assert web.subscription_secret == "kept"
    with pytest.raises(ValueError, match="web.subscription_secret must be"):
        WebSettings.from_dict({"subscription_secret": "  "})


@pytest.mark.parametrize(
    "payload",
    [
        {"web": {"session_secret": "old"}},
        {"web": {"port": 8000}},
        {"web": {"host": "127.0.0.1"}},
        {"web": {"subscription_database_path": "/tmp/subs.db"}},
        {"control_plane": {"enabled": True}},
        {"control_plane": {"authoritative": False}},
        {"web_portal": {"users": []}},
        {"trojan": {"users": []}},
        {"naive": {"users": []}},
    ],
)
def test_settings_rejects_removed_legacy_fields(payload: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        Settings.from_dict({"sing_box_version": "1.14.3", **payload})


def test_client_signing_key_is_a_top_level_setting() -> None:
    assert Settings.from_dict({"sing_box_version": "1.14.2"}).client_signing_key is None
    settings = Settings.from_dict(
        {"sing_box_version": "1.14.2", "client_signing_key": " key "}
    )
    assert settings.client_signing_key == "key"
    with pytest.raises(ValueError, match="client_signing_key must be"):
        Settings.from_dict({"sing_box_version": "1.14.2", "client_signing_key": ""})


@pytest.mark.parametrize(
    ("payload", "expected_key"),
    [
        ({"control_plane": {"database_name": "sbm_control_plane"}}, "control_plane.database_name"),
        ({"traffic_stats": {"api_listen": "127.0.0.1:19080"}}, "traffic_stats.api_listen"),
        ({"vps_info": {"kiwi_veid": "123"}}, "vps_info"),
    ],
)
def test_settings_reports_actionable_migration_hint_for_retired_v1_keys(
    payload: dict[str, object], expected_key: str
) -> None:
    with pytest.raises(ValidationError) as exc_info:
        Settings.from_dict({"sing_box_version": "1.14.3", **payload})
    message = str(exc_info.value)
    assert expected_key in message
    assert "export-legacy-pg.sh" in message
    assert "migrate-legacy" in message


def test_control_plane_host_must_be_loopback() -> None:
    assert (
        Settings.from_dict(
            {"sing_box_version": "1.14.3", "control_plane": {"host": "127.0.0.1"}}
        ).control_plane.host
        == "127.0.0.1"
    )
    assert (
        Settings.from_dict(
            {"sing_box_version": "1.14.3", "control_plane": {"host": "::1"}}
        ).control_plane.host
        == "::1"
    )
    with pytest.raises(ValidationError, match="loopback"):
        Settings.from_dict(
            {"sing_box_version": "1.14.3", "control_plane": {"host": "0.0.0.0"}}
        )
