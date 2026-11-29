"""Build the single-node sing-box server configuration in code."""

from __future__ import annotations

from dataclasses import dataclass

from sing_box_manager.release.renderers import (
    _apply_api_service_settings,
    _apply_v2ray_api_settings,
    apply_tls_settings,
)
from sing_box_manager.settings import (
    SUPPORTED_PROTOCOLS,
    Hysteria2User,
    NaiveUser,
    Settings,
    SnellUser,
    TrafficStatsSettings,
    TrojanUser,
)


@dataclass(frozen=True)
class ServerRoster:
    """Per-protocol proxy accounts rendered into the node config."""

    trojan: tuple[TrojanUser, ...] = ()
    hysteria2: tuple[Hysteria2User, ...] = ()
    naive: tuple[NaiveUser, ...] = ()
    snell: tuple[SnellUser, ...] = ()


def counter_username(protocol: str, username: str) -> str:
    """Keep Naive's wire username. Qualify internal labels for other protocols."""
    return username if protocol == "naive" else f"{protocol}:{username}"


def build_server_config(
    settings: Settings,
    roster: ServerRoster | None = None,
    traffic_stats: TrafficStatsSettings | None = None,
) -> dict:
    """Render the sing-box server config from infrastructure settings and roster."""
    active_roster = roster or ServerRoster()
    config: dict = {
        "log": {"disabled": False, "level": "info", "timestamp": True},
        "inbounds": [],
        "dns": {"servers": [{"type": "local", "tag": "server-local"}]},
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {
            "final": "direct",
            "rules": [
                # Resolve first so every answer is checked before direct egress.
                {"action": "resolve", "server": "server-local"},
                # Keep UDP associations pinned to the checked peer.
                {"network": "udp", "action": "route-options", "udp_connect": True},
                {"ip_is_private": True, "action": "reject"},
                {
                    "ip_cidr": [
                        "0.0.0.0/8",
                        "100.64.0.0/10",
                        "240.0.0.0/4",
                        "::ffff:0:0/104",
                        "::ffff:6440:0/106",
                        "::ffff:f000:0/100",
                    ],
                    "action": "reject",
                },
            ],
        },
    }
    usernames: list[str] = []
    for protocol in SUPPORTED_PROTOCOLS:
        users = [user for user in getattr(active_roster, protocol) if user.enabled]
        # Empty Snell users enable PSK-only authentication upstream. Never
        # publish that fallback. Naive also requires a non-empty roster.
        if protocol in {"naive", "snell"} and not users:
            continue
        if protocol == "snell":
            if not settings.snell.psk or settings.deployment.snell_port is None:
                raise ValueError("Snell requires shared settings and a port")
            config["inbounds"].append(
                {
                    "type": "snell",
                    "tag": "snell",
                    "listen": "::",
                    "listen_port": settings.deployment.snell_port,
                    "version": 6,
                    "psk": settings.snell.psk,
                    "mode": "default",
                    "users": [
                        {
                            "name": counter_username(protocol, user.username),
                            "userkey": user.password,
                        }
                        for user in users
                    ],
                }
            )
            usernames.extend(
                counter_username(protocol, user.username) for user in users
            )
            continue
        tls: dict = {}
        apply_tls_settings(tls, settings.deployment, include_server_paths=True)
        inbound: dict = {
            "type": protocol,
            "tag": protocol,
            "listen": "::",
            "listen_port": getattr(settings.deployment, f"{protocol}_port"),
            "users": [
                {
                    "username" if protocol == "naive" else "name": counter_username(
                        protocol, user.username
                    ),
                    "password": user.password,
                }
                for user in users
            ],
            "tls": tls,
        }
        usernames.extend(counter_username(protocol, user.username) for user in users)
        if protocol == "trojan":
            inbound["multiplex"] = {"enabled": True}
        elif protocol == "hysteria2":
            inbound["obfs"] = {
                "type": "salamander",
                "password": settings.hysteria2.obfs_password,
            }
        else:
            inbound["network"] = "tcp"
        config["inbounds"].append(inbound)
    if traffic_stats is not None and traffic_stats.enabled:
        _apply_v2ray_api_settings(
            config, listen_address=traffic_stats.api_listen, usernames=usernames
        )
        _apply_api_service_settings(
            config,
            listen_address=traffic_stats.connection_api_listen,
            secret=traffic_stats.connection_api_secret,
        )
    return config
