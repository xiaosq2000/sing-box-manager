"""Read-only PostgreSQL account projections and subscription payloads."""

from __future__ import annotations

import hmac

from sing_box_manager.control_plane.models import Account
from sing_box_manager.desktop_config import (
    UserProtocols,
    build_desktop_config,
    build_linux_tun_config,
    build_mobile_config,
)
from sing_box_manager.release.profiles import ServerRoster
from sing_box_manager.settings import (
    Hysteria2User,
    NaiveUser,
    Settings,
    SnellUser,
    TrojanUser,
)
from sing_box_manager.subscription import (
    DEFAULT_ROUTE,
    ENVELOPE_VERSION,
    PROTOCOLS,
    TOKEN_PATTERN,
    subscription_token,
)


def build_server_roster_from_db(runtime: Settings) -> ServerRoster:
    """Project PostgreSQL accounts and credentials into a ServerRoster."""
    accounts = list(Account.objects.prefetch_related("credentials").order_by("id"))
    trojan_users: list[TrojanUser] = []
    hysteria2_users: list[Hysteria2User] = []
    naive_users: list[NaiveUser] = []
    snell_users: list[SnellUser] = []
    for account in accounts:
        by_protocol = {cred.protocol: cred for cred in account.credentials.all()}
        if (cred := by_protocol.get("trojan")) is not None:
            trojan_users.append(
                TrojanUser(
                    username=account.username,
                    password=cred.secret,
                    enabled=account.enabled and cred.enabled,
                )
            )
        if (cred := by_protocol.get("hysteria2")) is not None:
            hysteria2_users.append(
                Hysteria2User(
                    username=account.username,
                    password=cred.secret,
                    enabled=account.enabled and cred.enabled,
                )
            )
        if (cred := by_protocol.get("naive")) is not None:
            naive_users.append(
                NaiveUser(
                    username=account.username,
                    password=cred.secret,
                    enabled=account.enabled and cred.enabled,
                )
            )
        if runtime.snell.psk and (cred := by_protocol.get("snell")) is not None:
            snell_users.append(
                SnellUser(
                    username=account.username,
                    password=cred.secret,
                    enabled=account.enabled and cred.enabled,
                )
            )
    return ServerRoster(
        trojan=tuple(trojan_users),
        hysteria2=tuple(hysteria2_users),
        naive=tuple(naive_users),
        snell=tuple(snell_users),
    )


def find_db_subscriber(secret: str, token: str) -> Account | None:
    """Find the enabled account matching token in constant time."""
    if TOKEN_PATTERN.fullmatch(token) is None:
        return None
    matched: Account | None = None
    for account in Account.objects.filter(enabled=True):
        expected = subscription_token(
            secret, account.username, account.subscription_counter
        )
        if hmac.compare_digest(expected, token):
            matched = account
    return matched


def account_protocols(account: Account, runtime: Settings) -> UserProtocols:
    """Return UserProtocols for one database Account."""
    username = str(account.username)
    by_proto = {
        str(cred.protocol): str(cred.secret)
        for cred in account.credentials.filter(enabled=True)
        if account.enabled
    }
    return UserProtocols(
        trojan=None
        if "trojan" not in by_proto
        else TrojanUser(username=username, password=by_proto["trojan"], enabled=True),
        hysteria2=None
        if "hysteria2" not in by_proto
        else Hysteria2User(
            username=username, password=by_proto["hysteria2"], enabled=True
        ),
        naive=None
        if "naive" not in by_proto
        else NaiveUser(username=username, password=by_proto["naive"], enabled=True),
        hysteria2_settings=runtime.hysteria2,
        snell=SnellUser(username=username, password=by_proto["snell"])
        if "snell" in by_proto and runtime.snell.psk
        else None,
        snell_settings=runtime.snell,
    )


def build_account_envelope(
    account: Account,
    runtime: Settings,
    *,
    os_name: str,
    sbc_version: str | None = None,
) -> dict | None:
    """Build the sbc subscription envelope for a database Account."""
    protocols = account_protocols(account, runtime)
    held = [name for name in PROTOCOLS if getattr(protocols, name) is not None]
    if not held:
        return None
    default_protocol = (
        runtime.default_protocol if runtime.default_protocol in held else held[0]
    )
    return {
        "version": ENVELOPE_VERSION,
        "default_node": runtime.deployment.host,
        "default_route": DEFAULT_ROUTE,
        "default_protocol": default_protocol,
        "nodes": [
            {
                "name": runtime.deployment.host,
                "protocols": held,
            }
        ],
        "latest": {
            "sing_box": runtime.sing_box_version,
            **({} if sbc_version is None else {"sbc": sbc_version}),
        },
        "config": build_desktop_config(
            runtime.deployment,
            protocols,
            os_name=os_name,
            default_protocol=default_protocol,
            default_route=DEFAULT_ROUTE,
        ),
        "config_tun": build_linux_tun_config(
            runtime.deployment,
            protocols,
            default_protocol=default_protocol,
            default_route=DEFAULT_ROUTE,
        ),
    }


def build_account_mobile_profile(
    account: Account,
    runtime: Settings,
) -> dict | None:
    """Build one mobile TUN config with every enabled account protocol."""
    protocols = account_protocols(account, runtime)
    held = [name for name in PROTOCOLS if getattr(protocols, name) is not None]
    if not held:
        return None
    default_protocol = (
        runtime.default_protocol if runtime.default_protocol in held else held[0]
    )
    return build_mobile_config(
        runtime.deployment,
        protocols,
        default_protocol=default_protocol,
        default_route=DEFAULT_ROUTE,
    )
