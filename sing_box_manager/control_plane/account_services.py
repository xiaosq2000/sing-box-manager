"""Account credential helpers."""

from __future__ import annotations

import secrets

from django.db import transaction

from sing_box_manager.control_plane.models import Account, Credential
from sing_box_manager.control_plane.node_sync import request_node_sync
from sing_box_manager.control_plane.runner import ControlPlaneError
from sing_box_manager.settings import SUPPORTED_PROTOCOLS, Settings


def ensure_default_credentials(account: Account) -> list[str]:
    """Populate random credentials for all supported protocols when none exist."""
    if account.credentials.exists():
        return []
    created: list[str] = []
    for protocol in SUPPORTED_PROTOCOLS:
        Credential.objects.create(
            account=account,
            protocol=protocol,
            secret=secrets.token_urlsafe(24),
            enabled=True,
        )
        created.append(protocol)
    return created


def backfill_snell_credentials(
    runtime: Settings, *, dry_run: bool = False
) -> dict[str, int]:
    """Add only missing Snell credentials. Preserve account and credential switches."""
    if not runtime.snell.psk or runtime.deployment.snell_port is None:
        raise ControlPlaneError(
            "Configure snell.psk and deployment.snell_port before Snell backfill"
        )
    with transaction.atomic():
        accounts = list(Account.objects.select_for_update().order_by("id"))
        existing = set(
            Credential.objects.filter(protocol="snell").values_list(
                "account_id", flat=True
            )
        )
        missing = [account for account in accounts if account.pk not in existing]
        if not dry_run:
            for account in missing:
                credential = Credential(
                    account=account, protocol="snell", secret=secrets.token_urlsafe(32)
                )
                credential.full_clean()
                credential.save()
            if missing:

                def trigger() -> None:
                    try:
                        request_node_sync(runtime)
                    except OSError as exc:
                        raise ControlPlaneError(
                            "Snell credentials were saved, but node sync could not be requested. "
                            "Run sudo sbm control-plane sync on the server."
                        ) from exc

                transaction.on_commit(trigger)
    return {
        "accounts": len(accounts),
        "existing": len(accounts) - len(missing),
        "missing" if dry_run else "created": len(missing),
    }
