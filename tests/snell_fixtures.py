"""Synthetic Snell v6 infrastructure. Never load operator inventory."""

from sing_box_manager.settings import Settings, SnellUser

SNELL_USERS: tuple[SnellUser, ...] = (
    SnellUser(username="alice", password="synthetic-snell-alice"),
    SnellUser(username="bob", password="synthetic-snell-bob"),
    SnellUser(
        username="disabled-user",
        password="synthetic-snell-disabled",
        enabled=False,
    ),
)


def with_snell(inventory: Settings) -> Settings:
    data = inventory.model_dump()
    data["deployment"]["snell_port"] = 10443
    data["snell"] = {"psk": "synthetic-shared-snell-psk"}
    return Settings.model_validate(data)
