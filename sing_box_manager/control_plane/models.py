from __future__ import annotations

import secrets
from typing import ClassVar

from django.contrib.auth.models import AbstractUser
from django.core.exceptions import ValidationError
from django.db import models, transaction

from sing_box_manager.settings import (
    SUPPORTED_PROTOCOLS,
    USERNAME_PATTERN,
    SnellUser,
)


def initial_subscription_counter() -> int:
    """Start each account at a random counter so recreated usernames reject old tokens."""
    return secrets.randbits(48) + 1


class User(AbstractUser):
    """Private Django operators. Proxy accounts remain separate."""

    class Meta:
        verbose_name = "operator"
        verbose_name_plural = "operators"


class Account(models.Model):
    """A proxy user account and its subscription state."""

    username = models.CharField(max_length=32, unique=True)
    enabled = models.BooleanField(default=True)
    subscription_counter = models.PositiveBigIntegerField(
        default=initial_subscription_counter
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    credentials: models.Manager[Credential]
    objects = models.Manager()

    class Meta:
        ordering: ClassVar[list[str]] = ["id"]
        permissions: ClassVar[list[tuple[str, str]]] = [
            ("view_traffic", "Can view all traffic statistics"),
        ]

    def __str__(self) -> str:
        return str(self.username)

    def save(self, *args, **kwargs) -> None:
        if self.pk is not None:
            with transaction.atomic():
                previous = (
                    Account.objects.select_for_update()
                    .filter(pk=self.pk)
                    .values_list("username", flat=True)
                    .first()
                )
                if previous is not None and previous != self.username:
                    self.subscription_counter = initial_subscription_counter()
                    update_fields = kwargs.get("update_fields")
                    if update_fields is not None:
                        kwargs["update_fields"] = {
                            *update_fields,
                            "subscription_counter",
                        }
                super().save(*args, **kwargs)
                return
        super().save(*args, **kwargs)

    def clean(self) -> None:
        if not USERNAME_PATTERN.fullmatch(str(self.username)):
            raise ValidationError(
                {"username": "Username must match ^[a-zA-Z0-9_-]{3,32}$."}
            )


class Credential(models.Model):
    """Per-protocol proxy credential for an account."""

    PROTOCOL_CHOICES: ClassVar[list[tuple[str, str]]] = [
        ("trojan", "Trojan"),
        ("hysteria2", "Hysteria2"),
        ("naive", "Naive"),
        ("snell", "Snell v6"),
    ]

    account = models.ForeignKey(
        Account, on_delete=models.CASCADE, related_name="credentials"
    )
    protocol = models.CharField(max_length=16, choices=PROTOCOL_CHOICES)
    secret = models.CharField(max_length=255)
    enabled = models.BooleanField(default=True)
    objects = models.Manager()

    class Meta:
        ordering: ClassVar[list[str]] = ["id"]
        constraints: ClassVar[list[models.BaseConstraint]] = [
            models.UniqueConstraint(
                fields=["account", "protocol"], name="unique_account_protocol"
            ),
            models.UniqueConstraint(
                fields=["secret"],
                condition=models.Q(protocol="snell"),
                name="unique_snell_userkey",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.account} ({self.protocol})"

    def clean(self) -> None:
        secret = str(self.secret)
        if str(self.protocol) not in SUPPORTED_PROTOCOLS:
            raise ValidationError({"protocol": "Unsupported protocol."})
        if str(self.protocol) == "snell":
            try:
                SnellUser.validate_userkey(secret)
            except ValueError as exc:
                raise ValidationError({"secret": str(exc)}) from exc
        if (
            not secret
            or secret.strip() != secret
            or any(ord(char) < 32 or ord(char) == 127 for char in secret)
        ):
            raise ValidationError(
                {
                    "secret": "Secret must be a non-empty string without leading/trailing whitespace or control characters."
                }
            )
