"""Unified, strict Pydantic configuration for infrastructure and services."""

from __future__ import annotations

import ipaddress
import math
import re
import subprocess
from pathlib import Path
from typing import Self
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationInfo,
    field_validator,
    model_validator,
)

from sing_box_manager.runtime_env import load_local_env

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONFIG_ROOT = Path("./config")
RELEASES_ROOT = Path("./releases")
UPSTREAM_CACHE_ROOT = Path("./.cache/sing-box-manager/upstream")
SUPPORTED_PROTOCOLS = ("trojan", "hysteria2", "naive", "snell")
CLIENT_UPGRADE_POLICIES = ("off", "suggested", "required")
STATE_ROOT = Path("/var/lib/sing-box-manager")
DEFAULT_TRAFFIC_STATS_DATABASE_PATH = STATE_ROOT / "sbm.db"
USERNAME_PATTERN = re.compile(r"^[a-zA-Z0-9_-]{3,32}$")


class StrictModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        validate_default=True,
        serialize_by_alias=True,
        hide_input_in_errors=True,
    )

    @classmethod
    def from_dict(cls, value: object) -> Self:
        return cls.model_validate({} if value is None else value)

    @field_validator("*", mode="before")
    @classmethod
    def validate_paths(cls, value: object, info: ValidationInfo) -> object:
        field = cls.model_fields[info.field_name]
        if (
            field.annotation in (Path, Path | None)
            and value is not None
            and not str(value).strip()
        ):
            raise ValueError(f"{info.field_name} must be a non-empty path string")
        return value


def _validate_username(value: str) -> str:
    if not USERNAME_PATTERN.fullmatch(value):
        raise ValueError("username must match ^[a-zA-Z0-9_-]{3,32}$")
    return value


def normalize_domain(value: str) -> str:
    value = value.strip().lower().removeprefix(".").removesuffix(".")
    if len(value) > 253 or not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in value.split(".")
    ):
        raise ValueError("Invalid direct domain name")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    raise ValueError("Domain suffix must not be an IP address")


class TlsConfig(StrictModel):
    enabled: bool
    server_name: str | None = None
    key_path: str | None = None
    certificate_path: str | None = None

    @field_validator("server_name", "key_path", "certificate_path")
    @classmethod
    def validate_optional_text(
        cls, value: str | None, info: ValidationInfo
    ) -> str | None:
        if value is None:
            return None
        if not value.strip():
            raise ValueError(f"{info.field_name} must be a non-empty string")
        return value.strip()

    @model_validator(mode="after")
    def validate_tls_shape(self) -> Self:
        if self.enabled:
            for name in ("key_path", "certificate_path"):
                if getattr(self, name) is None:
                    raise ValueError(
                        f"{name} is required when deployment.tls.enabled is true"
                    )
        return self


class DeploymentConfig(StrictModel):
    host: str
    direct_domain_suffixes: list[str] = Field(default_factory=list)
    ip: str
    trojan_port: int = Field(ge=1, le=65535)
    hysteria2_port: int = Field(ge=1, le=65535)
    hysteria2_port_range: str | None = None
    naive_port: int = Field(ge=1, le=65535)
    snell_port: int | None = Field(default=None, ge=1, le=65535)
    tls: TlsConfig

    @field_validator("direct_domain_suffixes")
    @classmethod
    def validate_direct_suffixes(cls, values: list[str]) -> list[str]:
        return list(dict.fromkeys(normalize_domain(value) for value in values))

    @field_validator("host")
    @classmethod
    def validate_host(cls, value: str) -> str:
        try:
            return str(ipaddress.ip_address(value.strip()))
        except ValueError:
            return normalize_domain(value)

    @field_validator("ip")
    @classmethod
    def validate_ip(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("deployment.ip must be a non-empty string")
        return value.strip()

    @field_validator("hysteria2_port_range")
    @classmethod
    def validate_hysteria2_port_range(cls, value: str | None) -> str | None:
        if value is None:
            return None
        match = re.fullmatch(r"(\d{1,5}):(\d{1,5})", value.strip())
        if match is None:
            raise ValueError(
                'deployment.hysteria2_port_range must be "START:END" (e.g. "20000:50000")'
            )
        start, end = int(match[1]), int(match[2])
        if not 1 <= start <= end <= 65535:
            raise ValueError(
                "deployment.hysteria2_port_range ports must be between 1 and 65535 and start must not exceed end"
            )
        return f"{start}:{end}"

    @model_validator(mode="after")
    def validate_tls_hostname(self) -> Self:
        if self.tls.enabled:
            if (
                self.tls.server_name is not None
                and self.validate_host(self.tls.server_name) != self.host
            ):
                raise ValueError(
                    "deployment.tls.server_name must match deployment.host"
                )
            self.tls.server_name = self.host
        return self


class ProtocolUser(StrictModel):
    """In-memory credential record projected from PostgreSQL."""

    username: str
    password: str = Field(repr=False)
    enabled: bool = True

    _username = field_validator("username")(_validate_username)


class TrojanUser(ProtocolUser):
    pass


class Hysteria2User(ProtocolUser):
    pass


class NaiveUser(ProtocolUser):
    pass


class SnellUser(ProtocolUser):
    """In-memory Snell credential where `password` carries the wire userkey."""

    @field_validator("password")
    @classmethod
    def validate_userkey(cls, value: str) -> str:
        if (
            not 1 <= len(value.encode("utf-8")) <= 255
            or value.strip() != value
            or any(ord(char) < 32 or ord(char) == 127 for char in value)
        ):
            raise ValueError(
                "Snell userkey must be 1 to 255 UTF-8 bytes without outer whitespace or control characters"
            )
        return value


class SnellConfig(StrictModel):
    psk: str | None = Field(default=None, repr=False)

    @field_validator("psk")
    @classmethod
    def validate_psk(cls, value: str | None) -> str | None:
        if value is not None and (
            not 12 <= len(value.encode("utf-8")) <= 255
            or value.strip() != value
            or any(ord(char) < 32 or ord(char) == 127 for char in value)
        ):
            raise ValueError(
                "Snell v6 PSK must be 12 to 255 UTF-8 bytes without outer whitespace or control characters"
            )
        return value


class Hysteria2Config(StrictModel):
    obfs_password: str = Field(repr=False)
    up_mbps: int | None = None
    down_mbps: int | None = None

    @field_validator("up_mbps", "down_mbps")
    @classmethod
    def validate_bandwidth(cls, value: int | None, info: ValidationInfo) -> int | None:
        if value is not None and value <= 0:
            raise ValueError(
                f"hysteria2.{info.field_name} must be a positive integer when set"
            )
        return value

    @field_validator("obfs_password")
    @classmethod
    def validate_obfs_password(cls, value: str) -> str:
        if not value.strip():
            raise ValueError(
                'hysteria2.obfs_password must be a non-empty string when obfs.type is "salamander" (sing-box rejects empty obfs passwords)'
            )
        return value


Hysteria2Inventory = Hysteria2Config
SnellInventory = SnellConfig


def _text(value: str, context: str) -> str:
    if not value.strip():
        raise ValueError(f"{context} must be a non-empty string")
    return value.strip()


class WebSettings(StrictModel):
    allowed_hosts: list[str] = Field(default_factory=lambda: ["localhost", "127.0.0.1"])
    subscription_secret: str | None = Field(default=None, repr=False)

    @field_validator("subscription_secret")
    @classmethod
    def validate_text(cls, value: str | None, info: ValidationInfo) -> str | None:
        return None if value is None else _text(value, f"web.{info.field_name}")

    @field_validator("allowed_hosts")
    @classmethod
    def validate_hosts(cls, values: list[str]) -> list[str]:
        return [_text(value, "web.allowed_hosts") for value in values]


_RETIRED_CONTROL_PLANE_KEYS = (
    "database_name",
    "database_user",
    "database_host",
    "database_socket_dir",
    "database_port",
    "secret_key",
    "debug",
)
_RETIRED_TRAFFIC_STATS_KEYS = ("api_listen",)
_RETIRED_TOP_LEVEL_KEYS = ("vps_info",)


def _reject_retired_v1_keys(
    data: object, section: str, retired_keys: tuple[str, ...]
) -> object:
    if not isinstance(data, dict):
        return data
    found = [key for key in retired_keys if key in data]
    if not found:
        return data
    prefix = f"{section}." if section else ""
    names = ", ".join(f"{prefix}{key}" for key in found)
    raise ValueError(
        f"Retired 1.x configuration key(s) detected: {names}. "
        "Rust 2.0 replaced Django/PostgreSQL, V2Ray stats, and KiwiVM with unified "
        "SQLite (`sbm.db`) and native sing-box 1.14 API. Export legacy accounts first "
        "with `scripts/export-legacy-pg.sh` and `sbm migrate-legacy`, then remove "
        "these keys from your inventory YAML."
    )


class ControlPlaneSettings(StrictModel):
    """Loopback bind settings for the static Rust `sbm serve` daemon."""

    port: int = Field(default=47071, ge=1024, le=65535, strict=True)
    host: str = "127.0.0.1"

    @model_validator(mode="before")
    @classmethod
    def check_retired_v1_keys(cls, data: object) -> object:
        return _reject_retired_v1_keys(
            data, "control_plane", _RETIRED_CONTROL_PLANE_KEYS
        )

    @field_validator("host")
    @classmethod
    def validate_loopback_host(cls, value: str) -> str:
        host = value.strip().removeprefix("[").removesuffix("]")
        if host.lower() == "localhost":
            return host
        try:
            addr = ipaddress.ip_address(host)
        except ValueError as exc:
            raise ValueError(
                "control_plane.host must be a loopback address (e.g. 127.0.0.1 or ::1)"
            ) from exc
        if not addr.is_loopback:
            raise ValueError(
                "control_plane.host must be a loopback address (expose publicly via nginx TLS)"
            )
        return host


class ClientUpgradeSettings(StrictModel):
    policy: str = "suggested"
    message: str = ""

    @field_validator("policy")
    @classmethod
    def validate_policy(cls, value: str) -> str:
        if value.strip() not in CLIENT_UPGRADE_POLICIES:
            raise ValueError(
                "client_upgrade.policy must be one of: off, suggested, required"
            )
        return value.strip()

    @field_validator("message")
    @classmethod
    def validate_message(cls, value: str) -> str:
        value = value.strip()
        if len(value) > 200 or any(
            ord(char) < 32 or ord(char) == 127 for char in value
        ):
            raise ValueError(
                "client_upgrade.message must be a single line of at most 200 characters without control characters"
            )
        return value


def split_listen_address(value: str) -> tuple[str, int]:
    host, _, port_text = value.rpartition(":")
    return host.removeprefix("[").removesuffix("]"), int(port_text)


class TrafficStatsSettings(StrictModel):
    enabled: bool = Field(default=False, strict=True)
    database_path: Path = DEFAULT_TRAFFIC_STATS_DATABASE_PATH
    timezone: str = "Asia/Shanghai"
    billing_day: int = Field(default=1, ge=1, le=31, strict=True)
    relay_multiplier: float = 2.0
    plan_total_bytes: int | None = Field(default=None, ge=1, strict=True)
    connection_api_listen: str = "127.0.0.1:19090"
    connection_api_secret: str = Field(default="", repr=False)
    record_domains: bool = Field(default=False, strict=True)
    domain_top_n: int = Field(default=50, ge=1, strict=True)
    show_user_domains: bool = Field(default=False, strict=True)

    @model_validator(mode="before")
    @classmethod
    def check_retired_v1_keys(cls, data: object) -> object:
        return _reject_retired_v1_keys(
            data, "traffic_stats", _RETIRED_TRAFFIC_STATS_KEYS
        )

    @field_validator("timezone")
    @classmethod
    def validate_timezone(cls, value: str) -> str:
        try:
            ZoneInfo(value.strip())
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise ValueError(
                "traffic_stats.timezone must be a valid IANA timezone"
            ) from exc
        return value.strip()

    @field_validator("relay_multiplier", mode="before")
    @classmethod
    def validate_multiplier(cls, value: object) -> float:
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
            or value < 1
        ):
            raise ValueError("traffic_stats.relay_multiplier must be a number >= 1")
        return float(value)

    @field_validator("connection_api_listen")
    @classmethod
    def validate_listen(cls, value: str, info: ValidationInfo) -> str:
        try:
            host, port = split_listen_address(value.strip())
            ipaddress.ip_address(host)
        except ValueError as exc:
            raise ValueError(
                f"traffic_stats.{info.field_name} must be a host:port string"
            ) from exc
        if not 1 <= port <= 65535:
            raise ValueError(
                f"traffic_stats.{info.field_name} must be a host:port string"
            )
        return value.strip()

    @field_validator("connection_api_secret")
    @classmethod
    def validate_secret(cls, value: str) -> str:
        return value.strip()

    @model_validator(mode="after")
    def validate_listeners(self) -> Self:
        if (
            not self.connection_api_secret
            and not ipaddress.ip_address(
                split_listen_address(self.connection_api_listen)[0]
            ).is_loopback
        ):
            raise ValueError(
                "traffic_stats.connection_api_secret is required off loopback"
            )
        return self


class Settings(StrictModel):
    """One root model for application and infrastructure settings.

    The unified SQLite WAL database (`sbm.db`) owns accounts and traffic stats.
    """

    sing_box_version: str = "1.14.3"
    web: WebSettings = Field(default_factory=WebSettings)
    control_plane: ControlPlaneSettings = Field(default_factory=ControlPlaneSettings)
    client_upgrade: ClientUpgradeSettings = Field(default_factory=ClientUpgradeSettings)
    traffic_stats: TrafficStatsSettings = Field(default_factory=TrafficStatsSettings)
    config_root: Path = CONFIG_ROOT
    releases_root: Path = RELEASES_ROOT
    upstream_cache_root: Path = UPSTREAM_CACHE_ROOT
    config_path: Path | None = None
    client_signing_key: str | None = Field(default=None, repr=False)
    deployment_data: DeploymentConfig | None = Field(
        default=None, alias="deployment", repr=False
    )
    hysteria2_data: Hysteria2Config | None = Field(
        default=None, alias="hysteria2", repr=False
    )
    snell: SnellConfig = Field(default_factory=SnellConfig, repr=False)
    # The factory reads the validated Snell field above. Keep explicit choices.
    default_protocol: str = Field(
        default_factory=lambda data: "snell" if data["snell"].psk else "trojan"
    )

    @model_validator(mode="before")
    @classmethod
    def check_retired_v1_keys(cls, data: object) -> object:
        return _reject_retired_v1_keys(data, "", _RETIRED_TOP_LEVEL_KEYS)

    @field_validator("sing_box_version", "client_signing_key")
    @classmethod
    def validate_text(cls, value: str | None, info: ValidationInfo) -> str | None:
        return None if value is None else _text(value, str(info.field_name))

    @field_validator("default_protocol")
    @classmethod
    def validate_protocol(cls, value: str) -> str:
        if value.strip() not in SUPPORTED_PROTOCOLS:
            raise ValueError(
                "default_protocol must be one of: trojan, hysteria2, naive, snell"
            )
        return value.strip()

    @model_validator(mode="after")
    def validate_control_plane_port(self) -> Self:
        ports: set[int] = set()
        if self.traffic_stats.enabled:
            ports.add(split_listen_address(self.traffic_stats.connection_api_listen)[1])
        if self.deployment_data is not None:
            ports.update(
                (self.deployment_data.trojan_port, self.deployment_data.naive_port)
            )
        if self.control_plane.port in ports:
            raise ValueError("control_plane.port must differ from configured TCP ports")
        return self

    @model_validator(mode="after")
    def validate_snell(self) -> Self:
        port = None if self.deployment_data is None else self.deployment_data.snell_port
        configured = self.snell.psk is not None
        if configured != (port is not None):
            raise ValueError("Snell requires both snell.psk and deployment.snell_port")
        if self.default_protocol == "snell" and not configured:
            raise ValueError(
                "The Snell default protocol requires configured Snell infrastructure"
            )
        if configured:
            version = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", self.sing_box_version)
            if version is None or tuple(map(int, version.groups())) < (1, 14, 0):
                raise ValueError("Snell v6 requires sing-box 1.14.0 or later")
            deployment = self.deployment
            ports = {
                80,
                443,
                deployment.trojan_port,
                deployment.naive_port,
                self.control_plane.port,
            }
            if self.traffic_stats.enabled:
                ports.add(
                    split_listen_address(self.traffic_stats.connection_api_listen)[1]
                )
            if port in ports:
                raise ValueError(
                    "deployment.snell_port must differ from configured TCP ports"
                )
        return self

    @model_validator(mode="after")
    def validate_infrastructure(self) -> Self:
        if (self.deployment_data is None) != (self.hysteria2_data is None):
            raise ValueError("Runtime config requires both deployment and hysteria2")
        return self

    @classmethod
    def from_dict(cls, value: object, *, config_path: Path | None = None) -> Self:
        if not isinstance(value, dict) or "sing_box_version" not in value:
            raise ValueError("Missing required setting: sing_box_version")
        return cls.model_validate({**value, "config_path": config_path})

    @property
    def deployment(self) -> DeploymentConfig:
        if self.deployment_data is None:
            raise ValueError("Runtime config requires deployment")
        return self.deployment_data

    @property
    def hysteria2(self) -> Hysteria2Config:
        if self.hysteria2_data is None:
            raise ValueError("Runtime config requires hysteria2")
        return self.hysteria2_data

    @property
    def generated_root(self) -> Path:
        return self.config_root / "generated"

    def require_config_path(self) -> Path:
        if self.config_path is None:
            raise ValueError("A config path is required for this operation")
        return self.config_path

    @property
    def release_info_path(self) -> Path:
        return self.generated_root / "release-info.json"

    @property
    def deployment_info_path(self) -> Path:
        return self.generated_root / "deployment-info.json"

    @property
    def allowed_hosts(self) -> list[str]:
        return self.web.allowed_hosts

    @property
    def release_name(self) -> str:
        return f"sing-box-v{self.sing_box_version}"

    @property
    def release_dir(self) -> Path:
        return self.releases_root / self.release_name


RuntimeInventory = Settings


def load_config_text(path: Path) -> str:
    if path.name.endswith((".sops.yaml", ".sops.yml")):
        load_local_env()
        return subprocess.run(
            ["sops", "--decrypt", str(path)], check=True, capture_output=True, text=True
        ).stdout
    return path.read_text(encoding="utf-8")


def resolve_settings_path(path: Path | str) -> Path:
    candidate = Path(path)
    return candidate if candidate.is_absolute() else PROJECT_ROOT / candidate


def _load_yaml_mapping(path: Path) -> dict[str, object]:
    try:
        parsed = yaml.safe_load(load_config_text(path))
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        location = (
            f" (line {mark.line + 1}, column {mark.column + 1})"
            if mark is not None
            else ""
        )
        raise ValueError(f"Invalid YAML syntax in {path.name}{location}") from None
    if parsed is None:
        return {}
    if not isinstance(parsed, dict):
        raise ValueError(f"Expected a YAML mapping in {path.name}")
    return parsed


def load_settings(path: Path | str) -> Settings:
    resolved = resolve_settings_path(path)
    return Settings.from_dict(_load_yaml_mapping(resolved), config_path=resolved)


def load_runtime_inventory(path: Path) -> Settings:
    config = Settings.model_validate(_load_yaml_mapping(path))
    _ = config.deployment
    return config
