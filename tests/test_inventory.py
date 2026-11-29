"""Tests for runtime infrastructure configuration loading and validation."""

import os
import subprocess
from pathlib import Path

import pytest
from pydantic import ValidationError

from sing_box_manager import runtime_env, settings
from sing_box_manager.settings import (
    DeploymentConfig,
    Hysteria2Config,
    ProtocolUser,
    TlsConfig,
    load_runtime_inventory,
)

DEFAULT_TLS_BLOCK = (
    "  tls:\n"
    "    enabled: true\n"
    "    key_path: /etc/letsencrypt/live/vpn.example.com/privkey.pem\n"
    "    certificate_path: /etc/letsencrypt/live/vpn.example.com/fullchain.pem\n"
)


def _inventory_yaml(tls_block: str = DEFAULT_TLS_BLOCK) -> str:
    return (
        "deployment:\n"
        "  host: vpn.example.com\n"
        "  ip: 203.0.113.10\n"
        "  trojan_port: 8443\n"
        "  hysteria2_port: 4443\n"
        "  naive_port: 9443\n"
        f"{tls_block}"
        "hysteria2:\n"
        "  obfs_password: hy2-obfs-secret\n"
    )


def _write_inventory(path: Path, tls_block: str = DEFAULT_TLS_BLOCK) -> None:
    path.write_text(_inventory_yaml(tls_block), encoding="utf-8")


class TestLoadRuntimeInventory:
    def test_loads_plaintext_yaml_inventory(self, tmp_path: Path):
        inventory_file = tmp_path / "runtime.yaml"
        _write_inventory(inventory_file)

        inventory = load_runtime_inventory(inventory_file)

        assert inventory.deployment.host == "vpn.example.com"
        assert inventory.deployment.ip == "203.0.113.10"
        assert inventory.deployment.trojan_port == 8443
        assert inventory.deployment.hysteria2_port == 4443
        assert inventory.deployment.naive_port == 9443
        assert inventory.deployment.tls.enabled is True
        assert inventory.deployment.tls.server_name == "vpn.example.com"
        assert (
            inventory.deployment.tls.key_path
            == "/etc/letsencrypt/live/vpn.example.com/privkey.pem"
        )
        assert (
            inventory.deployment.tls.certificate_path
            == "/etc/letsencrypt/live/vpn.example.com/fullchain.pem"
        )
        assert inventory.hysteria2.obfs_password == "hy2-obfs-secret"

    def test_loads_sops_inventory_via_decrypt_command(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        inventory_file = tmp_path / "runtime.sops.yaml"
        inventory_file.write_text("encrypted", encoding="utf-8")

        calls: list[list[str]] = []

        def fake_run(cmd: list[str], check: bool, capture_output: bool, text: bool):
            calls.append(cmd)
            assert check is True
            assert capture_output is True
            assert text is True
            return subprocess.CompletedProcess(
                args=cmd,
                returncode=0,
                stdout=_inventory_yaml(),
            )

        monkeypatch.setattr(settings.subprocess, "run", fake_run)

        inventory = load_runtime_inventory(inventory_file)

        assert calls == [["sops", "--decrypt", str(inventory_file)]]
        assert inventory.hysteria2.obfs_password == "hy2-obfs-secret"
        assert inventory.deployment.tls.server_name == "vpn.example.com"
        assert (
            inventory.deployment.tls.key_path
            == "/etc/letsencrypt/live/vpn.example.com/privkey.pem"
        )
        assert (
            inventory.deployment.tls.certificate_path
            == "/etc/letsencrypt/live/vpn.example.com/fullchain.pem"
        )

    def test_loads_sops_age_key_from_repo_local_dotenv(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        inventory_file = tmp_path / "runtime.sops.yaml"
        inventory_file.write_text("encrypted", encoding="utf-8")
        dotenv_file = tmp_path / ".env"
        dotenv_file.write_text(
            "SOPS_AGE_KEY=AGE-SECRET-KEY-LOCAL-DOTENV\n",
            encoding="utf-8",
        )
        monkeypatch.setattr(runtime_env, "DEFAULT_DOTENV_PATH", dotenv_file)
        monkeypatch.delenv("SOPS_AGE_KEY", raising=False)

        def fake_run(cmd: list[str], check: bool, capture_output: bool, text: bool):
            assert cmd == ["sops", "--decrypt", str(inventory_file)]
            assert check is True
            assert capture_output is True
            assert text is True
            assert os.getenv("SOPS_AGE_KEY") == "AGE-SECRET-KEY-LOCAL-DOTENV"
            return subprocess.CompletedProcess(
                args=cmd,
                returncode=0,
                stdout=_inventory_yaml(),
            )

        monkeypatch.setattr(settings.subprocess, "run", fake_run)

        inventory = load_runtime_inventory(inventory_file)

        assert inventory.deployment.host == "vpn.example.com"
        assert inventory.hysteria2.obfs_password == "hy2-obfs-secret"

    def test_rejects_invalid_protocol_username(self):
        with pytest.raises(ValidationError, match="username"):
            ProtocolUser(username="../evil", password="secret")

    def test_rejects_unknown_inventory_keys(self, tmp_path: Path):
        inventory_file = tmp_path / "runtime.yaml"
        inventory_file.write_text(
            "deployment:\n"
            "  host: vpn.example.com\n"
            "  ip: 203.0.113.10\n"
            "  trojan_port: 8443\n"
            "  hysteria2_port: 4443\n"
            "  naive_port: 9443\n"
            "  tls:\n"
            "    enabled: true\n"
            "    server_name: vpn.example.com\n"
            "    cert_path: /etc/ssl/fullchain.pem\n"
            "    key_path: /etc/ssl/privkey.pem\n"
            "hysteria2:\n"
            "  obfs_password: hy2-obfs-secret\n",
            encoding="utf-8",
        )

        with pytest.raises(ValidationError, match="cert_path|key_path"):
            load_runtime_inventory(inventory_file)

    def test_rejects_mismatched_ca_signed_tls_server_name(self, tmp_path: Path):
        inventory_file = tmp_path / "runtime.yaml"
        _write_inventory(
            inventory_file,
            tls_block=(
                "  tls:\n"
                "    enabled: true\n"
                "    server_name: wrong.example.com\n"
                "    key_path: /etc/ssl/privkey.pem\n"
                "    certificate_path: /etc/ssl/fullchain.pem\n"
            ),
        )

        with pytest.raises(ValidationError, match="must match deployment.host"):
            load_runtime_inventory(inventory_file)

    def test_requires_tls_key_path_when_enabled(self, tmp_path: Path):
        inventory_file = tmp_path / "runtime.yaml"
        _write_inventory(
            inventory_file,
            tls_block=(
                "  tls:\n"
                "    enabled: true\n"
                "    certificate_path: /etc/ssl/fullchain.pem\n"
            ),
        )

        with pytest.raises(ValidationError, match="key_path"):
            load_runtime_inventory(inventory_file)

    def test_requires_tls_certificate_path_when_enabled(self, tmp_path: Path):
        inventory_file = tmp_path / "runtime.yaml"
        _write_inventory(
            inventory_file,
            tls_block=(
                "  tls:\n    enabled: true\n    key_path: /etc/ssl/privkey.pem\n"
            ),
        )

        with pytest.raises(ValidationError, match="certificate_path"):
            load_runtime_inventory(inventory_file)

    def test_requires_host_ip_and_protocol_ports(self, tmp_path: Path):
        inventory_file = tmp_path / "runtime.yaml"
        inventory_file.write_text(
            "deployment:\n"
            "  host: vpn.example.com\n"
            "  ip: 203.0.113.10\n"
            "  tls:\n"
            "    enabled: true\n"
            "    key_path: /etc/ssl/privkey.pem\n"
            "    certificate_path: /etc/ssl/fullchain.pem\n"
            "hysteria2:\n"
            "  obfs_password: hy2-obfs-secret\n",
            encoding="utf-8",
        )

        with pytest.raises(
            ValidationError,
            match="trojan_port|hysteria2_port|naive_port",
        ):
            load_runtime_inventory(inventory_file)

    def test_requires_deployment_and_hysteria2_together(self, tmp_path: Path):
        deployment_only = tmp_path / "deployment-only.yaml"
        deployment_only.write_text(
            "deployment:\n"
            "  host: vpn.example.com\n"
            "  ip: 203.0.113.10\n"
            "  trojan_port: 8443\n"
            "  hysteria2_port: 4443\n"
            "  naive_port: 9443\n"
            f"{DEFAULT_TLS_BLOCK}",
            encoding="utf-8",
        )
        with pytest.raises(ValidationError, match="deployment and hysteria2"):
            load_runtime_inventory(deployment_only)

        hysteria2_only = tmp_path / "hysteria2-only.yaml"
        hysteria2_only.write_text(
            "hysteria2:\n  obfs_password: hy2-obfs-secret\n",
            encoding="utf-8",
        )
        with pytest.raises(ValidationError, match="deployment and hysteria2"):
            load_runtime_inventory(hysteria2_only)

    def test_yaml_syntax_error_redacts_decrypted_secrets(self, tmp_path: Path):
        broken = tmp_path / "broken.yaml"
        secret_value = "super-secret-obfs-token-do-not-leak"
        broken.write_text(
            f"sing_box_version: 1.14.3\nhysteria2:\n  obfs_password: {secret_value}\n  bad: [unterminated\n",
            encoding="utf-8",
        )

        with pytest.raises(ValueError, match=r"Invalid YAML syntax in broken\.yaml") as exc_info:
            load_runtime_inventory(broken)
        assert secret_value not in str(exc_info.value)
        assert exc_info.value.__cause__ is None

        with pytest.raises(ValueError, match=r"Invalid YAML syntax in broken\.yaml") as settings_exc:
            settings.load_settings(broken)
        assert secret_value not in str(settings_exc.value)
        assert settings_exc.value.__cause__ is None


def _deployment(**overrides):
    params = {
        "host": "vpn.example.com",
        "ip": "203.0.113.10",
        "trojan_port": 8443,
        "hysteria2_port": 4443,
        "naive_port": 9443,
        "tls": TlsConfig(enabled=False),
    }
    params.update(overrides)
    return DeploymentConfig(**params)


def _hysteria2_config(**overrides):
    params = {"obfs_password": "hy2-obfs-secret"}
    params.update(overrides)
    return Hysteria2Config(**params)


class TestHysteria2PortRange:
    def test_defaults_to_none(self):
        assert _deployment().hysteria2_port_range is None

    def test_accepts_and_normalizes_valid_range(self):
        deployment = _deployment(hysteria2_port_range=" 20000:50000 ")
        assert deployment.hysteria2_port_range == "20000:50000"

    @pytest.mark.parametrize(
        "value",
        [
            "50000:20000",  # start > end
            "abc",  # not numeric
            "1000",  # missing end
            "70000:80000",  # above 65535
            "0:100",  # below 1
            "20000:50000:1",  # too many parts
        ],
    )
    def test_rejects_invalid_range(self, value):
        with pytest.raises(ValidationError):
            _deployment(hysteria2_port_range=value)


class TestHysteria2Bandwidth:
    def test_defaults_to_none(self):
        config = _hysteria2_config()
        assert config.up_mbps is None
        assert config.down_mbps is None

    def test_accepts_positive_values(self):
        config = _hysteria2_config(up_mbps=50, down_mbps=200)
        assert config.up_mbps == 50
        assert config.down_mbps == 200

    @pytest.mark.parametrize("field", ["up_mbps", "down_mbps"])
    @pytest.mark.parametrize("value", [0, -1])
    def test_rejects_non_positive_values(self, field, value):
        with pytest.raises(ValidationError):
            _hysteria2_config(**{field: value})
