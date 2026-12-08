"""Tests for single-binary Rust `sbm` deployment workflow."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from sing_box_manager import deploy
from sing_box_manager.deploy import (
    REMOTE_SBM_BINARY_PATH,
    DeploymentError,
    DeployOptions,
    _merge_preserved_secrets,
    deploy_release,
    node_install_command,
)
from sing_box_manager.release import artifacts
from sing_box_manager.settings import (
    DeploymentConfig,
    Hysteria2Config,
    Settings,
    TlsConfig,
)


def _setup_release(tmp_path: Path) -> tuple[Settings, Path]:
    releases_root = tmp_path / "releases"
    release_dir = releases_root / "rel-20261208"
    (release_dir / "server").mkdir(parents=True)
    (release_dir / "manifest.json").write_text('{"version": 1}\n', encoding="utf-8")
    (release_dir / "server" / "config.json").write_text(
        json.dumps({"inbounds": [{"type": "trojan"}, {"type": "hysteria2"}]}),
        encoding="utf-8",
    )
    (releases_root / "store" / "payload").mkdir(parents=True)

    config_root = tmp_path / "config"
    (config_root / "generated").mkdir(parents=True)
    release_info_path = config_root / "generated" / "release-info.json"
    artifacts.write_release_info(
        release_info_path,
        artifacts.ReleaseInfo(
            release_id="abc123",
            release_dir_name="rel-20261208",
            commit_sha="deadbeef",
            dirty=False,
            date="2026-12-08T00:00:00Z",
            upstream_version="1.14.3",
        ),
    )

    inventory_path = config_root / "inventory" / "fixture.yaml"
    inventory_path.parent.mkdir(parents=True)
    settings = Settings(
        sing_box_version="1.14.3",
        config_root=config_root,
        releases_root=releases_root,
        config_path=inventory_path,
        deployment=DeploymentConfig(
            host="vpn.example.com",
            ip="203.0.113.10",
            trojan_port=8443,
            hysteria2_port=58080,
            naive_port=9443,
            tls=TlsConfig(
                enabled=True,
                key_path="/etc/letsencrypt/live/vpn.example.com/privkey.pem",
                certificate_path="/etc/letsencrypt/live/vpn.example.com/fullchain.pem",
            ),
        ),
        hysteria2=Hysteria2Config(obfs_password="fixture-obfs"),
    )
    inventory_path.write_text(
        yaml.safe_dump(settings.model_dump(mode="json", by_alias=True, exclude_none=True)),
        encoding="utf-8",
    )

    sbm_bin = tmp_path / "sbm-musl"
    sbm_bin.write_bytes(b"\x7fELF-static-sbm")
    return settings, sbm_bin


def test_merge_preserved_secrets_keeps_existing_subscription_secret() -> None:
    incoming = yaml.safe_dump(
        {"web": {"subscription_secret": "new-local"}, "control_plane": {"port": 47071}}
    )
    existing = yaml.safe_dump({"web": {"subscription_secret": "server-existing"}})
    merged = yaml.safe_load(_merge_preserved_secrets(incoming, existing))
    assert merged["web"]["subscription_secret"] == "server-existing"
    assert merged["control_plane"]["port"] == 47071


def test_node_install_command_preserves_existing_db_synced_config() -> None:
    cmd = node_install_command(
        "/opt/sing-box-manager",
        "/opt/sing-box-manager/releases/rel-1/server",
        ("trojan",),
    )
    assert "--preserve-config" in cmd
    assert "/usr/local/etc/sing-box/config.json" in cmd


def test_deploy_ships_static_rust_sbm_without_remote_pixi_or_postgres(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings, sbm_bin = _setup_release(tmp_path)
    monkeypatch.setenv("SBM_RUST_BINARY", str(sbm_bin))

    remote_cmds: list[str] = []
    rsynced: list[str] = []

    monkeypatch.setattr(
        deploy.ssh,
        "multiplexed_session",
        lambda host: deploy.ssh.contextlib.nullcontext()
        if hasattr(deploy.ssh, "contextlib")
        else _null_ctx(),
    )
    monkeypatch.setattr(
        deploy,
        "_run_remote_command",
        lambda host, cmd, err, *, dry_run=False: remote_cmds.append(cmd),
    )
    monkeypatch.setattr(
        deploy,
        "_run_remote_stdout",
        lambda host, cmd, err: "",
    )
    monkeypatch.setattr(
        deploy,
        "_rsync_file",
        lambda transfer, options: rsynced.append(transfer.destination),
    )
    monkeypatch.setattr(
        deploy,
        "_rsync_directory",
        lambda transfer, options: rsynced.append(transfer.destination),
    )
    monkeypatch.setattr(
        deploy, "_install_managed_units", lambda *a, **k: remote_cmds.append("UNITS")
    )
    monkeypatch.setattr(
        deploy,
        "_update_nginx_upstream_port",
        lambda *a, **k: remote_cmds.append("NGINX_PORT"),
    )
    monkeypatch.setattr(
        deploy,
        "_install_nginx_log_redaction",
        lambda *a, **k: remote_cmds.append("NGINX_REDACT"),
    )

    deploy_release(
        hostname="vps-fixture",
        protocols=None,
        remote_root="/opt/sing-box-manager",
        settings=settings,
        options=DeployOptions(dry_run=False),
    )

    joined = "\n".join(remote_cmds)
    assert REMOTE_SBM_BINARY_PATH in joined
    assert f"{REMOTE_SBM_BINARY_PATH}.prev" in joined
    assert "sync --no-reload --sing-box" in joined
    assert "--config-file" in joined
    assert "systemctl restart sbm.service" in joined
    assert "http://127.0.0.1:47071/health/" in joined
    assert "NGINX_PORT" in remote_cmds
    assert "NGINX_REDACT" in remote_cmds
    assert "pixi install" not in joined
    assert "postgresql" not in joined
    assert "gunicorn" not in joined
    assert any(dest.endswith("/.sbm.bin.tmp") for dest in rsynced)

    # Order invariants: runtime.yaml before sing-box install, and `releases/current`
    # symlink flip AFTER `sbm.service` passes readiness + nginx sync.
    idx_runtime_cfg = next(
        i
        for i, c in enumerate(remote_cmds)
        if "runtime.yaml" in c and ".sbm-runtime-config.deploy.tmp" in c
    )
    idx_node_install = next(i for i, c in enumerate(remote_cmds) if "server-install.sh" in c)
    idx_sbm_restart = next(i for i, c in enumerate(remote_cmds) if "systemctl restart sbm.service" in c)
    idx_current_link = next(i for i, c in enumerate(remote_cmds) if "ln -sfn" in c)
    assert idx_runtime_cfg < idx_node_install
    assert idx_sbm_restart < idx_current_link


def test_deploy_fails_closed_when_legacy_control_plane_is_not_migrated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings, sbm_bin = _setup_release(tmp_path)
    monkeypatch.setenv("SBM_RUST_BINARY", str(sbm_bin))

    mutating_cmds: list[str] = []
    monkeypatch.setattr(
        deploy.ssh,
        "multiplexed_session",
        lambda host: _null_ctx(),
    )
    monkeypatch.setattr(
        deploy,
        "_run_remote_command",
        lambda host, cmd, err, *, dry_run=False: mutating_cmds.append(cmd),
    )
    monkeypatch.setattr(
        deploy,
        "_run_remote_stdout",
        lambda host, cmd, err: "NEED_MIGRATION",
    )

    with pytest.raises(DeploymentError, match="export-legacy-pg.sh") as exc_info:
        deploy_release(
            hostname="vps-fixture",
            protocols=None,
            remote_root="/opt/sing-box-manager",
            settings=settings,
            options=DeployOptions(dry_run=False),
        )
    from sing_box_manager.provision import LEGACY_UNITS

    for unit in LEGACY_UNITS:
        assert unit in str(exc_info.value)
    # Must stop before uploading binary or touching releases/current.
    assert not any("ln -sfn" in cmd or REMOTE_SBM_BINARY_PATH in cmd for cmd in mutating_cmds)


def test_resolve_local_rust_sbm_binary_rebuilds_default_even_if_stale_file_exists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SBM_RUST_BINARY", raising=False)
    target = tmp_path / deploy.LOCAL_RUST_SBM_RELATIVE_PATH
    target.parent.mkdir(parents=True)
    target.write_bytes(b"stale-binary")

    built: list[list[str]] = []
    monkeypatch.setattr(
        deploy,
        "_run_command",
        lambda argv, err: built.append(list(argv)),
    )

    resolved = deploy._resolve_local_rust_sbm_binary(tmp_path, DeployOptions(dry_run=False))
    assert resolved == target
    assert built == [["pixi", "run", "build-sbm-rust"]]


def test_bootstrap_and_skip_code_are_mutually_exclusive(tmp_path: Path) -> None:
    settings, _ = _setup_release(tmp_path)
    with pytest.raises(DeploymentError, match="cannot be combined"):
        deploy_release(
            hostname="vps-fixture",
            protocols=None,
            remote_root="/opt/sing-box-manager",
            settings=settings,
            options=DeployOptions(bootstrap=True, skip_code=True),
        )


from contextlib import nullcontext as _null_ctx  # noqa: E402
