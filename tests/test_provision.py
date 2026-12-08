"""Tests for VPS provisioning and hardened Rust `sbm` systemd unit generation."""

from __future__ import annotations

import yaml

from sing_box_manager.provision import (
    LEGACY_UNITS,
    NGINX_LOG_CONFIG,
    SBM_SERVICE_NAME,
    SBM_SYNC_PATH_NAME,
    SBM_SYNC_SERVICE_NAME,
    _configure_ufw,
    _derive_remote_config,
    _install_nginx_site,
    _sbm_service_unit,
    _sbm_sync_path_unit,
    _sbm_sync_service_unit,
    install_managed_units,
    nginx_log_redaction_script,
    nginx_upstream_port_script,
)
from sing_box_manager.settings import (
    DeploymentConfig,
    Hysteria2Config,
    RuntimeInventory,
    Settings,
    TlsConfig,
    TrafficStatsSettings,
)


def _sample_settings() -> tuple[Settings, RuntimeInventory]:
    deployment = DeploymentConfig(
        host="vpn.example.com",
        ip="203.0.113.10",
        trojan_port=8443,
        hysteria2_port=58080,
        hysteria2_port_range="20000:50000",
        naive_port=9443,
        tls=TlsConfig(
            enabled=True,
            key_path="/etc/letsencrypt/live/vpn.example.com/privkey.pem",
            certificate_path="/etc/letsencrypt/live/vpn.example.com/fullchain.pem",
        ),
    )
    hysteria2 = Hysteria2Config(obfs_password="fixture-obfs-password")
    settings = Settings(
        sing_box_version="1.14.3",
        traffic_stats=TrafficStatsSettings(enabled=True, billing_day=5),
        deployment=deployment,
        hysteria2=hysteria2,
    )
    inventory = RuntimeInventory(deployment=deployment, hysteria2=hysteria2)
    return settings, inventory


def test_derived_remote_config_has_no_django_postgres_or_kiwivm_keys() -> None:
    settings, inventory = _sample_settings()
    data = yaml.safe_load(_derive_remote_config(settings, inventory))
    assert "vps_info" not in data
    assert "secret_key" not in data["control_plane"]
    assert "database_name" not in data["control_plane"]
    assert "api_listen" not in data["traffic_stats"]
    assert data["traffic_stats"]["billing_day"] == 5
    assert data["releases_root"] == str(settings.releases_root)
    assert data["web"]["subscription_secret"]
    Settings.model_validate(data)


def test_sbm_service_unit_adds_custom_database_directory_to_read_write_paths(
    tmp_path,
) -> None:
    settings, _ = _sample_settings()
    custom_db = tmp_path / "custom-state" / "sbm.db"
    custom = settings.model_copy(
        update={
            "traffic_stats": settings.traffic_stats.model_copy(
                update={"database_path": custom_db}
            )
        }
    )
    unit = _sbm_service_unit("/opt/sing-box-manager", custom)
    assert f"ReadWritePaths=/var/lib/sing-box-manager {custom_db.parent}" in unit

    # Relative database_path must resolve against remote_root for systemd ReadWritePaths.
    rel = settings.model_copy(
        update={
            "traffic_stats": settings.traffic_stats.model_copy(
                update={"database_path": custom_db.parent.relative_to(tmp_path) / "sbm.db"}
            )
        }
    )
    rel_unit = _sbm_service_unit("/opt/sing-box-manager", rel)
    assert "ReadWritePaths=/var/lib/sing-box-manager /opt/sing-box-manager/custom-state" in rel_unit


def test_nginx_upstream_port_script_updates_port_preserving_certbot_tls(
    tmp_path,
) -> None:
    import subprocess

    site = tmp_path / "site.conf"
    original = (
        "server {\n"
        "    listen 443 ssl;\n"
        "    ssl_certificate /etc/letsencrypt/live/vpn.example.com/fullchain.pem;\n"
        "    location / {\n"
        "        proxy_pass http://127.0.0.1:47071;\n"
        "    }\n"
        "}\n"
    )
    site.write_text(original, encoding="utf-8")
    script = nginx_upstream_port_script(str(site), 48080, upstream_host="::1")
    sandbox = script.replace("nginx -t", "true").replace("systemctl reload nginx", "true")
    result = subprocess.run(["sh", "-c", sandbox], capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr
    updated = site.read_text(encoding="utf-8")
    assert "proxy_pass http://[::1]:48080;" in updated
    assert "ssl_certificate /etc/letsencrypt/live/vpn.example.com/fullchain.pem;" in updated

    # Reload failure must restore the previous site config on disk.
    site.write_text(original, encoding="utf-8")
    fail_script = nginx_upstream_port_script(str(site), 49090)
    fail_sandbox = fail_script.replace("nginx -t", "true").replace(
        "systemctl reload nginx", "false"
    )
    fail_res = subprocess.run(["sh", "-c", fail_sandbox], capture_output=True, text=True, check=False)
    assert fail_res.returncode != 0
    assert site.read_text(encoding="utf-8") == original


def test_rust_sbm_systemd_units_preserve_privilege_separation() -> None:
    sbm_unit = _sbm_service_unit("/opt/sing-box-manager")
    sync_path = _sbm_sync_path_unit()
    sync_svc = _sbm_sync_service_unit("/opt/sing-box-manager")

    assert "User=sbm" in sbm_unit
    assert "ExecStart=/usr/local/bin/sbm --config /opt/sing-box-manager/config/inventory/runtime.yaml serve" in sbm_unit
    assert "NoNewPrivileges=true" in sbm_unit
    assert "ProtectSystem=strict" in sbm_unit
    assert "ReadWritePaths=/var/lib/sing-box-manager" in sbm_unit
    assert "pixi" not in sbm_unit
    assert "python" not in sbm_unit

    assert "PathChanged=/var/lib/sing-box-manager/node-sync.trigger" in sync_path
    assert f"Unit={SBM_SYNC_SERVICE_NAME}" in sync_path
    assert "User=root" in sync_svc
    assert "ExecStart=/usr/local/bin/sbm --config /opt/sing-box-manager/config/inventory/runtime.yaml sync" in sync_svc


def test_install_managed_units_writes_rust_units_and_retires_legacy_units(
    monkeypatch,
) -> None:
    settings, _ = _sample_settings()
    written: dict[str, str] = {}
    commands: list[str] = []

    monkeypatch.setattr(
        "sing_box_manager.provision._ssh_write",
        lambda host, path, content, **kw: written.setdefault(path, content),
    )
    monkeypatch.setattr(
        "sing_box_manager.provision._ssh",
        lambda host, cmd, err, **kw: commands.append(cmd),
    )

    install_managed_units("vps-host", "/opt/sing-box-manager", settings)

    assert f"/etc/systemd/system/{SBM_SERVICE_NAME}" in written
    assert f"/etc/systemd/system/{SBM_SYNC_PATH_NAME}" in written
    assert f"/etc/systemd/system/{SBM_SYNC_SERVICE_NAME}" in written
    assert "/etc/systemd/system/certbot-renew.timer" in written
    assert len(commands) == 1
    for legacy in LEGACY_UNITS:
        assert legacy in commands[0]
    assert f"systemctl enable --now {SBM_SERVICE_NAME}" in commands[0]
    assert f"systemctl enable --now {SBM_SYNC_PATH_NAME}" in commands[0]


def test_nginx_site_hides_health_and_redacts_tokens(monkeypatch) -> None:
    written: dict[str, str] = {}
    monkeypatch.setattr(
        "sing_box_manager.provision._ssh_write",
        lambda host, path, content, **kw: written.setdefault(path, content),
    )
    monkeypatch.setattr("sing_box_manager.provision._ssh", lambda *a, **k: None)

    _install_nginx_site("vps-host", "vpn.example.com", 47071, dry_run=False)
    site = written["/etc/nginx/sites-available/sing-box-manager.conf"]
    assert "location = /health/ { return 404; }" in site
    assert "proxy_pass http://127.0.0.1:47071;" in site
    assert "/sub/[token]" in NGINX_LOG_CONFIG
    script = nginx_log_redaction_script(
        "/etc/nginx/sites-available/sing-box-manager.conf",
        "/etc/nginx/conf.d/sing-box-manager-log.conf",
    )
    assert "nginx -t" in script


def test_ufw_opens_ports_and_port_hopping_range(monkeypatch) -> None:
    _, inventory = _sample_settings()
    calls: list[str] = []
    monkeypatch.setattr(
        "sing_box_manager.provision._ssh",
        lambda host, cmd, err, **kw: calls.append(cmd),
    )
    _configure_ufw("vps-host", inventory.deployment, dry_run=False)
    assert len(calls) == 1
    assert "8443/tcp" in calls[0]
    assert "58080/udp" in calls[0]
    assert "20000:50000/udp" in calls[0]
