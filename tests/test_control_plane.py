"""Fixture-only settings, lifecycle, and deployment checks."""

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import get_args

import pytest
import yaml
from pydantic import ValidationError

from sing_box_manager.cli import main
from sing_box_manager.control_plane import deployment, runner
from sing_box_manager.control_plane.database import provision_sql
from sing_box_manager.control_plane.runner import Action, normalize_action, run
from sing_box_manager.provision import _derive_remote_config
from sing_box_manager.remote_config import publish_runtime_config
from sing_box_manager.settings import (
    ControlPlaneSettings,
    Settings,
    load_runtime_inventory,
)


@pytest.mark.parametrize(
    "name",
    [
        "postgres",
        "template0",
        "template1",
        "x;DROP TABLE users",
        "../data",
        "MixedCase",
    ],
)
def test_rejects_unsafe_database_names(name):
    with pytest.raises(ValidationError):
        ControlPlaneSettings(database_name=name)
    with pytest.raises(ValidationError):
        provision_sql(name)


def test_control_plane_settings_validation():
    settings = Settings()
    assert "port" not in settings.web.model_dump()
    assert "host" not in settings.web.model_dump()
    assert "session_secret" not in settings.web.model_dump()
    assert "subscription_database_path" not in settings.web.model_dump()
    Settings(control_plane=ControlPlaneSettings(port=8080))
    with pytest.raises(ValidationError, match="must differ"):
        Settings(
            control_plane=ControlPlaneSettings(port=settings.control_plane.database_port)
        )
    with pytest.raises(ValidationError):
        ControlPlaneSettings.model_validate({"secret_key": "short"})
    with pytest.raises(ValidationError):
        ControlPlaneSettings(database_socket_dir=Path("relative"))
    with pytest.raises(ValidationError):
        ControlPlaneSettings.model_validate({"enabled": False})
    with pytest.raises(ValidationError):
        ControlPlaneSettings.model_validate({"authoritative": True})


@pytest.mark.parametrize(
    "settings",
    [
        Settings(),
        Settings(control_plane=ControlPlaneSettings(secret_key="fixture-key-" * 6)),
    ],
)
def test_unconfigured_operations_fail_before_loading_django(settings):
    with pytest.raises(ValueError, match="required"):
        run("migrate", settings)


@pytest.mark.parametrize("args", [["check"], ["--action", "check"]])
def test_control_plane_cli_requires_config(monkeypatch, args):
    monkeypatch.delenv("SBM_CONFIG", raising=False)
    with pytest.raises(SystemExit) as exc_info:
        main(["control-plane", *args])
    assert exc_info.value.code == 1


@pytest.mark.parametrize(
    ("alias", "canonical"),
    [
        ("createsuperuser", "create-admin"),
        ("sync", "sync-node"),
    ],
)
def test_action_aliases(alias, canonical):
    assert normalize_action(alias) == canonical
    assert normalize_action(canonical) == canonical


@pytest.mark.parametrize(
    "action",
    [action for action in get_args(Action) if action not in {"serve", "health"}],
)
def test_runner_normalizes_actions_before_django_dispatch(monkeypatch, action):
    import django

    calls = []
    settings = Settings(
        config_path=Path("/fixture/runtime.yaml"),
        control_plane=ControlPlaneSettings(secret_key="fixture-key-" * 6),
    )
    for name in ("SBM_CONFIG", "DJANGO_SETTINGS_MODULE", "PYTHONDONTWRITEBYTECODE"):
        monkeypatch.setenv(name, "fixture-original-value")
    monkeypatch.setattr(django, "setup", lambda: None)
    monkeypatch.setattr(
        runner,
        "_run_django_action",
        lambda action, runtime: calls.append((action, runtime)),
    )

    run(action, settings)

    assert calls == [(normalize_action(action), settings)]


@pytest.mark.parametrize("safe", [True, False])
def test_cli_reports_safe_sync_errors_but_hides_backend_details(tmp_path, monkeypatch, capsys, safe):
    path = tmp_path / "runtime.yaml"
    path.write_text("sing_box_version: 1.14.3\n")
    message = "Node start and service recovery failed." if safe else "fixture-backend-secret"

    def fail(*_):
        raise (runner.ControlPlaneError if safe else RuntimeError)(message)

    monkeypatch.setattr(runner, "run", fail)
    with pytest.raises(SystemExit) as result:
        main(["--config", str(path), "control-plane", "sync"])
    assert result.value.code == 1
    errors = capsys.readouterr().err
    assert (message in errors) == safe
    if not safe:
        assert "Check the configuration and local database" in errors


def test_remote_config_generates_and_preserves_separate_key(tmp_path, monkeypatch):
    inventory = load_runtime_inventory(
        Path(__file__).parents[1] / "config/inventory/example.yaml"
    )
    incoming = yaml.safe_load(_derive_remote_config(Settings(), inventory))
    key = incoming["control_plane"]["secret_key"]
    sub_secret = incoming["web"]["subscription_secret"]
    assert len(key) == 64
    assert key != sub_secret
    assert "session_secret" not in incoming["web"]
    assert "enabled" not in incoming["control_plane"]
    assert "authoritative" not in incoming["control_plane"]
    assert "trojan" not in incoming
    target = tmp_path / "runtime.yaml"
    staged = tmp_path / "staged.yaml"
    target.write_text(yaml.safe_dump(incoming))
    monkeypatch.setattr("sing_box_manager.remote_config.os.chown", lambda *_: None)
    for settings in (Settings(), Settings(control_plane=ControlPlaneSettings(port=47072))):
        staged.write_text(_derive_remote_config(settings, inventory))
        publish_runtime_config(staged, target, tmp_path)
        current = yaml.safe_load(target.read_text())
        assert current["control_plane"]["secret_key"] == key
        assert current["web"]["subscription_secret"] == sub_secret
        assert current["control_plane"]["port"] == settings.control_plane.port
        assert current["deployment"] == incoming["deployment"]
        assert current["hysteria2"] == incoming["hysteria2"]


def record_deployment(monkeypatch, *, fail_action=None):
    events = []
    monkeypatch.setattr(
        deployment, "_require_ubuntu_debian", lambda _: events.append(("os",))
    )
    monkeypatch.setattr(
        deployment,
        "_ssh_write",
        lambda _host, path, content, **kwargs: events.append(
            ("write", path, content, kwargs)
        ),
    )
    monkeypatch.setattr(
        deployment,
        "_install_unit",
        lambda _host, content, name, **kwargs: events.append(
            ("unit", name, content, kwargs)
        ),
    )

    def command(host, command, error, **kwargs):
        events.append(("command", command, kwargs))
        if fail_action and f"--action {fail_action}" in command:
            from sing_box_manager.deploy import DeploymentError

            raise DeploymentError(error)

    monkeypatch.setattr(deployment, "_ssh", command)
    return events


def test_deployment_provisions_migrates_starts_checks_and_syncs_node(monkeypatch):
    events = record_deployment(monkeypatch)
    deployment.deploy(
        "fixture-host",
        "/opt/sing-box-manager",
        Settings(),
    )
    wrapper = next(
        event for event in events if event[:2] == ("write", deployment.WRAPPER_PATH)
    )
    assert wrapper[2] == deployment.wrapper_script("/opt/sing-box-manager")
    assert wrapper[3] == {"mode": "0755", "dry_run": False}
    commands = [event[1] for event in events if event[0] == "command"]
    assert "postgresql-client" in commands[0]
    assert "ON_ERROR_STOP=1" in commands[1]
    assert "sudo -u sbm" in commands[2]
    assert "update_nginx_site_text" in commands[-1]
    assert "nginx -t" in commands[-1]
    assert not any("sing-box-manager-web.service" in command for command in commands)
    actions = [
        command.split("--action ", 1)[1].split()[0]
        for command in commands
        if "--action " in command
    ]
    assert actions == ["check", "collect-static", "migrate", "health", "sync-node"]
    collect_idx = next(
        i
        for i, event in enumerate(events)
        if event[0] == "command" and "--action collect-static" in event[1]
    )
    unit_idx = next(
        i
        for i, event in enumerate(events)
        if event[0] == "unit" and event[1] == "sing-box-manager-control-plane.service"
    )
    migrate_idx = next(
        i
        for i, event in enumerate(events)
        if event[0] == "command" and "--action migrate" in event[1]
    )
    assert collect_idx < unit_idx < migrate_idx
    units = [event[1] for event in events if event[0] == "unit"]
    assert units == [
        "sing-box-manager-control-plane.service",
        "sing-box-manager-sync.service",
        "sing-box-manager-sync.path",
    ]
    unit = next(event[2] for event in events if event[0] == "unit")
    assert "User=sbm\n" in unit
    assert "NoNewPrivileges=true\n" in unit
    assert "ProtectSystem=strict\n" in unit
    assert "PYTHONDONTWRITEBYTECODE=1" in unit
    assert "--action serve" in unit
    assert any("systemctl restart" in command for command in commands)


def test_update_nginx_site_text_routes_portal_and_hides_private_routes():
    original = (
        "server {\n"
        "    listen 443 ssl;\n"
        "    server_name vpn.example.com;\n"
        "\n"
        "    location / {\n"
        "        proxy_pass http://127.0.0.1:8080;\n"
        "    }\n"
        "}\n"
    )
    routed = deployment.update_nginx_site_text(original, 47071)
    assert "proxy_pass http://127.0.0.1:47071;" in routed
    assert "location = /admin { return 404; }" in routed
    assert "location ^~ /admin/ { return 404; }" in routed
    assert "location = /health/ { return 404; }" in routed
    assert "limit_req" not in routed
    assert "8080" not in routed
    assert deployment.update_nginx_site_text(routed, 47071) == routed
    rerouted = deployment.update_nginx_site_text(routed, 47072)
    assert "proxy_pass http://127.0.0.1:47072;" in rerouted
    assert "47071" not in rerouted


@pytest.mark.parametrize("failure", [None, "check", "reload"])
def test_nginx_route_changes_restore_site_on_check_or_reload_failure(tmp_path, failure):
    port = 47071
    python = tmp_path / deployment.REMOTE_PIXI_PYTHON_RELATIVE_PATH
    python.parent.mkdir(parents=True)
    python.symlink_to(sys.executable)
    site = tmp_path / "nginx-site"
    original = "server {\n    location / {\n    }\n}\n"
    site.write_text(original)
    site.chmod(0o640)
    for name, phase in (("nginx", "check"), ("systemctl", "reload")):
        script = tmp_path / name
        script.write_text(
            "#!/bin/sh\n"
            f'if [ "$FAIL_PHASE" = {phase} ] && [ ! -f "$FAILED_ONCE" ]; then\n'
            '  touch "$FAILED_ONCE"; exit 1\nfi\nexit 0\n'
        )
        script.chmod(0o755)
    result = subprocess.run(
        ["sh", "-c", deployment.nginx_route_script(str(tmp_path), str(site), port)],
        env={
            "PATH": f"{tmp_path}:{os.defpath}",
            "PYTHONPATH": str(Path(__file__).resolve().parents[1]),
            "FAIL_PHASE": failure or "",
            "FAILED_ONCE": str(tmp_path / "failed"),
        },
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == (1 if failure else 0), result.stderr
    assert site.read_text() == (original if failure else deployment.update_nginx_site_text(original, port))
    assert site.stat().st_mode & 0o777 == 0o640


def test_pause_node_sync_disables_watcher_and_waits_without_killing_sync(tmp_path, monkeypatch):
    events = record_deployment(monkeypatch)
    deployment.pause_node_sync("fixture-host")
    command = events[0][1]
    assert "timeout 60" in command
    assert f"stop {deployment.SYNC_SERVICE_NAME}" not in command
    for name, content in {
        "sudo": 'exec "$@"',
        "sleep": "exit 0",
        "systemctl": (
            'echo "$*" >> "$CALLS"\n'
            'if [ "$1" = show ]; then\n'
            '  if [ -f "$WAITED" ]; then echo inactive; else touch "$WAITED"; echo activating; fi\n'
            "fi"
        ),
    }.items():
        path = tmp_path / name
        path.write_text(f"#!/bin/sh\n{content}\n")
        path.chmod(0o755)
    calls = tmp_path / "calls"
    result = subprocess.run(
        ["sh", "-c", command],
        env={"PATH": f"{tmp_path}:{os.defpath}", "CALLS": str(calls), "WAITED": str(tmp_path / "waited")},
        capture_output=True, text=True, check=False, timeout=5,
    )
    assert result.returncode == 0, result.stderr
    lines = calls.read_text().splitlines()
    assert lines.index(f"disable --now {deployment.SYNC_PATH_NAME}") < lines.index(f"show -p ActiveState --value {deployment.SYNC_SERVICE_NAME}")
    assert lines.count(f"show -p ActiveState --value {deployment.SYNC_SERVICE_NAME}") == 2


def test_failed_migration_never_starts_control_plane(monkeypatch):
    from sing_box_manager.deploy import DeploymentError

    events = record_deployment(monkeypatch, fail_action="migrate")
    with pytest.raises(DeploymentError, match="migrate failed"):
        deployment.deploy(
            "fixture-host",
            "/opt/sing-box-manager",
            Settings(),
        )
    commands = [event[1] for event in events if event[0] == "command"]
    assert not any("systemctl restart" in cmd for cmd in commands)
    assert not any("systemctl enable" in cmd for cmd in commands)
    assert not any("--action health" in cmd for cmd in commands)
    assert not any(
        event[0] == "unit"
        and event[1] in {deployment.SYNC_SERVICE_NAME, deployment.SYNC_PATH_NAME}
        for event in events
    )


def test_dry_run_marks_every_mutating_step(monkeypatch):
    events = record_deployment(monkeypatch)
    deployment.deploy(
        "fixture-host",
        "/opt/sing-box-manager",
        Settings(),
        dry_run=True,
    )
    for event in events:
        if event[0] != "os":
            assert event[-1]["dry_run"] is True


@pytest.mark.parametrize(
    "config_override", [None, "", "/fixture/alternate config.yaml"]
)
def test_wrapper_executes_in_deploy_root_and_preserves_config(
    tmp_path, config_override
):
    root = tmp_path / 'manager \'with spaces $and "quotes"'
    python = root / ".pixi/envs/default/bin/python"
    python.parent.mkdir(parents=True)
    python.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        "print(json.dumps({'argv': sys.argv[1:], 'cwd': os.getcwd(), "
        "'config': os.environ['SBM_CONFIG'], "
        "'bytecode': os.environ['PYTHONDONTWRITEBYTECODE'], 'pid': os.getpid()}))\n"
        "sys.exit(7)\n"
    )
    python.chmod(0o755)
    wrapper = tmp_path / "sbm"
    wrapper.write_text(deployment.wrapper_script(str(root)))
    wrapper.chmod(0o755)
    env = {"PATH": os.defpath, "PYTHONDONTWRITEBYTECODE": "0"}
    if config_override is not None:
        env["SBM_CONFIG"] = config_override
    args = ["control-plane", "createsuperuser", "a b", "*", "$(exit 99)"]

    process = subprocess.Popen(
        [str(wrapper), *args],
        cwd=tmp_path,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    stdout, stderr = process.communicate(timeout=10)

    assert process.returncode == 7, stderr
    assert json.loads(stdout) == {
        "argv": ["-m", "sing_box_manager", *args],
        "cwd": str(root),
        "config": str(root / "config/inventory/runtime.yaml")
        if config_override is None
        else config_override,
        "bytecode": "1",
        "pid": process.pid,
    }
