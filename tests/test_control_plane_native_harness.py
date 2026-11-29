"""The native CI harness must fail closed outside CI and avoid SSH transport."""

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest


@pytest.fixture
def harness():
    path = (
        Path(__file__).resolve().parents[1] / "scripts/dev/test-control-plane-native.py"
    )
    spec = importlib.util.spec_from_file_location("native_foundation_smoke", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_native_harness_refuses_non_ci_execution(harness, monkeypatch):
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.delenv("SBM_CP_NATIVE_E2E", raising=False)
    with pytest.raises(RuntimeError, match="disposable GitHub runner"):
        harness.main()


def test_native_fixture_roundtrips_through_runtime_validation(harness, tmp_path):
    from sing_box_manager.settings import Settings

    config = tmp_path / "runtime.yaml"
    settings = harness.fixture_settings(config)
    loaded = Settings.from_dict(
        settings.model_dump(mode="json", by_alias=True, exclude={"config_path"}),
        config_path=config,
    )
    assert loaded.deployment.host == loaded.deployment.tls.server_name == "localhost"
    assert loaded.control_plane.secret_key
    assert loaded.control_plane.database_name == "sbm_native_smoke"
    assert not loaded.traffic_stats.enabled


def test_native_transport_uses_root_shell_for_input_redirection(harness, monkeypatch):
    calls = []
    monkeypatch.setattr(
        harness.subprocess, "run", lambda args, **kwargs: calls.append((args, kwargs))
    )
    harness.command("cat < /private/fixture.sql")
    assert calls == [
        (["sudo", "bash", "-eu", "-c", "cat < /private/fixture.sql"], {"check": True})
    ]


def test_native_harness_keeps_all_host_commands_local(harness, monkeypatch, tmp_path):
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("SBM_CP_NATIVE_E2E", "1")
    monkeypatch.setattr(sys, "path", sys.path.copy())
    monkeypatch.setattr(harness, "ROOT", tmp_path / "native")
    monkeypatch.setattr(harness.shutil, "which", lambda _name: "/fake/pixi")
    commands = []
    monkeypatch.setattr(harness, "command", commands.append)
    arguments = []

    def run(args, **_kwargs):
        arguments.append(args)
        assert args[0] != "ssh"
        status = 1 if "test" in args or "is-active" in args else 0
        return subprocess.CompletedProcess(args, status)

    def forbid_process(*_args, **_kwargs):
        pytest.fail("The native harness attempted an unmocked process")

    monkeypatch.setattr(harness.subprocess, "run", run)
    monkeypatch.setattr(harness.subprocess, "Popen", forbid_process)
    monkeypatch.setattr(
        harness.subprocess, "check_output", lambda *_args, **_kwargs: "1\n"
    )
    harness.main()
    assert any("--no-hard-links" in args for args in arguments)
    assert any(
        "XDG_CACHE_HOME=/var/cache/sbm-control-plane-smoke" in args
        for args in arguments
    )
    assert sum("control-plane --action health" in value for value in commands) == 4
    assert any("--preserve-config" in value for value in commands)
    assert any("--action sync-node" in value for value in commands)
    first_install = next(
        i for i, value in enumerate(commands) if "server-install.sh" in value
    )
    first_sync = next(
        i for i, value in enumerate(commands) if "--action sync-node" in value
    )
    assert first_install < first_sync
    assert any("native_only" in value for value in commands)
    assert any("48080/install.sh" in value and "200" in value for value in commands)
    assert any("48080/admin/" in value and "404" in value for value in commands)
    assert not any("sing-box-manager-web.service" in value for value in commands)
    assert not any("import-inventory" in value for value in commands)
    assert any("systemctl disable --now" in value for value in commands)
    assert any("postgresql-client" in value for value in commands)
