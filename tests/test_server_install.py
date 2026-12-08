"""Run the node installer against a scratch filesystem and fake systemd only."""

import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def server_fixture(tmp_path: Path):
    root = tmp_path / "sysroot"
    package = tmp_path / "package"
    package.mkdir()
    (package / "lib").mkdir()
    for name in ("server-install.sh", "server-uninstall.sh", "sing-box.service"):
        shutil.copy2(ROOT / "scripts" / name, package / name)
    shutil.copy2(ROOT / "scripts/lib/ui.sh", package / "lib/ui.sh")
    # The actual script's filesystem paths and systemctl calls remain intact.
    # Only its root-user guard is bypassed in the scratch copy for rootless CI.
    script = package / "server-install.sh"
    script.write_text(
        script.read_text().replace("if [[ $EUID -ne 0 ]]; then", "if false; then")
    )
    (package / "config.json").write_text(
        json.dumps(
            {
                "inbounds": [
                    {"type": protocol, "tag": protocol}
                    for protocol in ("trojan", "hysteria2", "naive")
                ]
            }
        )
    )
    binary = package / "sing-box"
    binary.write_text('#!/usr/bin/env bash\n[[ "${CHECK_FAIL:-0}" != 1 ]]\n')
    binary.chmod(0o755)
    units = root / "etc/systemd/system"
    units.mkdir(parents=True)
    (units / "sing-box.service").write_text("old-unit")
    (units / "sing-box-manager-control-plane.service").write_text(
        "portal must survive"
    )
    old_binary = root / "usr/local/bin/sing-box"
    old_binary.parent.mkdir(parents=True)
    old_binary.write_text("old-binary")
    old_config = root / "usr/local/etc/sing-box/config.json"
    old_config.parent.mkdir(parents=True)
    old_config.write_text("old-config")
    state = tmp_path / "systemd.json"
    state.write_text(
        json.dumps(
            {
                "active": ["sing-box.service"],
                "enabled": ["sing-box.service"],
                "calls": [],
            }
        )
    )
    tools = tmp_path / "tools"
    tools.mkdir()
    fake = tools / "systemctl"
    fake.write_text(f"""#!{sys.executable}
import json, os, sys
from pathlib import Path
path = Path(os.environ['SYSTEMD_STATE'])
state = json.loads(path.read_text())
args = sys.argv[1:]
state['calls'].append(args)
status = 0
verb, unit = args[0], args[-1]
if verb in ('is-active', 'is-enabled'):
    status = 0 if unit in state['active' if verb == 'is-active' else 'enabled'] else 1
elif verb == 'stop':
    state['active'] = [name for name in state['active'] if name != unit]
elif verb == 'disable':
    state['enabled'] = [name for name in state['enabled'] if name != unit]
elif verb == 'enable':
    state['enabled'] = sorted(set(state['enabled'] + [unit]))
elif verb == 'restart':
    count = state.get('restart_count', 0) + 1
    state['restart_count'] = count
    state.setdefault('configs', []).append((Path(os.environ['SBM_SERVER_ROOT']) / 'usr/local/etc/sing-box/config.json').read_text())
    if count == 1 and os.environ.get('START_FAIL') == '1':
        status = 1
    elif count > 1 and os.environ.get('ROLLBACK_FAIL') == '1':
        status = 1
    else:
        state['active'] = sorted(set(state['active'] + [unit]))
path.write_text(json.dumps(state))
sys.exit(status)
""")
    fake.chmod(0o755)
    env = {
        **os.environ,
        "PATH": f"{tools}:{os.environ['PATH']}",
        "SBM_SERVER_ROOT": str(root),
        "SYSTEMD_STATE": str(state),
    }
    return root, package, state, env


def run_installer(fixture, *args, **overrides):
    _root, package, _state, env = fixture
    return subprocess.run(
        ["bash", str(package / "server-install.sh"), *args],
        env={**env, **overrides},
        capture_output=True,
        text=True,
        check=False,
    )


def test_installer_installs_single_unit_and_keeps_the_portal(
    server_fixture,
) -> None:
    root, package, state, _env = server_fixture
    result = run_installer(server_fixture)
    assert result.returncode == 0, result.stderr
    installed = json.loads(state.read_text())
    assert installed["active"] == ["sing-box.service"]
    assert installed["enabled"] == ["sing-box.service"]
    units = root / "etc/systemd/system"
    assert (units / "sing-box.service").read_text() == (
        package / "sing-box.service"
    ).read_text()
    assert (
        units / "sing-box-manager-control-plane.service"
    ).read_text() == "portal must survive"
    config = root / "usr/local/etc/sing-box/config.json"
    assert len(json.loads(config.read_text())["inbounds"]) == 3
    assert config.stat().st_mode & 0o777 == 0o600
    assert (root / "etc/sysctl.d/99-sing-box-hysteria2.conf").exists()
    # Reinstall must restart the single unit, not leave it running old code.
    assert run_installer(server_fixture).returncode == 0
    assert json.loads(state.read_text())["active"] == ["sing-box.service"]


@pytest.mark.parametrize("failure", ["CHECK_FAIL", "START_FAIL"])
def test_installer_failure_preserves_previous_files_and_service_state(
    server_fixture, failure: str
) -> None:
    root, _package, state, _env = server_fixture
    result = run_installer(server_fixture, **{failure: "1"})
    assert result.returncode != 0
    installed = json.loads(state.read_text())
    assert installed["active"] == ["sing-box.service"]
    assert installed["enabled"] == ["sing-box.service"]
    assert (root / "usr/local/bin/sing-box").read_text() == "old-binary"
    assert (root / "usr/local/etc/sing-box/config.json").read_text() == "old-config"
    assert (root / "etc/systemd/system/sing-box.service").read_text() == "old-unit"
    if failure == "CHECK_FAIL":
        assert not any(
            call[0] in {"stop", "disable", "restart"} for call in installed["calls"]
        )


def test_fresh_install_failure_removes_partially_installed_files(
    server_fixture,
) -> None:
    root, _package, state, _env = server_fixture
    (root / "usr/local/bin/sing-box").unlink()
    (root / "usr/local/etc/sing-box/config.json").unlink()
    (root / "etc/systemd/system/sing-box.service").unlink()
    state.write_text(json.dumps({"active": [], "enabled": [], "calls": []}))

    result = run_installer(server_fixture, START_FAIL="1")

    assert result.returncode != 0
    installed = json.loads(state.read_text())
    assert installed["active"] == []
    assert installed["enabled"] == []
    assert not (root / "usr/local/bin/sing-box").exists()
    assert not (root / "usr/local/etc/sing-box/config.json").exists()
    assert not (root / "etc/systemd/system/sing-box.service").exists()


def test_failed_rollback_retains_private_recovery_files(server_fixture) -> None:
    root, _package, _state, _env = server_fixture
    result = run_installer(
        server_fixture, START_FAIL="1", ROLLBACK_FAIL="1", LC_ALL="C"
    )
    assert result.returncode != 0
    recovery = list((root / "usr/local/etc/sing-box").glob(".install.*"))
    assert len(recovery) == 1
    assert recovery[0].stat().st_mode & 0o777 == 0o700
    assert (recovery[0] / "binary.old").read_text() == "old-binary"
    assert (recovery[0] / "config.old").read_text() == "old-config"
    assert (recovery[0] / "unit.old").read_text() == "old-unit"
    assert "recovery files retained" in result.stdout + result.stderr


@pytest.mark.parametrize("args", [[], ["-p", "trojan"]])
def test_installer_accepts_packages_without_an_unused_naive_inbound(
    server_fixture, args
) -> None:
    root, package, state, _env = server_fixture
    source = package / "config.json"
    config = json.loads(source.read_text())
    config["inbounds"] = [
        entry for entry in config["inbounds"] if entry["type"] != "naive"
    ]
    source.write_text(json.dumps(config))
    result = run_installer(server_fixture, *args)
    assert result.returncode == 0, result.stderr
    installed = json.loads((root / "usr/local/etc/sing-box/config.json").read_text())
    assert [entry["type"] for entry in installed["inbounds"]] == (
        ["trojan"] if args else ["trojan", "hysteria2"]
    )
    assert json.loads(state.read_text())["active"] == ["sing-box.service"]


@pytest.mark.parametrize("args", [["-p", "naive"], ["-p", "trojan", "-p", "naive"]])
def test_explicit_missing_naive_selection_fails_before_changing_services(
    server_fixture, args
) -> None:
    root, package, state, _env = server_fixture
    source = package / "config.json"
    config = json.loads(source.read_text())
    config["inbounds"] = [
        entry for entry in config["inbounds"] if entry["type"] != "naive"
    ]
    source.write_text(json.dumps(config))
    result = run_installer(server_fixture, *args)
    assert result.returncode != 0
    assert "Selected protocol missing from server config: naive" in result.stderr
    assert json.loads(state.read_text())["calls"] == []
    assert (root / "usr/local/bin/sing-box").read_text() == "old-binary"
    assert (root / "usr/local/etc/sing-box/config.json").read_text() == "old-config"
    assert (root / "etc/systemd/system/sing-box.service").read_text() == "old-unit"


def test_node_install_command_preserves_existing_database_config(
    server_fixture, tmp_path
) -> None:
    from sing_box_manager.deploy import node_install_command

    root, package, state, env = server_fixture
    deploy_root = tmp_path / "deployed root"
    scripts = deploy_root / "scripts"
    shutil.copytree(package, scripts)
    # An old release's installer does not support config preservation.
    (package / "server-install.sh").write_text("#!/bin/sh\nexit 99\n")
    config = root / "usr/local/etc/sing-box/config.json"
    expected = {
        "inbounds": [
            {
                "type": "trojan",
                "users": [{"name": "db_only", "password": "fixture-db-secret"}],
            }
        ]
    }
    config.write_text(json.dumps(expected))
    command = node_install_command(str(deploy_root), str(package), [])
    assert "/usr/local/etc/sing-box/config.json" in command
    assert "--preserve-config" in command
    sandboxed = command.replace(
        "/usr/local/etc/sing-box/config.json",
        shlex.quote(str(config)),
    )
    for _ in range(2):
        result = subprocess.run(
            ["bash", "-c", sandboxed],
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        assert json.loads(config.read_text()) == expected
    restarted_configs = json.loads(state.read_text())["configs"]
    assert all(json.loads(value) == expected for value in restarted_configs)


def test_node_install_command_runs_initial_installer_when_config_is_absent(
    server_fixture, tmp_path
) -> None:
    from sing_box_manager.deploy import node_install_command

    root, package, _state, env = server_fixture
    deploy_root = tmp_path / "deployed"
    deploy_root.mkdir()
    config = root / "usr/local/etc/sing-box/config.json"
    config.unlink()
    command = node_install_command(str(deploy_root), str(package), [])
    sandboxed = command.replace(
        "/usr/local/etc/sing-box/config.json",
        shlex.quote(str(config)),
    )
    result = subprocess.run(
        ["bash", "-c", sandboxed],
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(config.read_text()) == json.loads(
        (package / "config.json").read_text()
    )


@pytest.mark.parametrize("args", [[], ["-p", "trojan"]])
def test_preservation_never_falls_back_to_packaged_users(server_fixture, args):
    root, _package, state, _env = server_fixture
    config = root / "usr/local/etc/sing-box/config.json"
    config.unlink()
    result = run_installer(server_fixture, "--preserve-config", *args)
    assert result.returncode != 0
    assert not config.exists()
    assert json.loads(state.read_text())["calls"] == []


def test_preservation_check_failure_leaves_live_config_and_service_unchanged(
    server_fixture,
):
    root, _package, state, _env = server_fixture
    config = root / "usr/local/etc/sing-box/config.json"
    expected = {"inbounds": [{"type": "trojan", "users": []}]}
    config.write_text(json.dumps(expected))
    result = run_installer(server_fixture, "--preserve-config", CHECK_FAIL="1")
    assert result.returncode != 0
    assert json.loads(config.read_text()) == expected
    assert json.loads(state.read_text())["calls"] == []


def test_installer_waits_for_node_sync_lock(server_fixture):
    import fcntl
    import time

    root, package, state, env = server_fixture
    config = root / "usr/local/etc/sing-box/config.json"
    tools = Path(env["PATH"].split(":")[0])
    ready = tools / "waiting"
    real_flock = shutil.which("flock")
    (tools / "flock").write_text(
        f'#!/bin/sh\ntouch "{ready}"\nexec "{real_flock}" "$@"\n'
    )
    (tools / "flock").chmod(0o755)
    with (config.parent / ".sync.lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        process = subprocess.Popen(
            ["bash", str(package / "server-install.sh"), "--preserve-config"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            deadline = time.monotonic() + 10
            while (
                not ready.exists()
                and process.poll() is None
                and time.monotonic() < deadline
            ):
                time.sleep(0.01)
            assert ready.exists()
            assert json.loads(state.read_text())["calls"] == []
            updated = {"inbounds": [{"type": "trojan", "users": []}]}
            config.write_text(json.dumps(updated))
            fcntl.flock(lock, fcntl.LOCK_UN)
            _, errors = process.communicate(timeout=15)
            assert process.returncode == 0, errors
            assert json.loads(config.read_text()) == updated
        finally:
            if process.poll() is None:
                process.kill()
            process.wait()


def test_installer_selects_exactly_the_requested_protocol_set(server_fixture) -> None:
    root, _package, _state, _env = server_fixture
    result = run_installer(server_fixture, "-p", "naive", "-p", "trojan")
    assert result.returncode == 0, result.stderr
    config = json.loads((root / "usr/local/etc/sing-box/config.json").read_text())
    assert [entry["type"] for entry in config["inbounds"]] == ["trojan", "naive"]
    assert not (root / "etc/sysctl.d/99-sing-box-hysteria2.conf").exists()


def test_installer_config_file_flag_replaces_legacy_config_atomically(
    server_fixture, tmp_path
) -> None:
    root, _package, _state, _env = server_fixture
    old_cfg = root / "usr/local/etc/sing-box/config.json"
    old_cfg.write_text(json.dumps({"experimental": {"v2ray_api": {"listen": "127.0.0.1:19080"}}}))

    staged = tmp_path / "native-api-config.json"
    native_cfg = {
        "inbounds": [{"type": "trojan", "users": [{"name": "trojan:alice", "password": "pw"}]}],
        "services": [{"type": "api", "listen": "127.0.0.1", "listen_port": 19090}],
    }
    staged.write_text(json.dumps(native_cfg))

    result = run_installer(server_fixture, "--config-file", str(staged))
    assert result.returncode == 0, result.stderr
    assert json.loads(old_cfg.read_text()) == native_cfg
