"""Tests for safely publishing the server's derived runtime config."""

from __future__ import annotations

import stat
from pathlib import Path

import pytest
import yaml

from sing_box_manager.remote_config import publish_runtime_config


def _write_yaml(path: Path, data: object, mode: int = 0o600) -> None:
    path.write_text(yaml.dump(data, sort_keys=False), encoding="utf-8")
    path.chmod(mode)


def test_publish_updates_config_but_preserves_subscription_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "runtime.yaml"
    staged = tmp_path / "runtime.staged.yaml"
    _write_yaml(
        target,
        {
            "web": {"subscription_secret": "server-sub-secret"},
            "control_plane": {"port": 47071},
        },
        mode=0o640,
    )
    _write_yaml(
        staged,
        {
            "web": {"subscription_secret": "new-local-sub-secret"},
            "control_plane": {"port": 47072},
        },
    )
    ownership: list[tuple[int, int]] = []
    monkeypatch.setattr(
        "sing_box_manager.remote_config.os.chown",
        lambda _path, uid, gid: ownership.append((uid, gid)),
    )

    publish_runtime_config(staged, target, tmp_path)

    published = yaml.safe_load(target.read_text(encoding="utf-8"))
    assert published["web"]["subscription_secret"] == "server-sub-secret"
    assert published["control_plane"]["port"] == 47072
    assert stat.S_IMODE(target.stat().st_mode) == 0o640
    assert ownership == [(target.stat().st_uid, target.stat().st_gid)]
    assert not staged.exists()


def test_publish_rejects_invalid_staged_config_without_touching_target(
    tmp_path: Path,
) -> None:
    target = tmp_path / "runtime.yaml"
    staged = tmp_path / "runtime.staged.yaml"
    original = "web:\n  subscription_secret: server-secret\n"
    target.write_text(original, encoding="utf-8")
    staged.write_text("- not\n- a\n- mapping\n", encoding="utf-8")

    with pytest.raises(ValueError, match="must be a mapping"):
        publish_runtime_config(staged, target, tmp_path)

    assert target.read_text(encoding="utf-8") == original


def test_a_new_config_is_readable_by_the_service_group(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "runtime.yaml"
    staged = tmp_path / "runtime.staged.yaml"
    _write_yaml(staged, {"web": {"subscription_secret": "local-secret"}})
    monkeypatch.setattr(
        "sing_box_manager.remote_config.os.chown", lambda *_args: None
    )

    publish_runtime_config(staged, target, tmp_path)

    assert stat.S_IMODE(target.stat().st_mode) == 0o640


def test_publish_redacts_secrets_on_yaml_parse_error(tmp_path: Path) -> None:
    target = tmp_path / "runtime.yaml"
    staged = tmp_path / "runtime.staged.yaml"
    secret = "super-secret-remote-config-token"
    target.write_text(
        f"web:\n  subscription_secret: {secret}\n  broken: [unterminated\n",
        encoding="utf-8",
    )
    _write_yaml(staged, {"web": {"subscription_secret": "new"}})

    with pytest.raises(ValueError, match=r"Invalid YAML syntax in runtime\.yaml") as exc:
        publish_runtime_config(staged, target, tmp_path)
    assert secret not in str(exc.value)
    assert exc.value.__cause__ is None
