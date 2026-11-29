"""Tests for release artifact helper utilities."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from sing_box_manager.release import artifacts
from sing_box_manager.settings import Settings


def test_resolve_release_dir_falls_back_to_legacy_versioned_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = Settings(sing_box_version="1.12.24")
    monkeypatch.setattr(artifacts, "PROJECT_ROOT", tmp_path)

    assert artifacts.resolve_release_dir(settings) == (
        tmp_path / "releases" / "sing-box-v1.12.24"
    )


def test_resolve_release_dir_prefers_persisted_release_info(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = Settings(sing_box_version="1.12.24")
    monkeypatch.setattr(artifacts, "PROJECT_ROOT", tmp_path)
    artifacts.write_release_info(
        tmp_path / settings.release_info_path,
        artifacts.ReleaseInfo(
            release_dir_name="20260401-9237d372_dirty",
            commit_sha="9237d372",
            dirty=True,
            date="20260401",
            upstream_version="1.12.24",
        ),
    )

    assert artifacts.resolve_release_dir(settings) == (
        tmp_path / "releases" / "20260401-9237d372_dirty"
    )


def test_resolve_deployment_host_reads_persisted_value(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = Settings(sing_box_version="1.12.24")
    monkeypatch.setattr(artifacts, "PROJECT_ROOT", tmp_path)
    artifacts.write_release_info(
        tmp_path / settings.release_info_path,
        artifacts.ReleaseInfo(
            release_dir_name="20260401-9237d372_dirty",
            commit_sha="9237d372",
            dirty=True,
            date="20260401",
            upstream_version="1.12.24",
            deployment_host="vpn.example.com",
        ),
    )

    assert artifacts.resolve_deployment_host(settings) == "vpn.example.com"


def test_build_release_info_uses_git_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class FrozenDatetime:
        @classmethod
        def now(cls):
            class _Now:
                def strftime(self, format_string: str) -> str:
                    assert format_string == "%Y%m%d"
                    return "20260401"

            return _Now()

    commands: list[list[str]] = []

    def fake_run(command: list[str], **kwargs) -> subprocess.CompletedProcess[str]:
        commands.append(command)
        assert kwargs["cwd"] == tmp_path
        if command == ["git", "rev-parse", "--short=8", "HEAD"]:
            return subprocess.CompletedProcess(command, 0, stdout="9237d372\n")
        if command == ["git", "status", "--short"]:
            return subprocess.CompletedProcess(command, 0, stdout=" M README.md\n")
        raise AssertionError(f"Unexpected command: {command}")

    monkeypatch.setattr(artifacts, "datetime", FrozenDatetime)
    monkeypatch.setattr(artifacts.subprocess, "run", fake_run)

    release_info = artifacts.build_release_info("1.12.24", project_root=tmp_path)

    assert release_info == artifacts.ReleaseInfo(
        release_dir_name="20260401-9237d372_dirty",
        commit_sha="9237d372",
        dirty=True,
        date="20260401",
        upstream_version="1.12.24",
    )
    assert commands == [
        ["git", "rev-parse", "--short=8", "HEAD"],
        ["git", "status", "--short"],
    ]


def test_write_release_info_persists_upstream_version(tmp_path: Path) -> None:
    from sing_box_manager.release.artifacts import (
        ReleaseInfo,
        read_release_info,
        write_release_info,
    )

    release_info_path = tmp_path / "config" / "generated" / "release-info.json"
    release_info = ReleaseInfo(
        release_dir_name="20260401-9237d372",
        commit_sha="9237d372",
        dirty=False,
        date="20260401",
        upstream_version="1.12.24",
    )

    write_release_info(release_info_path, release_info)

    assert json.loads(release_info_path.read_text(encoding="utf-8")) == {
        "release_dir_name": "20260401-9237d372",
        "commit_sha": "9237d372",
        "dirty": False,
        "date": "20260401",
        "upstream_version": "1.12.24",
    }
    assert read_release_info(release_info_path) == release_info


def test_release_info_round_trips_client_build_id(tmp_path: Path) -> None:
    client_build_id = "d" * 64
    release_info = artifacts.ReleaseInfo(
        release_dir_name="rel-cafebabe1234",
        commit_sha="9237d372",
        dirty=False,
        date="20260401",
        upstream_version="1.13.19",
        release_id="c" * 64,
        client_build_id=client_build_id,
    )
    path = tmp_path / "release-info.json"

    artifacts.write_release_info(path, release_info)

    assert artifacts.read_release_info(path).client_build_id == client_build_id


def test_deployment_info_round_trips(tmp_path: Path) -> None:
    deployment_info = artifacts.DeploymentInfo(
        release_id="c" * 64,
        commit_sha="9237d372",
        dirty=False,
        deployed_at="2026-08-24T09:30:00Z",
        client_build_id="d" * 64,
    )
    path = tmp_path / "deployment-info.json"

    artifacts.write_deployment_info(path, deployment_info)

    assert artifacts.read_deployment_info(path) == deployment_info
