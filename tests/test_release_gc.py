"""Tests for reclaiming space from old releases and the shared store.

The failure that matters here is deleting a payload a retained release still
points at. That would be silent -- the release directory would still look
complete, and only a deploy or download would discover the broken symlink -- so
the tests below check what survives, not just what goes away.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from sing_box_manager.release import artifacts
from sing_box_manager.release.artifacts import ReleaseInfo, write_release_info
from sing_box_manager.release.gc import GarbageCollectionError, collect_garbage
from sing_box_manager.release.manifest import (
    MANIFEST_FILENAME,
    Manifest,
    Member,
)
from sing_box_manager.release.store import STORE_DIR_NAME, Store
from sing_box_manager.settings import Settings


def _write_release(
    releases_root: Path,
    seed: str,
    *,
    upstream_version: str = "1.0.0",
    payload_digest: str | None = None,
    manifest_version: int | None = None,
    mtime: int = 0,
) -> tuple[Path, str]:
    digest = payload_digest if payload_digest is not None else seed[0] * 64
    manifest_kwargs: dict[str, object] = {
        "upstream_version": upstream_version,
        "server_members": (
            Member(
                arcname="config.json",
                mode=0o600,
                size=len(seed),
                sha256=seed[0] * 64,
                src="server/config.json",
            ),
        ),
        "payload_digests": (digest,),
    }
    if manifest_version is not None:
        manifest_kwargs["manifest_version"] = manifest_version
    manifest = Manifest(**manifest_kwargs)  # ty: ignore[invalid-argument-type]
    release_dir = releases_root / f"rel-{manifest.release_id[:12]}"
    release_dir.mkdir(parents=True, exist_ok=True)
    (release_dir / MANIFEST_FILENAME).write_text(manifest.to_json(), encoding="utf-8")
    (release_dir / "filler").write_bytes(b"x" * 1000)

    store = Store(releases_root / STORE_DIR_NAME)
    payload = store.payload_dir / digest
    payload.mkdir(parents=True, exist_ok=True)
    (payload / "sing-box").write_bytes(b"binary")

    if mtime:
        os.utime(release_dir, (mtime, mtime))
    return release_dir, digest


def _settings(tmp_path: Path) -> Settings:
    return Settings(
        sing_box_version="1.0.0",
        config_root=tmp_path / "config",
        releases_root=tmp_path / "releases",
    )


def _set_active(tmp_path: Path, settings: Settings, release_dir: Path) -> None:
    write_release_info(
        Path(settings.release_info_path),
        ReleaseInfo(
            release_dir_name=release_dir.name,
            commit_sha="9237d372",
            dirty=False,
            date="20260401",
            upstream_version="1.0.0",
        ),
    )


@pytest.fixture(autouse=True)
def _project_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(artifacts, "PROJECT_ROOT", tmp_path)


def test_the_newest_releases_and_their_store_entries_survive(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    releases_root = tmp_path / "releases"
    old, old_digest = _write_release(releases_root, "a", mtime=1_000)
    new, new_digest = _write_release(releases_root, "b", mtime=2_000)

    result = collect_garbage(settings, keep=1)

    assert result.kept_releases == (new.name,)
    assert result.removed_releases == (old.name,)
    assert result.removed_store_entries == (old_digest,)
    assert not old.exists()
    assert new.exists()

    store = Store(releases_root / STORE_DIR_NAME)
    assert (store.payload_dir / new_digest / "sing-box").is_file()
    assert not (store.payload_dir / old_digest).exists()


def test_the_active_release_survives_however_old_it_is(tmp_path: Path) -> None:
    """Collecting the release the portal is serving would take the portal down."""
    settings = _settings(tmp_path)
    releases_root = tmp_path / "releases"
    old, old_digest = _write_release(releases_root, "a", mtime=1_000)
    _write_release(releases_root, "b", mtime=2_000)
    _write_release(releases_root, "c", mtime=3_000)
    _set_active(tmp_path, settings, old)

    result = collect_garbage(settings, keep=1)

    assert old.name in result.kept_releases
    assert old.exists()
    store = Store(releases_root / STORE_DIR_NAME)
    assert (store.payload_dir / old_digest / "sing-box").is_file()


def test_a_payload_shared_with_a_retained_release_is_not_collected(
    tmp_path: Path,
) -> None:
    """Two releases of the same upstream version point at one 58 MB binary."""
    settings = _settings(tmp_path)
    releases_root = tmp_path / "releases"
    digest = "d" * 64
    old, _ = _write_release(releases_root, "a", payload_digest=digest, mtime=1_000)
    _write_release(releases_root, "b", payload_digest=digest, mtime=2_000)

    collect_garbage(settings, keep=1)

    assert not old.exists()
    store = Store(releases_root / STORE_DIR_NAME)
    assert (store.payload_dir / digest / "sing-box").is_file()


def test_an_extracted_upstream_tree_for_a_dropped_version_is_pruned(
    tmp_path: Path,
) -> None:
    settings = _settings(tmp_path)
    releases_root = tmp_path / "releases"
    _write_release(releases_root, "a", upstream_version="1.0.0", mtime=1_000)
    _write_release(releases_root, "b", upstream_version="1.1.0", mtime=2_000)

    store = Store(releases_root / STORE_DIR_NAME)
    for version, digest in (("1.0.0", "e" * 64), ("1.1.0", "f" * 64)):
        extracted = store.upstream_dir_for("linux-amd64", digest)
        extracted.mkdir(parents=True)
        (extracted / ".upstream-version").write_text(version, encoding="utf-8")

    result = collect_garbage(settings, keep=1)

    assert result.removed_upstream == (f"linux-amd64/{'e' * 64}",)
    assert not store.upstream_dir_for("linux-amd64", "e" * 64).exists()
    assert store.upstream_dir_for("linux-amd64", "f" * 64).is_dir()


def test_a_dry_run_reports_without_deleting(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    releases_root = tmp_path / "releases"
    old, old_digest = _write_release(
        releases_root, "a", upstream_version="1.0.0", mtime=1_000
    )
    _write_release(releases_root, "b", upstream_version="1.1.0", mtime=2_000)

    store = Store(releases_root / STORE_DIR_NAME)
    store.legacy_prefix_dir.mkdir(parents=True)
    (store.legacy_prefix_dir / "old.tar.gz.part").write_bytes(b"legacy")
    dropped_upstream = store.upstream_dir_for("linux-amd64", "e" * 64)
    dropped_upstream.mkdir(parents=True)
    (dropped_upstream / ".upstream-version").write_text("1.0.0", encoding="utf-8")

    result = collect_garbage(settings, keep=1, dry_run=True)

    assert result.dry_run
    assert result.removed_releases == (old.name,)
    assert result.removed_store_entries == tuple(sorted([old_digest, "prefix"]))
    assert result.removed_upstream == (f"linux-amd64/{'e' * 64}",)
    assert result.reclaimed_bytes > 0
    assert old.exists()
    assert (store.payload_dir / old_digest / "sing-box").is_file()
    assert store.legacy_prefix_dir.is_dir()
    assert dropped_upstream.is_dir()


def test_an_unreadable_manifest_aborts_rather_than_deleting_blind(
    tmp_path: Path,
) -> None:
    """Unreadable references are invisible references, not absent ones."""
    settings = _settings(tmp_path)
    releases_root = tmp_path / "releases"
    _write_release(releases_root, "a", mtime=1_000)
    keeper, keeper_digest = _write_release(releases_root, "b", mtime=2_000)
    (keeper / MANIFEST_FILENAME).write_text("not json", encoding="utf-8")

    with pytest.raises(GarbageCollectionError, match="refusing to collect"):
        collect_garbage(settings, keep=1)

    store = Store(releases_root / STORE_DIR_NAME)
    assert (store.payload_dir / keeper_digest / "sing-box").is_file()
    assert len(list(releases_root.glob("rel-*"))) == 2


def test_keeping_fewer_than_one_release_is_refused(tmp_path: Path) -> None:
    with pytest.raises(GarbageCollectionError, match="at least 1"):
        collect_garbage(_settings(tmp_path), keep=0)


def test_collecting_before_any_release_exists_is_not_an_error(tmp_path: Path) -> None:
    result = collect_garbage(_settings(tmp_path), keep=3)

    assert result.removed_releases == ()
    assert result.notes


def test_legacy_prefix_dir_survives_while_a_v2_release_is_retained(
    tmp_path: Path,
) -> None:
    """Deleting store/prefix while a retained v2 release exists would break rollbacks."""
    settings = _settings(tmp_path)
    releases_root = tmp_path / "releases"
    legacy, _ = _write_release(releases_root, "a", manifest_version=2, mtime=1_000)
    current, _ = _write_release(releases_root, "b", mtime=2_000)
    _set_active(tmp_path, settings, legacy)

    store = Store(releases_root / STORE_DIR_NAME)
    store.legacy_prefix_dir.mkdir(parents=True)
    (store.legacy_prefix_dir / "old.tar.gz.part").write_bytes(b"legacy")

    dry = collect_garbage(settings, keep=1, dry_run=True)
    assert "prefix" not in dry.removed_store_entries

    kept = collect_garbage(settings, keep=1)
    assert legacy.name in kept.kept_releases
    assert "prefix" not in kept.removed_store_entries
    assert store.legacy_prefix_dir.is_dir()

    # Once the active release moves to v3 and the v2 release is dropped, prefix is collected.
    _set_active(tmp_path, settings, current)
    cleaned = collect_garbage(settings, keep=1)
    assert legacy.name in cleaned.removed_releases
    assert "prefix" in cleaned.removed_store_entries
    assert not store.legacy_prefix_dir.exists()


def test_unreadable_or_dangling_active_pointer_aborts_collection(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    releases_root = tmp_path / "releases"
    legacy, _ = _write_release(releases_root, "a", manifest_version=2, mtime=1_000)
    _write_release(releases_root, "b", mtime=2_000)

    store = Store(releases_root / STORE_DIR_NAME)
    store.legacy_prefix_dir.mkdir(parents=True)
    (store.legacy_prefix_dir / "old.tar.gz.part").write_bytes(b"legacy")

    info_path = Path(settings.release_info_path)
    info_path.parent.mkdir(parents=True, exist_ok=True)
    info_path.write_text("{corrupt json", encoding="utf-8")

    with pytest.raises(GarbageCollectionError, match="Cannot read active release pointer"):
        collect_garbage(settings, keep=1)

    assert legacy.exists()
    assert store.legacy_prefix_dir.is_dir()

    # Dangling pointer to a non-existent release must also abort.
    _set_active(tmp_path, settings, releases_root / "rel-000000000000")
    with pytest.raises(GarbageCollectionError, match="missing from"):
        collect_garbage(settings, keep=1)

    assert legacy.exists()
    assert store.legacy_prefix_dir.is_dir()
