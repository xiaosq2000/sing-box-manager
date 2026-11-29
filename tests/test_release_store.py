"""Tests for the content-addressed store.

The store is what makes a release incremental: unchanged payloads land on a path
that already exists, so deploy transfers nothing for shared binaries and archives.
"""

from __future__ import annotations

from pathlib import Path

from sing_box_manager.release.store import UPSTREAM_VERSION_MARKER, Store


def _write_source(tmp_path: Path, name: str, content: bytes) -> Path:
    source = tmp_path / "src" / name
    source.parent.mkdir(parents=True, exist_ok=True)
    source.write_bytes(content)
    return source


def test_ensure_payload_stores_once_under_content_digest_then_reuses(
    tmp_path: Path,
) -> None:
    store = Store(tmp_path / "store")
    source = _write_source(tmp_path, "sing-box", b"\x7fELF" + b"payload" * 500)

    first_path, first_digest = store.ensure_payload(source, "sing-box")
    first_inode = first_path.stat().st_ino
    second_path, second_digest = store.ensure_payload(source, "sing-box")

    assert first_digest == second_digest
    assert first_path == second_path == store.payload_dir / first_digest / "sing-box"
    assert second_path.stat().st_ino == first_inode
    assert first_path.read_bytes() == source.read_bytes()


def test_ensure_payload_stores_changed_content_separately(tmp_path: Path) -> None:
    store = Store(tmp_path / "store")
    original_src = _write_source(tmp_path, "a", b"version-one")
    changed_src = _write_source(tmp_path, "b", b"version-two")

    original_path, original_digest = store.ensure_payload(original_src, "sing-box")
    changed_path, changed_digest = store.ensure_payload(changed_src, "sing-box")

    assert original_digest != changed_digest
    assert original_path.is_file()
    assert changed_path.is_file()


def test_atomic_write_leaves_no_temp_file_behind(tmp_path: Path) -> None:
    store = Store(tmp_path / "store")
    source = _write_source(tmp_path, "sing-box", b"binary-content")

    stored, _ = store.ensure_payload(source, "sing-box")

    assert not list(stored.parent.glob("*.tmp"))


def test_gc_removes_only_unreferenced_payloads(tmp_path: Path) -> None:
    store = Store(tmp_path / "store")
    keep_path, keep_digest = store.ensure_payload(
        _write_source(tmp_path, "keep", b"keep-bytes"), "sing-box"
    )
    drop_path, drop_digest = store.ensure_payload(
        _write_source(tmp_path, "drop", b"drop-bytes"), "sing-box"
    )

    assert store.unreferenced_payloads([keep_digest]) == [drop_path.parent]

    removed = store.gc([keep_digest])

    assert keep_path.is_file()
    assert not drop_path.parent.exists()
    assert removed == [drop_path.parent]


def test_gc_removes_legacy_prefix_directory(tmp_path: Path) -> None:
    store = Store(tmp_path / "store")
    store.legacy_prefix_dir.mkdir(parents=True)
    (store.legacy_prefix_dir / "old.tar.gz.part").write_bytes(b"stale")

    assert store.unreferenced_payloads(()) == [store.legacy_prefix_dir]
    removed = store.gc(())

    assert removed == [store.legacy_prefix_dir]
    assert not store.legacy_prefix_dir.exists()


def test_gc_on_an_empty_store_is_a_no_op(tmp_path: Path) -> None:
    assert Store(tmp_path / "store").gc([]) == []


def test_upstream_dir_is_keyed_by_verified_digest(tmp_path: Path) -> None:
    """The digest is already checked against GitHub's, so a hit needs no recheck."""
    store = Store(tmp_path / "store")

    path = store.upstream_dir_for("linux-amd64", "d" * 64)

    assert path == store.upstream_dir / "linux-amd64" / ("d" * 64)


def test_prune_upstream_removes_only_unreferenced_marked_versions(
    tmp_path: Path,
) -> None:
    store = Store(tmp_path / "store")
    keep_dir = store.upstream_dir_for("linux-amd64", "a" * 64)
    drop_dir = store.upstream_dir_for("linux-amd64", "b" * 64)
    unmarked_dir = store.upstream_dir_for("linux-amd64", "c" * 64)
    for directory in (keep_dir, drop_dir, unmarked_dir):
        directory.mkdir(parents=True)
    (keep_dir / UPSTREAM_VERSION_MARKER).write_text("1.14.3", encoding="utf-8")
    (drop_dir / UPSTREAM_VERSION_MARKER).write_text("1.14.2", encoding="utf-8")

    assert store.unreferenced_upstream(["1.14.3"]) == [drop_dir]
    removed = store.prune_upstream(["1.14.3"])

    assert removed == [drop_dir]
    assert keep_dir.is_dir()
    assert not drop_dir.exists()
    assert unmarked_dir.is_dir()
