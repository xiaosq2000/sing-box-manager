"""Reclaim space from releases and store entries nothing points at anymore."""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path

from sing_box_manager.release import artifacts
from sing_box_manager.release.manifest import (
    MANIFEST_FILENAME,
    MANIFEST_VERSION,
    RELEASE_DIR_PREFIX,
    Manifest,
    ManifestError,
)
from sing_box_manager.release.store import STORE_DIR_NAME, Store
from sing_box_manager.settings import Settings


class GarbageCollectionError(RuntimeError):
    """Raised when the store cannot be collected safely."""


@dataclass(frozen=True, slots=True)
class GcResult:
    """What a collection kept and what it reclaimed."""

    kept_releases: tuple[str, ...] = ()
    removed_releases: tuple[str, ...] = ()
    removed_store_entries: tuple[str, ...] = ()
    removed_upstream: tuple[str, ...] = ()
    reclaimed_bytes: int = 0
    dry_run: bool = False
    notes: tuple[str, ...] = ()


def collect_garbage(
    settings: Settings, *, keep: int = 3, dry_run: bool = False
) -> GcResult:
    """Keep the newest ``keep`` releases plus the active one, drop the rest."""
    if keep < 1:
        raise GarbageCollectionError("--keep must be at least 1.")

    releases_root = _resolve_local_path(settings.releases_root)
    if not releases_root.is_dir():
        return GcResult(dry_run=dry_run, notes=(f"No releases at {releases_root}.",))

    candidates = _release_dirs(releases_root)
    active = _active_name(settings)
    if active is not None and not any(path.name == active for path in candidates):
        raise GarbageCollectionError(
            f"Active release {active} is missing from {releases_root}; "
            "refusing to collect."
        )
    retained, removable = _partition(candidates, keep=keep, active=active)

    manifests = _read_manifests(retained)
    referenced_payloads = {
        digest for manifest in manifests for digest in manifest.payload_digests
    }
    referenced_versions = {manifest.upstream_version for manifest in manifests}
    keep_legacy_prefixes = any(
        manifest.manifest_version < MANIFEST_VERSION for manifest in manifests
    )

    store = Store(releases_root / STORE_DIR_NAME)
    store_candidates = store.unreferenced_payloads(
        referenced_payloads,
        keep_legacy_prefixes=keep_legacy_prefixes,
    )
    upstream_candidates = store.unreferenced_upstream(referenced_versions)

    reclaimed = sum(
        _tree_size(path)
        for path in (*removable, *store_candidates, *upstream_candidates)
    )

    if dry_run:
        removed_entries = [path.name for path in store_candidates]
        removed_upstream = [
            f"{path.parent.name}/{path.name}" for path in upstream_candidates
        ]
    else:
        removed_entries = [
            path.name
            for path in store.gc(
                referenced_payloads,
                keep_legacy_prefixes=keep_legacy_prefixes,
            )
        ]
        removed_upstream = [
            f"{path.parent.name}/{path.name}"
            for path in store.prune_upstream(referenced_versions)
        ]
        for path in removable:
            shutil.rmtree(path)

    return GcResult(
        kept_releases=tuple(path.name for path in retained),
        removed_releases=tuple(path.name for path in removable),
        removed_store_entries=tuple(sorted(removed_entries)),
        removed_upstream=tuple(sorted(removed_upstream)),
        reclaimed_bytes=reclaimed,
        dry_run=dry_run,
    )


def _resolve_local_path(path: Path) -> Path:
    return path if path.is_absolute() else artifacts.PROJECT_ROOT / path


def _active_name(settings: Settings) -> str | None:
    """The release the portal is serving right now, which is never collectable."""
    info_path = artifacts.resolve_release_info_path(settings)
    if not info_path.exists() and not info_path.is_symlink():
        return None
    try:
        return artifacts.read_release_info(info_path).release_dir_name
    except (OSError, ValueError) as exc:
        raise GarbageCollectionError(
            f"Cannot read active release pointer {info_path}; refusing to collect."
        ) from exc


def _release_dirs(releases_root: Path) -> list[Path]:
    """Published releases, newest first."""
    return sorted(
        (
            path
            for path in releases_root.glob(f"{RELEASE_DIR_PREFIX}*")
            if path.is_dir() and (path / MANIFEST_FILENAME).is_file()
        ),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )


def _partition(
    candidates: list[Path], *, keep: int, active: str | None
) -> tuple[list[Path], list[Path]]:
    """Keep the newest ``keep``, and the active release however old it is."""
    retained = list(candidates[:keep])
    active_dir = next((path for path in candidates if path.name == active), None)
    if active_dir is not None and active_dir not in retained:
        retained.append(active_dir)

    removable = [path for path in candidates if path not in retained]
    return retained, removable


def _read_manifests(release_dirs: list[Path]) -> list[Manifest]:
    manifests: list[Manifest] = []
    for path in release_dirs:
        manifest_path = path / MANIFEST_FILENAME
        try:
            manifests.append(
                Manifest.from_json(manifest_path.read_text(encoding="utf-8"))
            )
        except (OSError, ManifestError, ValueError) as exc:
            raise GarbageCollectionError(
                f"Cannot read {manifest_path}; refusing to collect. "
                "Remove that release directory by hand if it is truly dead."
            ) from exc
    return manifests


def _tree_size(path: Path) -> int:
    return sum(item.stat().st_size for item in path.rglob("*") if item.is_file())
