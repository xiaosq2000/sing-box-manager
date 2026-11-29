"""Content-addressed store for shared release payloads and upstream extracts.

``payload/`` holds large files (the server binary and upstream sing-box
archives) that release directories symlink to and deploy ships to the host.
``upstream/`` holds extracted upstream release assets on the build host only.
"""

from __future__ import annotations

import os
import shutil
from collections.abc import Iterable
from pathlib import Path

from sing_box_manager.release.digest_cache import sha256_for_path

STORE_DIR_NAME = "store"
PAYLOAD_DIR_NAME = "payload"
UPSTREAM_DIR_NAME = "upstream"
LEGACY_PREFIX_DIR_NAME = "prefix"
UPSTREAM_VERSION_MARKER = ".upstream-version"


class Store:
    """Paths and write operations for one content-addressed store root."""

    def __init__(self, root: Path) -> None:
        self._root = root

    @property
    def root(self) -> Path:
        return self._root

    @property
    def payload_dir(self) -> Path:
        return self._root / PAYLOAD_DIR_NAME

    @property
    def upstream_dir(self) -> Path:
        return self._root / UPSTREAM_DIR_NAME

    @property
    def legacy_prefix_dir(self) -> Path:
        return self._root / LEGACY_PREFIX_DIR_NAME

    def ensure_payload(self, source: Path, name: str) -> tuple[Path, str]:
        """Adopt a large file into the store under its own content hash."""
        digest = sha256_for_path(source)
        target = self.payload_dir / digest / name
        if target.is_file():
            return target, digest

        target.parent.mkdir(parents=True, exist_ok=True)
        staged = target.with_name(f"{name}.tmp")
        try:
            shutil.copy2(source, staged)
            os.replace(staged, target)
        except OSError:
            staged.unlink(missing_ok=True)
            raise

        return target, digest

    def upstream_dir_for(self, platform: str, asset_digest: str) -> Path:
        """Where an upstream asset is extracted, keyed by its verified digest."""
        return self.upstream_dir / platform / asset_digest

    def unreferenced_payloads(
        self,
        referenced_payload_digests: Iterable[str],
        *,
        keep_legacy_prefixes: bool = False,
    ) -> list[Path]:
        """Return payload directories (plus any legacy prefix dir) safe to remove."""
        keep = set(referenced_payload_digests)
        removable: list[Path] = []
        if self.payload_dir.is_dir():
            removable.extend(
                path
                for path in sorted(self.payload_dir.iterdir())
                if path.is_dir() and path.name not in keep
            )
        if not keep_legacy_prefixes and self.legacy_prefix_dir.is_dir():
            removable.append(self.legacy_prefix_dir)
        return removable

    def gc(
        self,
        referenced_payload_digests: Iterable[str] = (),
        *,
        keep_legacy_prefixes: bool = False,
    ) -> list[Path]:
        """Delete payload store entries no retained release points at."""
        removed = self.unreferenced_payloads(
            referenced_payload_digests,
            keep_legacy_prefixes=keep_legacy_prefixes,
        )
        for path in removed:
            shutil.rmtree(path)
        return removed

    def unreferenced_upstream(self, keep_versions: Iterable[str]) -> list[Path]:
        """Return extracted upstream trees for versions no longer retained."""
        if not self.upstream_dir.is_dir():
            return []

        keep = set(keep_versions)
        removable: list[Path] = []
        for platform_dir in sorted(self.upstream_dir.iterdir()):
            if not platform_dir.is_dir():
                continue
            for digest_dir in sorted(platform_dir.iterdir()):
                marker = digest_dir / UPSTREAM_VERSION_MARKER
                if not marker.is_file():
                    continue
                if marker.read_text(encoding="utf-8").strip() in keep:
                    continue
                removable.append(digest_dir)
        return removable

    def prune_upstream(self, keep_versions: Iterable[str]) -> list[Path]:
        """Drop extracted upstream trees for versions no longer in play."""
        removed = self.unreferenced_upstream(keep_versions)
        for digest_dir in removed:
            shutil.rmtree(digest_dir)
        return removed
