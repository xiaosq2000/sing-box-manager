"""The release manifest describing server and client release artifacts."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, cast

from sing_box_manager.release.digest_cache import is_sha256_hex, sha256_for_text

MANIFEST_VERSION = 3
SUPPORTED_MANIFEST_VERSIONS = (2, MANIFEST_VERSION)
MANIFEST_FILENAME = "manifest.json"
RELEASE_DIR_PREFIX = "rel-"
RELEASE_ID_LENGTH = 12
SERVER_DIR_NAME = "server"


class ManifestError(ValueError):
    """Raised when a manifest is malformed or internally inconsistent."""


@dataclass(frozen=True, slots=True)
class Member:
    """One file inside a release directory."""

    arcname: str
    mode: int
    size: int
    sha256: str
    src: str = ""

    def to_dict(self) -> dict[str, object]:
        payload: dict[str, object] = {
            "arcname": self.arcname,
            "mode": self.mode,
            "size": self.size,
            "sha256": self.sha256,
        }
        if self.src:
            payload["src"] = self.src
        return payload

    @classmethod
    def from_dict(cls, value: object) -> Member:
        payload = _expect_mapping(value, "member")
        arcname = _expect_str(payload.get("arcname"), "member.arcname")
        digest = _expect_str(payload.get("sha256"), "member.sha256")
        if not is_sha256_hex(digest):
            raise ManifestError(f"member {arcname} has a malformed sha256")

        src = payload.get("src", "")
        if not isinstance(src, str):
            raise ManifestError(f"member {arcname} has a non-string src")

        return cls(
            arcname=arcname,
            mode=_expect_int(payload.get("mode"), "member.mode"),
            size=_expect_int(payload.get("size"), "member.size"),
            sha256=digest,
            src=src,
        )


@dataclass(frozen=True, slots=True)
class Manifest:
    """Release metadata used by deploy, portal downloads, and garbage collection."""

    upstream_version: str
    server_members: tuple[Member, ...] = ()
    payload_digests: tuple[str, ...] = ()
    client_members: tuple[Member, ...] = ()
    manifest_version: int = MANIFEST_VERSION

    @property
    def release_id(self) -> str:
        """Content hash of this manifest, and therefore of the release."""
        return sha256_for_text(self.canonical_json())

    def canonical_json(self) -> str:
        """Serialize deterministically, without the derived release id."""
        return json.dumps(
            self._payload(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )

    def to_json(self) -> str:
        """Serialize for disk, including the derived release id."""
        payload = self._payload()
        payload["release_id"] = self.release_id
        return json.dumps(payload, indent=2, sort_keys=True) + "\n"

    def _payload(self) -> dict[str, object]:
        return {
            "manifest_version": self.manifest_version,
            "upstream_version": self.upstream_version,
            "server_members": [
                member.to_dict()
                for member in sorted(self.server_members, key=lambda item: item.arcname)
            ],
            "payload_digests": sorted(self.payload_digests),
            **(
                {
                    "client_members": [
                        member.to_dict()
                        for member in sorted(
                            self.client_members, key=lambda item: item.arcname
                        )
                    ]
                }
                if self.client_members
                else {}
            ),
        }

    @classmethod
    def from_json(cls, text: str) -> Manifest:
        payload = _expect_mapping(json.loads(text), "manifest")
        manifest_version = _expect_int(
            payload.get("manifest_version"), "manifest.manifest_version"
        )
        if manifest_version not in SUPPORTED_MANIFEST_VERSIONS:
            raise ManifestError(f"unsupported manifest_version: {manifest_version}")
        raw_digests = payload.get("payload_digests", [])
        if not isinstance(raw_digests, list) or not all(
            isinstance(item, str) for item in raw_digests
        ):
            raise ManifestError("manifest payload_digests must be a list of strings")

        manifest = cls(
            upstream_version=_expect_str(
                payload.get("upstream_version"), "manifest.upstream_version"
            ),
            server_members=_members_from(
                payload.get("server_members", []), "manifest.server_members"
            ),
            payload_digests=tuple(cast("list[str]", raw_digests)),
            client_members=_members_from(
                payload.get("client_members", []), "manifest.client_members"
            ),
            manifest_version=manifest_version,
        )

        recorded_id = payload.get("release_id")
        if isinstance(recorded_id, str) and recorded_id != manifest.release_id:
            # Older on-disk releases (manifest_version 2) include retired
            # `prefixes`/`archives` keys in their hashed body; accept them if
            # the recorded hash matches that raw body so `sbm gc` can collect
            # existing release trees.
            legacy_body = {k: v for k, v in payload.items() if k != "release_id"}
            legacy_id = sha256_for_text(
                json.dumps(
                    legacy_body,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=True,
                )
            )
            has_legacy_fields = manifest_version == 2 and (
                "prefixes" in payload or "archives" in payload
            )
            if not (has_legacy_fields and recorded_id == legacy_id):
                raise ManifestError(
                    "manifest release_id does not match its contents "
                    f"(recorded {recorded_id}, computed {manifest.release_id})"
                )

        return manifest


def _expect_mapping(value: object, context: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ManifestError(f"{context} must be a mapping")
    return cast("dict[str, object]", value)


def _expect_str(value: object, context: str) -> str:
    if not isinstance(value, str) or not value:
        raise ManifestError(f"{context} must be a non-empty string")
    return value


def _expect_int(value: object, context: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ManifestError(f"{context} must be a non-negative integer")
    return value


def _members_from(value: object, context: str) -> tuple[Member, ...]:
    if not isinstance(value, list):
        raise ManifestError(f"{context} must be a list")
    members = tuple(Member.from_dict(cast("Any", item)) for item in value)
    arcnames = [member.arcname for member in members]
    if len(set(arcnames)) != len(arcnames):
        raise ManifestError(f"{context} contains duplicate arcnames")
    return members
