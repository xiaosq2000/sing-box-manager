"""Tests for the release manifest and its content-derived release id."""

from __future__ import annotations

import json

import pytest

from sing_box_manager.release.digest_cache import sha256_for_text
from sing_box_manager.release.manifest import (
    MANIFEST_VERSION,
    Manifest,
    ManifestError,
    Member,
)

DIGEST_A = "a" * 64
DIGEST_B = "b" * 64
PAYLOAD_A = "c" * 64
PAYLOAD_B = "d" * 64


def _member(
    arcname: str, *, mode: int = 0o644, digest: str = DIGEST_A, src: str = "server/x"
) -> Member:
    return Member(arcname=arcname, mode=mode, size=10, sha256=digest, src=src)


def _manifest(**overrides: object) -> Manifest:
    defaults: dict[str, object] = {
        "upstream_version": "1.14.3",
        "server_members": (_member("config.json", mode=0o600),),
        "payload_digests": (PAYLOAD_A,),
    }
    defaults.update(overrides)
    return Manifest(**defaults)  # ty: ignore[invalid-argument-type]


def test_release_id_is_stable_for_identical_content() -> None:
    assert _manifest().release_id == _manifest().release_id


def test_release_id_ignores_the_order_things_were_emitted_in() -> None:
    """Two builds must agree even if they walked files or digests in another order."""
    first = _manifest(
        server_members=(_member("a.json"), _member("b.json")),
        payload_digests=(PAYLOAD_A, PAYLOAD_B),
        client_members=(
            _member("rules/a.srs", src="client/rules/a.srs"),
            _member("rules/b.srs", src="client/rules/b.srs"),
        ),
    )
    second = _manifest(
        server_members=(_member("b.json"), _member("a.json")),
        payload_digests=(PAYLOAD_B, PAYLOAD_A),
        client_members=(
            _member("rules/b.srs", src="client/rules/b.srs"),
            _member("rules/a.srs", src="client/rules/a.srs"),
        ),
    )

    assert first.release_id == second.release_id


def test_release_id_changes_when_a_member_digest_changes() -> None:
    changed = _manifest(
        server_members=(_member("config.json", mode=0o600, digest=DIGEST_B),)
    )

    assert changed.release_id != _manifest().release_id


def test_release_id_changes_when_only_a_mode_changes() -> None:
    """Mode is part of what ships, so it has to be part of the identity."""
    changed = _manifest(server_members=(_member("config.json", mode=0o644),))

    assert changed.release_id != _manifest().release_id


def test_release_id_changes_when_a_member_or_payload_is_added() -> None:
    added_member = _manifest(
        server_members=(_member("config.json", mode=0o600), _member("sing-box"))
    )
    added_payload = _manifest(payload_digests=(PAYLOAD_A, PAYLOAD_B))

    assert added_member.release_id != _manifest().release_id
    assert added_payload.release_id != _manifest().release_id


def test_manifest_round_trips_through_json() -> None:
    manifest = _manifest(
        client_members=(_member("manifest.json", src="client/manifest.json"),)
    )

    restored = Manifest.from_json(manifest.to_json())

    assert restored == manifest
    assert restored.release_id == manifest.release_id


def test_written_manifest_records_its_release_id() -> None:
    manifest = _manifest()

    payload = json.loads(manifest.to_json())

    assert payload["release_id"] == manifest.release_id
    assert payload["manifest_version"] == MANIFEST_VERSION


def test_from_json_rejects_a_tampered_release_id() -> None:
    payload = json.loads(_manifest().to_json())
    payload["release_id"] = "f" * 64

    with pytest.raises(ManifestError, match="does not match its contents"):
        Manifest.from_json(json.dumps(payload))


def test_from_json_tolerates_legacy_manifest_with_prefixes_and_archives() -> None:
    """Existing v2 on-disk releases carrying retired keys must remain readable for gc."""
    assert MANIFEST_VERSION == 3
    legacy_body = {
        "manifest_version": 2,
        "upstream_version": "1.14.2",
        "server_members": [_member("config.json", mode=0o600).to_dict()],
        "payload_digests": [PAYLOAD_A],
        "prefixes": [],
        "archives": [],
    }
    legacy_id = sha256_for_text(
        json.dumps(
            legacy_body, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        )
    )
    payload = {**legacy_body, "release_id": legacy_id}

    restored = Manifest.from_json(json.dumps(payload))

    assert restored.manifest_version == 2
    assert restored.upstream_version == "1.14.2"
    assert restored.payload_digests == (PAYLOAD_A,)

    tampered = {**legacy_body, "release_id": "f" * 64}
    with pytest.raises(ManifestError, match="does not match its contents"):
        Manifest.from_json(json.dumps(tampered))


@pytest.mark.parametrize("bad_version", [1, 4, 99])
def test_from_json_rejects_unsupported_manifest_versions(bad_version: int) -> None:
    payload = json.loads(_manifest().to_json())
    payload["manifest_version"] = bad_version
    payload.pop("release_id")

    with pytest.raises(ManifestError, match="unsupported manifest_version"):
        Manifest.from_json(json.dumps(payload))


def test_from_json_rejects_duplicate_arcnames() -> None:
    payload = json.loads(_manifest().to_json())
    payload["server_members"] *= 2
    payload.pop("release_id")

    with pytest.raises(ManifestError, match="duplicate arcnames"):
        Manifest.from_json(json.dumps(payload))


def test_from_json_rejects_a_malformed_digest() -> None:
    payload = json.loads(_manifest().to_json())
    payload["server_members"][0]["sha256"] = "not-a-digest"
    payload.pop("release_id")

    with pytest.raises(ManifestError, match="malformed sha256"):
        Manifest.from_json(json.dumps(payload))


def test_from_json_rejects_a_boolean_where_an_integer_belongs() -> None:
    """bool subclasses int, so a stray true here would otherwise slip through."""
    payload = json.loads(_manifest().to_json())
    payload["server_members"][0]["mode"] = True
    payload.pop("release_id")

    with pytest.raises(ManifestError, match="non-negative integer"):
        Manifest.from_json(json.dumps(payload))
