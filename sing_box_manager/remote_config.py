"""Safely publish a staged runtime config on a deployed server."""

from __future__ import annotations

import argparse
import os
import stat
from pathlib import Path
from typing import cast

import yaml


def _load_mapping(path: Path) -> dict[str, object]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        location = (
            f" (line {mark.line + 1}, column {mark.column + 1})"
            if mark is not None
            else ""
        )
        raise ValueError(f"Invalid YAML syntax in {path.name}{location}") from None
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ValueError(f"Runtime config must be a mapping: {path.name}")
    return cast("dict[str, object]", data)


# Deploy generates these on the server when the inventory has none, and
# replacing one would sign operators out or revoke subscription links.
PRESERVED_SECRETS = (
    ("web", "subscription_secret"),
    ("control_plane", "secret_key"),
)


def _secret(config: dict[str, object], section: str, name: str) -> str | None:
    block = config.get(section)
    if not isinstance(block, dict):
        return None

    block_data = cast("dict[str, object]", block)
    secret = block_data.get(name)
    if not isinstance(secret, str) or not secret.strip():
        return None
    return secret


def publish_runtime_config(
    staged_path: Path,
    target_path: Path,
    owner_reference_path: Path,
) -> None:
    """Validate and atomically publish ``staged_path`` as ``target_path``.

    Preserves server-generated secrets across deploys so sessions and
    subscription links remain valid.
    """
    incoming = _load_mapping(staged_path)

    reference_path = owner_reference_path
    if target_path.is_file():
        current = _load_mapping(target_path)
        for section, name in PRESERVED_SECRETS:
            existing_secret = _secret(current, section, name)
            if existing_secret is None:
                continue
            incoming_section = incoming.get(section)
            if incoming_section is None:
                incoming_section = incoming[section] = {}
            if not isinstance(incoming_section, dict):
                raise ValueError(f"Runtime config {section} setting must be a mapping")
            cast("dict[str, object]", incoming_section)[name] = existing_secret
        reference_path = target_path

    reference_stat = reference_path.stat()
    staged_path.write_text(
        yaml.dump(incoming, default_flow_style=False, sort_keys=False),
        encoding="utf-8",
    )
    # A new file gets group read so the service account can load it.
    mode = stat.S_IMODE(reference_stat.st_mode) if target_path.exists() else 0o640
    staged_path.chmod(mode)
    os.chown(staged_path, reference_stat.st_uid, reference_stat.st_gid)
    os.replace(staged_path, target_path)


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("staged_path", type=Path)
    parser.add_argument("target_path", type=Path)
    parser.add_argument("owner_reference_path", type=Path)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    args = _parse_args(argv)
    try:
        publish_runtime_config(
            args.staged_path,
            args.target_path,
            args.owner_reference_path,
        )
    finally:
        args.staged_path.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
