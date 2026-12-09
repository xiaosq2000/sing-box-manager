"""Sign disposable ClientManifestV2 fixture downloads without changing production keys."""
# ruff: noqa: INP001

import argparse
import base64
import hashlib
import json
import shutil
import subprocess
from pathlib import Path

from prepare import RULE_SET_SPECS, rule_path_for


def sign_release(
    assets: Path,
    choice: str = "good",
    *,
    release: Path | None = None,
    sbc_version: str = "2.0.0-tun.2",
    engine_version: str | None = None,
) -> None:
    release = release or assets / "release"
    rules = release / "rules"
    rules.mkdir(parents=True, exist_ok=True)
    source = assets / ("changed-rules" if choice == "changed" else "rules")
    for path in source.glob("*.srs"):
        shutil.copy2(path, rules / path.name)

    tag_by_rel = {rule_path_for(url): tag for tag, url in RULE_SET_SPECS}
    sb_ver = engine_version or (assets / "sing-box.version").read_text().strip()
    parts = sb_ver.lstrip("v").split(".")
    min_sb = f"{parts[0]}.{parts[1]}.0" if len(parts) >= 2 else sb_ver

    artifacts: list[dict[str, object]] = []
    for path in sorted(release.rglob("*")):
        if not path.is_file() or path.name in {"manifest.json", "manifest.json.sig"}:
            continue
        rel = path.relative_to(release).as_posix()
        data = path.read_bytes()
        entry: dict[str, object] = {
            "path": rel,
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
        if rel.startswith("sbc/"):
            entry["kind"] = "sbc"
            entry["platform"] = rel.split("/")[1]
        elif rel.startswith("sing-box/"):
            entry["kind"] = "sing-box"
            entry["platform"] = "linux-amd64"
        elif rel.startswith("rules/"):
            entry["kind"] = "rule-set"
            if rel in tag_by_rel:
                entry["tag"] = tag_by_rel[rel]
        else:
            continue
        artifacts.append(entry)

    manifest = release / "manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "version": 2,
                "build_id": f"tun-{choice}-{sbc_version}",
                "sbc_version": sbc_version,
                "sing_box_version": sb_ver,
                "minimum_sing_box_version": min_sb,
                "artifacts": artifacts,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
    )
    signature = subprocess.run(
        [
            "openssl",
            "pkeyutl",
            "-sign",
            "-rawin",
            "-inkey",
            str(assets.parent / "signing.key"),
            "-in",
            str(manifest),
        ],
        check=True,
        capture_output=True,
    ).stdout
    (release / "manifest.json.sig").write_bytes(base64.b64encode(signature) + b"\n")
    _stamp_manifest_sha(
        assets, choice, hashlib.sha256(manifest.read_bytes()).hexdigest()
    )


def _stamp_manifest_sha(assets: Path, choice: str, manifest_sha: str) -> None:
    sub_file = assets / f"{choice}-sub.json"
    if not sub_file.is_file():
        return
    envelope = json.loads(sub_file.read_text())
    envelope["release"]["manifest_sha256"] = manifest_sha
    serialized = json.dumps(envelope)
    sub_file.write_text(serialized)
    if choice != "good":
        return
    for active_sub in (assets / "sub").glob("*"):
        if active_sub.is_file():
            active_sub.write_text(serialized)
    state_file = assets / "state.json"
    if not state_file.is_file():
        return
    state = json.loads(state_file.read_text())
    if isinstance(state.get("envelope"), dict):
        state["envelope"]["release"]["manifest_sha256"] = manifest_sha
        state_file.write_text(json.dumps(state, indent=2))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("assets", type=Path)
    parser.add_argument("--choice", choices=["good", "changed"], default="good")
    args = parser.parse_args()
    sign_release(args.assets, args.choice)


if __name__ == "__main__":
    main()
