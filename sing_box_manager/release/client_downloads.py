"""The files sbc 2.0 downloads, and the Ed25519-signed ClientManifestV2.

sbc installs a download only when its SHA-256 matches a manifest signed with
`client_signing_key`, an Ed25519 key that stays on the build machine. A server
that is broken into can serve other files, but it cannot sign for them.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from sing_box_manager.release.artifacts import ReleaseInfo
from sing_box_manager.release.manifest import MANIFEST_FILENAME, Manifest

CLIENT_DIR_NAME = "client"
CLIENT_MANIFEST_NAME = "manifest.json"
CLIENT_SIGNATURE_NAME = "manifest.json.sig"
CLIENT_MANIFEST_VERSION = 2

# Every platform's sbc binary is served as `sbc/<platform>/sbc`; the Windows
# installer saves it locally as `sbc.exe`.
CLIENT_TARGET_TRIPLES: dict[str, str] = {
    "linux-amd64": "x86_64-unknown-linux-musl",
    "linux-arm64": "aarch64-unknown-linux-musl",
    "darwin-amd64": "x86_64-apple-darwin",
    "darwin-arm64": "aarch64-apple-darwin",
    "windows-amd64": "x86_64-pc-windows-gnu",
}
CLIENT_PLATFORMS = tuple(CLIENT_TARGET_TRIPLES)
_SEED_BYTES = 32


def _private_key(seed_b64: str) -> Ed25519PrivateKey:
    try:
        seed = base64.b64decode(seed_b64, validate=True)
    except ValueError as exc:
        raise ValueError("client_signing_key must be base64") from exc
    if len(seed) != _SEED_BYTES:
        raise ValueError("client_signing_key must hold 32 bytes")
    return Ed25519PrivateKey.from_private_bytes(seed)


def public_key(seed_b64: str) -> str:
    """Return the base64 public key sbc carries to check signatures."""
    raw = (
        _private_key(seed_b64).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    )
    return base64.b64encode(raw).decode("ascii")


def sign(seed_b64: str, payload: bytes) -> str:
    """Return the base64 Ed25519 signature of `payload`.

    Ed25519 signatures are deterministic, so unchanged content signs to the
    same bytes and an unchanged release keeps its id.
    """
    return base64.b64encode(_private_key(seed_b64).sign(payload)).decode("ascii")


def generate_key() -> str:
    """Return a new base64 private key for `client_signing_key`."""
    return base64.b64encode(os.urandom(_SEED_BYTES)).decode("ascii")


def workspace_crate_version(project_root: Path | None = None) -> str:
    """Read `[workspace.package].version` from Cargo.toml (valid SemVer 2.0)."""
    root = project_root or Path(__file__).resolve().parents[2]
    cargo = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
    return str(cargo["workspace"]["package"]["version"])


def sbc_version(release_info: ReleaseInfo, project_root: Path | None = None) -> str:
    """Return a SemVer 2.0 `sbc` version carrying commit build metadata."""
    base = workspace_crate_version(project_root)
    short = release_info.commit_sha[:12]
    meta = f"{short}.dirty" if release_info.dirty else short
    return f"{base}+{meta}"


def minimum_sing_box_version(pinned: str) -> str:
    """Compute minimum compatible `sing-box` floor (`major.minor.0`)."""
    match = re.match(r"^v?(\d+)\.(\d+)\.(\d+)", pinned.strip())
    if not match:
        raise ValueError(f"unsupported sing-box version: {pinned}")
    return f"{match.group(1)}.{match.group(2)}.0"


def build_sbc(project_root: Path, platform: str, version: str, output: Path) -> None:
    """Deterministically cross-compile Rust `sbc 2.0` via `cargo xtask build-sbc`."""
    triple = CLIENT_TARGET_TRIPLES.get(platform)
    if triple is None:
        raise ValueError(f"unsupported client platform: {platform}")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="sbc-xtask-") as tmp_dir:
        xtask_cmd = [
            "cargo",
            "xtask",
            "build-sbc",
            "--target",
            triple,
            "--version",
            version,
            "--out-dir",
            tmp_dir,
        ]
        cmd = (
            ["pixi", "run", "-e", "rust-cross", *xtask_cmd]
            if shutil.which("pixi") and not shutil.which("cargo-zigbuild")
            else xtask_cmd
        )
        result = subprocess.run(
            cmd,
            cwd=project_root,
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"Rust sbc build for {platform} ({triple}) failed: "
                f"{result.stderr.strip() or result.stdout}"
            )
        bin_name = "sbc.exe" if "windows" in triple else "sbc"
        built = Path(tmp_dir) / "sbc" / triple / bin_name
        shutil.copy2(built, output)
        output.chmod(0o755)


@dataclass(frozen=True)
class ManifestArtifactSpec:
    """One artifact entry serialized into `ClientManifestV2`."""

    kind: str  # "sbc" | "sing-box" | "rule-set"
    path: str
    size: int
    sha256: str
    platform: str | None = None
    tag: str | None = None

    def to_dict(self) -> dict[str, object]:
        entry: dict[str, object] = {
            "kind": self.kind,
            "path": self.path,
            "size": self.size,
            "sha256": self.sha256,
        }
        if self.platform is not None:
            entry["platform"] = self.platform
        if self.tag is not None:
            entry["tag"] = self.tag
        return entry


def client_manifest(
    artifacts: list[ManifestArtifactSpec],
    *,
    sbc: str,
    sing_box: str,
    build_id: str | None = None,
) -> bytes:
    """Return canonical `ClientManifestV2` JSON bytes."""
    ordered = [
        item.to_dict() for item in sorted(artifacts, key=lambda entry: entry.path)
    ]
    computed_build_id = (
        build_id
        or hashlib.sha256(
            json.dumps(
                {"sbc": sbc, "sing_box": sing_box, "artifacts": ordered},
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()[:16]
    )
    payload = {
        "version": CLIENT_MANIFEST_VERSION,
        "build_id": computed_build_id,
        "sbc_version": sbc,
        "sing_box_version": sing_box,
        "minimum_sing_box_version": minimum_sing_box_version(sing_box),
        "artifacts": ordered,
    }
    return (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")


@dataclass(frozen=True)
class ClientDownloads:
    """The client files a published release serves, by the path sbc asks for."""

    release_dir: Path
    files: dict[str, str]
    sbc_version: str
    build_id: str

    def path_for(self, name: str) -> Path | None:
        source = self.files.get(name)
        return None if source is None else self.release_dir / source


def load_client_downloads(release_dir: Path) -> ClientDownloads | None:
    """Return the release's client downloads, or None when it has none."""
    manifest_path = release_dir / MANIFEST_FILENAME
    client_manifest_path = release_dir / CLIENT_DIR_NAME / CLIENT_MANIFEST_NAME
    if not manifest_path.is_file() or not client_manifest_path.is_file():
        return None
    manifest = Manifest.from_json(manifest_path.read_text(encoding="utf-8"))
    if not manifest.client_members:
        return None
    raw = client_manifest_path.read_bytes()
    parsed = json.loads(raw)
    return ClientDownloads(
        release_dir=release_dir,
        files={member.arcname: member.src for member in manifest.client_members},
        sbc_version=parsed["sbc_version"],
        build_id=parsed.get("build_id") or hashlib.sha256(raw).hexdigest(),
    )
