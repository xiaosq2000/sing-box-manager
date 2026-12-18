"""Check the committed and applied snapshots inside the disposable TUN guest."""
# ruff: noqa: INP001

import hashlib
import json
import stat
import sys
import tarfile
from pathlib import Path

ASSETS = Path(__file__).parent
ROOT_BIN = Path("/usr/local/lib/sbc-tun")
ROOT_CFG = Path("/etc/sbc/tun")


def digest(path: Path) -> str:
    assert stat.S_ISREG(path.lstat().st_mode), path
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def check_files(directory: Path, expected: dict[str, str], source: Path) -> None:
    assert stat.S_ISDIR(directory.lstat().st_mode), directory
    assert {f.name for f in directory.iterdir()} == expected.keys(), directory
    for name, sha in expected.items():
        path = directory / name
        info = path.lstat()
        assert info.st_uid == 0 and not info.st_mode & 0o022, path
        assert digest(path) == sha and not path.samefile(source / name), path


def main() -> None:
    phase, pid, state_file, data_dir = sys.argv[1:]
    data = Path(data_dir)
    state = json.loads(Path(state_file).read_text())
    applied = state["active_tun"]
    assert json.load(sys.stdin)["active_tun"] == applied
    assert applied["tun_update_available"] is phase.endswith("-pending")
    assert Path(f"/proc/{int(pid)}/exe").readlink() == ROOT_BIN / "sing-box"

    files = {"sing-box": digest(ASSETS / "sing-box")}
    if (ASSETS / "libcronet.so").exists():
        files["libcronet.so"] = digest(ASSETS / "libcronet.so")
    canonical = "".join(f"{name}:{sha}\n" for name, sha in sorted(files.items()))
    content_id = hashlib.sha256(canonical.encode()).hexdigest()
    store = data / "store" / content_id
    legacy = data / "bin"
    for name, sha in files.items():
        assert digest(legacy / name) == sha
    if phase == "legacy":
        assert state.get("active_core") is None
    else:
        host = state["active_host"]
        package = ASSETS / "release/sbc/linux-amd64/sbc.tar.gz"
        assert host["archive_sha256"] == digest(package)
        with tarfile.open(package) as bundle:
            member = bundle.extractfile("sbc")
            assert member is not None
            cli = hashlib.sha256(member.read()).hexdigest()
        assert host["files"]["sbc"] == cli == digest(data / "cli/sbc")
        (archive,) = (ASSETS / "release/sing-box").glob("*.tar.gz")
        assert state["active_core"] == {
            "archive_sha256": digest(archive),
            "binary_sha256": files["sing-box"],
            "files": files,
            "content_id": content_id,
        }
        assert stat.S_ISDIR(store.lstat().st_mode)
        assert {f.name: digest(f) for f in store.iterdir()} == files
    legacy_applied = phase in {"legacy", "migration-pending"}
    check_files(ROOT_BIN, files, legacy if legacy_applied else store)

    # Use the immutable guest fixture, not the portal's mutable release directory.
    specs = json.loads((ASSETS / "good-sub.json").read_text())["routing"]["rule_sets"]
    leaves = {spec["tag"]: Path(spec["path"]).name for spec in specs}
    assert len(leaves) == 7
    good = {tag: digest(ASSETS / "rules" / leaf) for tag, leaf in leaves.items()}
    changed = {
        tag: digest(ASSETS / "changed-rules" / leaf) for tag, leaf in leaves.items()
    }
    selected = changed if phase in {"rules-pending", "changed"} else good
    if phase == "legacy":
        assert state["rule_digests"] == {leaves[tag]: sha for tag, sha in good.items()}
    else:
        assert state["rule_role_digests"] == selected
    for sha in selected.values():
        assert digest(data / "rules" / f"{sha}.srs") == sha
    live = changed if phase == "changed" else good
    rules = {f"{sha}.srs": sha for sha in live.values()}
    check_files(ROOT_CFG / "rules", rules, data / "rules")

    # Recompute the receipt from the privileged bytes, including the config.
    core_id = files["sing-box"] if legacy_applied else content_id
    receipt = hashlib.sha256(f"core:{core_id}\nconfig:\n".encode())
    receipt.update((ROOT_CFG / "config.json").read_bytes())
    for name, sha in sorted(rules.items()):
        receipt.update(f"\nrule:{name}:{sha}".encode())
    assert applied["source_hash"] == receipt.hexdigest()
    print(receipt.hexdigest())


if __name__ == "__main__":
    main()
