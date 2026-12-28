"""Decide whether Rust CI, sbc E2E, and macOS CI jobs should run for a GitHub Actions event."""

# ruff: noqa: INP001 -- standalone CI helper script, not a package

from __future__ import annotations

import argparse
import copy
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

MACOS_LABEL = "ci:macos"
SEMVER_RE = re.compile(
    r"\A(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?\Z"
)
VERSION_BUMP_FILES = frozenset({"Cargo.toml", "Cargo.lock", "pixi.toml"})

# Pure documentation files that never affect Rust compilation, tests, or packaged binaries.
DOCS_ONLY_EXACT_PATHS = frozenset(
    {
        "AGENTS.md",
        "LICENSE",
        "README.md",
        "SECURITY.md",
    }
)

# Paths whose changes can affect macOS compilation, packaging, Mach-O code
# signing, dependencies, or the CI/release workflows themselves.
MACOS_EXACT_PATHS = frozenset(
    {
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        "config/inventory/example.yaml",
        "crates/sbc/Cargo.toml",
        "crates/sbc-core/Cargo.toml",
        "crates/sbm-config/Cargo.toml",
        "crates/sbm-crypto/Cargo.toml",
        "crates/sbm-model/Cargo.toml",
        "crates/sbm-ui/Cargo.toml",
        "crates/sbc-core/src/paths.rs",
        "crates/sbc-core/src/scopes.rs",
        "crates/sbc-core/src/service.rs",
        "crates/sbc-core/src/shell.rs",
        "crates/sbc-core/src/state_machine.rs",
        "crates/sbc-core/src/store.rs",
        "crates/sbc-core/src/supervisor.rs",
        "crates/sbc-core/src/trust.rs",
        "crates/sbc/src/commands.rs",
        "crates/sbc/src/install_ops.rs",
        "crates/sbc/src/platform.rs",
        "crates/sbc/src/snapshots.rs",
        "crates/sbc/src/tui/mod.rs",
        "crates/sbc/tests/cli_and_tui.rs",
        "crates/sbc/tests/e2e_lifecycle.rs",
        "crates/sbm-config/src/lib.rs",
        "scripts/client/install.sh",
        "scripts/dev/ci-macos-scope.py",
        ".github/workflows/ci.yml",
        ".github/workflows/sbc.yml",
        ".github/workflows/release.yml",
    }
)

MACOS_PREFIXES = (
    ".cargo/",
    "crates/sbc-platform/",
    "crates/sbc-core/src/store/",
    "crates/sbc-core/src/update/",
    "xtask/",
)

# Narrower subset that requires the heavy native macOS launchd E2E job in
# sbc.yml (pure config synthesis, TUI copy, packaging scripts, and Linux/Windows
# platform adapters are already covered by CI/build-macos + Linux/Windows CI).
MACOS_E2E_EXACT_PATHS = frozenset(
    {
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        "config/inventory/example.yaml",
        "crates/sbc/Cargo.toml",
        "crates/sbc-core/Cargo.toml",
        "crates/sbc-platform/Cargo.toml",
        "crates/sbc-platform/src/command.rs",
        "crates/sbc-platform/src/host.rs",
        "crates/sbc-platform/src/layout.rs",
        "crates/sbc-platform/src/lib.rs",
        "crates/sbc-platform/src/runtime.rs",
        "crates/sbc-platform/src/session.rs",
        "crates/sbc-platform/src/shell.rs",
        "crates/sbc-core/src/paths.rs",
        "crates/sbc-core/src/scopes.rs",
        "crates/sbc-core/src/service.rs",
        "crates/sbc-core/src/shell.rs",
        "crates/sbc-core/src/state_machine.rs",
        "crates/sbc-core/src/store.rs",
        "crates/sbc-core/src/supervisor.rs",
        "crates/sbc-core/src/trust.rs",
        "crates/sbc/src/commands.rs",
        "crates/sbc/src/install_ops.rs",
        "crates/sbc/src/platform.rs",
        "crates/sbc/src/snapshots.rs",
        "crates/sbc/tests/cli_and_tui.rs",
        "crates/sbc/tests/e2e_lifecycle.rs",
        "scripts/client/install.sh",
        "scripts/dev/ci-macos-scope.py",
        ".github/workflows/sbc.yml",
    }
)

MACOS_E2E_PREFIXES = (
    ".cargo/",
    "crates/sbc-platform/src/macos/",
    "crates/sbc-core/src/store/",
    "crates/sbc-core/src/update/",
)

# Paths whose changes affect Linux/Windows sbc E2E tests in sbc.yml.
SBC_E2E_EXACT_PATHS = frozenset(
    {
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        "config/inventory/example.yaml",
        "scripts/client/install.sh",
        "scripts/client/install.ps1",
        "scripts/dev/ci-macos-scope.py",
        "scripts/dev/test-install-ps1.ps1",
        "scripts/dev/test-tun-vm.sh",
        "scripts/dev/fetch-tun-image.sh",
        ".github/workflows/sbc.yml",
    }
)

SBC_E2E_PREFIXES = (
    ".cargo/",
    "crates/sbc/",
    "crates/sbc-platform/",
    "crates/sbc-core/",
    "crates/sbm-config/",
    "crates/sbm-crypto/",
    "crates/sbm-model/",
    "crates/sbm-ui/",
    "scripts/dev/tun-vm/",
)


def normalize_repo_path(path: str) -> str:
    """Normalize a repository-relative POSIX path without stripping dotfile prefixes."""
    normalized = path.strip()
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized


def is_docs_only_path(path: str) -> bool:
    """Return True strictly for documentation files that never affect Rust code or builds."""
    if not path or path != path.strip() or ".." in path.split("/"):
        return False
    normalized = normalize_repo_path(path)
    if normalized in DOCS_ONLY_EXACT_PATHS:
        return True
    return normalized.startswith("docs/") and normalized.endswith(".md")


def matches_macos_path(path: str) -> bool:
    """Return True if a repository-relative POSIX path requires macOS build verification."""
    normalized = normalize_repo_path(path)
    if not normalized:
        return False
    return normalized in MACOS_EXACT_PATHS or normalized.startswith(MACOS_PREFIXES)


def matches_macos_e2e_path(path: str) -> bool:
    """Return True if a repository-relative POSIX path requires native macOS E2E."""
    normalized = normalize_repo_path(path)
    if not normalized:
        return False
    return normalized in MACOS_E2E_EXACT_PATHS or normalized.startswith(
        MACOS_E2E_PREFIXES
    )


def matches_sbc_e2e_path(path: str) -> bool:
    """Return True if a repository-relative POSIX path requires Linux/Windows sbc E2E."""
    normalized = normalize_repo_path(path)
    if not normalized:
        return False
    return normalized in SBC_E2E_EXACT_PATHS or normalized.startswith(SBC_E2E_PREFIXES)


def _git_rev_exists(rev: str) -> bool:
    return (
        subprocess.run(
            ["git", "rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}"],
            capture_output=True,
            check=False,
        ).returncode
        == 0
    )


def git_diff_revs(
    event: str,
    base_sha: str,
    head_sha: str,
    push_before: str = "",
    push_after: str = "",
) -> tuple[str, str] | None:
    """Return exact (base_rev, head_rev) commits to diff, or None to fail safe."""
    if event == "pull_request":
        # On pull_request events, actions/checkout checks out the synthetic merge commit
        # whose first parent is the current base branch tip and HEAD is the merged tree.
        if _git_rev_exists("HEAD^2"):
            return "HEAD^1", "HEAD"
        if base_sha and head_sha:
            mb = subprocess.run(
                ["git", "merge-base", base_sha, head_sha],
                capture_output=True,
                text=True,
                check=False,
            )
            if mb.returncode == 0 and mb.stdout.strip():
                return mb.stdout.strip(), head_sha
        return None

    if event == "push":
        if (
            not push_before
            or not push_after
            or set(push_before) == {"0"}
            or set(push_after) == {"0"}
            or push_before == push_after
        ):
            return None
        if not (_git_rev_exists(push_before) and _git_rev_exists(push_after)):
            return None
        # Fail safe on non-fast-forward / history-rewrite pushes.
        is_anc = subprocess.run(
            ["git", "merge-base", "--is-ancestor", push_before, push_after],
            capture_output=True,
            check=False,
        )
        if is_anc.returncode != 0:
            return None
        return push_before, push_after

    return None


def git_changed_paths_between(base_rev: str, head_rev: str) -> list[str] | None:
    """Return changed paths between base_rev and head_rev, or None on error."""
    # --no-renames ensures both source and destination paths appear when a file moves.
    result = subprocess.run(
        [
            "git",
            "diff",
            "--no-renames",
            "--name-only",
            "-z",
            base_rev,
            head_rev,
        ],
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        return None

    paths: list[str] = []
    for raw_entry in result.stdout.split(b"\0"):
        if not raw_entry:
            continue
        try:
            paths.append(raw_entry.decode("utf-8"))
        except UnicodeDecodeError:
            # Fail safe: non-UTF-8 pathnames cannot be matched reliably.
            return None
    return paths


def git_changed_paths(base_sha: str, head_sha: str) -> list[str] | None:
    """Return changed paths for a pull request, or None if the diff cannot be decoded safely."""
    revs = git_diff_revs("pull_request", base_sha, head_sha)
    if revs is None:
        return None
    return git_changed_paths_between(revs[0], revs[1])


def _git_show_text(rev: str, path: str) -> str | None:
    result = subprocess.run(
        ["git", "show", f"{rev}:{path}"],
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        return None
    try:
        return result.stdout.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _all_modified_regular_files(
    base_rev: str,
    head_rev: str,
    expected: set[str],
    *,
    ignore_docs_only: bool = False,
) -> bool:
    """Verify every non-ignored diff entry is a regular-file modification (`100644 -> 100644 M`)."""
    result = subprocess.run(
        ["git", "diff", "--no-renames", "--raw", "-z", base_rev, head_rev],
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        return False
    tokens = result.stdout.split(b"\0")
    if tokens and tokens[-1] == b"":
        tokens.pop()
    if len(tokens) % 2 != 0:
        return False
    seen: set[str] = set()
    for i in range(0, len(tokens), 2):
        meta = tokens[i].decode("utf-8", errors="strict")
        path = tokens[i + 1].decode("utf-8", errors="strict")
        parts = meta.lstrip(":").split()
        if len(parts) != 5:
            return False
        old_mode, new_mode, _, _, status = parts
        if ignore_docs_only and is_docs_only_path(path):
            if new_mode not in {"100644", "000000"}:
                return False
            continue
        if old_mode != "100644" or new_mode != "100644" or status != "M":
            return False
        seen.add(path)
    return seen == expected


def _strict_equal(left: object, right: object) -> bool:
    """Type-sensitive deep equality so TOML `false` != `0` and `4` != `4.0`."""
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return set(left.keys()) == set(right.keys()) and all(
            _strict_equal(left[k], right[k]) for k in left
        )
    if isinstance(left, list):
        return len(left) == len(right) and all(
            _strict_equal(a, b) for a, b in zip(left, right, strict=True)
        )
    return left == right


def is_version_only_bump(
    base_rev: str,
    head_rev: str,
    changed_paths: list[str] | None,
) -> bool:
    """Return True strictly when non-doc changes only bump workspace SemVer in Cargo/pixi files."""
    if not changed_paths:
        return False
    # Check exact raw paths (no stripping) so trailing-space filenames never collapse.
    path_set = set(changed_paths)
    if len(path_set) != len(changed_paths):
        return False
    non_doc_paths = {p for p in path_set if not is_docs_only_path(p)}
    if "Cargo.toml" not in non_doc_paths or not non_doc_paths <= VERSION_BUMP_FILES:
        return False

    try:
        if not _all_modified_regular_files(
            base_rev, head_rev, non_doc_paths, ignore_docs_only=True
        ):
            return False

        base_cargo_raw = _git_show_text(base_rev, "Cargo.toml")
        head_cargo_raw = _git_show_text(head_rev, "Cargo.toml")
        if base_cargo_raw is None or head_cargo_raw is None:
            return False
        base_cargo = tomllib.loads(base_cargo_raw)
        head_cargo = tomllib.loads(head_cargo_raw)
        old_ver = base_cargo["workspace"]["package"]["version"]
        new_ver = head_cargo["workspace"]["package"]["version"]
        if (
            not isinstance(old_ver, str)
            or not isinstance(new_ver, str)
            or old_ver == new_ver
            or not SEMVER_RE.match(old_ver)
            or not SEMVER_RE.match(new_ver)
        ):
            return False

        masked_base_cargo = copy.deepcopy(base_cargo)
        masked_head_cargo = copy.deepcopy(head_cargo)
        masked_base_cargo["workspace"]["package"]["version"] = "<VERSION>"
        masked_head_cargo["workspace"]["package"]["version"] = "<VERSION>"
        if not _strict_equal(masked_base_cargo, masked_head_cargo):
            return False

        if "pixi.toml" in non_doc_paths:
            base_pixi_raw = _git_show_text(base_rev, "pixi.toml")
            head_pixi_raw = _git_show_text(head_rev, "pixi.toml")
            if base_pixi_raw is None or head_pixi_raw is None:
                return False
            base_pixi = tomllib.loads(base_pixi_raw)
            head_pixi = tomllib.loads(head_pixi_raw)
            # Match xtask/src/main.rs: Pixi prerelease tags normalize '-' to '.'.
            if (
                base_pixi["workspace"]["version"] != old_ver.replace("-", ".")
                or head_pixi["workspace"]["version"] != new_ver.replace("-", ".")
            ):
                return False
            base_pixi["workspace"]["version"] = "<VERSION>"
            head_pixi["workspace"]["version"] = "<VERSION>"
            if not _strict_equal(base_pixi, head_pixi):
                return False

        if "Cargo.lock" in non_doc_paths:
            base_lock_raw = _git_show_text(base_rev, "Cargo.lock")
            head_lock_raw = _git_show_text(head_rev, "Cargo.lock")
            if base_lock_raw is None or head_lock_raw is None:
                return False
            base_lock = tomllib.loads(base_lock_raw)
            head_lock = tomllib.loads(head_lock_raw)
            if set(base_lock.keys()) != set(head_lock.keys()):
                return False
            for key in base_lock:
                if key != "package" and not _strict_equal(
                    base_lock[key], head_lock[key]
                ):
                    return False
            base_pkgs = base_lock.get("package")
            head_pkgs = head_lock.get("package")
            if (
                not isinstance(base_pkgs, list)
                or not isinstance(head_pkgs, list)
                or len(base_pkgs) != len(head_pkgs)
            ):
                return False
            bumped_local = 0
            for bp, hp in zip(base_pkgs, head_pkgs, strict=True):
                if _strict_equal(bp, hp):
                    continue
                if (
                    "source" in bp
                    or "checksum" in bp
                    or "source" in hp
                    or "checksum" in hp
                ):
                    return False
                if bp.get("version") != old_ver or hp.get("version") != new_ver:
                    return False
                bp_masked = dict(bp)
                hp_masked = dict(hp)
                bp_masked["version"] = "<VERSION>"
                hp_masked["version"] = "<VERSION>"
                if not _strict_equal(bp_masked, hp_masked):
                    return False
                bumped_local += 1
            if bumped_local == 0:
                return False
    except Exception:  # noqa: BLE001 -- fail closed to full CI on any parse/schema error
        return False

    return True


def _decide_by_matcher(
    event: str,
    changed_paths: list[str] | None,
    matcher,
    matched_reason: str,
    unmatched_reason: str,
    *,
    has_label: bool = False,
    version_bump_only: bool = False,
) -> tuple[bool, str, int]:
    if event not in {"pull_request", "push"}:
        return True, "non_pr_event", 0
    if event == "pull_request" and has_label:
        return True, "label_override", 0
    if changed_paths is None:
        return True, "diff_unavailable", 0
    if version_bump_only:
        return False, "version_bump_only", 0
    matched_count = sum(1 for path in changed_paths if matcher(path))
    if matched_count > 0:
        return True, matched_reason, matched_count
    return False, unmatched_reason, 0


def decide_macos(
    event: str,
    has_label: bool,
    changed_paths: list[str] | None,
    *,
    version_bump_only: bool = False,
) -> tuple[bool, str, int]:
    """Return (run_macos, fixed_reason_code, matched_count)."""
    return _decide_by_matcher(
        event,
        changed_paths,
        matches_macos_path,
        "macos_paths_matched",
        "no_macos_paths_matched",
        has_label=has_label,
        version_bump_only=version_bump_only,
    )


def decide_macos_e2e(
    event: str,
    has_label: bool,
    changed_paths: list[str] | None,
    *,
    version_bump_only: bool = False,
) -> tuple[bool, str, int]:
    """Return (run_macos_e2e, fixed_reason_code, matched_count)."""
    return _decide_by_matcher(
        event,
        changed_paths,
        matches_macos_e2e_path,
        "macos_e2e_paths_matched",
        "no_macos_e2e_paths_matched",
        has_label=has_label,
        version_bump_only=version_bump_only,
    )


def decide_sbc_e2e(
    event: str,
    changed_paths: list[str] | None,
    *,
    version_bump_only: bool = False,
) -> tuple[bool, str, int]:
    """Return (run_e2e, fixed_reason_code, matched_count)."""
    return _decide_by_matcher(
        event,
        changed_paths,
        matches_sbc_e2e_path,
        "sbc_paths_matched",
        "no_sbc_paths_matched",
        version_bump_only=version_bump_only,
    )


def decide_rust(
    event: str,
    changed_paths: list[str] | None,
) -> tuple[bool, str, int]:
    """Return (run_rust, fixed_reason_code, non_doc_count); fail closed on empty/unknown diffs."""
    if event not in {"pull_request", "push"}:
        return True, "non_pr_event", 0
    if changed_paths is None:
        return True, "diff_unavailable", 0
    if not changed_paths:
        return True, "empty_diff", 0
    non_doc_count = sum(1 for path in changed_paths if not is_docs_only_path(path))
    if non_doc_count > 0:
        return True, "non_doc_paths_matched", non_doc_count
    return False, "docs_only", 0


def parse_bool(raw: str) -> bool:
    return raw.strip().lower() in {"1", "true", "yes"}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--event",
        default=os.environ.get("GITHUB_EVENT_NAME", ""),
        help="GitHub Actions event name (default: $GITHUB_EVENT_NAME)",
    )
    parser.add_argument(
        "--base-sha",
        default=os.environ.get("PR_BASE_SHA", ""),
        help="Pull request base commit SHA (fallback when HEAD is not a merge commit)",
    )
    parser.add_argument(
        "--head-sha",
        default=os.environ.get("PR_HEAD_SHA", ""),
        help="Pull request head commit SHA (fallback when HEAD is not a merge commit)",
    )
    parser.add_argument(
        "--push-before",
        default=os.environ.get("PUSH_BEFORE_SHA", ""),
        help="Push event base commit SHA (default: $PUSH_BEFORE_SHA)",
    )
    parser.add_argument(
        "--push-after",
        default=os.environ.get("PUSH_AFTER_SHA", ""),
        help="Push event head commit SHA (default: $PUSH_AFTER_SHA)",
    )
    parser.add_argument(
        "--has-label",
        default=os.environ.get("HAS_MACOS_LABEL", "false"),
        help=f"Whether the PR carries the '{MACOS_LABEL}' label (true/false)",
    )
    parser.add_argument(
        "--paths",
        nargs="*",
        default=None,
        help="Explicit changed paths (for testing; bypasses git diff)",
    )
    parser.add_argument(
        "--github-output",
        default=os.environ.get("GITHUB_OUTPUT", ""),
        help="Path to write GitHub Actions step outputs",
    )
    args = parser.parse_args()

    has_label = parse_bool(args.has_label)
    version_bump_only = False
    if args.event not in {"pull_request", "push"}:
        changed_paths: list[str] | None = []
    elif args.paths is not None:
        changed_paths = args.paths
    else:
        revs = git_diff_revs(
            args.event,
            args.base_sha,
            args.head_sha,
            args.push_before,
            args.push_after,
        )
        if revs is None:
            changed_paths = None
        else:
            changed_paths = git_changed_paths_between(revs[0], revs[1])
            version_bump_only = is_version_only_bump(revs[0], revs[1], changed_paths)

    run_macos, macos_reason, macos_matched = decide_macos(
        args.event,
        has_label,
        changed_paths,
        version_bump_only=version_bump_only,
    )
    run_macos_e2e, macos_e2e_reason, macos_e2e_matched = decide_macos_e2e(
        args.event,
        has_label,
        changed_paths,
        version_bump_only=version_bump_only,
    )
    run_e2e, e2e_reason, e2e_matched = decide_sbc_e2e(
        args.event,
        changed_paths,
        version_bump_only=version_bump_only,
    )
    run_rust, rust_reason, rust_matched = decide_rust(args.event, changed_paths)

    macos_val = "true" if run_macos else "false"
    macos_e2e_val = "true" if run_macos_e2e else "false"
    e2e_val = "true" if run_e2e else "false"
    rust_val = "true" if run_rust else "false"
    # Emit only fixed reason codes and counts — never echo untrusted PR filenames to stdout.
    print(
        f"run_macos={macos_val} reason={macos_reason} matched={macos_matched} "
        f"run_macos_e2e={macos_e2e_val} macos_e2e_reason={macos_e2e_reason} macos_e2e_matched={macos_e2e_matched} "
        f"run_e2e={e2e_val} e2e_reason={e2e_reason} e2e_matched={e2e_matched} "
        f"run_rust={rust_val} rust_reason={rust_reason} rust_matched={rust_matched}"
    )

    if args.github_output:
        with Path(args.github_output).open("a", encoding="utf-8") as handle:
            handle.write(f"run_macos={macos_val}\n")
            handle.write(f"run_macos_e2e={macos_e2e_val}\n")
            handle.write(f"run_e2e={e2e_val}\n")
            handle.write(f"run_rust={rust_val}\n")

    return 0


if __name__ == "__main__":
    sys.exit(main())
