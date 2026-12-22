"""Decide whether sbc E2E and macOS CI jobs should run for a GitHub Actions event."""

# ruff: noqa: INP001 -- standalone CI helper script, not a package

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

MACOS_LABEL = "ci:macos"

# Paths whose changes can affect macOS runtime behavior, cross-compilation,
# packaging, Mach-O code signing, dependencies, or the workflows themselves.
MACOS_EXACT_PATHS = frozenset(
    {
        "Cargo.toml",
        "Cargo.lock",
        "pixi.toml",
        "pixi.lock",
        "rust-toolchain.toml",
        "config/inventory/example.yaml",
        "crates/sbc/Cargo.toml",
        "crates/sbc-core/Cargo.toml",
        "crates/sbc-core/src/paths.rs",
        "crates/sbc-core/src/scopes.rs",
        "crates/sbc-core/src/service.rs",
        "crates/sbc-core/src/shell.rs",
        "crates/sbc-core/src/store.rs",
        "crates/sbc-core/src/supervisor.rs",
        "crates/sbc-core/src/trust.rs",
        "crates/sbc/src/install_ops.rs",
        "crates/sbc/src/platform.rs",
        "crates/sbc/src/snapshots.rs",
        "crates/sbc/src/tui/mod.rs",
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


def matches_macos_path(path: str) -> bool:
    """Return True if a repository-relative POSIX path requires macOS verification."""
    normalized = normalize_repo_path(path)
    if not normalized:
        return False
    return normalized in MACOS_EXACT_PATHS or normalized.startswith(MACOS_PREFIXES)


def matches_sbc_e2e_path(path: str) -> bool:
    """Return True if a repository-relative POSIX path requires Linux/Windows sbc E2E."""
    normalized = normalize_repo_path(path)
    if not normalized:
        return False
    return normalized in SBC_E2E_EXACT_PATHS or normalized.startswith(SBC_E2E_PREFIXES)


def git_changed_paths(base_sha: str, head_sha: str) -> list[str] | None:
    """Return changed paths for a pull request, or None if the diff cannot be decoded safely."""
    # On pull_request events, actions/checkout checks out the synthetic merge commit
    # whose first parent is the current base branch tip and HEAD is the merged tree.
    has_merge_parent = (
        subprocess.run(
            ["git", "rev-parse", "--verify", "--quiet", "HEAD^2"],
            capture_output=True,
            check=False,
        ).returncode
        == 0
    )
    # --no-renames ensures both source and destination paths appear when a file moves.
    if has_merge_parent:
        diff_args = [
            "git",
            "diff",
            "--no-renames",
            "--name-only",
            "-z",
            "HEAD^1",
            "HEAD",
        ]
    elif base_sha and head_sha:
        diff_args = [
            "git",
            "diff",
            "--no-renames",
            "--name-only",
            "-z",
            f"{base_sha}...{head_sha}",
        ]
    else:
        return None

    result = subprocess.run(diff_args, capture_output=True, check=False)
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


def decide_macos(
    event: str,
    has_label: bool,
    changed_paths: list[str] | None,
) -> tuple[bool, str, int]:
    """Return (run_macos, fixed_reason_code, matched_count)."""
    if event != "pull_request":
        return True, "non_pr_event", 0
    if has_label:
        return True, "label_override", 0
    if changed_paths is None:
        return True, "diff_unavailable", 0
    matched_count = sum(1 for path in changed_paths if matches_macos_path(path))
    if matched_count > 0:
        return True, "macos_paths_matched", matched_count
    return False, "no_macos_paths_matched", 0


def decide_sbc_e2e(
    event: str,
    changed_paths: list[str] | None,
) -> tuple[bool, str, int]:
    """Return (run_e2e, fixed_reason_code, matched_count)."""
    if event != "pull_request":
        return True, "non_pr_event", 0
    if changed_paths is None:
        return True, "diff_unavailable", 0
    matched_count = sum(1 for path in changed_paths if matches_sbc_e2e_path(path))
    if matched_count > 0:
        return True, "sbc_paths_matched", matched_count
    return False, "no_sbc_paths_matched", 0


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
    if args.event != "pull_request":
        changed_paths: list[str] | None = []
    elif args.paths is not None:
        changed_paths = args.paths
    else:
        changed_paths = git_changed_paths(args.base_sha, args.head_sha)

    run_macos, macos_reason, macos_matched = decide_macos(
        args.event, has_label, changed_paths
    )
    run_e2e, e2e_reason, e2e_matched = decide_sbc_e2e(args.event, changed_paths)

    macos_val = "true" if run_macos else "false"
    e2e_val = "true" if run_e2e else "false"
    # Emit only fixed reason codes and counts — never echo untrusted PR filenames to stdout.
    print(
        f"run_macos={macos_val} reason={macos_reason} matched={macos_matched} "
        f"run_e2e={e2e_val} e2e_reason={e2e_reason} e2e_matched={e2e_matched}"
    )

    if args.github_output:
        with Path(args.github_output).open("a", encoding="utf-8") as handle:
            handle.write(f"run_macos={macos_val}\n")
            handle.write(f"run_e2e={e2e_val}\n")

    return 0


if __name__ == "__main__":
    sys.exit(main())
