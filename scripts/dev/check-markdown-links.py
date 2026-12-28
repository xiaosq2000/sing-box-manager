"""Verify every relative local Markdown link resolves to an existing file."""

# ruff: noqa: INP001 -- this is a standalone development script, not a package

from __future__ import annotations

import subprocess
from pathlib import Path


def tracked_markdown_files(root: Path) -> list[str]:
    result = subprocess.run(
        ["git", "ls-files", "-z", "--", "*.md"],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    )
    return sorted(set(result.stdout.split("\0")) - {""})


def find_broken_links(root: Path, rel_paths: list[str]) -> list[str]:
    broken: list[str] = []
    for rel in rel_paths:
        doc_path = root / rel
        if not doc_path.is_file():
            continue
        content = doc_path.read_text(encoding="utf-8")
        for idx, line in enumerate(content.splitlines(), start=1):
            rest = line
            while "](" in rest:
                _, after = rest.split("](", 1)
                if ")" not in after:
                    break
                raw_target, rest = after.split(")", 1)
                target = raw_target.strip()
                if (
                    not target
                    or "://" in target
                    or target.startswith("#")
                    or target.startswith("mailto:")
                ):
                    continue
                path_part = target.split("#", 1)[0]
                if not path_part:
                    continue
                resolved = doc_path.parent / path_part
                if not resolved.exists():
                    broken.append(f"{rel}:{idx}: broken link {target!r}")
    return broken


def main() -> int:
    root = Path(__file__).resolve().parents[2]
    files = tracked_markdown_files(root)
    broken = find_broken_links(root, files)
    if broken:
        print("Broken local Markdown links:")
        for item in broken:
            print(f"  {item}")
        return 1
    print(f"Markdown link check passed ({len(files)} files checked).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
