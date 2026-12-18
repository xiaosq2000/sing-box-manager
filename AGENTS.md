# AGENTS.md

## Design and release scope

- Large refactors are welcome when they leave fewer or simpler core concepts. Name the duplication or responsibility being removed before adding an abstraction.
- Give each minor release one user-facing theme. Move unrelated work to a separate roadmap rather than expanding the release gate.
- Start each minor roadmap and the descriptions of its planning and release PRs with a one-sentence **TL;DR** explaining what changes for users. This is optional for implementation PRs.

## Repository safeguards

- Keep `.cache`, `releases`, and `~/.cache/sbc-tun-e2e` as symlinks into `/data/sing-box-manager`; use `/usr/bin/rsync` for ACL copies.
- Never commit, print, or read real inventories, `.env`, private keys, or generated releases; use fixtures only.
- Local code tasks do not authorize live release, deploy, install, or gc.
- Verify changes with `pixi run check` (plus `pixi run check-cross-rust` for Linux musl release builds). Native macOS and Windows release builds run on GitHub Actions.
