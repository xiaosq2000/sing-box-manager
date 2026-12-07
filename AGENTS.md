# AGENTS.md

- Keep `.cache`, `releases`, and `~/.cache/sbc-tun-e2e` as symlinks into `/data/sing-box-manager`; use `/usr/bin/rsync` for ACL copies.
- Never commit, print, or read real inventories, `.env`, private keys, or generated releases; use fixtures only.
- Local code tasks do not authorize live release, deploy, install, or gc.
- Verify changes with `pixi run check` (plus `pixi run check-cross` for Go and `pixi run test-postgres` for control-plane/portal changes).
