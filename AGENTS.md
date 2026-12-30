# AGENTS.md

## Design and release scope

- Large refactors are welcome when they leave fewer or simpler core concepts. Name the duplication or responsibility being removed before adding an abstraction.
- Give each minor release one user-facing theme. Move unrelated work to a separate roadmap rather than expanding the release gate.
- Start each minor roadmap and the descriptions of its planning and release PRs with a one-sentence **TL;DR** explaining what changes for users. This is optional for implementation PRs.

## Trust boundaries and PR budget

- Treat the operator workstation as a single-admin trusted host: do not defend against hostile same-UID local processes, local `PATH` shadowing, or symlink races unless explicitly scoped. Public VPS boundaries (`sbm serve`, `runtime.yaml`, Edge rosters, SOPS decryption) remain strict.
- Target <= 500 added production lines per PR (excluding tests and `Cargo.lock`); stop to split or simplify before exceeding ~800 production lines.
- Triage external review findings with a 3-way verdict (`Fix`, `Simplify`, or `Reject` when outside the trust boundary or net complexity exceeds risk); never pile defensive guards onto a design that can be simplified instead.
- Prefer mature pure-Rust third-party crates that satisfy `xtask/tests/workspace_policy.rs` over self-rolled protocol or transport code. Keep the workspace-wide zero-OpenSSL / zero-`aws-lc-rs` / zero-`native-tls` guardrail (`rustls + ring + webpki-roots`, plus no `core-foundation-sys` in `sbc*`) so `cargo-zigbuild` static musl cross-builds remain reproducible and single-provider.

## Repository safeguards

- Keep `.cache`, `releases`, and `~/.cache/sbc-tun-e2e` as symlinks into `/data/sing-box-manager`; use `/usr/bin/rsync` for ACL copies.
- Never commit, print, or read real inventories, `.env`, private keys, or generated releases; use fixtures only.
- Local code tasks do not authorize live release, deploy, install, or gc.
- Verify changes with `pixi run check` (plus `pixi run check-cross-rust` for Linux musl release builds). Native macOS and Windows release builds run on GitHub Actions.
