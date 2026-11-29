# AGENTS.md

Checked on 2026-11-29.

This repo builds `sing-box` releases, serves authenticated downloads, and deploys
the code and an already-built release directory to a VPS. Use Pixi and Python 3.12.

## Workstation storage

Store large local artifacts under `/data/sing-box-manager`.
Keep source, Git metadata, worktrees, Pixi environments, and global tool caches at their existing paths.

| Original path                          | Storage path                      | Checked    |
| -------------------------------------- | --------------------------------- | ---------- |
| `~/Projects/sing-box-manager/.cache`   | `/data/sing-box-manager/cache`    | 2026-10-26 |
| `~/Projects/sing-box-manager/releases` | `/data/sing-box-manager/releases` | 2026-10-26 |
| `~/.cache/sbc-tun-e2e`                 | `/data/sing-box-manager/tun-e2e`  | 2026-10-26 |

The original paths remain symbolic links. Do not replace these links with new directories.
For ACL-preserving copies, use `/usr/bin/rsync`. Pixi's rsync does not support ACLs (2026-10-26).

## Working scope

Local edits and fixture-based checks are authorized for the requested change.
Continue through relevant verification, fixes, and doc updates without asking for
approval at each step.

A code or docs task does not imply a live release, deploy, installation, or garbage
collection. For requested operations, use the target and authorization already
supplied. Ask only when a material detail or authorization is missing.

Explicit user instructions take precedence over project and skill guidelines.
Load a skill only when its task applies. If an instruction blocks requested work,
identify the file and exact instruction, explain the conflict, and continue any
unaffected work.

## Design direction

Prefer clean breaks when they reduce long-term complexity, maintenance or runtime cost.
Use mature frameworks and libraries instead of custom machinery with the same purpose.
Preserve useful data and security requirements, not obsolete implementation details.
State the cut list, migration boundary and acceptance evidence. Do not maintain parallel architectures indefinitely.
A design decision does not authorize a production cutover or data removal.

## Engineering guardrails

- Build only vertical slices wired end-to-end to a live CLI or HTTP entry point;
  never commit dormant schemas, wire codecs, or multi-phase scaffolding without a caller.
- Prefer standard OS and framework primitives (`flock`, `systemd`, atomic `rename`,
  Django ORM, Go `net/http`) over custom transaction journals, recovery timers,
  `/proc` scanners, or hand-rolled parsers.
- Keep test code proportional to production code (~1:1 to 1.5:1); test observable
  behavior at module boundaries rather than internal state permutations.
- Keep at most 1–2 short-lived feature branches or worktrees at a time; delete
  merged or superseded branches immediately.

## Find the relevant context

Read the guide for the behavior being changed. A wording fix needs only the
surrounding context.

| Changing                                                        | Read                                                                                                                      |
| --------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| CLI overview or repository structure                            | [README.md](README.md)                                                                                                    |
| Release, deploy, portal, PostgreSQL control plane, Snell, stats | [OPERATIONS.md](docs/OPERATIONS.md), [SECRET_HANDLING.md](docs/SECRET_HANDLING.md)                                        |
| Inventory, credentials, signing keys, TLS, redaction            | [SECRET_HANDLING.md](docs/SECRET_HANDLING.md)                                                                             |
| Go client (`sbc`), Unix installer, Linux TUN, diagnostics       | [README_SBC.md](docs/README_SBC.md), [SECRET_HANDLING.md](docs/SECRET_HANDLING.md), [DEVELOPMENT.md](docs/DEVELOPMENT.md) |
| Windows client (`sbc.exe`) and `install.ps1`                    | [README_WIN.md](docs/README_WIN.md), [README_SBC.md](docs/README_SBC.md)                                                  |
| Mobile profiles, routing, import URIs, QR codes                 | [README_MOBILE.md](docs/README_MOBILE.md), [OPERATIONS.md](docs/OPERATIONS.md)                                            |
| Terminal UI, colors, glyphs, CLI language                       | [DEVELOPMENT.md](docs/DEVELOPMENT.md#terminal-ui-design), [README_SBC.md](docs/README_SBC.md#terminal-output)             |
| Checks, CI, `docstale`, public-tree policy                      | [DEVELOPMENT.md](docs/DEVELOPMENT.md), [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md)                     |

## Project constraints

- Read [SECRET_HANDLING.md](docs/SECRET_HANDLING.md) before accessing runtime
  inventory, passwords, or TLS material. Treat inventory, `.env`, keys, and
  generated releases as sensitive; keep their values out of logs and committed
  templates. Use examples and fixtures for development checks. Never commit real
  inventory (including encrypted inventory) or operator state. Keep public PR
  jobs on GitHub-hosted runners.
- `sbm release` uses the working tree config as-is. Do not add git-based config
  resets. Every `sbm` operation requires `--config PATH` or exported `SBM_CONFIG`.
- Preserve authentication, host validation, and download path checks. Keep the
  hosted Unix installer POSIX `sh` compatible, shared Bash scripts and shell
  integration Bash 3.2 compatible (including when sourced by `zsh`), and Windows
  scripts Windows PowerShell 5.1 compatible.
- `sbc` uses Cobra and pflag for its command layer and Charmbracelet (`lipgloss`,
  `bubbletea`, and `bubbles`) for terminal rendering and interactive selection.
  Keep other client code standard-library-only. Build with `CGO_ENABLED=0`.
- Respect the user's terminal theme through default foreground/background colors
  and ANSI palette slots without Nerd Fonts. Follow
  [terminal UI design](docs/DEVELOPMENT.md#terminal-ui-design).

## Completion

Use the checks in [DEVELOPMENT.md](docs/DEVELOPMENT.md) that fit the change.
Pixi style and lint tasks can rewrite files.

Use `pixi run docstale check` to find docs whose sources changed since their last
review. Exit `2` requests review; update durable facts when needed, then run
`pixi run docstale stamp <document>`. Keep the context table and `docstale.toml`
aligned when adding or moving mapped code or docs.

Finish when the requested behavior and relevant docs are updated and the chosen
checks pass, or report a concrete blocker. State what changed and what was verified.
