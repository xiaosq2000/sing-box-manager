# Development Guide

Checked on 2026-11-29.

## Setup

Use Linux x86-64 and Pixi with the locked environment:

```sh
pixi install --locked
pixi run precommit-install
```

Invoke Pixi as a bare command (`pixi run ...`), never through `.pixi/envs/...`
paths.

## Standard checks

| Command                                                      | Scope                                                                                        |
| ------------------------------------------------------------ | -------------------------------------------------------------------------------------------- |
| `PATH="/usr/bin:/bin:$PATH" pixi run check`                  | Format, lint (`ruff`, `codespell`, `shellcheck`, `go vet`), `ty`, pytest, Go tests           |
| `pixi run style`                                             | Format and lint only (`ruff`, `taplo`, `prettier`, `shfmt`, `gofmt`, `shellcheck`, `go vet`) |
| `pixi run typecheck`                                         | Static type checking (`ty check`)                                                            |
| `pixi run test`                                              | Python unit and fixture tests (`pytest -q`)                                                  |
| `PATH="/usr/bin:/bin:$PATH" pixi run test-go`                | Go unit tests (`go test ./...`), including `internal/i18n` completeness                      |
| `pixi run docstale check`                                    | Detect docs whose mapped sources changed (`exit 2` = review needed)                          |
| `pixi run docstale stamp <doc>`                              | Update `docstale.lock` after reviewing a document                                            |
| `pixi run python scripts/dev/check-public-tree.py --history` | Reject operational files across index and Git history                                        |
| `bash scripts/dev/check-secrets.sh`                          | Scan reachable Git history with pinned Gitleaks (redacted output)                            |

Prepending `/usr/bin:/bin` to `PATH` ensures `TestCompletionNativeUnixShells`
uses the system `/usr/bin/zsh` rather than an interactive Pixi-bundled zsh.

## Focused and native-platform checks

### Real `sing-box` binary tests

Fetch pinned upstream client and custom server binaries once (unset proxy env
vars before large downloads if proxy traffic is metered):

```sh
pixi run fetch-sing-box
pixi run fetch-sing-box-server
SBM_REQUIRE_SING_BOX=1 \
SBM_TEST_SING_BOX_SERVER="$PWD/.cache/sing-box-manager/server/sing-box" \
pixi run test
```

### PostgreSQL control-plane tests

```sh
SBM_REQUIRE_POSTGRES=1 pixi run -e control-plane-test test \
  tests/test_control_plane*.py tests/test_routes.py tests/test_deploy.py \
  tests/test_provision.py tests/test_remote_config.py
```

Native systemd + PostgreSQL integration check (disposable runner):

```sh
SBM_CP_NATIVE_E2E=1 pixi run -e control-plane-test python scripts/dev/test-control-plane-native.py
```

### Cross-platform Go verification

```sh
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
  CGO_ENABLED=0 GOOS=${target%/*} GOARCH=${target#*/} pixi run go build -o /dev/null ./cmd/sbc
done
GOOS=windows GOARCH=amd64 pixi run go vet ./...
GOOS=darwin GOARCH=amd64 pixi run go vet ./...
GOOS=windows GOARCH=amd64 pixi run go test -c ./internal/cli -o /dev/null
for os in linux darwin windows; do
  CGO_ENABLED=0 GOOS=$os GOARCH=amd64 pixi run go test -tags e2e -c ./internal/e2e -o /dev/null
done
```

### Disposable end-to-end tests

- **Cross-platform `sbc` E2E** (disposable host only; mutates runner user services):
  `SBC_E2E=1 go test -tags e2e -count=1 -v ./internal/e2e`
- **Windows PowerShell installer** (Windows PowerShell 5.1 & PowerShell 7):
  `./scripts/dev/test-install-ps1.ps1`
- **Linux TUN QEMU VM acceptance** (boots a disposable Ubuntu cloud image with
  local synthetic fixtures; never modifies host network or services):
  ```sh
  pixi run fetch-sing-box
  bash scripts/dev/fetch-tun-image.sh
  pixi run bash scripts/dev/test-tun-vm.sh
  ```
  In GitHub Actions, `e2e-tun` in `.github/workflows/sbc.yml` runs on manual
  `workflow_dispatch`.

## Terminal UI design

`sbc` terminal rendering follows these rules:

- **Libraries**: Command parsing uses Cobra/pflag; rendering and interactive
  selectors use Charmbracelet (`lipgloss`, `bubbletea`, `bubbles`). Other client
  packages use the Go standard library only.
- **Theme respect**: Use default terminal foreground/background colors and ANSI
  palette slots (`0`–`15`). Never probe terminal background color (`OSC 11`) or
  hardcode RGB/256-color values that clash with light or dark themes.
- **No Nerd Fonts**: Use standard Unicode box drawing (`╭`, `│`, `─`, `╰`) and
  ASCII indicators so output renders cleanly in Ubuntu 18.04's default GNOME
  Terminal without patched fonts.
- **Plain fallback**: Disable styling and interactive controls when stdout/stdin
  is not a TTY, `TERM=dumb`, `NO_COLOR` is set, `CLICOLOR=0`, or `--json` is
  requested.
- **Sanitization & localization**: Pass untrusted strings (API mode/protocol
  names, errors, hostnames) through `tui.SafeText` / `tui.SafeLines` to strip
  escape/bidi sequences. Every `i18n.T` / `i18n.New` / `i18n.Errorf` message in
  `cmd/` and `internal/` must have an exact Simplified Chinese translation in
  `internal/i18n/`, enforced automatically by `go test ./internal/i18n`.

## Compatibility constraints

| Component                                 | Minimum target                     |
| ----------------------------------------- | ---------------------------------- |
| `sing_box_manager/web/client/install.sh`  | POSIX `sh` (`shellcheck`)          |
| `internal/shell/` & shared Unix scripts   | Bash 3.2 and `zsh` (`set -a` safe) |
| `sing_box_manager/web/client/install.ps1` | Windows PowerShell 5.1             |
| `sbc` Go binaries                         | `CGO_ENABLED=0`, Go 1.25           |
| Python server & tooling                   | Python 3.12 via Pixi               |
