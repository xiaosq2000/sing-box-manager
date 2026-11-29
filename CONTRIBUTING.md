# Contributing

Checked on 2026-11-29.

## Development environment

Use Linux x86-64, Pixi, and the locked environment:

```sh
pixi install --locked
pixi run precommit-install
```

See [DEVELOPMENT.md](docs/DEVELOPMENT.md) for verification commands and
platform compatibility requirements (`CGO_ENABLED=0` Go client, POSIX `sh` Unix
installer, Bash 3.2 shell integration, Windows PowerShell 5.1 installer).

## Keep operations private

Commit only source code, documentation, example configuration, and synthetic
fixtures. Never commit real inventories (even encrypted), `.env` files, private
keys, generated releases, subscription links, logs, or databases. Only
`config/inventory/example.yaml`, `.sops.example.yaml`, and `.env.example` belong
in public source control. See [SECRET_HANDLING.md](docs/SECRET_HANDLING.md).

Never copy production credentials into tests. Use documentation domains,
reserved IP ranges, and clearly synthetic values. Secret-scanner exceptions in
`.gitleaks.toml` must name an exact public file path, exact reviewed non-secret
value, and a single rule.

## Checks before a pull request

```sh
PATH="/usr/bin:/bin:$PATH" pixi run check
pixi run docstale check
pixi run python scripts/dev/check-public-tree.py --history
bash scripts/dev/check-secrets.sh
```

Removing a secret in a later commit does not remove it from Git history. Rotate
any exposed credential immediately and follow [SECURITY.md](SECURITY.md).

## CI and review

CI runs on GitHub-hosted Linux, macOS, and Windows runners with read-only
`contents: read` permissions and zero production credentials. Actions are pinned
to full commit hashes.

Use fixture-based local checks for code changes; do not run live releases,
deploys, or destructive cleanup merely to validate a pull request. Run native
E2E tests only in disposable environments or the manual `workflow_dispatch`
`e2e-tun` job.

Preserve the GPLv3 license and third-party notices. Report security issues
privately per [SECURITY.md](SECURITY.md).
