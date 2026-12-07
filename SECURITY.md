# Security Policy

## Report vulnerabilities privately

Use GitHub's **Security -> Report a vulnerability** (or contact the maintainer email in `pixi.toml` with a high-level summary first). Never post credentials, subscription links, private inventories, or user data publicly.

## If a credential is exposed

1. Revoke or rotate the credential immediately; deleting a file does not scrub Git history.
2. Audit affected systems and rewrite Git history if needed.
3. Re-run `pixi run check-secrets`.

Rotating the Ed25519 client signing key requires updating `internal/trust/trust.go` on clients. Rotating subscription or session secrets invalidates active links or tokens.
