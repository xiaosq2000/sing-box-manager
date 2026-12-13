# Security Policy

## Report vulnerabilities privately

Use GitHub's **Security -> Report a vulnerability** (or contact the maintainer email in `pixi.toml` with a high-level summary first). Never post credentials, subscription links, private inventories, or user data publicly.

## If a credential is exposed

1. Revoke or rotate the credential immediately; deleting a file does not scrub Git history.
2. Audit affected systems and rewrite Git history if needed.
3. Re-run `pixi run check-secrets`.

- **Subscription links**: rotate per-account tokens immediately via `sbm account reset-link <username>`.
- **Proxy credentials**: rotate per-account protocol credentials via `sbm account rotate <username>` or node-shared secrets (`connection_api`, `hysteria2_obfs`, `snell_psk`) via `sbm secret rotate <kind|all>`.
- **Ed25519 manifest signing key**: generate a new key via `sbm key init --force`, update `TRUSTED_MANIFEST_PUBLIC_KEYS` in `crates/sbm-crypto/src/lib.rs`, and ship a new `sbc` client release.
