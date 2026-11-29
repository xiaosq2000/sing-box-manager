# Security Policy

Checked on 2026-11-29.

## Report vulnerabilities privately

Use GitHub's **Security -> Report a vulnerability** for this repository when
private reporting is enabled. Do not post vulnerabilities, credentials,
subscription links, private inventories, or user data in public issues or pull
requests.

If private reporting is unavailable, contact the maintainer at the email address
in `pixi.toml` with a high-level summary first; never email production secrets.
Include the commit hash, impact, and reproduction steps using synthetic fixtures.

## If a credential is exposed

1. Revoke or rotate the credential immediately; deleting a file does not remove
   it from history.
2. Identify affected systems and user accounts.
3. Rewrite affected Git history if necessary and coordinate with collaborators.
4. Re-run secret scans (`bash scripts/dev/check-secrets.sh`) and audit access logs.

A client signing-key rotation requires updating `internal/trust/trust.go` on
clients. Rotating subscription or session secrets invalidates active links or
tokens. See [SECRET_HANDLING.md](docs/SECRET_HANDLING.md) and
[OPERATIONS.md](docs/OPERATIONS.md) before rotating production keys.

## Repository boundaries

Public source control holds only code, examples, and synthetic fixtures.
Real inventories (including SOPS-encrypted files), TLS/signing keys, generated
releases, and PostgreSQL dumps stay outside public Git and CI artifacts.

CI uses disposable GitHub-hosted runners with `contents: read` and no production
credentials. Never run public pull requests on persistent self-hosted runners or
privileged `pull_request_target` workflows.

The Linux TUN acceptance script (`scripts/dev/test-tun-vm.sh`) runs inside a
disposable QEMU guest against local synthetic fixtures and changes no host
network or service.
