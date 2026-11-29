# Secret Handling

Checked on 2026-11-29.

This repository is public source. Never commit real inventories (even encrypted),
`.env` files, private keys, generated releases, subscription URLs, or database
dumps. Only [config/inventory/example.yaml](../config/inventory/example.yaml),
[.sops.example.yaml](../.sops.example.yaml), and `.env.example` belong in Git.

## Where the real secrets live

| Secret                               | Storage location                                                  | Never commit or log          |
| ------------------------------------ | ----------------------------------------------------------------- | ---------------------------- |
| Operator inventory (`*.sops.yaml`)   | Private operator directory outside this repository                | Yes (encrypted or plaintext) |
| `age` decryption private key         | Operator workstation (`SOPS_AGE_KEY_FILE`) and VPS root-only file | Yes                          |
| `client_signing_key` (Ed25519)       | Operator inventory on build machine only                          | Yes                          |
| TLS private keys (`privkey.pem`)     | VPS `/etc/letsencrypt/live/<host>/`                               | Yes                          |
| PostgreSQL database & Django secrets | VPS PostgreSQL + root-readable runtime config                     | Yes                          |
| User subscription links & QR codes   | Delivered privately to end users                                  | Yes                          |
| `sbc` client local state             | `~/.config/sbc/` (`0600`) or `%LOCALAPPDATA%\sbc\`                | Yes                          |
| Linux TUN runtime config             | `/etc/sbc/tun/config.json` (`0640`, `root:sbc-tun`)               | Yes                          |

## Encrypting operator inventory with SOPS and `age`

1. Generate an `age` key pair outside the repository:

```sh
age-keygen -o ~/.config/sops/age/keys.txt
chmod 600 ~/.config/sops/age/keys.txt
```

2. Create a local `.sops.yaml` beside your private inventory using
   [.sops.example.yaml](../.sops.example.yaml) as a template and insert your
   `age1...` public recipient.
3. Copy `config/inventory/example.yaml` to your private directory as
   `runtime.sops.yaml`, fill in real host/protocol values, and encrypt in place:

```sh
sops --encrypt --in-place /path/to/runtime.sops.yaml
```

`sbm --config /path/to/runtime.sops.yaml ...` decrypts SOPS files in memory
using `SOPS_AGE_KEY_FILE` (default `~/.config/sops/age/keys.txt`) without
writing decrypted YAML to disk.

## Release signing keys

`sbc` verifies every downloaded `manifest.json` against the pinned Ed25519
public keys in `internal/trust/trust.go`.

Generate a 32-byte Ed25519 signing seed for `client_signing_key`:

```sh
pixi run python -c 'import base64, os; print(base64.b64encode(os.urandom(32)).decode())'
```

Derive the matching base64 public key for `internal/trust/trust.go` from the
seed without printing the private seed to logs. Keep `client_signing_key` only
on the build machine; VPS runtime servers serve the signed manifest and never
need the private signing key.

## Client credential and permission boundaries

- **Standard input for credentials**: `sbc install` and `sbc link set` read the
  subscription URL from stdin rather than CLI arguments so tokens do not appear
  in shell history or process listings. `sbc link` prints a masked token.
- **File permissions**:
  - Unix mixed client: `~/.config/sbc/{config.json,subscription,env.sh,tun.json}`
    are written `0600`.
  - Linux TUN service: `/etc/sbc/tun` (`0750 root:sbc-tun`),
    `/etc/sbc/tun/config.json` (`0640 root:sbc-tun`), `/var/lib/sbc-tun`
    (`0700 sbc-tun:sbc-tun`). Root creation overrides restrictive `umask`.
- **Diagnostic redaction**: `sbc ip`, `sbc check`, and `sbc speed download`
  strip URL paths and query strings from reports, never echo URLs in flag
  errors, and never emit Clash API secrets or proxy passwords.
- **Proxy residue warnings**: `sbc` inspects only its own inherited environment
  variables and reports variable names only, never credential values.

## Server and portal protections

- Subscription endpoints (`/sub/<token>...`) set `Cache-Control: private, no-store`
  and `Referrer-Policy: no-referrer`.
- QR codes are generated locally on the server with `segno`; no third-party
  service sees subscription URLs.
- Django `ALLOWED_HOSTS` enforces `web.allowed_hosts`.
- Download path resolution rejects traversal outside the active release store.
- `httpx` logging is capped at `WARNING` so KiwiVM API query keys never enter
  systemd journals.

## Automated repository safeguards

Run before committing and before opening a pull request:

```sh
pixi run python scripts/dev/check-public-tree.py --history
bash scripts/dev/check-secrets.sh
```

- `scripts/dev/check-public-tree.py` rejects operational files (`.env*` except
  `.env.example`, `*.sops.yaml`, real inventories, keys, databases, releases)
  across the Git index and reachable history.
- `scripts/dev/check-secrets.sh` runs pinned Gitleaks with redacted output.
  Exceptions in `.gitleaks.toml` must scope to an exact file path, exact value,
  and a single rule.
