# sing-box-manager

`sing-box-manager` builds signed `sing-box` releases, serves a Django/PostgreSQL subscription portal, deploys services to a single VPS, and ships `sbc` (Linux, macOS, Windows).

## Quick start

```sh
pixi install --locked
pixi run check
pixi run sbm --help
```

Copy `config/inventory/example.yaml` outside the repository and encrypt it with SOPS before using real credentials. Every `sbm` command requires `--config PATH` or `SBM_CONFIG`.

See [SECURITY.md](SECURITY.md) for vulnerability reporting and [LICENSE](LICENSE) (GPLv3).
