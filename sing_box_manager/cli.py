"""CLI interface for sing-box-manager local release, deploy, and GC workflows.

VPS runtime serving, traffic collection, account management, and node sync are
handled directly by the static Rust `sbm` binary (`/usr/local/bin/sbm`).
"""

from __future__ import annotations

import importlib
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any

tyro: Any = importlib.import_module("tyro")

if TYPE_CHECKING:
    from sing_box_manager.settings import Settings


CLI_DESCRIPTION = "sing-box-manager: Package and deploy sing-box releases."


@dataclass
class ReleaseCommand:
    """Build release packages for all users and platforms."""


@dataclass
class DeployCommand:
    """Deploy the static Rust sbm server binary and active release to a remote host."""

    hostname: str
    remote_root: str = "/opt/sing-box-manager"
    protocol: list[str] = field(default_factory=list)
    """Protocols to install. Defaults to all supported protocols."""
    bootstrap: bool = False
    """Set up a fresh host: provision the VPS (create user, directory, install
    nginx/certbot, configure firewall, ship config), ship the static Rust sbm
    binary, and enable all managed systemd services."""
    skip_code: bool = False
    """Sync release artifacts only, leaving the remote sbm binary as it is."""
    dry_run: bool = False
    """Print every command and let rsync report what it would transfer or
    delete, without changing anything on the remote."""
    certbot_email: str | None = None
    """Email for Let's Encrypt certificate notifications. Used only during
    bootstrap. Omit to register without an email address."""


@dataclass
class GcCommand:
    """Delete old releases and the store entries nothing points at."""

    keep: int = 3
    """How many recent releases to keep. The active one is always kept."""
    dry_run: bool = False
    """Report what would be deleted without deleting it."""


Command = (
    Annotated[ReleaseCommand, tyro.conf.subcommand(name="release")]
    | Annotated[DeployCommand, tyro.conf.subcommand(name="deploy")]
    | Annotated[GcCommand, tyro.conf.subcommand(name="gc")]
)


@dataclass
class Cli:
    command: Annotated[Command, tyro.conf.OmitSubcommandPrefixes]
    config: Path | None = None
    """Path to the unified config file (SOPS-encrypted or plaintext YAML).
    Falls back to the SBM_CONFIG environment variable."""


def _run_release(_: ReleaseCommand, settings: Settings) -> None:
    from sing_box_manager.release.builder import ReleaseBuilder
    from sing_box_manager.release.errors import ReleaseError
    from sing_box_manager.release.ui import create_release_reporter

    reporter = create_release_reporter()

    try:
        ReleaseBuilder(settings, reporter=reporter).build()
    except ReleaseError as exc:
        reporter.fail(str(exc))
        raise SystemExit(1) from exc


def _run_deploy(command: DeployCommand, settings: Settings) -> None:
    from sing_box_manager.deploy import (
        DeploymentError,
        DeployOptions,
        deploy_release,
        should_show_deploy_progress,
    )

    try:
        deploy_release(
            hostname=command.hostname,
            protocols=command.protocol or None,
            remote_root=command.remote_root,
            settings=settings,
            options=DeployOptions(
                show_progress=should_show_deploy_progress(),
                bootstrap=command.bootstrap,
                skip_code=command.skip_code,
                dry_run=command.dry_run,
                certbot_email=command.certbot_email,
            ),
        )
    except DeploymentError as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(1) from exc


def _run_gc(command: GcCommand, settings: Settings) -> None:
    from sing_box_manager.release.gc import GarbageCollectionError, collect_garbage

    try:
        result = collect_garbage(settings, keep=command.keep, dry_run=command.dry_run)
    except GarbageCollectionError as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(1) from exc

    prefix = "Would remove" if result.dry_run else "Removed"
    for note in result.notes:
        print(note)
    print(f"Kept releases: {', '.join(result.kept_releases) or 'none'}")
    print(f"{prefix} releases: {', '.join(result.removed_releases) or 'none'}")
    print(f"{prefix} {len(result.removed_store_entries)} store entries")
    if result.removed_upstream:
        print(f"{prefix} {len(result.removed_upstream)} extracted upstream trees")
    print(f"{prefix} {result.reclaimed_bytes / 1_000_000:.1f} MB of release data")


def _dispatch(command: Command, settings: Settings) -> None:
    if isinstance(command, ReleaseCommand):
        _run_release(command, settings)
        return

    if isinstance(command, GcCommand):
        _run_gc(command, settings)
        return

    _run_deploy(command, settings)


def _resolve_config_path(cli_config: Path | None) -> Path:
    if cli_config is not None:
        return cli_config

    env_config = os.environ.get("SBM_CONFIG")
    if env_config:
        return Path(env_config)

    print(
        "Error: --config flag or SBM_CONFIG environment variable is required.",
        file=sys.stderr,
    )
    raise SystemExit(1)


def main(argv: list[str] | None = None) -> None:
    cli = tyro.cli(
        Cli,
        args=argv,
        prog="sbm",
        description=CLI_DESCRIPTION,
    )
    config_path = _resolve_config_path(cli.config)
    from sing_box_manager.settings import load_settings

    try:
        settings = load_settings(config_path)
    except Exception as exc:
        print(f"Failed to load settings: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc

    _dispatch(cli.command, settings)


if __name__ == "__main__":
    main()
