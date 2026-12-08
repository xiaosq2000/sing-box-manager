"""Remote deployment: ship the static Rust `sbm` binary and release artifacts."""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, TextIO

import yaml
from rich.console import Console
from rich.progress import BarColumn, Progress, TextColumn, TimeElapsedColumn

from sing_box_manager import ssh
from sing_box_manager.release import artifacts
from sing_box_manager.release.manifest import (
    MANIFEST_FILENAME,
    SERVER_DIR_NAME,
)
from sing_box_manager.release.store import (
    PAYLOAD_DIR_NAME,
    STORE_DIR_NAME,
    UPSTREAM_DIR_NAME,
)
from sing_box_manager.remote_config import PRESERVED_SECRETS
from sing_box_manager.settings import SUPPORTED_PROTOCOLS, Settings

if TYPE_CHECKING:
    from sing_box_manager.settings import RuntimeInventory

SERVICE_USER = "sbm"
REMOTE_SBM_BINARY_PATH = "/usr/local/bin/sbm"
LOCAL_RUST_SBM_RELATIVE_PATH = Path(
    "target/xtask-build/x86_64-unknown-linux-musl/release/sbm"
)
REMOTE_CONFIG_RELATIVE_PATH = "config/inventory/runtime.yaml"
RSYNC_PROGRESS_PATTERN = re.compile(r"(?<!\d)(\d{1,3})%(?!\d)")

SUPPORT_TREE_PATHS = (
    "scripts",
    "sing_box_manager/web/client",
)

VERSION_FILENAME = "VERSION"
STORE_PARTIAL_DIR = ".rsync-partial"


class DeploymentError(RuntimeError):
    """Raised when a deployment step fails."""


@dataclass(frozen=True, slots=True)
class DeployOptions:
    """How a deployment behaves, as opposed to what it targets."""

    show_progress: bool = False
    bootstrap: bool = False
    skip_code: bool = False
    dry_run: bool = False
    certbot_email: str | None = None


@dataclass(frozen=True, slots=True)
class _Transfer:
    """One rsync invocation: what moves where, and under which flags."""

    source: Path
    destination: str
    options: tuple[str, ...]
    error_message: str
    description: str = "Sync"


@dataclass(frozen=True, slots=True)
class _Remote:
    """Resolved remote paths for one deployment."""

    hostname: str
    root: str
    releases_root: str
    release_dir: str
    store_dir: str
    server_dir: str
    generated_dir: str
    release_info: str
    deployment_info: str
    version_file: str


def deploy_release(
    hostname: str,
    protocols: Sequence[str] | None,
    remote_root: str,
    settings: Settings,
    options: DeployOptions = DeployOptions(),
) -> None:
    """Deploy the static Rust `sbm` binary and active release to a remote host."""
    if options.bootstrap and options.skip_code:
        raise DeploymentError("--bootstrap cannot be combined with --skip-code.")
    normalized_hostname = _normalize_hostname(hostname)
    normalized_protocols = _normalize_protocols(protocols)
    protocol_description = ", ".join(normalized_protocols) or "all packaged inbounds"
    normalized_remote_root = _normalize_remote_root(remote_root)

    release_info_path = artifacts.resolve_release_info_path(settings)
    release_info = _load_release_info(release_info_path)
    releases_root = _resolve_local_project_path(settings.releases_root)
    release_dir = releases_root / release_info.release_dir_name
    store_dir = releases_root / STORE_DIR_NAME

    _require_local_artifacts(
        release_dir=release_dir,
        store_dir=store_dir,
        protocols=normalized_protocols,
    )
    inventory = (
        _load_deploy_inventory(settings)
        if options.bootstrap or not options.skip_code
        else None
    )

    remote = _build_remote(
        normalized_hostname,
        normalized_remote_root,
        settings,
        release_dir_name=release_dir.name,
    )

    with ssh.multiplexed_session(normalized_hostname):
        print(f"Deploying release {release_dir.name} to {normalized_hostname}")
        print(f"Remote root: {normalized_remote_root}")
        print(f"Protocols: {protocol_description}")
        if options.dry_run:
            print("Dry run: no remote state will be modified.")
        if release_info.dirty:
            print("Warning: release was built from a dirty worktree.")

        _provision_if_bootstrapping(
            normalized_hostname,
            normalized_remote_root,
            settings,
            inventory,
            options,
        )

        print("Checking remote host...")
        _preflight(remote, options, normalized_protocols)
        _check_legacy_migration_guard(remote, settings, options)

        if options.skip_code:
            print("Skipping Rust sbm binary and support sync (--skip-code).")
        else:
            _sync_rust_server_and_support(remote, artifacts.PROJECT_ROOT, options)

        print("Syncing shared payload store...")
        _rsync_directory(
            _Transfer(
                source=store_dir,
                destination=_rsync_remote_target(remote.hostname, remote.store_dir),
                options=(
                    "-a",
                    "-s",
                    "--partial",
                    f"--partial-dir={STORE_PARTIAL_DIR}",
                    f"--exclude={UPSTREAM_DIR_NAME}/",
                ),
                error_message=(
                    f"Failed to sync shared payload store to {remote.hostname}."
                ),
                description="Sync payload store",
            ),
            options,
        )

        print(f"Syncing release {release_dir.name}...")
        _rsync_directory(
            _Transfer(
                source=release_dir,
                destination=_rsync_remote_target(remote.hostname, remote.release_dir),
                options=("-a", "-z", "-s", "--delete", "--delay-updates"),
                error_message=(
                    f"Failed to sync release {release_dir.name} to {remote.hostname}."
                ),
                description=f"Sync {release_dir.name}",
            ),
            options,
        )

        print("Uploading release metadata...")
        _upload_metadata(remote, options, release_info_path)

        print("Locking down deployed tree...")
        _lock_down_remote_tree(remote, options)

        _apply_and_verify_remote(
            remote,
            normalized_protocols,
            settings,
            inventory,
            options,
        )
        _publish_deployment_info(remote, options, release_info)

        print(
            "Deployment complete: "
            f"{release_dir.name} is active on {remote.hostname} "
            f"({protocol_description})."
        )


def _build_remote(
    hostname: str,
    remote_root: str,
    settings: Settings,
    *,
    release_dir_name: str,
) -> _Remote:
    releases_root = _resolve_remote_project_path(remote_root, settings.releases_root)
    release_dir = os.fspath(Path(releases_root) / release_dir_name)
    return _Remote(
        hostname=hostname,
        root=remote_root,
        releases_root=releases_root,
        release_dir=release_dir,
        store_dir=os.fspath(Path(releases_root) / STORE_DIR_NAME),
        server_dir=os.fspath(Path(release_dir) / SERVER_DIR_NAME),
        generated_dir=_resolve_remote_project_path(
            remote_root, settings.generated_root
        ),
        release_info=_resolve_remote_project_path(
            remote_root, settings.release_info_path
        ),
        deployment_info=_resolve_remote_project_path(
            remote_root, settings.deployment_info_path
        ),
        version_file=os.fspath(Path(remote_root) / VERSION_FILENAME),
    )


def _require_local_artifacts(
    *,
    release_dir: Path,
    store_dir: Path,
    protocols: Sequence[str] = (),
) -> None:
    _require_directory(
        release_dir,
        f"Release directory not found: {release_dir}. Run `sbm release` first.",
    )
    _require_file(
        release_dir / MANIFEST_FILENAME,
        f"Release manifest not found in {release_dir}. Run `sbm release` first.",
    )
    _require_directory(
        release_dir / SERVER_DIR_NAME,
        f"Server package not found in {release_dir}. Run `sbm release` first.",
    )
    _require_directory(
        store_dir / PAYLOAD_DIR_NAME,
        f"Payload store not found: {store_dir}. Run `sbm release` first.",
    )
    server_config = release_dir / SERVER_DIR_NAME / "config.json"
    if protocols and server_config.is_file():
        try:
            payload = json.loads(server_config.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise DeploymentError(
                f"Server package config is unreadable: {server_config}"
            ) from exc
        inbounds = payload.get("inbounds") if isinstance(payload, dict) else None
        if isinstance(inbounds, list):
            available = {
                entry.get("type")
                for entry in inbounds
                if isinstance(entry, dict) and isinstance(entry.get("type"), str)
            }
            missing = [p for p in protocols if p not in available]
            if missing:
                raise DeploymentError(
                    "Selected --protocol not present in the packaged bootstrap config: "
                    f"{', '.join(missing)}. Manage user protocols via `sbm account` "
                    "and `sbm sync` after bootstrap."
                )


def _preflight(
    remote: _Remote,
    options: DeployOptions,
    protocols: Sequence[str] = (),
) -> None:
    """Verify the remote host has standard rsync, sudo, and systemctl (no remote pixi)."""
    required_dirs = [
        remote.releases_root,
        remote.store_dir,
        remote.generated_dir,
    ]
    checks = [
        f"test -d {shlex.quote(remote.root)}",
        f"test -w {shlex.quote(remote.root)}",
        "command -v rsync >/dev/null",
        "command -v systemctl >/dev/null",
        "command -v sudo >/dev/null",
    ]
    failure = (
        f"Remote host {remote.hostname} is not ready at {remote.root}. "
        "Expected a writable directory plus rsync, sudo, and systemctl on PATH."
    )

    _run_remote_command(remote.hostname, " && ".join(checks), failure)
    if protocols and not options.bootstrap:
        _run_remote_command(
            remote.hostname,
            "! test -f /usr/local/etc/sing-box/config.json",
            (
                "--protocol only applies to initial sing-box installation; "
                "existing hosts keep their DB-synced node configuration. "
                "Manage enabled protocols with `sbm account`."
            ),
        )
    _run_remote_command(
        remote.hostname,
        f"mkdir -p {' '.join(shlex.quote(path) for path in required_dirs)}",
        f"Failed to prepare release directories on {remote.hostname}.",
        dry_run=options.dry_run,
    )


def _check_legacy_migration_guard(
    remote: _Remote,
    settings: Settings,
    options: DeployOptions,
) -> None:
    """Fail closed if a legacy 1.x Django/PG deployment has not completed migration into sbm.db."""
    if options.dry_run:
        return

    raw_db = settings.traffic_stats.database_path
    db_path = os.fspath(raw_db if raw_db.is_absolute() else Path(remote.root) / raw_db)
    # Check legacy unit existence first without touching SQLite on native 2.0 hosts.
    # When legacy 1.x is present, inspect sbm.db strictly as unprivileged SERVICE_USER.
    py_check = (
        "import os, sqlite3, sys\n"
        "db = sys.argv[1]\n"
        "migrated = False\n"
        "if os.path.isfile(db):\n"
        "    conn = sqlite3.connect(f'file:{db}?mode=ro', uri=True)\n"
        "    try:\n"
        "        row = conn.execute(\"SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='stats_metadata'\").fetchone()\n"
        "        if row and row[0]:\n"
        "            m = conn.execute(\"SELECT value FROM stats_metadata WHERE key = 'legacy_migration_completed_at'\").fetchone()\n"
        "            migrated = bool(m and m[0])\n"
        "    finally:\n"
        "        conn.close()\n"
        "print('OK' if migrated else 'NEED_MIGRATION')\n"
    )
    cmd = (
        "if [ ! -e /etc/systemd/system/sing-box-manager-control-plane.service ]; then "
        "echo OK; "
        "else "
        f"sudo -u {shlex.quote(SERVICE_USER)} python3 -c {shlex.quote(py_check)} {shlex.quote(db_path)}; "
        "fi"
    )
    status = _run_remote_stdout(
        remote.hostname,
        cmd,
        f"Failed to check legacy 1.x migration state on {remote.hostname}.",
    )
    if status.strip() == "NEED_MIGRATION":
        raise DeploymentError(
            f"Legacy 1.x control-plane unit detected on {remote.hostname}, and {db_path} "
            "has no completed legacy migration marker. Refusing blind cutover (would return 404 "
            "for existing subscribers).\n"
            "Migrate legacy accounts and traffic first:\n"
            "  1. Quiesce legacy 1.x writers on the VPS:\n"
            "     sudo systemctl stop sing-box-manager-control-plane.service "
            "sing-box-manager-traffic-collector.service sing-box-manager-domain-collector.service || true\n"
            "  2. Copy scripts/export-legacy-pg.sh and the static Linux sbm binary to the VPS "
            "(build locally with `pixi run build-sbm-rust`), then export PostgreSQL accounts:\n"
            "     sudo -u postgres bash /tmp/export-legacy-pg.sh /tmp/sbm-legacy-accounts.json && "
            f"sudo chown {SERVICE_USER}:{SERVICE_USER} /tmp/sbm-legacy-accounts.json\n"
            "  3. Import into sbm.db explicitly via `--db` (preserving subscription counters and exact traffic totals):\n"
            f"     sudo -u {SERVICE_USER} /tmp/sbm migrate-legacy --db {db_path} "
            "--accounts-json /tmp/sbm-legacy-accounts.json "
            "--legacy-traffic-db /var/lib/sing-box-manager/traffic-stats.sqlite3"
        )


def _resolve_local_rust_sbm_binary(project_root: Path, options: DeployOptions) -> Path:
    explicit = os.environ.get("SBM_RUST_BINARY")
    if explicit:
        path = Path(explicit)
        _require_file(path, f"SBM_RUST_BINARY not found: {path}")
        return path

    candidate = project_root / LOCAL_RUST_SBM_RELATIVE_PATH
    if options.dry_run:
        return candidate

    print("Building static Linux musl `sbm` binary...")
    _run_command(
        ["pixi", "run", "build-sbm-rust"],
        "Failed to build static Rust `sbm` binary via `pixi run build-sbm-rust`.",
    )
    _require_file(
        candidate,
        f"Expected static Rust `sbm` binary at {candidate} after build.",
    )
    return candidate


def _sync_rust_server_and_support(
    remote: _Remote, project_root: Path, options: DeployOptions
) -> None:
    """Ship the static Rust `sbm` binary and minimal installer/script assets."""
    sbm_binary = _resolve_local_rust_sbm_binary(project_root, options)
    staged_binary = os.fspath(Path(remote.root) / ".sbm.bin.tmp")
    print("Uploading static Rust `sbm` binary...")
    if not options.dry_run or sbm_binary.is_file():
        _rsync_file(
            _Transfer(
                source=sbm_binary,
                destination=_rsync_remote_target(remote.hostname, staged_binary),
                options=("-a", "-z", "-s"),
                error_message=f"Failed to upload static `sbm` binary to {remote.hostname}.",
            ),
            options,
        )
    backup_path = f"{REMOTE_SBM_BINARY_PATH}.prev"
    _run_remote_command(
        remote.hostname,
        (
            f"if [ -f {shlex.quote(REMOTE_SBM_BINARY_PATH)} ]; then "
            f"sudo cp -p {shlex.quote(REMOTE_SBM_BINARY_PATH)} {shlex.quote(backup_path)}; "
            f"fi && "
            f"sudo install -o root -g root -m 0755 "
            f"{shlex.quote(staged_binary)} {shlex.quote(REMOTE_SBM_BINARY_PATH)} && "
            f"rm -f {shlex.quote(staged_binary)}"
        ),
        f"Failed to install {REMOTE_SBM_BINARY_PATH} on {remote.hostname}.",
        dry_run=options.dry_run,
    )

    print("Syncing server scripts and client bootstrap installers...")
    for tree in SUPPORT_TREE_PATHS:
        source = project_root / tree
        _require_directory(source, f"Support path missing from working tree: {source}")
        remote_target_dir = os.fspath(Path(remote.root) / tree)
        _run_remote_command(
            remote.hostname,
            f"mkdir -p {shlex.quote(remote_target_dir)}",
            f"Failed to create {remote_target_dir} on {remote.hostname}.",
            dry_run=options.dry_run,
        )
        _rsync_directory(
            _Transfer(
                source=source,
                destination=_rsync_remote_target(remote.hostname, remote_target_dir),
                options=("-a", "-z", "-s", "--delete", "--delay-updates"),
                error_message=f"Failed to sync {tree} to {remote.hostname}.",
                description=f"Sync {tree}",
            ),
            options,
        )


def _upload_metadata(
    remote: _Remote,
    options: DeployOptions,
    release_info_path: Path,
) -> None:
    """Stage metadata beside its final path, to be published only on success."""
    release_info = artifacts.read_release_info(release_info_path)
    with tempfile.TemporaryDirectory() as staging:
        version_path = Path(staging) / VERSION_FILENAME
        version_path.write_text(_version_file_contents(release_info), encoding="utf-8")
        uploads = (
            (release_info_path, remote.release_info, "release metadata"),
            (version_path, remote.version_file, "version marker"),
        )
        for source, destination, label in uploads:
            _rsync_file(
                _Transfer(
                    source=source,
                    destination=_rsync_remote_target(
                        remote.hostname, f"{destination}.tmp"
                    ),
                    options=("-a", "-z", "-s"),
                    error_message=f"Failed to upload {label} to {remote.hostname}.",
                ),
                options,
            )


def _version_file_contents(release_info: artifacts.ReleaseInfo) -> str:
    fields = {
        "release_id": release_info.release_id or "",
        "release_dir": release_info.release_dir_name,
        "commit_sha": release_info.commit_sha,
        "dirty": "true" if release_info.dirty else "false",
        "date": release_info.date,
        "upstream_version": release_info.upstream_version,
        "client_build_id": release_info.client_build_id or "",
    }
    return "".join(f"{key}={value}\n" for key, value in fields.items())


def _provision_if_bootstrapping(
    hostname: str,
    remote_root: str,
    settings: Settings,
    inventory: RuntimeInventory | None,
    options: DeployOptions,
) -> None:
    if not options.bootstrap:
        return

    from sing_box_manager.provision import provision_remote

    if inventory is None:
        raise DeploymentError("Bootstrap requires a runtime config path.")

    provision_remote(
        hostname=hostname,
        remote_root=remote_root,
        settings=settings,
        inventory=inventory,
        certbot_email=options.certbot_email,
        dry_run=options.dry_run,
    )


def _load_deploy_inventory(settings: Settings) -> RuntimeInventory | None:
    if settings.config_path is None:
        return None

    from sing_box_manager.settings import load_runtime_inventory

    return load_runtime_inventory(_resolve_local_project_path(settings.config_path))


def _merge_preserved_secrets(incoming_yaml: str, existing_yaml: str | None) -> str:
    """Retain server-generated secrets from an existing remote runtime.yaml."""
    if not existing_yaml:
        return incoming_yaml
    incoming = yaml.safe_load(incoming_yaml) or {}
    current = yaml.safe_load(existing_yaml) or {}
    if not isinstance(incoming, dict) or not isinstance(current, dict):
        return incoming_yaml
    for section, name in PRESERVED_SECRETS:
        cur_sec = current.get(section)
        if not isinstance(cur_sec, dict):
            continue
        existing = cur_sec.get(name)
        if isinstance(existing, str) and existing.strip():
            inc_sec = incoming.setdefault(section, {})
            if isinstance(inc_sec, dict):
                inc_sec[name] = existing
    return yaml.dump(incoming, default_flow_style=False, sort_keys=False)


def _sync_remote_config(
    remote: _Remote,
    settings: Settings,
    inventory: RuntimeInventory | None,
    options: DeployOptions,
) -> None:
    """Publish the derived runtime.yaml atomically without requiring remote Python."""
    if inventory is None:
        return

    from sing_box_manager.provision import _derive_remote_config

    target_path = os.fspath(Path(remote.root) / REMOTE_CONFIG_RELATIVE_PATH)
    staged_path = os.fspath(Path(remote.root) / ".sbm-runtime-config.deploy.tmp")

    print("Synchronizing server runtime configuration...")
    existing_yaml: str | None = None
    if not options.dry_run:
        existing_yaml = (
            _run_remote_stdout(
                remote.hostname,
                f"if sudo test -f {shlex.quote(target_path)}; then sudo cat {shlex.quote(target_path)}; fi",
                f"Failed to read existing runtime configuration on {remote.hostname}.",
            )
            or None
        )

    merged_yaml = _merge_preserved_secrets(
        _derive_remote_config(settings, inventory),
        existing_yaml,
    )
    with tempfile.TemporaryDirectory() as staging:
        local_path = Path(staging) / "runtime.yaml"
        local_path.write_text(merged_yaml, encoding="utf-8")
        local_path.chmod(0o600)
        _rsync_file(
            _Transfer(
                source=local_path,
                destination=_rsync_remote_target(remote.hostname, staged_path),
                options=("-a", "-z", "-s"),
                error_message=(
                    f"Failed to stage runtime configuration on {remote.hostname}."
                ),
            ),
            options,
        )

    target_dir = os.fspath(Path(target_path).parent)
    command = (
        f"sudo mkdir -p {shlex.quote(target_dir)} && "
        f"sudo install -o root -g {SERVICE_USER} -m 0640 "
        f"{shlex.quote(staged_path)} {shlex.quote(target_path)} && "
        f"rm -f {shlex.quote(staged_path)}"
    )
    _run_remote_command(
        remote.hostname,
        command,
        f"Failed to publish runtime configuration on {remote.hostname}.",
        dry_run=options.dry_run,
    )


def node_install_command(
    remote_root: str,
    server_dir: str,
    protocols: Sequence[str],
    *,
    runtime_config_path: str | None = None,
    database_path: str | None = None,
) -> str:
    """Install the sing-box binary and stage a DB-synced native-API config when sbm.db exists."""
    flags = "".join(f" -p {shlex.quote(protocol)}" for protocol in protocols)
    current_installer = shlex.quote(
        str(Path(remote_root) / "scripts/server-install.sh")
    )
    preserve_cmd = (
        f"bash {current_installer} --package-dir {shlex.quote(server_dir)} "
        "--preserve-config"
    )
    initial_cmd = f"cd {shlex.quote(server_dir)} && ./server-install.sh{flags}"

    if runtime_config_path and database_path:
        sb_candidate = shlex.quote(os.fspath(Path(server_dir) / "sing-box"))
        sync_stage_cmd = (
            "stage_dir=$($_sudo mktemp -d) || exit 1; "
            "trap '$_sudo rm -rf \"$stage_dir\"' EXIT; "
            'staged="$stage_dir/config.json"; '
            f"$_sudo {shlex.quote(REMOTE_SBM_BINARY_PATH)} "
            f"--config {shlex.quote(runtime_config_path)} "
            f'sync --no-reload --sing-box {sb_candidate} --output "$staged" && '
            f"$_sudo bash {current_installer} --package-dir {shlex.quote(server_dir)} "
            '--config-file "$staged"'
        )
        return (
            f"cd {shlex.quote(remote_root)} || exit 1; "
            'if [ "$(id -u)" -eq 0 ]; then _sudo=""; else _sudo="sudo"; fi; '
            f"if $_sudo test -f {shlex.quote(database_path)}; then "
            f"{sync_stage_cmd}; "
            "elif $_sudo test -f /usr/local/etc/sing-box/config.json; then "
            f"$_sudo {preserve_cmd}; "
            "else "
            f"cd {shlex.quote(server_dir)} && $_sudo ./server-install.sh{flags}; "
            "fi"
        )

    return (
        f"cd {shlex.quote(remote_root)} || exit 1; "
        "if [ -f /usr/local/etc/sing-box/config.json ]; then "
        f"{preserve_cmd}; "
        "else "
        f"{initial_cmd}; "
        "fi"
    )


def _apply_and_verify_remote(
    remote: _Remote,
    protocols: Sequence[str],
    settings: Settings,
    inventory: RuntimeInventory | None,
    options: DeployOptions,
) -> None:
    _sync_remote_config(remote, settings, inventory, options)
    _install_services(remote, protocols, settings, options)
    _install_managed_units(remote.hostname, remote.root, settings, options)
    _restart_and_verify_sbm(remote, settings, options)
    _update_nginx_upstream_port(
        remote.hostname,
        settings.control_plane.port,
        options,
        upstream_host=settings.control_plane.host,
    )
    _install_nginx_log_redaction(remote.hostname, options)

    print("Updating active release symlink...")
    release_dir_name = Path(remote.release_dir).name
    current_link = shlex.quote(os.fspath(Path(remote.releases_root) / "current"))
    _run_remote_command(
        remote.hostname,
        f"sudo ln -sfn {shlex.quote(release_dir_name)} {current_link}",
        f"Failed to update active release symlink on {remote.hostname}.",
        dry_run=options.dry_run,
    )
    print("Publishing generated portal metadata...")
    _publish_metadata(remote, options)


def _install_services(
    remote: _Remote,
    protocols: Sequence[str],
    settings: Settings,
    options: DeployOptions,
) -> None:
    service_name = "sing-box.service"
    runtime_config = os.fspath(Path(remote.root) / REMOTE_CONFIG_RELATIVE_PATH)
    raw_db = settings.traffic_stats.database_path
    resolved_db = os.fspath(
        raw_db if raw_db.is_absolute() else Path(remote.root) / raw_db
    )
    print("Installing single sing-box node service...")
    _run_remote_command(
        remote.hostname,
        node_install_command(
            remote.root,
            remote.server_dir,
            protocols,
            runtime_config_path=runtime_config,
            database_path=resolved_db,
        ),
        f"Failed to install sing-box on {remote.hostname}.",
        dry_run=options.dry_run,
    )
    _run_remote_command(
        remote.hostname,
        f"sudo systemctl is-active --quiet {service_name}",
        f"{service_name} is not active after deployment on {remote.hostname}.",
        dry_run=options.dry_run,
    )


def _publish_metadata(remote: _Remote, options: DeployOptions) -> None:
    moves = " && ".join(
        f"mv -f {shlex.quote(f'{path}.tmp')} {shlex.quote(path)}"
        for path in (remote.release_info, remote.version_file)
    )
    _run_remote_command(
        remote.hostname,
        moves,
        f"Failed to publish generated metadata on {remote.hostname}.",
        dry_run=options.dry_run,
    )


def _lock_down_remote_tree(remote: _Remote, options: DeployOptions) -> None:
    root = shlex.quote(remote.root)
    _run_remote_command(
        remote.hostname,
        (
            f"sudo chown -R root:{SERVICE_USER} {root} && "
            f"sudo chmod -R u+rwX,g+rX,g-w,o-rwx {root}"
        ),
        f"Failed to lock down the deployed tree on {remote.hostname}.",
        dry_run=options.dry_run,
    )


def _install_managed_units(
    hostname: str,
    remote_root: str,
    settings: Settings,
    options: DeployOptions,
) -> None:
    from sing_box_manager.provision import install_managed_units

    install_managed_units(
        hostname=hostname,
        remote_root=remote_root,
        settings=settings,
        dry_run=options.dry_run,
    )


def _restart_and_verify_sbm(
    remote: _Remote, settings: Settings, options: DeployOptions
) -> None:
    from sing_box_manager.provision import (
        SBM_SERVICE_NAME,
        format_loopback_url_host,
    )

    url_host = format_loopback_url_host(settings.control_plane.host)
    port = settings.control_plane.port
    health_url = f"http://{url_host}:{port}/health/"
    print("Restarting static Rust `sbm.service` and checking readiness...")
    _run_remote_command(
        remote.hostname,
        (
            f"sudo systemctl restart {shlex.quote(SBM_SERVICE_NAME)} && "
            f"for _ in $(seq 1 20); do "
            f"if curl -fsS -g {shlex.quote(health_url)} >/dev/null 2>&1; then exit 0; fi; "
            f"sleep 0.5; done; exit 1"
        ),
        f"{SBM_SERVICE_NAME} failed readiness check on {health_url}.",
        dry_run=options.dry_run,
    )


def _update_nginx_upstream_port(
    hostname: str,
    port: int,
    options: DeployOptions,
    *,
    upstream_host: str = "127.0.0.1",
) -> None:
    from sing_box_manager.provision import update_nginx_upstream_port

    update_nginx_upstream_port(
        hostname, port, dry_run=options.dry_run, upstream_host=upstream_host
    )


def _install_nginx_log_redaction(hostname: str, options: DeployOptions) -> None:
    from sing_box_manager.provision import install_nginx_log_redaction

    install_nginx_log_redaction(hostname, dry_run=options.dry_run)


def _publish_deployment_info(
    remote: _Remote,
    options: DeployOptions,
    release_info: artifacts.ReleaseInfo,
) -> None:
    if options.dry_run:
        return
    if release_info.release_id is None:
        print(
            "Skipping deployment metadata: release metadata has no release_id. "
            "Rebuild with `sbm release` to record the last-deployed timestamp."
        )
        return

    deployment_info = artifacts.DeploymentInfo(
        release_id=release_info.release_id,
        commit_sha=release_info.commit_sha,
        dirty=release_info.dirty,
        deployed_at=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        client_build_id=release_info.client_build_id,
    )
    with tempfile.TemporaryDirectory() as staging:
        local_path = Path(staging) / artifacts.DEPLOYMENT_INFO_FILENAME
        artifacts.write_deployment_info(local_path, deployment_info)
        _rsync_file(
            _Transfer(
                source=local_path,
                destination=_rsync_remote_target(
                    remote.hostname, f"{remote.deployment_info}.tmp"
                ),
                options=("-a", "-z", "-s"),
                error_message=(
                    f"Failed to upload deployment metadata to {remote.hostname}."
                ),
            ),
            options,
        )
    staged = shlex.quote(f"{remote.deployment_info}.tmp")
    _run_remote_command(
        remote.hostname,
        (
            f"sudo chown root:{SERVICE_USER} {staged} && "
            f"sudo chmod 0640 {staged} && "
            f"mv -f {staged} {shlex.quote(remote.deployment_info)}"
        ),
        f"Failed to publish deployment metadata on {remote.hostname}.",
    )


def _resolve_local_project_path(path: str | Path) -> Path:
    candidate = Path(path)
    if candidate.is_absolute():
        return candidate
    return artifacts.PROJECT_ROOT / candidate


def _resolve_remote_project_path(remote_root: str, path: str | Path) -> str:
    candidate = Path(path)
    if candidate.is_absolute():
        return os.fspath(candidate)
    return os.fspath(Path(remote_root) / candidate)


def _load_release_info(path: Path) -> artifacts.ReleaseInfo:
    _require_file(path, f"Release metadata not found: {path}. Run `sbm release` first.")
    try:
        return artifacts.read_release_info(path)
    except (OSError, ValueError) as exc:
        raise DeploymentError(f"Failed to read release metadata: {path}") from exc


def _require_file(path: Path, error_message: str) -> None:
    if not path.is_file():
        raise DeploymentError(error_message)


def _require_directory(path: Path, error_message: str) -> None:
    if not path.is_dir():
        raise DeploymentError(error_message)


def _normalize_hostname(hostname: str) -> str:
    normalized = hostname.strip()
    if not normalized:
        raise DeploymentError("Remote hostname must be a non-empty string.")
    return normalized


def _normalize_remote_root(remote_root: str) -> str:
    normalized = remote_root.strip()
    if not normalized:
        raise DeploymentError("Remote root must be a non-empty path.")
    return normalized


def _normalize_protocols(protocols: Sequence[str] | None) -> tuple[str, ...]:
    requested = protocols or ()
    normalized_protocols: list[str] = []
    for protocol in requested:
        normalized = protocol.strip()
        if normalized not in SUPPORTED_PROTOCOLS:
            supported = ", ".join(SUPPORTED_PROTOCOLS)
            raise DeploymentError(
                f"Unsupported protocol `{protocol}`. Supported protocols: {supported}."
            )
        if normalized not in normalized_protocols:
            normalized_protocols.append(normalized)

    return tuple(normalized_protocols)


def _rsync_remote_target(hostname: str, remote_path: str) -> str:
    return f"{hostname}:{remote_path}"


def run_remote_command(hostname: str, remote_command: str, error_message: str) -> None:
    """Run one command on the remote, raising DeploymentError if it fails."""
    _run_remote_command(hostname, remote_command, error_message)


def _run_remote_command(
    hostname: str,
    remote_command: str,
    error_message: str,
    *,
    dry_run: bool = False,
) -> None:
    if dry_run:
        print(f"  [dry-run] ssh {hostname} {remote_command}")
        return
    _run_command(ssh.command(hostname, remote_command, tty=True), error_message)


def _run_remote_stdout(hostname: str, remote_command: str, error_message: str) -> str:
    return _run_command_stdout(ssh.command(hostname, remote_command), error_message)


def _run_command(command: list[str], error_message: str) -> None:
    def attempt() -> None:
        completed = subprocess.run(
            command, check=True, stderr=subprocess.PIPE, text=True
        )
        ssh.echo_stderr(completed.stderr)

    try:
        ssh.with_connection_retry(attempt)
    except FileNotFoundError as exc:
        raise DeploymentError(f"Required command not found: {command[0]}") from exc
    except subprocess.CalledProcessError as exc:
        ssh.echo_stderr(exc.stderr)
        raise DeploymentError(error_message) from exc


def _rsync_command(transfer: _Transfer, options: DeployOptions) -> list[str]:
    command: list[str] = [
        "rsync",
        *transfer.options,
        "-e",
        ssh.rsync_transport(transfer.destination.split(":", 1)[0]),
    ]
    if options.dry_run:
        command.extend(["--dry-run", "--stats"])
    elif options.show_progress:
        command.append("--info=progress2")
    return command


def _rsync_directory(transfer: _Transfer, options: DeployOptions) -> None:
    command = _rsync_command(transfer, options)
    command.extend([f"{transfer.source}/", f"{transfer.destination}/"])

    if options.dry_run:
        print(f"  [dry-run] {shlex.join(command)}")
        _run_command(command, transfer.error_message)
        return

    if options.show_progress:
        _run_rsync_directory_with_progress(
            command, transfer.error_message, transfer.description
        )
        return

    _run_command(command, transfer.error_message)


def _rsync_file(transfer: _Transfer, options: DeployOptions) -> None:
    command = _rsync_command(transfer, options)
    command.extend([str(transfer.source), transfer.destination])
    if options.dry_run:
        print(f"  [dry-run] {shlex.join(command)}")
    _run_command(command, transfer.error_message)


def should_show_deploy_progress(stdout: TextIO | None = None) -> bool:
    output_stream = stdout or sys.stdout
    return output_stream.isatty()


def _run_rsync_directory_with_progress(
    command: list[str], error_message: str, description: str
) -> None:
    def attempt() -> None:
        _stream_rsync_progress(command, description)

    try:
        ssh.with_connection_retry(attempt)
    except FileNotFoundError as exc:
        raise DeploymentError(f"Required command not found: {command[0]}") from exc
    except subprocess.CalledProcessError as exc:
        ssh.echo_stderr(exc.stderr)
        raise DeploymentError(error_message) from exc


def _stream_rsync_progress(command: list[str], description: str) -> None:
    with tempfile.TemporaryFile(
        mode="w+", encoding="utf-8", errors="replace"
    ) as errors:
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=errors,
            text=True,
            bufsize=1,
        )
        stdout = process.stdout
        if stdout is None:
            raise subprocess.CalledProcessError(1, command, stderr="")

        console = Console(file=sys.stdout)
        with Progress(
            TextColumn("[progress.description]{task.description}"),
            BarColumn(bar_width=None),
            TextColumn("[bold cyan]{task.percentage:>3.0f}%"),
            TimeElapsedColumn(),
            console=console,
            transient=True,
        ) as progress:
            task_id = progress.add_task(description, total=100)
            buffer = ""
            while chunk := stdout.read(1):
                if chunk in {"\r", "\n"}:
                    percent = _parse_rsync_progress_percent(buffer)
                    if percent is not None:
                        progress.update(task_id, completed=percent)
                    buffer = ""
                    continue

                buffer += chunk
                percent = _parse_rsync_progress_percent(buffer)
                if percent is not None:
                    progress.update(task_id, completed=percent)

            percent = _parse_rsync_progress_percent(buffer)
            if percent is not None:
                progress.update(task_id, completed=percent)

            returncode = process.wait()
            errors.seek(0)
            stderr = errors.read()
            if returncode != 0:
                raise subprocess.CalledProcessError(returncode, command, stderr=stderr)
            progress.update(task_id, completed=100)

    ssh.echo_stderr(stderr)


def _parse_rsync_progress_percent(text: str) -> int | None:
    match = RSYNC_PROGRESS_PATTERN.search(text)
    if match is None:
        return None
    return min(int(match.group(1)), 100)


def _run_command_stdout(command: list[str], error_message: str) -> str:
    def attempt() -> str:
        completed = subprocess.run(
            command,
            check=True,
            capture_output=True,
            text=True,
        )
        return completed.stdout.strip()

    try:
        return ssh.with_connection_retry(attempt)
    except FileNotFoundError as exc:
        raise DeploymentError(f"Required command not found: {command[0]}") from exc
    except subprocess.CalledProcessError as exc:
        ssh.echo_stderr(exc.stderr)
        raise DeploymentError(error_message) from exc
