"""Shared helpers for client and server sing-box config rendering."""

from __future__ import annotations

from sing_box_manager.release.rule_sets import snapshot_filename
from sing_box_manager.settings import DeploymentConfig, split_listen_address

# systemd-resolved stub listener on Linux desktops.
RESOLVED_STUB_ADDRESS = "127.0.0.53"

SUPPORTED_CLIENT_OS = ("linux", "darwin", "windows")

API_SERVICE_TAG = "connection-api"


def bundled_remote_rule_set(rule_set: dict) -> dict:
    """Point a remote rule-set at the snapshot the release packages for it."""
    rule_set["update_interval"] = "1d"
    rule_set.pop("download_detour", None)
    rule_set["http_client"] = "rule-downloads"
    rule_set["initial_path"] = f"rules/{snapshot_filename(rule_set)}"
    return rule_set


def system_dns_server(os_name: str) -> dict:
    """Return the DNS server that resolves direct traffic through the host.

    Linux uses systemd-resolved's loopback stub so unprivileged client services
    do not need CAP_NET_RAW for per-link interface binds. macOS and Windows use
    sing-box's native local resolver.
    """
    if os_name == "linux":
        return {"server": RESOLVED_STUB_ADDRESS, "tag": "system", "type": "udp"}
    return {"tag": "system", "type": "local"}


def _require_tls_path(path_text: str | None, label: str) -> str:
    if path_text is None:
        raise ValueError(f"TLS {label} path is required when TLS is enabled")
    return path_text


def apply_tls_settings(
    tls: dict,
    deployment: DeploymentConfig,
    *,
    include_server_paths: bool,
) -> None:
    """Apply CA-signed TLS settings to a server inbound or client outbound."""
    tls["enabled"] = deployment.tls.enabled

    if deployment.tls.server_name is None:
        tls.pop("server_name", None)
    else:
        tls["server_name"] = deployment.tls.server_name

    tls.pop("certificate", None)
    tls.pop("key", None)

    if not deployment.tls.enabled or not include_server_paths:
        tls.pop("key_path", None)
        tls.pop("certificate_path", None)
        return

    tls["key_path"] = _require_tls_path(deployment.tls.key_path, "key")
    tls["certificate_path"] = _require_tls_path(
        deployment.tls.certificate_path,
        "certificate",
    )


def _apply_api_service_settings(
    rendered: dict,
    *,
    listen_address: str,
    secret: str,
) -> None:
    """Add the sing-box 1.14 API service that streams per-connection records."""
    listen, listen_port = split_listen_address(listen_address)
    service = {
        "type": "api",
        "tag": API_SERVICE_TAG,
        "listen": listen,
        "listen_port": listen_port,
        "secret": secret,
        "dashboard": {"enabled": False},
    }
    services = rendered.setdefault("services", [])
    for index, existing in enumerate(services):
        if isinstance(existing, dict) and existing.get("tag") == API_SERVICE_TAG:
            services[index] = service
            return

    services.append(service)
