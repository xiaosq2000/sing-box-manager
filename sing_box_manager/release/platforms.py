"""Platform and route strategy definitions for release packaging."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

ROUTE_STRATEGIES = ("direct", "ai-only", "gfw-proxy", "china-direct", "global")
ROUTE_ALIASES = {"ai": "ai-only", "gfw": "gfw-proxy", "china": "china-direct"}


def canonical_route(strategy: str) -> str:
    """Accept short route aliases without changing routing behavior."""
    return ROUTE_ALIASES.get(strategy, strategy)


@dataclass(frozen=True)
class Platform:
    """An upstream sing-box target platform."""

    name: str
    url_filename: str

    @property
    def os_name(self) -> str:
        """Operating system this build targets: linux, darwin, or windows."""
        return self.name.split("-", 1)[0]

    @property
    def download_format(self) -> str:
        """Archive format of the upstream download."""
        if self.url_filename.endswith(".tar.gz"):
            return "tar.gz"
        if self.url_filename.endswith(".zip"):
            return "zip"
        return "raw"

    def local_filename(self, version: str) -> str:
        """Local filename for the downloaded archive."""
        return self.url_filename.format(version=version)

    def extraction_dir(self, download_path: Path) -> Path | None:
        """Directory created after extracting the download."""
        name = str(download_path)
        if self.download_format == "tar.gz":
            return Path(name[:-7])
        if self.download_format == "zip":
            return Path(name[:-4])
        return None


PLATFORMS = [
    Platform(
        name="linux-amd64",
        url_filename="sing-box-{version}-linux-amd64.tar.gz",
    ),
    Platform(
        name="linux-arm64",
        url_filename="sing-box-{version}-linux-arm64.tar.gz",
    ),
    Platform(
        name="darwin-arm64",
        url_filename="sing-box-{version}-darwin-arm64.tar.gz",
    ),
    Platform(
        name="darwin-amd64",
        url_filename="sing-box-{version}-darwin-amd64.tar.gz",
    ),
    Platform(
        name="windows-amd64",
        url_filename="sing-box-{version}-windows-amd64.zip",
    ),
]
