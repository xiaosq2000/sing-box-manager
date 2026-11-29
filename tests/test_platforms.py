"""Upstream platform definitions and route strategy aliases."""

from pathlib import Path

import pytest

from sing_box_manager.release.platforms import (
    PLATFORMS,
    ROUTE_ALIASES,
    ROUTE_STRATEGIES,
    Platform,
    canonical_route,
)


def test_supported_platforms() -> None:
    assert {platform.name for platform in PLATFORMS} == {
        "linux-amd64",
        "linux-arm64",
        "darwin-amd64",
        "darwin-arm64",
        "windows-amd64",
    }


@pytest.mark.parametrize("platform", PLATFORMS, ids=lambda platform: platform.name)
def test_platform_layout(platform: Platform) -> None:
    assert platform.os_name == platform.name.split("-", 1)[0]
    filename = platform.local_filename("1.14.2")
    assert filename == f"sing-box-1.14.2-{platform.name}" + (
        ".zip" if platform.os_name == "windows" else ".tar.gz"
    )
    assert platform.download_format == (
        "zip" if platform.os_name == "windows" else "tar.gz"
    )
    extension = ".zip" if platform.download_format == "zip" else ".tar.gz"
    assert platform.extraction_dir(Path(filename)) == Path(
        filename.removesuffix(extension)
    )


def test_raw_platform_has_no_extraction_dir() -> None:
    raw = Platform(name="linux-amd64", url_filename="sing-box-{version}")
    assert raw.download_format == "raw"
    assert raw.extraction_dir(Path(raw.local_filename("1.14.2"))) is None


@pytest.mark.parametrize("route", ROUTE_STRATEGIES)
def test_canonical_route_preserves_canonical_names(route: str) -> None:
    assert canonical_route(route) == route


@pytest.mark.parametrize(("alias", "canonical"), list(ROUTE_ALIASES.items()))
def test_canonical_route_maps_short_aliases(alias: str, canonical: str) -> None:
    assert canonical_route(alias) == canonical
    assert canonical in ROUTE_STRATEGIES
