"""Tests for local operator CLI subcommands (`release`, `deploy`, `gc`)."""

from pathlib import Path

from sing_box_manager.cli import GcCommand, _run_gc
from sing_box_manager.settings import Settings, WebSettings


def _build_settings() -> Settings:
    return Settings(
        sing_box_version="1.14.3",
        web=WebSettings(allowed_hosts=["localhost"]),
        config_root=Path("./config"),
    )


def test_run_gc_prints_what_it_reclaimed(monkeypatch, capsys) -> None:
    from sing_box_manager.release.gc import GcResult

    monkeypatch.setattr(
        "sing_box_manager.release.gc.collect_garbage",
        lambda settings, *, keep, dry_run: GcResult(
            kept_releases=("rel-newer",),
            removed_releases=("rel-older",),
            removed_store_entries=("abc.tar.gz.part",),
            reclaimed_bytes=190_000_000,
            dry_run=dry_run,
        ),
    )

    _run_gc(GcCommand(keep=1), _build_settings())

    output = capsys.readouterr().out
    assert "Kept releases: rel-newer" in output
    assert "Removed releases: rel-older" in output
    assert "Removed 1 store entries" in output
    assert "190.0 MB" in output
