"""Prepare Envelope, Usage, compiled .srs rules, and 3-file sbc fixtures."""
# ruff: noqa: INP001

import argparse
import hashlib
import json
import shutil
import subprocess
import tarfile
from pathlib import Path

TOKEN = "e2eToken-e2eToken-e2eT"

# Must match `crates/sbm-config/src/lib.rs::default_rule_sets()` verbatim.
RULE_SET_SPECS: list[tuple[str, str]] = [
    (
        "AdGuard-DNS-Filter",
        "https://raw.githubusercontent.com/Dreista/sing-box-rule-set-cn/rule-set/filter.txt.srs",
    ),
    (
        "AI-Anthropic",
        "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/anthropic.srs",
    ),
    (
        "AI-Geosite",
        "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ai-!cn.srs",
    ),
    (
        "GFWList",
        "https://raw.githubusercontent.com/Dreista/sing-box-rule-set-cn/rule-set/gfwlist.txt.srs",
    ),
    (
        "GeoSite-CN",
        "https://raw.githubusercontent.com/Dreista/sing-box-rule-set-cn/rule-set/accelerated-domains.china.conf.srs",
    ),
    (
        "GeoSite-Apple-CN",
        "https://raw.githubusercontent.com/Dreista/sing-box-rule-set-cn/rule-set/apple.china.conf.srs",
    ),
    (
        "GeoIP-CN",
        "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geoip/cn.srs",
    ),
]


def rule_path_for(url: str) -> str:
    return "rules/" + hashlib.sha256(url.encode("utf-8")).hexdigest() + ".srs"


def make_envelope(
    ports: dict,
    sb_ver: str,
    *,
    build_id: str,
    sbc_ver: str,
    min_sbc_ver: str = "1.0.0-alpha.0",
) -> dict:
    parts = sb_ver.lstrip("v").split(".")
    min_sb = f"{parts[0]}.{parts[1]}.0" if len(parts) >= 2 else sb_ver
    return {
        "version": 1,
        "account": {"username": "tun-fixture"},
        "release": {
            "build_id": build_id,
            "manifest_sha256": "0" * 64,
            "sbc_version": sbc_ver,
            "minimum_sbc_version": min_sbc_ver,
            "sing_box_version": sb_ver,
            "minimum_sing_box_version": min_sb,
        },
        "routing": {
            "default_route": "china-direct",
            "default_protocol": "trojan",
            "default_node": "tun-main",
            "node_selection_mode": "manual",
            "direct_exceptions": {
                "domains": ["portal.fixture.test"],
                "domain_suffixes": [],
                "ip_cidrs": ["10.0.2.100/32"],
            },
            "rule_sets": [
                {"tag": tag, "url": url, "path": rule_path_for(url)}
                for tag, url in RULE_SET_SPECS
            ],
        },
        "nodes": [
            {
                "id": "tun-main",
                "name": "portal.fixture.test",
                "host": "portal.fixture.test",
                "ip": "10.0.2.100",
                "billing_multiplier": 1.0,
                "tls": {
                    "enabled": True,
                    "server_name": "portal.fixture.test",
                },
                "protocols": {
                    "trojan": {
                        "port": ports["trojan"],
                        "password": "fixture-trojan-password",
                    },
                    "snell": {
                        "port": ports["snell"],
                        "psk": "fixture-snell-psk-value",
                        "userkey": "fixture-snell-user-key",
                        "version": 6,
                    },
                },
            }
        ],
    }


def digest_file(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def prepare(assets: Path, binary: Path) -> None:
    ports = json.loads((assets / "ports.json").read_text())
    sb_ver = (assets / "sing-box.version").read_text().strip()

    rules_content = {
        "AdGuard-DNS-Filter": [{"domain": ["blocked.fixture.test"]}],
        "AI-Anthropic": [{"domain": ["ai.fixture.test"]}],
        "AI-Geosite": [{"domain": ["other-ai.fixture.test"]}],
        "GFWList": [{"domain": ["gfw.fixture.test"]}],
        "GeoSite-CN": [{"domain": ["www.baidu.com", "china.fixture.test"]}],
        "GeoSite-Apple-CN": [{"domain": ["apple-cn.fixture.test"]}],
        "GeoIP-CN": [{"ip_cidr": ["198.18.0.10/32"]}],
    }

    # Portal filenames are independent of the role bindings in the guest.
    seed_dir = assets / "seed-rules"
    seed_dir.mkdir(exist_ok=True)
    role_digests = {}
    rules_dir = assets / "rules"
    changed_dir = assets / "changed-rules"
    rules_dir.mkdir(exist_ok=True)
    changed_dir.mkdir(exist_ok=True)

    for tag, url in RULE_SET_SPECS:
        rel = rule_path_for(url)
        target = assets / rel
        source = target.with_suffix(".json")
        source.write_text(json.dumps({"version": 3, "rules": rules_content[tag]}))
        subprocess.run(
            [str(binary), "rule-set", "compile", "--output", str(target), str(source)],
            check=True,
        )
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        role_digests[tag] = digest
        shutil.copy2(target, seed_dir / f"{digest}.srs")
        if tag == "GFWList":
            changed_src = changed_dir / "gfw.json"
            changed_src.write_text(
                json.dumps(
                    {
                        "version": 3,
                        "rules": [
                            {"domain": ["gfw.fixture.test", "ordinary.fixture.test"]}
                        ],
                    }
                )
            )
            subprocess.run(
                [
                    str(binary),
                    "rule-set",
                    "compile",
                    "--output",
                    str(changed_dir / target.name),
                    str(changed_src),
                ],
                check=True,
            )
        else:
            shutil.copy2(target, changed_dir / target.name)

    good_env = make_envelope(
        ports, sb_ver, build_id="tun-build-1", sbc_ver="1.0.0-tun.1"
    )
    changed_env = make_envelope(
        ports, sb_ver, build_id="tun-build-2", sbc_ver="1.0.0-tun.2"
    )
    failed_env = make_envelope(
        ports,
        sb_ver,
        build_id="tun-build-bad",
        sbc_ver="99.0.0",
        min_sbc_ver="99.0.0",
    )

    sub_dir = assets / "sub"
    sub_dir.mkdir(parents=True, exist_ok=True)
    (sub_dir / TOKEN).write_text(json.dumps(good_env))
    (assets / "good-sub.json").write_text(json.dumps(good_env))
    (assets / "changed-sub.json").write_text(json.dumps(changed_env))
    (assets / "failed-sub.json").write_text(json.dumps(failed_env))

    usage = {
        "version": 1,
        "cycle_start": "2026-12-01",
        "cycle_end": "2026-12-31",
        "timezone": "UTC",
        "upload_bytes": 1_000_000,
        "download_bytes": 4_000_000,
        "total_bytes": 5_000_000,
        "billed_bytes": 5_000_000,
        "relay_multiplier": 1.0,
        "plan_total_bytes": 100_000_000_000,
        "updated_at": "2026-12-09T00:00:00Z",
        "nodes": [],
    }
    (assets / "usage.json").write_text(json.dumps(usage))

    # Write 3-file seeded client store for the guest.
    portal_link = f"http://127.0.0.1:{ports['portal']}/sub/{TOKEN}"
    (assets / "subscription").write_text(portal_link + "\n")
    (assets / "config.toml").write_text(
        "version = 1\n"
        "listen_port = 1080\n"
        'auth_mode = "off"\n'
        'capture_mode = "off"\n'
        'active_route = "china-direct"\n'
        'active_protocol = "trojan"\n'
        'theme = "auto"\n\n'
        "[proxy_scopes]\n"
        "shell = true\n"
        "desktop = false\n\n"
        "[schedules]\n"
        "refresh_enabled = false\n"
        "refresh_interval_secs = 21600\n"
        'upgrade_mode = "off"\n'
        "upgrade_interval_secs = 86400\n"
    )
    (assets / "credentials.json").write_text(
        json.dumps(
            {
                "subscription_link": portal_link,
                "local_proxy_auth": None,
                "clash_api_port": 19091,
                "clash_api_secret": "fixture-local-clash-secret",
                "tun_api_secret": "fixture-local-tun-secret",
            },
            indent=2,
        )
        + "\n"
    )
    seed = assets / "seed-host.tar.gz"
    with tarfile.open(seed, "w:gz", format=tarfile.USTAR_FORMAT) as bundle:
        bundle.add(assets / "sbc", arcname="sbc")
    (archive,) = (assets / "release/sing-box").glob("*.tar.gz")
    files = {
        name: digest_file(assets / name)
        for name in ("sing-box", "libcronet.so")
        if (assets / name).is_file()
    }
    canonical = "".join(f"{name}:{sha}\n" for name, sha in sorted(files.items()))
    (assets / "state.json").write_text(
        json.dumps(
            {
                "envelope": good_env,
                "rule_role_digests": role_digests,
                "active_host": {
                    "archive_sha256": digest_file(seed),
                    "files": {"sbc": digest_file(assets / "sbc")},
                },
                "active_core": {
                    "archive_sha256": digest_file(archive),
                    "binary_sha256": files["sing-box"],
                    "content_id": hashlib.sha256(canonical.encode()).hexdigest(),
                    "files": files,
                },
                "etag": None,
                "usage": usage,
                "installed_sbc_version": "1.0.0-tun.1",
                "installed_sing_box_version": sb_ver,
                "pending_upgrade": None,
                "active_tun": None,
                "last_refresh_at": "2026-12-09T00:00:00Z",
            },
            indent=2,
        )
        + "\n"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("assets", type=Path)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    prepare(args.assets, args.binary.resolve())


if __name__ == "__main__":
    main()
