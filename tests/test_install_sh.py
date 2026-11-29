"""The sbc installer script, run with fake uname, curl/wget and sbc."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "sing_box_manager" / "web" / "client" / "install.sh"
PORTAL = "https://vpn.example.com"
TOKEN_SEGMENT = "abcdefghijklmnopqrstuv"
LINK = f"{PORTAL}/sub/{TOKEN_SEGMENT}"

# Reads the URL from the command line or, with -K -, from its config on
# standard input, the way install.sh passes credentials.
FAKE_CURL = r"""#!/bin/sh
url="" out="" config="" write_out="" prev=""
for arg in "$@"; do
	case "$prev" in
	-o | --output) out=$arg ;;
	-w | --write-out) write_out=$arg ;;
	-K) if [ "$arg" = - ]; then config=$(cat); fi ;;
	esac
	case "$arg" in http://* | https://*) url=$arg ;; esac
	prev=$arg
done
if [ -n "$config" ]; then
	url=$(printf '%s\n' "$config" | sed -n 's/^url = "\(.*\)"$/\1/p')
fi
printf 'curl args: %s\ncurl url: %s\n' "$*" "$url" >> "$FAKE_LOG"
if [ -n "${FAKE_DOWNLOAD_FAILS:-}" ]; then exit 22; fi
code=${FAKE_HTTP_CODE:-200}
case "$url" in
*/files/sbc/*)
	if [ -n "${FAKE_EMPTY_BODY:-}" ]; then
		: > "$out"
	else
		cp "$FAKE_SBC" "$out"
	fi
	if [ -n "$write_out" ]; then
		printf '%s' "$code"
	fi
	;;
*) exit 22 ;;
esac
"""

# Reads the URL from -i - on standard input, matching install.sh's wget fallback.
FAKE_WGET = r"""#!/bin/sh
url="" out="" prev=""
for arg in "$@"; do
	case "$prev" in
	-O) out=$arg ;;
	-i) if [ "$arg" = - ]; then IFS= read -r url || true; fi ;;
	esac
	case "$arg" in http://* | https://*) url=$arg ;; esac
	prev=$arg
done
printf 'wget args: %s\nwget url: %s\n' "$*" "$url" >> "$FAKE_LOG"
if [ -n "${FAKE_DOWNLOAD_FAILS:-}" ]; then exit 1; fi
case "$url" in
*/files/sbc/*)
	if [ -n "${FAKE_EMPTY_BODY:-}" ]; then
		: > "$out"
	else
		cp "$FAKE_SBC" "$out"
	fi
	;;
*) exit 1 ;;
esac
"""

FAKE_SBC = r"""#!/bin/sh
printf 'sbc %s\n' "$*" >> "$FAKE_LOG"
case "$1" in
install)
	IFS= read -r link || true
	printf 'sbc stdin: %s\n' "$link" >> "$FAKE_LOG"
	if [ -n "${FAKE_SBC_FAILS:-}" ]; then exit 1; fi
	;;
esac
"""

POSIX_TOOLS = ("cat", "chmod", "cp", "mktemp", "rm", "sed", "sh", "tr")


def _executable(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)


def _link_posix_tools(bin_dir: Path) -> None:
    for tool in POSIX_TOOLS:
        target = shutil.which(tool)
        assert target is not None, f"missing required POSIX tool: {tool}"
        link = bin_dir / tool
        if not link.exists():
            link.symlink_to(target)


def _run(
    tmp_path: Path,
    *args: str,
    answer: str = LINK,
    system: str = "Linux",
    machine: str = "x86_64",
    with_curl: bool = True,
    with_wget: bool = False,
    **extra_env: str,
) -> tuple[subprocess.CompletedProcess[str], str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    _link_posix_tools(bin_dir)
    for name in ("curl", "wget"):
        (bin_dir / name).unlink(missing_ok=True)
    if with_curl:
        _executable(bin_dir / "curl", FAKE_CURL)
    if with_wget:
        _executable(bin_dir / "wget", FAKE_WGET)
    _executable(
        bin_dir / "uname",
        f'#!/bin/sh\ncase "$1" in -s) echo {system} ;; -m) echo {machine} ;; esac\n',
    )
    _executable(bin_dir / "stty", "#!/bin/sh\nexit 0\n")
    _executable(tmp_path / "fake-sbc", FAKE_SBC)

    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    tty = tmp_path / "tty"
    tty.write_text(answer + "\n", encoding="utf-8")
    log = tmp_path / "log"
    log.unlink(missing_ok=True)

    result = subprocess.run(
        [str(bin_dir / "sh"), str(SCRIPT), *args],
        env={
            "PATH": str(bin_dir),
            "HOME": str(home),
            "SBC_INSTALL_TTY": str(tty),
            "FAKE_LOG": str(log),
            "FAKE_SBC": str(tmp_path / "fake-sbc"),
            **extra_env,
        },
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    return result, (log.read_text(encoding="utf-8") if log.exists() else "")


def _assert_credentials_stay_off_command_lines(log: str) -> None:
    for line in log.splitlines():
        if line.startswith(("curl args:", "wget args:", "sbc ")) and not line.startswith(
            "sbc stdin:"
        ):
            assert TOKEN_SEGMENT not in line


def test_the_link_reaches_curl_and_sbc_only_on_standard_input(tmp_path: Path) -> None:
    result, log = _run(tmp_path, "--shell", "zsh", "--no-rc", answer=f"  {LINK}/ ")

    assert result.returncode == 0, result.stderr
    assert "--proto =https" in log
    assert "--max-redirs 0" in log
    assert f"curl url: {LINK}/files/sbc/linux-amd64/sbc" in log
    assert "sbc install --shell zsh --no-rc\n" in log
    assert f"sbc stdin: {LINK}" in log
    _assert_credentials_stay_off_command_lines(log)


def test_wget_fallback_keeps_the_link_off_command_lines(tmp_path: Path) -> None:
    result, log = _run(tmp_path, with_curl=False, with_wget=True)

    assert result.returncode == 0, result.stderr
    assert "--max-redirect=0" in log
    assert f"wget url: {LINK}/files/sbc/linux-amd64/sbc" in log
    assert "sbc install\n" in log
    assert f"sbc stdin: {LINK}" in log
    _assert_credentials_stay_off_command_lines(log)


def test_missing_downloader_fails_before_executing_sbc(tmp_path: Path) -> None:
    result, log = _run(tmp_path, with_curl=False, with_wget=False)

    assert result.returncode == 1
    assert "curl or wget is needed" in result.stderr
    assert "sbc " not in log


def test_download_failure_reports_clear_error(tmp_path: Path) -> None:
    result, log = _run(tmp_path, FAKE_DOWNLOAD_FAILS="1")

    assert result.returncode == 1
    assert "the download failed; check the link" in result.stderr
    assert "sbc " not in log


@pytest.mark.parametrize(
    ("system", "machine", "platform"),
    [
        ("Linux", "x86_64", "linux-amd64"),
        ("Linux", "aarch64", "linux-arm64"),
        ("Darwin", "x86_64", "darwin-amd64"),
        ("Darwin", "arm64", "darwin-arm64"),
    ],
)
def test_each_platform_gets_its_build(
    tmp_path: Path, system: str, machine: str, platform: str
) -> None:
    result, log = _run(tmp_path, system=system, machine=machine)

    assert result.returncode == 0, result.stderr
    assert f"/files/sbc/{platform}/sbc" in log


@pytest.mark.parametrize(
    ("system", "machine", "expected"),
    [
        ("FreeBSD", "x86_64", "sbc runs on Linux and macOS"),
        ("Linux", "i686", "sbc runs on amd64 and arm64"),
    ],
)
def test_unsupported_platform_stops_before_downloading(
    tmp_path: Path, system: str, machine: str, expected: str
) -> None:
    result, log = _run(tmp_path, system=system, machine=machine)

    assert result.returncode == 1
    assert expected in result.stderr
    assert log == ""


@pytest.mark.parametrize(
    "answer",
    [
        "",
        "https://vpn.example.com/files/x",
        "not a link",
        f"http://vpn.example.com/sub/{TOKEN_SEGMENT}",
        f"http://10.0.2.100:8080/sub/{TOKEN_SEGMENT}",
        f"http://localhost:8080@evil.com/sub/{TOKEN_SEGMENT}",
        f"http://127.0.0.1:@evil.com:8080/sub/{TOKEN_SEGMENT}",
        f"http://[::1]:@evil.com:8080/sub/{TOKEN_SEGMENT}",
        f"https://user:pass@vpn.example.com/sub/{TOKEN_SEGMENT}",
    ],
)
def test_anything_but_a_link_stops_before_downloading(
    tmp_path: Path, answer: str
) -> None:
    result, log = _run(tmp_path, answer=answer)

    assert result.returncode == 1
    assert "not a subscription link" in result.stderr
    assert log == ""


@pytest.mark.parametrize(
    "loopback_link",
    [
        f"http://127.0.0.1:8080/sub/{TOKEN_SEGMENT}",
        f"http://localhost/sub/{TOKEN_SEGMENT}",
        f"http://[::1]:8080/sub/{TOKEN_SEGMENT}",
    ],
)
def test_loopback_http_link_is_allowed_for_local_testing(
    tmp_path: Path, loopback_link: str
) -> None:
    result, log = _run(tmp_path, answer=loopback_link)

    assert result.returncode == 0, result.stderr
    assert "--proto =https" not in log
    assert f"curl url: {loopback_link}/files/sbc/linux-amd64/sbc" in log


@pytest.mark.parametrize(
    ("flag", "protocol"),
    [("-p", "naive"), ("--protocol", "hysteria2")],
)
def test_the_protocol_flag_picks_the_protocol(
    tmp_path: Path, flag: str, protocol: str
) -> None:
    result, log = _run(tmp_path, flag, protocol)

    assert result.returncode == 0, result.stderr
    assert f"sbc install --protocol {protocol}\n" in log


@pytest.mark.parametrize(
    ("args", "expected"),
    [
        (["--shell"], "--shell needs bash or zsh"),
        (["-p"], "-p needs a protocol"),
        (["--protocol"], "--protocol needs a protocol"),
    ],
)
def test_missing_option_argument_fails_with_message(
    tmp_path: Path, args: list[str], expected: str
) -> None:
    result, log = _run(tmp_path, *args)

    assert result.returncode == 1
    assert expected in result.stderr
    assert log == ""


@pytest.mark.parametrize("flag", ["-h", "--help"])
def test_help_shows_usage_and_exits_zero(tmp_path: Path, flag: str) -> None:
    result, log = _run(tmp_path, flag)

    assert result.returncode == 0
    assert "Usage: install.sh" in result.stdout
    assert log == ""


def test_unknown_options_show_usage(tmp_path: Path) -> None:
    result, _ = _run(tmp_path, "--fish")

    assert result.returncode == 2
    assert "Usage: install.sh" in result.stderr


def test_curl_redirect_or_empty_download_fails(tmp_path: Path) -> None:
    result, log = _run(tmp_path, FAKE_HTTP_CODE="302", FAKE_EMPTY_BODY="1")

    assert result.returncode == 1
    assert "download failed" in result.stderr
    assert "sbc install" not in log


def test_wget_empty_download_fails(tmp_path: Path) -> None:
    result, log = _run(
        tmp_path, with_curl=False, with_wget=True, FAKE_EMPTY_BODY="1"
    )

    assert result.returncode == 1
    assert "download failed" in result.stderr
    assert "sbc install" not in log


def _messages_and_translations() -> tuple[set[str], dict[str, str]]:
    text = SCRIPT.read_text(encoding="utf-8")
    messages = set()
    for match in re.finditer(r"\b(?:say|fail|t) (?:'([^']*)'|\"([^\"]*)\")", text):
        message = match.group(1) if match.group(1) is not None else match.group(2)
        if "$" not in message:
            messages.add(message)
    translations = dict(
        re.findall(
            r'^\t\t"(.+?)"\) printf \'%s\' "(.+?)" && return ;;$', text, re.MULTILINE
        )
    )
    return messages, translations


def test_every_message_has_a_translation_with_the_same_values() -> None:
    messages, translations = _messages_and_translations()

    assert len(messages) >= 9
    assert messages - translations.keys() == set()
    assert translations.keys() - messages == set()
    for message, translated in translations.items():
        assert message.count("%s") == translated.count("%s"), message


@pytest.mark.parametrize(
    ("locale", "chinese"),
    [
        ({"LANG": "zh_CN.UTF-8"}, True),
        ({"LC_ALL": "en_US.UTF-8", "LANG": "zh_CN.UTF-8"}, False),
        ({"SBC_LANG": "zh", "LANG": "C"}, True),
    ],
)
def test_messages_follow_the_locale(
    tmp_path: Path, locale: dict[str, str], chinese: bool
) -> None:
    result, _ = _run(tmp_path, **locale)

    assert result.returncode == 0, result.stderr
    assert ("订阅链接：" in result.stderr) is chinese
    assert ("Subscription link: " in result.stderr) is not chinese
    assert ("正在下载 sbc（linux-amd64）……" in result.stderr) is chinese
    assert ("Downloading sbc for linux-amd64..." in result.stderr) is not chinese

    help_result, _ = _run(tmp_path, "--help", **locale)
    assert help_result.returncode == 0
    assert ("用法：install.sh" in help_result.stdout) is chinese
    assert ("Usage: install.sh" in help_result.stdout) is not chinese
