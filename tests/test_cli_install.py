"""The `install` and `selftest` subcommands. The real host is never used: a fake replaces it."""

from __future__ import annotations

from pathlib import Path

import pytest
from fakehost import FakeHost, ok, u16

from agent_airlock import cli

CONFIG = """
[project]
name = "example"

[export]
max_lines = 10
estimate_digits = 4
n_base = 10
count_base = 1
count_mask_below = 10

[run]
entry = ["tool"]
steps = ["read"]
memory = "1g"
pids = 64

[hosts.windows]
agent_distribution = "lab-agents"
runner_distribution = "lab-runner"
agent_user = "alice"
runner_user = "bob"

[hosts.windows.image]
name = "invented-linux"
url = "https://images.example.org/invented-linux.tar"
sha256 = "{sha}"
"""
SHA = "ab" * 32


@pytest.fixture
def config(tmp_path: Path) -> Path:
    path = tmp_path / "airlock.toml"
    path.write_text(CONFIG.format(sha=SHA), encoding="utf-8")
    return path


def fresh_host() -> FakeHost:
    def respond(argv: tuple[str, ...], _: bytes | None) -> object:
        if argv == ("wsl.exe", "--version"):
            return ok(u16("WSL: 2.6.3.0\r\n"))
        if argv == ("wsl.exe", "--list", "--quiet"):
            return ok(b"")
        return None

    return FakeHost(responders=[respond], hashes={"C:\\img\\a.tar": SHA})  # type: ignore[list-item]


@pytest.mark.parametrize("command", [["install"], ["selftest", "--image", "sha256:" + "a" * 64]])
def test_not_windows_is_a_usage_error(
    command: list[str], config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cli.sys, "platform", "linux")
    assert cli.main(["--config", str(config), *command]) == 2


def test_install_without_apply_is_a_dry_run(
    config: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    host = fresh_host()
    monkeypatch.setattr(cli.sys, "platform", "win32")
    monkeypatch.setattr(cli, "RealHost", lambda: host)
    monkeypatch.setattr("builtins.input", lambda _: pytest.fail("a dry run must not ask"))
    code = cli.main(
        [
            "--config",
            str(config),
            "install",
            "--image-file",
            "C:\\img\\a.tar",
            "--instances-dir",
            "C:\\inst",
        ]
    )
    assert code == 0
    assert host.changing_calls() == []
    out = capsys.readouterr().out
    assert "dry run" in out and "wsl.exe --import lab-agents C:\\inst\\lab-agents" in out


def test_install_apply_refuses_a_wrong_confirmation(
    config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    host = fresh_host()
    monkeypatch.setattr(cli.sys, "platform", "win32")
    monkeypatch.setattr(cli, "RealHost", lambda: host)
    monkeypatch.setattr("builtins.input", lambda _: "yes")
    argv = ["--config", str(config), "install", "--apply", "--image-file", "C:\\img\\a.tar"]
    argv += ["--instances-dir", "C:\\inst"]
    assert cli.main(argv) == 1
    assert host.changing_calls() == []


def test_install_default_folder_comes_from_localappdata(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LOCALAPPDATA", "C:\\Data\\Local\\")
    assert cli.default_instances_dir() == "C:\\Data\\Local\\agent-airlock\\wsl"
    monkeypatch.delenv("LOCALAPPDATA")
    assert cli.default_instances_dir() is None


def test_selftest_refuses_a_bad_digest(config: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli.sys, "platform", "win32")
    monkeypatch.setattr(cli, "RealHost", lambda: pytest.fail("the host must not be used"))
    assert cli.main(["--config", str(config), "selftest", "--image", "busybox"]) == 2
