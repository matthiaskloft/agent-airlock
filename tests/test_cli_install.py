"""`install`, `provision`, `selftest` and the launcher. The real host is never used: a fake
replaces it, and the launcher's subprocess is replaced too."""

from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path

import pytest
from fakehost import FakeHost, ok, u16
from wslprobe import ENVIRON, PROBE_DATA, PROBE_SRC, windows_side

from agent_airlock import cli
from agent_airlock.hosts import linux, windows

WHEEL = "agent_airlock-0.0.0-py3-none-any.whl"
WHEEL_DATA = b"invented wheel bytes"

CONFIG = """
[project]
name = "example"

[export]
max_lines = 10
estimate_digits = 4
n_base = 10
count_base = 1
count_mask_below = 10

[limits]
runs_per_day = 2

[run]
entry = ["tool"]
steps = ["read"]
memory = "1g"
pids = 64
cpus = "1"
time_limit = 600
output_size = "64m"
output_entries = 1000
log_size = "256k"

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
KIT = f"""
[hosts.kit]
wheel = "{WHEEL}"
sha256 = "{hashlib.sha256(WHEEL_DATA).hexdigest()}"
"""
SHA = "ab" * 32


@pytest.fixture
def config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "airlock.toml"
    path.write_text(CONFIG.format(sha=SHA) + KIT, encoding="utf-8")
    (tmp_path / WHEEL).write_bytes(WHEEL_DATA)
    return path


def fresh_host() -> FakeHost:
    def respond(argv: tuple[str, ...], _: bytes | None) -> object:
        if argv == ("wsl.exe", "--version"):
            return ok(u16("WSL: 2.6.3.0\r\n"))
        if argv == ("wsl.exe", "--list", "--quiet"):
            return ok(b"")
        return None

    return FakeHost(
        responders=[respond, windows_side],  # type: ignore[list-item]
        hashes={"C:\\img\\a.tar": SHA},
        files={PROBE_SRC: PROBE_DATA},
    )


def test_install_is_the_windows_half(config: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli.sys, "platform", "linux")
    assert cli.main(["--config", str(config), "install"]) == 2


def test_provision_is_linux_only(config: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli.sys, "platform", "win32")
    monkeypatch.setattr(cli, "RealHost", lambda: pytest.fail("the host must not be used"))
    assert cli.main(["--config", str(config), "provision"]) == 2


def test_install_without_a_kit_pin_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "airlock.toml"
    path.write_text(CONFIG.format(sha=SHA), encoding="utf-8")
    monkeypatch.setattr(cli.sys, "platform", "win32")
    monkeypatch.setattr(cli, "RealHost", lambda: pytest.fail("the host must not be used"))
    assert cli.main(["--config", str(path), "install"]) == 1
    assert "no kit is pinned" in capsys.readouterr().out


def test_install_without_apply_is_a_dry_run(
    config: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    host = fresh_host()
    monkeypatch.setattr(cli.sys, "platform", "win32")
    monkeypatch.setattr(cli, "RealHost", lambda: host)
    monkeypatch.setenv("SystemRoot", ENVIRON["SystemRoot"])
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
    assert "then the Linux half, inside lab-runner" in out
    assert "manual: pass --wheel" in out


def test_install_apply_refuses_a_wrong_confirmation(
    config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    host = fresh_host()
    monkeypatch.setattr(cli.sys, "platform", "win32")
    monkeypatch.setattr(cli, "RealHost", lambda: host)
    monkeypatch.setattr("builtins.input", lambda _: "yes")
    argv = ["--config", str(config), "install", "--apply", "--image-file", "C:\\img\\a.tar"]
    argv += ["--instances-dir", "C:\\inst", "--wheel", str(config.parent / WHEEL)]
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


# --- the launcher on Windows -----------------------------------------------------------------


class Recorder:
    def __init__(self, code: int = 0) -> None:
        self.code = code
        self.argv: list[str] | None = None

    def __call__(self, argv: list[str], check: bool) -> subprocess.CompletedProcess[bytes]:
        assert check is False
        self.argv = argv
        return subprocess.CompletedProcess(argv, self.code)


def launch(monkeypatch: pytest.MonkeyPatch, argv: list[str], code: int = 0) -> tuple[int, Recorder]:
    recorder = Recorder(code)
    monkeypatch.setattr(cli.sys, "platform", "win32")
    monkeypatch.setattr(cli.sys, "argv", ["airlock", *argv])
    monkeypatch.setattr(cli.subprocess, "run", recorder)
    return cli.entry(), recorder


def test_launcher_forwards_into_the_runner_instance(
    config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, rec = launch(
        monkeypatch, ["--config", str(config), "ledger-verify", "/var/lib/airlock/l"]
    )
    assert code == 0
    assert rec.argv == [
        "wsl.exe", "-d", "lab-runner", "-u", "bob", "--exec",
        "/usr/bin/env", f"PATH={windows.FIXED_PATH}",
        linux.LAUNCHER, "ledger-verify", "/var/lib/airlock/l",
    ]  # fmt: skip


@pytest.mark.parametrize(("inner", "outer"), [(0, 0), (1, 1), (2, 2), (4294967295, 2), (127, 2)])
def test_launcher_maps_exit_codes(
    config: Path, monkeypatch: pytest.MonkeyPatch, inner: int, outer: int
) -> None:
    code, _ = launch(monkeypatch, ["--config", str(config), "ledger-verify", "/x"], inner)
    assert code == outer


@pytest.mark.parametrize("arg", ["a b", "$(x)", "a;b", "C:\\x", "'q'"])
def test_launcher_refuses_arguments_it_does_not_pass_on(
    config: Path, monkeypatch: pytest.MonkeyPatch, arg: str
) -> None:
    code, rec = launch(monkeypatch, ["--config", str(config), "ledger-verify", arg])
    assert code == 2 and rec.argv is None


def test_launcher_runs_install_and_doctor_here(
    config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    called: list[str] = []
    monkeypatch.setattr(cli, "main", lambda argv: called.append(argv[-1]) or 0)
    code, rec = launch(monkeypatch, ["--config", str(config), "doctor"])
    assert code == 0 and rec.argv is None and called == ["doctor"]


def test_launcher_finds_the_subcommand_after_a_config_of_the_same_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "shape"
    path.write_text(CONFIG.format(sha=SHA), encoding="utf-8")
    code, rec = launch(monkeypatch, ["--config", str(path), "shape", "/srv/x.tsv"])
    assert code == 0
    assert rec.argv is not None and rec.argv[-2:] == ["shape", "/srv/x.tsv"]


def test_doctor_inside_the_runner_instance_checks_the_windows_runner_user(
    config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Codex, round 9: run as [hosts.windows] runner_user (bob) inside its instance, doctor
    checks bob, as the self-test does, not [hosts.linux] user."""
    seen: list[str] = []

    def target(user: str, caller: str, *, is_root: bool) -> object:
        seen.append(user)
        return object()

    monkeypatch.setattr(cli.sys, "platform", "linux")
    monkeypatch.setattr(cli, "_caller", lambda: "bob")
    monkeypatch.setattr(cli, "_is_root", lambda: False)
    monkeypatch.setattr(linux, "caller_target", target)
    monkeypatch.setattr(linux, "doctor", lambda *a, **k: ())
    monkeypatch.setattr(cli, "config_drift", lambda *a: "ok")
    monkeypatch.setattr(cli, "_in_wsl", lambda: True)
    cli.main(["--config", str(config), "doctor"])
    assert seen == ["bob"]
    # On a Linux machine a login named like the Windows runner user (GitHub's runner is
    # `runner`) is not taken for it: [hosts.linux] user is checked (observed in CI).
    monkeypatch.setattr(cli, "_in_wsl", lambda: False)
    cli.main(["--config", str(config), "doctor"])
    assert seen[-1] != "bob"
