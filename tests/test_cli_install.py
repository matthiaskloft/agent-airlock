"""`install`, `provision`, `selftest` and the launcher. The real host is never used: a fake
replaces it, and the launcher's subprocess is replaced too."""

from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path

import pytest
import settingsfiles
from fakehost import FakeHost, fail, ok, u16
from wslprobe import ENVIRON, PROBE_DATA, PROBE_SRC, windows_side

from agent_airlock import cli, owner, pins
from agent_airlock import selftest as st
from agent_airlock.hosts import linux, windows
from agent_airlock.hosts import linux_update as lu
from agent_airlock.hosts.command import display
from agent_airlock.hosts.plan import write_new

pytestmark = pytest.mark.usefixtures("approvals_without_preview")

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
code = ["analysis.R", "R"]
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
image = "invented-linux"
"""
KIT = """
[hosts]
kit = "lab-kit"
"""
SHA = "ab" * 32
# The owner's pins file, as the kit reads it from its one trusted place (replaced here).
PINS = f"""
[image.invented-linux]
url = "https://images.example.org/invented-linux.tar"
sha256 = "{SHA}"
checksums = "https://images.example.org/SHA256SUMS"

[kit.lab-kit]
wheel = "{WHEEL}"
sha256 = "{hashlib.sha256(WHEEL_DATA).hexdigest()}"
""".encode()
FOLDER = "C:\\ProgramData\\agent-airlock\\"
PINS_PATH = FOLDER + "pins.toml"


@pytest.fixture(autouse=True)
def trusted_pins(monkeypatch: pytest.MonkeyPatch) -> None:
    """A trusted pins file with PINS, wherever the tests run."""
    monkeypatch.setattr(pins, "trusted_path", lambda name="pins.toml": FOLDER + name)
    trust(monkeypatch, PINS)


def trust(monkeypatch: pytest.MonkeyPatch, data: bytes, owner_text: str = "") -> None:
    """The trusted place holds these two files; without `owner_text`, that of CONFIG + KIT."""
    settings = (owner_text or settingsfiles.split(CONFIG + KIT)[0]).encode()
    monkeypatch.setattr(
        pins, "read_trusted", lambda name="pins.toml": settings if name == "owner.toml" else data
    )


def untrusted(monkeypatch: pytest.MonkeyPatch, code: str, bad: str = "pins.toml") -> None:
    """One of the two files is refused with `code`; the other stays trusted."""
    trusted = pins.read_trusted

    def read(name: str = "pins.toml") -> bytes:
        if name == bad:
            raise pins.PinsError(code)
        return trusted(name)

    monkeypatch.setattr(pins, "read_trusted", read)


@pytest.fixture
def config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = settingsfiles.write(tmp_path, CONFIG + KIT)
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
    trust(monkeypatch, PINS, settingsfiles.split(CONFIG)[0])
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
        self.stdin: bytes | None = None

    def __call__(
        self, argv: list[str], check: bool, input: bytes | None = None
    ) -> subprocess.CompletedProcess[bytes]:
        assert check is False
        self.argv, self.stdin = argv, input
        return subprocess.CompletedProcess(argv, self.code)


def runner_instance(argv: tuple[str, ...], stdin: bytes | None) -> object:
    """The runner instance: the installed owner settings, and the kit keeping a project file."""
    if argv[-2:] == ("cat", linux.OWNER_PATH):
        return ok(pins.read_trusted("owner.toml"))
    if argv[-2:] == (linux.LAUNCHER, "project-keep"):
        return ok(f"project {hashlib.sha256(stdin or b'').hexdigest()}\n".encode())
    return None


def launch(
    monkeypatch: pytest.MonkeyPatch, argv: list[str], code: int = 0, host: FakeHost | None = None
) -> tuple[int, Recorder]:
    recorder = Recorder(code)
    host = host or FakeHost(responders=[runner_instance])  # type: ignore[list-item]
    monkeypatch.setattr(cli, "RealHost", lambda: host)
    monkeypatch.setattr(cli.sys, "platform", "win32")
    monkeypatch.setattr(cli.sys, "argv", ["airlock", *argv])
    monkeypatch.setattr(cli.subprocess, "run", recorder)
    return cli.entry(), recorder


HEX = "5a" * 32
BOUND = "6b" * 32
APPROVE = [
    *("approve", HEX, "--binding-hash", BOUND, "--commit", "7c" * 20),
    *("--vault", "real", "--by", "alice"),
]
LEDGER = "/var/lib/airlock/ledger.jsonl"
KEPT = f"/var/lib/airlock/shapes/{HEX}.shape"


@pytest.mark.parametrize(
    ("given", "inside"),
    [
        (["ledger-verify"], ["ledger-verify", LEDGER]),
        (["clear"], ["clear"]),
        (["shape", "/srv/x.tsv"], ["shape", "/srv/x.tsv", "--keep"]),
        (["check", "/srv/x.tsv"], ["check", "/srv/x.tsv", "--ledger", LEDGER]),
        (
            ["check", "/srv/x.tsv", "--shape", HEX],
            ["check", "/srv/x.tsv", "--ledger", LEDGER, "--shape", KEPT],
        ),
        (
            APPROVE,
            ["approve", KEPT, *APPROVE[2:8], "--ledger", LEDGER, "--by", "alice"],
        ),
    ],
)
def test_launcher_forwards_with_the_fixed_ledger_and_folder(
    config: Path, monkeypatch: pytest.MonkeyPatch, given: list[str], inside: list[str]
) -> None:
    code, rec = launch(monkeypatch, ["--config", str(config), *given])
    assert code == 0
    digest = hashlib.sha256(config.read_bytes()).hexdigest()
    sent = ["--config", f"/var/lib/airlock/projects/{digest}.toml"]
    if given[0] in ("ledger-verify", "clear"):  # not about a project: its file is not even read
        sent = []
    assert rec.argv == [
        "wsl.exe", "-d", "lab-runner", "-u", "bob", "--exec",
        "/usr/bin/env", f"PATH={windows.FIXED_PATH}", linux.LAUNCHER, *sent, *inside,
    ]  # fmt: skip


@pytest.mark.parametrize("bad", ["", "Real", "a_b", "real\n", "real\nx"])
def test_the_launcher_forwards_no_malformed_vault_label(bad: str) -> None:
    given = [*APPROVE[:7], bad, *APPROVE[8:]]
    command = cli.forwarded_command(cli.build_parser(launcher=True).parse_args(given))
    assert command == cli.VAULT_TEXT


def test_the_kit_inside_understands_what_the_launcher_sends() -> None:
    """The launcher's form and the full form of the command line agree."""
    for given in (["ledger-verify"], ["clear"], ["shape", "/x"], ["check", "/x"], APPROVE):
        command = cli.forwarded_command(cli.build_parser(launcher=True).parse_args(given))
        assert isinstance(command, list)
        cli.build_parser().parse_args(command)  # argparse would exit


@pytest.mark.parametrize(
    "given",
    [
        [*APPROVE, "--ledger", "/tmp/mine.jsonl"],
        ["check", "/srv/x.tsv", "--ledger", "/tmp/mine.jsonl"],
        ["ledger-verify", "/tmp/mine.jsonl"],
        ["shape", "/srv/x.tsv", "--out", "/tmp/x.shape"],
        ["shape", "/srv/x.tsv", "--keep"],
        ["shape", "--", "--out=/tmp/x.shape"],  # an option in the export's place
        ["check", "--", "--ledger=/tmp/mine.jsonl"],
        ["check", "/srv/x.tsv", "--shape", "/tmp/x.shape"],
        ["check", "/srv/x.tsv", "--shape", "../" + HEX],
        ["approve", "/tmp/x.shape", *APPROVE[2:]],
        ["approve", HEX.upper(), *APPROVE[2:]],
        ["approve", HEX, "--binding-hash", "x", *APPROVE[4:]],
        [*APPROVE[:-1], "Alice Example"],
    ],
)
def test_launcher_takes_no_ledger_no_folder_and_no_shape_path(
    config: Path, monkeypatch: pytest.MonkeyPatch, given: list[str]
) -> None:
    recorder = Recorder(0)
    monkeypatch.setattr(cli.sys, "platform", "win32")
    monkeypatch.setattr(cli.subprocess, "run", recorder)
    try:
        code = cli._entry(["--config", str(config), *given])
    except SystemExit as stop:  # argparse: an option the launcher does not have
        code = int(stop.code or 0)
    assert code == 2 and recorder.argv is None


@pytest.mark.parametrize(("inner", "outer"), [(0, 0), (1, 1), (2, 2), (4294967295, 2), (127, 2)])
def test_launcher_maps_exit_codes(
    config: Path, monkeypatch: pytest.MonkeyPatch, inner: int, outer: int
) -> None:
    code, _ = launch(monkeypatch, ["--config", str(config), "ledger-verify"], inner)
    assert code == outer


@pytest.mark.parametrize("arg", ["a b", "$(x)", "a;b", "C:\\x", "'q'"])
def test_launcher_refuses_arguments_it_does_not_pass_on(
    config: Path, monkeypatch: pytest.MonkeyPatch, arg: str
) -> None:
    code, rec = launch(monkeypatch, ["--config", str(config), "shape", arg])
    assert code == 2 and rec.argv is None


MOVED = """
[hosts.windows]
agent_distribution = "other-agents"
runner_distribution = "other-runner"
agent_user = "eve"
runner_user = "eve"
"""


def test_a_project_file_naming_another_instance_does_not_redirect_approve(
    config: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """An agent may edit the project's file. An instance named there is refused before anything
    is started; and the instance in the owner's file is the only one ever used."""
    host = FakeHost(responders=[runner_instance])  # type: ignore[list-item]
    good = config.read_bytes()
    config.write_bytes(good + MOVED.encode())
    code, rec = launch(monkeypatch, ["--config", str(config), *APPROVE], host=host)
    assert code == 2 and rec.argv is None and host.calls == []
    assert "[hosts]: set by the owner, not by the project" in capsys.readouterr().err
    config.write_bytes(good)  # counter-test: the same command, without those lines, starts
    code, rec = launch(monkeypatch, ["--config", str(config), *APPROVE], host=host)
    assert code == 0 and rec.argv is not None
    assert {argv[:5] for argv, _ in host.calls} == {("wsl.exe", "-d", "lab-runner", "-u", "bob")}
    assert rec.argv[:5] == ["wsl.exe", "-d", "lab-runner", "-u", "bob"]
    # The runner instance gets the project's file byte for byte.
    assert [stdin for argv, stdin in host.calls if argv[-1] == "project-keep"] == [good]


def test_launcher_sends_the_bytes_it_read_once(
    config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The project's file changes right after the launcher's own check: what was checked is sent,
    and the approval is asked for exactly the file the runner instance kept."""
    good, later = config.read_bytes(), config.read_bytes().replace(b"pids = 64", b"pids = 63")
    assert later != good
    real = cli.parse_config

    def then_change(text: str, settings: owner.OwnerSettings) -> object:
        found = real(text, settings)
        config.write_bytes(later)
        return found

    monkeypatch.setattr(cli, "parse_config", then_change)
    host = FakeHost(responders=[runner_instance])  # type: ignore[list-item]
    code, rec = launch(monkeypatch, ["--config", str(config), *APPROVE], host=host)
    assert code == 0 and rec.argv is not None and config.read_bytes() == later
    assert [stdin for argv, stdin in host.calls if argv[-1] == "project-keep"] == [good]
    named = rec.argv[rec.argv.index("--config") + 1]
    assert named == f"/var/lib/airlock/projects/{hashlib.sha256(good).hexdigest()}.toml"


@pytest.mark.parametrize("code", ["missing", "others_can_write", "owner_is_not_administrators"])
def test_launcher_starts_nothing_without_trusted_owner_settings(
    config: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], code: str
) -> None:
    untrusted(monkeypatch, code, "owner.toml")
    host = FakeHost()
    for given in (APPROVE, ["ledger-verify"], ["clear"]):
        result, rec = launch(monkeypatch, ["--config", str(config), *given], host=host)
        assert result == 1 and rec.argv is None and host.calls == []
        assert capsys.readouterr().out.startswith(f"refused: owner settings: {code}: ")


PROJECT_HASH = hashlib.sha256(settingsfiles.split(CONFIG + KIT)[1].encode()).hexdigest()


@pytest.mark.parametrize(
    ("answer", "code"),
    [
        (fail(1, b"refused: something\n"), 1),
        (fail(2), 2),
        # Even with the right answer, a command that failed has not kept the file.
        (fail(1, f"project {PROJECT_HASH}\n".encode()), 1),
        (ok(b"project " + b"0" * 64 + b"\n"), 2),  # it kept something else
        (ok(b""), 2),
    ],
)
def test_launcher_stops_when_the_project_file_was_not_kept(
    config: Path, monkeypatch: pytest.MonkeyPatch, answer: object, code: int
) -> None:
    host = FakeHost(responders=[lambda argv, _: answer])  # type: ignore[list-item,return-value]
    result, rec = launch(monkeypatch, ["--config", str(config), *APPROVE], host=host)
    assert result == code and rec.argv is None


def test_launcher_says_when_the_runner_has_other_owner_settings(
    config: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def older(argv: tuple[str, ...], stdin: bytes | None) -> object:
        return ok(b"# older\n") if "cat" in argv else runner_instance(argv, stdin)

    host = FakeHost(responders=[older])  # type: ignore[list-item]
    launch(monkeypatch, ["--config", str(config), "ledger-verify"], host=host)
    assert cli.DRIFT_TEXT in capsys.readouterr().out
    launch(monkeypatch, ["--config", str(config), "ledger-verify"])
    assert cli.DRIFT_TEXT not in capsys.readouterr().out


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
    path = settingsfiles.write(tmp_path, CONFIG, "shape")
    code, rec = launch(monkeypatch, ["--config", str(path), "shape", "/srv/x.tsv"])
    assert code == 0
    assert rec.argv is not None and rec.argv[-3:] == ["shape", "/srv/x.tsv", "--keep"]


def test_doctor_inside_the_runner_instance_checks_the_windows_runner_user(
    config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Codex, round 9: run as [hosts.windows] runner_user (bob) inside its instance, doctor
    checks bob, as the self-test does, not [hosts.linux] user."""
    seen: list[str] = []

    def target(user: str, caller: str, *, is_root: bool) -> object:
        seen.append(user)
        return object()

    monkeypatch.setattr(cli, "change_status", lambda *_: "ok")
    monkeypatch.setattr(cli.sys, "platform", "linux")
    monkeypatch.setattr(cli, "_caller", lambda: "bob")
    monkeypatch.setattr(cli, "_is_root", lambda: False)
    monkeypatch.setattr(linux, "caller_target", target)
    monkeypatch.setattr(linux, "doctor", lambda *a, **k: ())
    monkeypatch.setattr(cli, "_in_wsl", lambda: True)
    cli.main(["--config", str(config), "doctor"])
    assert seen == ["bob"]
    # On a Linux machine a login named like the Windows runner user (GitHub's runner is
    # `runner`) is not taken for it: [hosts.linux] user is checked (observed in CI).
    monkeypatch.setattr(cli, "_in_wsl", lambda: False)
    cli.main(["--config", str(config), "doctor"])
    assert seen[-1] != "bob"


# --- the owner's pins file decides what install trusts ----------------------------------------

CODES = ["missing", "others_can_write", "owner_is_not_administrators", "folder_others_can_write"]


@pytest.mark.parametrize("code", [*CODES, "owner_is_not_root", "not_a_regular_file"])
@pytest.mark.parametrize("command", ["install", "provision"])
def test_install_and_provision_refuse_pins_that_are_not_trusted(
    config: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    code: str,
    command: str,
) -> None:
    """Before anything of the host is read: no pins, no install."""
    untrusted(monkeypatch, code)
    monkeypatch.setattr(cli.sys, "platform", "win32" if command == "install" else "linux")
    monkeypatch.setattr(cli, "RealHost", lambda: pytest.fail("the host must not be used"))
    assert cli.main(["--config", str(config), command]) == 1
    out = capsys.readouterr().out
    assert out.startswith(f"refused: pins: {code}: {pins.reason(code)}")
    assert PINS_PATH in out


def test_install_refuses_a_pins_file_that_is_not_valid(
    config: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust(monkeypatch, b"[image.invented-linux]\nurl = 1\n")
    monkeypatch.setattr(cli.sys, "platform", "win32")
    monkeypatch.setattr(cli, "RealHost", lambda: pytest.fail("the host must not be used"))
    assert cli.main(["--config", str(config), "install"]) == 1
    assert capsys.readouterr().out.startswith("refused: pins: not_valid: ")


def test_install_refuses_where_the_place_of_the_pins_cannot_be_named(
    config: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def no_place(_name: str = "") -> str:
        raise pins.PinsError("no_program_data")

    monkeypatch.setattr(pins, "trusted_path", no_place)
    monkeypatch.setattr(pins, "read_trusted", lambda *_: pytest.fail("no place: nothing is read"))
    monkeypatch.setattr(cli.sys, "platform", "win32")
    assert cli.main(["--config", str(config), "install"]) == 1
    assert capsys.readouterr().out.startswith("refused: owner settings: no_program_data: ")


def test_a_kit_the_pins_file_does_not_hold_is_refused(
    config: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust(monkeypatch, PINS.replace(b"[kit.lab-kit]", b"[kit.b]"))
    monkeypatch.setattr(cli.sys, "platform", "win32")
    monkeypatch.setattr(cli, "RealHost", lambda: pytest.fail("the host must not be used"))
    assert cli.main(["--config", str(config), "install"]) == 1
    assert capsys.readouterr().out == cli.NO_KIT + "\n"


def test_an_image_the_pins_file_does_not_hold_is_refused(
    config: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    other = PINS.replace(b"[image.invented-linux]", b"[image.other]")
    trust(monkeypatch, other)
    host = fresh_host()
    monkeypatch.setattr(cli.sys, "platform", "win32")
    monkeypatch.setattr(cli, "RealHost", lambda: host)
    argv = ["--config", str(config), "install", "--instances-dir", "C:\\inst"]
    assert cli.main(argv) == 1
    assert "refused: no image is pinned" in capsys.readouterr().out
    assert host.changing_calls() == []


def test_a_pin_in_the_owner_settings_is_never_used(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The form before the pins moved: the command does not run at all."""
    old = f'\n[hosts.kit]\nwheel = "{WHEEL}"\nsha256 = "{SHA}"\n'
    trust(monkeypatch, PINS, settingsfiles.split(CONFIG)[0] + old)
    monkeypatch.setattr(cli.sys, "platform", "win32")
    monkeypatch.setattr(cli, "RealHost", lambda: pytest.fail("the host must not be used"))
    assert cli.main(["install"]) == 1
    assert "pins live in the owner's pins file" in capsys.readouterr().out


def test_dry_run_shows_the_pins_file_and_what_to_compare(
    config: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    host = fresh_host()
    monkeypatch.setattr(cli.sys, "platform", "win32")
    monkeypatch.setattr(cli, "RealHost", lambda: host)
    monkeypatch.setenv("SystemRoot", ENVIRON["SystemRoot"])
    argv = ["--config", str(config), "install", "--image-file", "C:\\img\\a.tar"]
    argv += ["--instances-dir", "C:\\inst", "--wheel", str(config.parent / WHEEL)]
    assert cli.main(argv) == 0
    out = capsys.readouterr().out.splitlines()
    kit_sha = hashlib.sha256(WHEEL_DATA).hexdigest()
    assert (
        f"pins: {PINS_PATH} could only have been written by the administrator;"
        f" its SHA-256 is {hashlib.sha256(PINS).hexdigest()}" in out
    )
    assert f"pins: the wheel file has SHA-256 {kit_sha}; pinned {kit_sha}" in out
    assert (
        "checked: pinned image invented-linux: https://images.example.org/invented-linux.tar" in out
    )
    assert (
        f"checked: its pinned SHA-256 is {SHA}; compare it with the vendor's own list at"
        " https://images.example.org/SHA256SUMS" in out
    )
    assert f"checked: image file C:\\img\\a.tar has SHA-256 {SHA}, the pinned one" in out
    # The copy for the runner instance is the trusted file, byte for byte.
    assert f"  writes {linux.PINS_PATH}:" in out
    assert host.changing_calls() == []


# --- doctor and the self-test report the pins file ---------------------------------------------


def doctor(
    config: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> tuple[int, list[str], linux.Expected]:
    """`doctor` on a Linux host whose every other check is ok."""
    seen: list[linux.Expected] = []

    def checks(_target: object, _run: object, expected: linux.Expected) -> tuple[()]:
        seen.append(expected)
        return ()

    monkeypatch.setattr(cli.sys, "platform", "linux")
    monkeypatch.setattr(cli, "_caller", lambda: "bob")
    monkeypatch.setattr(cli, "_is_root", lambda: False)
    monkeypatch.setattr(linux, "caller_target", lambda *a, **k: object())
    monkeypatch.setattr(linux, "doctor", checks)
    monkeypatch.setattr(cli, "change_status", lambda *_: "ok")
    code = cli.main(["--config", str(config), "doctor"])
    return code, capsys.readouterr().out.splitlines(), seen[0]


def test_doctor_reports_trusted_pins(
    config: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, lines, expected = doctor(config, monkeypatch, capsys)
    assert code == 0 and "ok      pins_owner_only" in lines
    assert not any(line.startswith("note    pins") for line in lines)
    # The kit is compared against the pin of the owner's file.
    assert expected.wheel == WHEEL
    assert expected.wheel_sha256 == hashlib.sha256(WHEEL_DATA).hexdigest()


@pytest.mark.parametrize(
    ("code", "status"), [("missing", "missing"), *((c, "wrong") for c in CODES[1:])]
)
def test_doctor_fails_on_pins_that_are_not_trusted(
    config: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    code: str,
    status: str,
) -> None:
    """Every other check is ok here: the pins check alone makes doctor fail."""
    untrusted(monkeypatch, code)
    result, lines, expected = doctor(config, monkeypatch, capsys)
    assert result == 1
    assert f"{status:<8}pins_owner_only" in lines
    assert f"note    pins: {code}: {pins.reason(code)} ({PINS_PATH})" in lines
    # Nothing of an untrusted file is used: the kit check has no pin to be ok with.
    assert expected.wheel == "" and expected.wheel_sha256 == "0" * 64


@pytest.mark.parametrize(
    ("inside", "status", "code"),
    [(ok(PINS), "ok", 0), (ok(PINS + b"\n"), "wrong", 1), (fail(1), "missing", 1)],
)
def test_windows_doctor_compares_the_copy_in_the_runner_instance(
    config: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    inside: object,
    status: str,
    code: int,
) -> None:
    def respond(argv: tuple[str, ...], _: bytes | None) -> object:
        if argv[-2:] == ("cat", linux.OWNER_PATH):
            return ok(pins.read_trusted("owner.toml"))
        if argv[-1] == "settings-open":
            return ok(b"no change is open\n")
        return inside if argv[-2:] == ("cat", linux.PINS_PATH) else None

    host = FakeHost(responders=[respond])  # type: ignore[list-item]
    monkeypatch.setattr(cli.sys, "platform", "win32")
    monkeypatch.setattr(cli, "RealHost", lambda: host)
    monkeypatch.setattr(windows, "doctor", lambda *a, **k: ())
    assert cli.main(["--config", str(config), "doctor"]) == code
    lines = capsys.readouterr().out.splitlines()
    assert "ok      pins_owner_only" in lines
    assert f"{status:<8}runner_pins_are_installed" in lines
    assert "ok      owner_settings_owner_only" in lines
    assert "ok      runner_owner_settings_are_installed" in lines
    assert host.calls[0][0][:6] == ("wsl.exe", "-d", "lab-runner", "-u", "bob", "--exec")


def test_doctor_prints_what_a_check_found(
    config: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """As a note behind the check's name, so that it can never pass for a check's own line."""
    from agent_airlock.hosts import windows

    monkeypatch.setattr(cli.sys, "platform", "win32")
    monkeypatch.setattr(cli, "runner_copy", lambda *a: "ok")
    monkeypatch.setattr(cli, "change_status", lambda *a: "ok")
    checks = (windows.Check("runner_no_listeners", "wrong", ("ok      wsl_host",)),)
    monkeypatch.setattr(windows, "doctor", lambda *a, **k: checks)
    assert cli.main(["--config", str(config), "doctor"]) == cli.EXIT_REFUSED
    lines = capsys.readouterr().out.splitlines()
    assert "wrong   runner_no_listeners" in lines
    assert "note    runner_no_listeners: ok      wsl_host" in lines
    assert not any(line.startswith("ok      wsl_host") for line in lines)


OWNER_CODES = ["missing", "others_can_write", "owner_is_not_root", "folder_others_can_write"]


@pytest.mark.parametrize("code", OWNER_CODES)
@pytest.mark.parametrize("command", ["doctor", "provision", "ledger-verify x", "shape x"])
def test_without_trusted_owner_settings_every_command_refuses(
    config: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    code: str,
    command: str,
) -> None:
    """No built-in value takes the place of the file."""
    untrusted(monkeypatch, code, "owner.toml")
    monkeypatch.setattr(cli.sys, "platform", "linux")
    monkeypatch.setattr(cli, "RealHost", lambda: pytest.fail("the host must not be used"))
    assert cli.main(["--config", str(config), *command.split()]) == 1
    out = capsys.readouterr().out
    assert f"refused: owner settings: {code}: {pins.reason(code, 'owner.toml')}" in out
    status = "missing" if code == "missing" else "wrong"
    assert (f"{status:<8}owner_settings_owner_only" in out) == (command == "doctor")


def test_owner_settings_that_are_not_valid_are_refused(
    config: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust(monkeypatch, PINS, "[export]\nn_base = 10\n")
    assert cli.main(["--config", str(config), "shape", "x"]) == 1
    out = capsys.readouterr().out
    assert out.startswith("refused: owner settings: not_valid: ")
    assert "missing key in [export]" in out


@pytest.mark.parametrize(
    ("inside", "status", "code"), [(b"", "ok", 0), (b"\n", "wrong", 1), (None, "missing", 1)]
)
def test_windows_doctor_compares_the_owner_settings_in_the_runner_instance(
    config: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    inside: bytes | None,
    status: str,
    code: int,
) -> None:
    def respond(argv: tuple[str, ...], _: bytes | None) -> object:
        if argv[-1] == linux.PINS_PATH:
            return ok(PINS)
        if argv[-1] == "settings-open":
            return ok(b"no change is open\n")
        return fail(1) if inside is None else ok(pins.read_trusted("owner.toml") + inside)

    host = FakeHost(responders=[respond])  # type: ignore[list-item]
    monkeypatch.setattr(cli.sys, "platform", "win32")
    monkeypatch.setattr(cli, "RealHost", lambda: host)
    monkeypatch.setattr(windows, "doctor", lambda *a, **k: ())
    assert cli.main(["--config", str(config), "doctor"]) == code
    lines = capsys.readouterr().out.splitlines()
    assert f"{status:<8}runner_owner_settings_are_installed" in lines
    assert ("note    " + cli.DRIFT_TEXT in lines) == (status != "ok")


@pytest.mark.parametrize(
    ("status", "attempt", "expected"),
    [
        ("ok", "refused", st.OK),
        ("ok", "opened", st.FAILED),
        ("wrong", "refused", st.FAILED),
        ("missing", "refused", st.NOT_RUN),
    ],
)
def test_selftest_result_for_the_owner_settings(
    monkeypatch: pytest.MonkeyPatch, status: str, attempt: str, expected: str
) -> None:
    monkeypatch.setattr(pins, "write_attempt", lambda _path: attempt)
    data = b"x" if status == "ok" else None
    state = owner.OwnerState(status, "others_can_write", linux.OWNER_PATH, data=data)
    result = cli.owned_result(cli.RUNNER_OWNER_NAME, state)
    assert (result.name, result.status) == ("runner_owner_settings_owner_only", expected)


STATE = cli.PinsState("ok", "", PINS_PATH, pins.parse_pins(PINS), PINS)


@pytest.mark.parametrize(
    ("state", "attempt", "status"),
    [
        (STATE, "refused", st.OK),
        (STATE, "not_attempted", st.OK),
        (STATE, "opened", st.FAILED),  # trusted by owner and mode, and yet this user can write
        (cli.PinsState("wrong", "others_can_write", PINS_PATH), "refused", st.FAILED),
        (cli.PinsState("wrong", "owner_is_not_root", PINS_PATH), "refused", st.FAILED),
        (cli.PinsState("missing", "missing", PINS_PATH), "refused", st.NOT_RUN),
    ],
)
def test_selftest_result_for_the_pins_file(
    monkeypatch: pytest.MonkeyPatch, state: cli.PinsState, attempt: str, status: str
) -> None:
    monkeypatch.setattr(pins, "write_attempt", lambda _path: attempt)
    result = cli.owned_result(cli.RUNNER_PINS_NAME, state)
    assert (result.name, result.status) == (cli.RUNNER_PINS_NAME, status)
    assert PINS_PATH in result.reason
    if status == st.OK:
        assert hashlib.sha256(PINS).hexdigest() in result.reason
        assert ("was refused" in result.reason) == (attempt == "refused")


# --- `airlock pins`: the owner creates the file -------------------------------------------------


class Store:
    """The place of the pins file: empty until the fake host or fake Windows writes it."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, after: str | None = None) -> None:
        self.data: bytes | None = None
        self.after = after  # a code the check answers once the file is written
        monkeypatch.setattr(pins, "read_trusted", self.read)

    def read(self, _name: str = "pins.toml") -> bytes:
        if self.data is None:
            raise pins.PinsError("missing")
        if self.after is not None:
            raise pins.PinsError(self.after)
        return self.data


def linux_host(store: Store) -> FakeHost:
    def respond(argv: tuple[str, ...], stdin: bytes | None) -> object:
        if "test" in argv:
            return fail(1)  # the folder is not there yet
        if "dd" in argv:
            store.data = stdin
        return ok()

    return FakeHost(responders=[respond])  # type: ignore[list-item]


def run_pins(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *args: str,
    draft: bytes = PINS,
    platform: str = "linux",
    typed: str = "pins.toml",
) -> int:
    path = tmp_path / "draft.toml"
    path.write_bytes(draft)
    monkeypatch.chdir(tmp_path)  # no airlock.toml here: the command needs none
    monkeypatch.setattr(cli.sys, "platform", platform)
    monkeypatch.setattr(cli, "_is_root", lambda: False)
    monkeypatch.setattr(pins, "place_problem", lambda: None)
    monkeypatch.setattr("builtins.input", lambda _: typed)
    return cli.main(["pins", "--from", str(path), *args])


def test_pins_refuses_a_draft_that_is_not_valid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli, "RealHost", lambda: pytest.fail("the host must not be used"))
    assert run_pins(tmp_path, monkeypatch, "--apply", draft=b"[image.x]\n") == 1
    assert capsys.readouterr().out.startswith("refused: the draft: not_valid: ")


def test_pins_keeps_a_file_with_exactly_this_content(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli, "RealHost", lambda: pytest.fail("the host must not be used"))
    assert run_pins(tmp_path, monkeypatch, "--apply") == 0
    assert (
        capsys.readouterr().out
        == f"pins: {PINS_PATH} is in place with exactly this content; kept\n"
    )


@pytest.mark.parametrize("platform", ["linux", "win32"])
def test_pins_never_overwrites(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    platform: str,
) -> None:
    from agent_airlock.hosts import windows_pins

    monkeypatch.setattr(cli, "RealHost", lambda: pytest.fail("the host must not be used"))
    monkeypatch.setattr(windows_pins, "create", lambda _: pytest.fail("nothing is created"))
    code = run_pins(tmp_path, monkeypatch, "--apply", draft=PINS + b"\n", platform=platform)
    assert code == 1
    assert f"refused: {PINS_PATH} exists with other content; nothing is overwritten" in (
        capsys.readouterr().out
    )


@pytest.mark.parametrize("code", CODES[1:])
@pytest.mark.parametrize("platform", ["linux", "win32"])
def test_pins_does_not_repair_a_file_that_is_not_trusted(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    code: str,
    platform: str,
) -> None:
    from agent_airlock.hosts import windows_pins

    untrusted(monkeypatch, code)
    monkeypatch.setattr(cli, "RealHost", lambda: pytest.fail("the host must not be used"))
    monkeypatch.setattr(windows_pins, "create", lambda _: pytest.fail("nothing is created"))
    assert run_pins(tmp_path, monkeypatch, "--apply", platform=platform) == 1
    assert capsys.readouterr().out.startswith(f"refused: pins: {code}: ")


def test_pins_dry_run_shows_everything_and_changes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    Store(monkeypatch)
    monkeypatch.setattr(cli, "RealHost", lambda: pytest.fail("the host must not be used"))
    monkeypatch.setattr("builtins.input", lambda _: pytest.fail("a dry run must not ask"))
    path = tmp_path / "draft.toml"
    path.write_bytes(PINS)
    monkeypatch.setattr(cli.sys, "platform", "linux")
    monkeypatch.setattr(cli, "_is_root", lambda: False)
    monkeypatch.setattr(pins, "place_problem", lambda: None)
    assert cli.main(["pins", "--from", str(path)]) == 0
    out = capsys.readouterr().out
    assert f"the pins file {PINS_PATH}, SHA-256 {hashlib.sha256(PINS).hexdigest()}:" in out
    assert "image invented-linux: download https://images.example.org/invented-linux.tar" in out
    assert "compare it with the vendor's own list before you go on:" in out
    assert "https://images.example.org/SHA256SUMS" in out
    assert f"kit lab-kit: {WHEEL}" in out
    shown = display(list(write_new(("sudo", "-n"), "/etc/agent-airlock/pins.toml")))
    assert f"run: {shown}" in out
    assert out.splitlines()[-1].startswith("pins: dry run; nothing is changed.")


def test_pins_apply_needs_the_typed_confirmation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    Store(monkeypatch)
    monkeypatch.setattr(cli, "RealHost", lambda: pytest.fail("the host must not be used"))
    assert run_pins(tmp_path, monkeypatch, "--apply", typed="yes") == 1
    assert "the confirmation did not match; nothing was changed" in capsys.readouterr().out


def test_pins_refuses_a_loose_folder_at_the_place(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    Store(monkeypatch)
    monkeypatch.setattr(cli, "RealHost", lambda: pytest.fail("the host must not be used"))
    path = tmp_path / "draft.toml"
    path.write_bytes(PINS)
    monkeypatch.setattr(cli.sys, "platform", "linux")
    monkeypatch.setattr(pins, "place_problem", lambda: "folder_others_can_write")
    assert cli.main(["pins", "--from", str(path), "--apply"]) == 1
    assert "refused: pins: folder_others_can_write: " in capsys.readouterr().out


def test_pins_apply_on_linux_writes_roots_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    store = Store(monkeypatch)
    host = linux_host(store)
    monkeypatch.setattr(cli, "RealHost", lambda: host)
    assert run_pins(tmp_path, monkeypatch, "--apply") == 0
    sudo = ("sudo", "-n")
    assert host.changing_calls() == [
        (*sudo, "install", "-d", "-m", "0700", "-o", "root", "-g", "root", "/etc/agent-airlock"),
        # The folder is closed to all but root before the file exists, and opened only after
        # the file has its owner and mode: no other account can open the file in between.
        (*sudo, "chown", "root:root", "/etc/agent-airlock"),
        (*sudo, "chmod", "0700", "/etc/agent-airlock"),
        write_new(sudo, "/etc/agent-airlock/pins.toml"),
        (*sudo, "chown", "root:root", "/etc/agent-airlock/pins.toml"),
        (*sudo, "chmod", "0644", "/etc/agent-airlock/pins.toml"),
        (*sudo, "chmod", "0755", "/etc/agent-airlock"),
    ]
    assert store.data == PINS
    assert capsys.readouterr().out.splitlines()[-1] == (
        f"pins: done; {PINS_PATH} is the administrator's alone"
    )


def test_pins_apply_is_not_done_until_the_written_file_passes_the_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    store = Store(monkeypatch, after="folder_others_can_write")
    host = linux_host(store)
    monkeypatch.setattr(cli, "RealHost", lambda: host)
    assert run_pins(tmp_path, monkeypatch, "--apply") == 1
    last = capsys.readouterr().out.splitlines()[-1]
    assert last.startswith("refused: the pins file was written but does not pass the check:")
    assert "folder_others_can_write" in last


def test_pins_apply_on_windows_creates_through_windows_itself(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from agent_airlock.hosts import windows_pins

    store = Store(monkeypatch)
    monkeypatch.setattr(cli, "RealHost", lambda: pytest.fail("no command is run on Windows"))
    monkeypatch.setattr(windows_pins, "create", lambda data, *_: setattr(store, "data", data))
    assert run_pins(tmp_path, monkeypatch, "--apply", platform="win32") == 0
    out = capsys.readouterr().out
    assert store.data == PINS
    assert windows_pins.FILE_SDDL in out and "May write: Administrators and SYSTEM" in out


def test_pins_apply_on_windows_says_when_the_window_is_not_elevated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from agent_airlock.hosts import windows_pins

    def refuse(_data: bytes) -> None:
        raise pins.PinsError("not_elevated")

    Store(monkeypatch)
    monkeypatch.setattr(windows_pins, "create", refuse)
    assert run_pins(tmp_path, monkeypatch, "--apply", platform="win32") == 1
    assert "refused: pins: not_elevated: " in capsys.readouterr().out


IMAGE_ID = "sha256:" + "e1" * 32


@pytest.mark.parametrize(
    ("code", "exit_code", "line"),
    [
        (None, 0, "ok      runner_pins_owner_only: "),
        ("others_can_write", 1, "failed  runner_pins_owner_only: pins: others_can_write: "),
        ("owner_is_not_root", 1, "failed  runner_pins_owner_only: pins: owner_is_not_root: "),
        ("missing", 2, "not_run runner_pins_owner_only: pins: missing: "),
    ],
)
def test_selftest_on_the_runner_host_reports_the_pins_file(
    config: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    code: str | None,
    exit_code: int,
    line: str,
) -> None:
    """Every other check passes here: the pins check alone decides the exit code."""
    if code is not None:
        untrusted(monkeypatch, code)
    monkeypatch.setattr(pins, "write_attempt", lambda _path: "refused")
    monkeypatch.setattr(cli.sys, "platform", "linux")
    monkeypatch.setattr(cli, "_caller", lambda: "bob")
    monkeypatch.setattr(cli, "_is_root", lambda: False)
    monkeypatch.setattr(linux, "caller_target", lambda *a, **k: object())
    monkeypatch.setattr(st, "runner_selftest", lambda *a: [st.ok("runner_host", "fine")])
    assert cli.main(["--config", str(config), "selftest", "--image", IMAGE_ID]) == exit_code
    assert any(x.startswith(line) for x in capsys.readouterr().out.splitlines())


@pytest.mark.parametrize(
    ("code", "exit_code", "line"),
    [
        (None, 0, "ok      pins_owner_only: "),
        ("others_can_write", 1, "failed  pins_owner_only: pins: others_can_write: "),
        ("owner_is_not_administrators", 1, "failed  pins_owner_only: pins: owner_is_not_admin"),
    ],
)
def test_selftest_on_windows_reports_the_pins_file(
    config: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    code: str | None,
    exit_code: int,
    line: str,
) -> None:
    from agent_airlock.hosts import windows_selftest

    if code is not None:
        untrusted(monkeypatch, code)
    monkeypatch.setattr(cli.sys, "platform", "win32")
    monkeypatch.setattr(cli, "RealHost", lambda: object())
    monkeypatch.setattr(windows_selftest, "agent_selftest", lambda *a, **k: [])
    monkeypatch.setattr(cli, "_forward", lambda *a: 0)
    assert cli.main(["--config", str(config), "selftest", "--image", IMAGE_ID]) == exit_code
    assert any(x.startswith(line) for x in capsys.readouterr().out.splitlines())


@pytest.mark.parametrize(
    ("recorded", "said"),
    [
        (linux.kit_pin(WHEEL, hashlib.sha256(WHEEL_DATA).hexdigest()), ", as pinned"),
        (linux.kit_pin(WHEEL, "cd" * 32), "`airlock update`"),
        (b"something else\n", "cannot be read"),
    ],
)
def test_doctor_says_the_installed_version_and_whether_it_is_the_pinned_one(
    config: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    recorded: bytes,
    said: str,
) -> None:
    def respond(argv: tuple[str, ...], _: bytes | None) -> object:
        return ok(recorded) if argv[-2:] == ("cat", linux.KIT_PIN_PATH) else fail(1)

    host = FakeHost(responders=[respond])  # type: ignore[list-item]
    monkeypatch.setattr(cli.sys, "platform", "win32")
    monkeypatch.setattr(cli, "RealHost", lambda: host)
    monkeypatch.setattr(windows, "doctor", lambda *a, **k: (windows.Check("kit", "ok"),))
    cli.main(["--config", str(config), "doctor"])
    notes = [x for x in capsys.readouterr().out.splitlines() if x.startswith("note    kit:")]
    assert len(notes) == 1 and said in notes[0]
    if recorded != b"something else\n":
        assert "installed version 0.0.0" in notes[0]


@pytest.mark.parametrize("platform", ["win32", "linux"])
def test_update_takes_the_pinned_kit_to_the_host_of_this_platform(
    config: Path, monkeypatch: pytest.MonkeyPatch, platform: str
) -> None:
    got: list[tuple[str, bool, bool]] = []

    def windows_side_update(*args: object, apply: bool, allow_older: bool) -> int:
        got.append(("windows", apply, allow_older))
        return 0

    def linux_update_of(*args: object, apply: bool, allow_older: bool) -> int:
        got.append(("linux", apply, allow_older))
        return 0

    monkeypatch.setattr(cli.sys, "platform", platform)
    monkeypatch.setattr(cli, "_is_root", lambda: False)
    monkeypatch.setattr(cli, "RealHost", lambda: FakeHost())
    monkeypatch.setattr(cli.windows_update, "update", windows_side_update)
    monkeypatch.setattr(cli.linux_update, "update", linux_update_of)
    monkeypatch.setattr(cli.linux_update, "checkout_problem", lambda *a: None)
    wheel = str(config.parent / WHEEL)
    assert cli.main(["update", "--wheel", wheel, "--apply", "--allow-older"]) == 0
    assert got == [("windows" if platform == "win32" else "linux", True, True)]


@pytest.mark.parametrize(
    ("script", "check", "said"),
    [
        (lu.REFUSING, "ok", "stopped before its end"),
        (b"#!/bin/sh\n", "wrong", "the installation of it is not ok"),
    ],
)
def test_doctor_does_not_say_as_pinned_of_a_half_updated_kit(
    config: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    script: bytes,
    check: str,
    said: str,
) -> None:
    pin = linux.kit_pin(WHEEL, hashlib.sha256(WHEEL_DATA).hexdigest())

    def respond(argv: tuple[str, ...], _: bytes | None) -> object:
        if argv[-2:] == ("cat", linux.KIT_PIN_PATH):
            return ok(pin)
        return ok(script) if argv[-2:] == ("cat", linux.LAUNCHER) else fail(1)

    host = FakeHost(responders=[respond])  # type: ignore[list-item]
    monkeypatch.setattr(cli.sys, "platform", "win32")
    monkeypatch.setattr(cli, "RealHost", lambda: host)
    found = (windows.Check("runner_kit_installed", check),)
    monkeypatch.setattr(windows, "doctor", lambda *a, **k: found)
    cli.main(["--config", str(config), "doctor"])
    notes = [x for x in capsys.readouterr().out.splitlines() if x.startswith("note    kit:")]
    assert len(notes) == 1 and said in notes[0] and "as pinned" not in notes[0]


@pytest.mark.parametrize("platform", ["win32", "linux"])
def test_update_refuses_a_wheel_that_is_not_this_checkout(
    config: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    platform: str,
) -> None:
    got: list[str] = []
    monkeypatch.setattr(cli.sys, "platform", platform)
    monkeypatch.setattr(cli.windows_update, "update", lambda *a, **k: got.append("w") or 0)
    monkeypatch.setattr(cli.linux_update, "update", lambda *a, **k: got.append("l") or 0)
    assert cli.main(["update", "--wheel", str(config.parent / WHEEL)]) == 1
    assert "refused: the pinned" in capsys.readouterr().out and got == []
