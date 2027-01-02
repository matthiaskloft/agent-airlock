"""The owner's settings file and `airlock settings`, on a simulated host. Whether a place is
trusted is judged by the code of the pins file (test_pins.py); here, that it is asked."""

from __future__ import annotations

import contextlib
import io
import sys
from pathlib import Path

import pytest
import settingsfiles
from fakehost import FakeHost, fail, ok, u16
from test_cli import CONFIG

from agent_airlock import cli, ledger, owner, pins, zone
from agent_airlock.hosts import linux, windows_pins

OLD = settingsfiles.split(CONFIG)[0].encode()
NEW = OLD.replace(b"count_mask_below = 10", b"count_mask_below = 20").replace(
    b"pids = 64", b"pids = 128"
)
posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX owners and modes")


# --- reading ---------------------------------------------------------------------------------


@pytest.mark.parametrize("code", ["others_can_write", "owner_is_not_root", "not_a_regular_file"])
def test_a_file_that_is_not_trusted_gives_no_settings(
    monkeypatch: pytest.MonkeyPatch, code: str
) -> None:
    def refuse(name: str) -> bytes:
        assert name == "owner.toml"
        raise pins.PinsError(code)

    monkeypatch.setattr(pins, "read_trusted", refuse)
    state = owner.state()
    assert (state.status, state.code, state.settings, state.data) == ("wrong", code, None, None)
    assert "pins file" not in state.note() and "pins folder" not in state.note()


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"[",
        b"\xff",
        b"[export]\n",
        OLD + b"\n[review]\n",
        OLD.replace(b"n_base = 10", b"n_base = 0"),
    ],
)
def test_a_trusted_file_that_is_not_valid_gives_no_settings(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], data: bytes
) -> None:
    monkeypatch.setattr(pins, "read_trusted", lambda _name: data)
    state = owner.state()
    assert (state.status, state.code, state.settings) == ("wrong", "not_valid", None)
    for command in (["check", "x.tsv", "--ledger", "x"], ["doctor"]):
        assert cli.main(command) == 1
        assert "refused: owner settings: not_valid: " in capsys.readouterr().out


def test_every_reason_names_the_right_file() -> None:
    for code in pins.REASONS:
        assert "pins file" not in pins.reason(code, "owner.toml"), code
        assert "airlock pins" not in pins.reason(code, "owner.toml"), code


@posix_only
@pytest.mark.parametrize(
    ("mode", "folder_mode", "code"),
    [
        (0o644, 0o755, None),
        (0o664, 0o755, "others_can_write"),  # writable by its group
        (0o646, 0o755, "others_can_write"),
        (0o644, 0o775, "folder_others_can_write"),
    ],
)
def test_real_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: int, folder_mode: int, code: str | None
) -> None:
    import os

    folder = tmp_path / "agent-airlock"
    folder.mkdir()
    path = folder / "owner.toml"
    path.write_bytes(OLD)
    path.chmod(mode)
    folder.chmod(folder_mode)
    uid = os.getuid() if sys.platform != "win32" else 0
    read = pins.read_posix
    monkeypatch.setattr(pins, "LINUX_DIR", str(folder))
    monkeypatch.setattr(pins, "read_posix", lambda p: read(p, owner=uid, top=str(tmp_path)))
    state = owner.state()
    assert (state.status, state.code) == (("ok", "") if code is None else ("wrong", code))
    monkeypatch.setattr(pins, "read_posix", lambda p: read(p, owner=uid + 1, top=str(tmp_path)))
    assert owner.state().settings is None  # another account's file


def test_values_cover_every_setting() -> None:
    """A value missing here would change without being shown."""
    import dataclasses

    one = owner.parse(OLD)
    names = [name for name, _ in owner.values(one)]
    assert len(names) == len(set(names)) == 21
    leaves = 0
    assert one.vaults == () and one.agents == ()  # shown when set: test_vault_settings.py
    for f in (f for f in dataclasses.fields(one) if f.name not in ("vaults", "agents")):
        value = getattr(one, f.name)
        leaves += len(dataclasses.fields(value)) if dataclasses.is_dataclass(value) else 1
    assert len(names) == leaves
    assert [n for n in names if owner.tied(n)] == [
        *("run.output_size", "run.output_entries", "hosts.kit", "hosts.linux.user"),
        *(f"hosts.windows.{k}" for k in ("agent_distribution", "runner_distribution")),
        *(f"hosts.windows.{k}" for k in ("agent_user", "runner_user", "image")),
    ]


# --- `airlock settings` ------------------------------------------------------------------------


class Machine:
    """This machine's file (`here`) and, on Windows, the copy in the runner instance."""

    def __init__(
        self,
        monkeypatch: pytest.MonkeyPatch,
        platform: str,
        here: bytes | None,
        runner: bytes | None = None,
        *,
        installed: bool = True,
        fail_on: str = "",
        ledger_file: Path | None = None,
    ) -> None:
        """With `ledger_file` the kit's real commands answer inside the runner instance."""
        self.patch, self.ledger_file = monkeypatch, ledger_file
        self.killed_after = ""  # the program ends (Ctrl-C, power) right after this step
        self.windows = platform == "win32"
        self.here, self.runner = here, runner if self.windows else here
        self.installed, self.fail_on = installed, fail_on
        self.new: bytes | None = None
        self.staged: bytes | None = None
        self.log: list[str] = []
        self.host = FakeHost(responders=[self.respond])  # type: ignore[list-item]
        monkeypatch.setattr(cli.sys, "platform", platform)
        monkeypatch.setattr(cli, "_is_root", lambda: False)
        monkeypatch.setattr(cli, "RealHost", lambda: self.host)
        monkeypatch.setattr(pins, "trusted_path", lambda name="pins.toml": "/place/" + name)
        monkeypatch.setattr(pins, "read_trusted", self.read)
        monkeypatch.setattr(windows_pins, "create", self.create)
        monkeypatch.setattr(windows_pins, "stage", self.stage)
        monkeypatch.setattr(windows_pins, "commit", self.commit)
        monkeypatch.setattr(windows_pins, "discard", lambda _: self.log.append("discard"))

    def read(self, name: str = "pins.toml") -> bytes:
        if self.here is None or name == "pins.toml":
            raise pins.PinsError("missing")
        return self.here

    def _step(self, name: str) -> None:
        self.log.append(name)
        if self.fail_on == name:
            raise pins.PinsError("not_elevated")

    def create(self, data: bytes, _name: str) -> None:
        self._step("create")
        self.here = data

    def _killed(self, step: str) -> None:
        if self.killed_after == step:
            raise KeyboardInterrupt

    def kit(self, *args: str) -> tuple[int, str]:
        """The installed kit in the runner instance: the real command line, which reads the copy
        of the owner's settings there."""
        assert self.ledger_file is not None
        said = io.StringIO()
        with self.patch.context() as patch, contextlib.redirect_stdout(said):
            patch.setattr(cli.sys, "platform", "linux")
            patch.setattr(pins, "read_trusted", lambda _name: self.runner)
            patch.setattr(zone, "LEDGER_PATH", str(self.ledger_file))
            patch.setattr(zone, "check_ledger", lambda _path: None)
            code = cli.main(["ledger-verify", str(self.ledger_file)] if "ledger-verify" in args
                            else list(args))  # fmt: skip
        return code, said.getvalue()

    def stage(self, data: bytes, _name: str) -> None:
        self._step("stage")
        self.staged = data

    def commit(self, _name: str) -> None:
        self._step("commit")
        self.here = self.staged
        self._killed("commit")

    def respond(self, argv: tuple[str, ...], stdin: bytes | None) -> object:
        if argv == ("wsl.exe", "--list", "--quiet"):
            return ok(u16("airlock-runner\r\n" if self.installed else "other\r\n"))
        if linux.LAUNCHER in argv:
            command = argv[argv.index(linux.LAUNCHER) + 1]
            self.log.append(command)
            if self.fail_on == command:
                return fail(1)
            if self.ledger_file is None:
                return ok(b"fine\n")
            code, said = self.kit(*argv[argv.index(linux.LAUNCHER) + 1 :])
            self._killed(command)
            return ok(said.encode()) if code == 0 else fail(code, said.encode())
        if "test" in argv:
            known = self.installed if argv[-1] == linux.OUTPUT_UNIT_PATH else self.runner
            return ok() if known else fail(1)
        if "cat" in argv:
            return ok(self.runner or b"")
        if "dd" in argv:
            self.log.append("dd")
            self.new = stdin
            if "conv=excl" in argv:
                self.runner = self.here = stdin
        if "mv" in argv:
            self.log.append("mv")
            if self.fail_on == "mv":
                return fail(1)
            self.runner = self.new
            if not self.windows:
                self.here = self.new
            self._killed("mv")
        return ok()


def settings(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    draft: bytes = NEW,
    *args: str,
    typed: str | None = "owner.toml",
) -> int:
    path = tmp_path / "draft.toml"
    path.write_bytes(draft)

    def answer(_prompt: str) -> str:
        if typed is None:
            pytest.fail("nobody must be asked")
        return typed

    monkeypatch.setattr("builtins.input", answer)
    return cli.main(["settings", "--from", str(path), "--by", "tester", *args])


Out = pytest.CaptureFixture[str]
Patch = pytest.MonkeyPatch
BOTH = pytest.mark.parametrize("platform", ["linux", "win32"])


@BOTH
def test_dry_run_shows_old_and_new_and_changes_nothing(
    tmp_path: Path, monkeypatch: Patch, capsys: Out, platform: str
) -> None:
    machine = Machine(monkeypatch, platform, OLD, OLD)
    assert settings(tmp_path, monkeypatch, typed=None) == 0
    out = capsys.readouterr().out
    assert "2 of 21 values change (now -> new):\n" in out
    assert "  export.count_mask_below: 10 -> 20\n  maximum.pids: 64 -> 128\n" in out
    assert out.endswith("Add --apply to make the change.\n")
    assert machine.log == [] and machine.host.changing_calls() == []


@BOTH
def test_apply_records_first_then_replaces(
    tmp_path: Path, monkeypatch: Patch, capsys: Out, platform: str
) -> None:
    machine = Machine(monkeypatch, platform, OLD, OLD)
    assert settings(tmp_path, monkeypatch, NEW, "--apply") == 0
    assert (machine.here, machine.runner) == (NEW, NEW)
    on_linux = ["ledger-verify", "settings-record", "dd", "mv", "settings-close"]
    in_order = ["ledger-verify", "stage", "settings-record", "dd", "mv", "commit", "settings-close"]
    assert machine.log == (in_order if platform == "win32" else on_linux)
    record = next(argv for argv, _ in machine.host.calls if "settings-record" in argv)
    tail = record[record.index("settings-record") + 1 :]
    assert tail == (
        *("--sha256", pins.digest(NEW), "--size", str(len(NEW))),
        *("--previous", pins.digest(OLD), "--by", "tester"),
    )
    assert capsys.readouterr().out.endswith("is in force\n")


@BOTH
@pytest.mark.parametrize("typed", ["yes", "", "pins.toml"])
def test_a_wrong_confirmation_changes_nothing(
    tmp_path: Path, monkeypatch: Patch, capsys: Out, platform: str, typed: str
) -> None:
    machine = Machine(monkeypatch, platform, OLD, OLD)
    assert settings(tmp_path, monkeypatch, NEW, "--apply", typed=typed) == 1
    assert "the confirmation did not match; nothing was changed" in capsys.readouterr().out
    assert machine.log == [] and machine.host.changing_calls() == []


TIED = [
    ("run.output_size", b'output_size = "16m"', b'output_size = "32m"'),
    ("run.output_entries", b"output_entries = 1000", b"output_entries = 2000"),
    ("hosts.linux.user", b'user = "airlock-runner"', b'user = "someone"'),
    ("hosts.windows.agent_distribution", b'"airlock-agents"', b'"other"'),
    ("hosts.windows.runner_distribution", b'n = "airlock-runner"', b'n = "other"'),
    ("hosts.windows.agent_user", b'agent_user = "agent"', b'agent_user = "other"'),
    ("hosts.windows.runner_user", b'runner_user = "runner"', b'runner_user = "other"'),
    ("hosts.windows.image", b'"runner"\n', b'"runner"\nimage = "x"\n'),
    ("hosts.kit", b"[hosts.linux]", b'[hosts]\nkit = "x"\n[hosts.linux]'),
]


@BOTH
@pytest.mark.parametrize(("name", "old", "new"), TIED)
def test_what_the_installation_was_made_from_needs_a_reinstall(
    tmp_path: Path,
    monkeypatch: Patch,
    capsys: Out,
    platform: str,
    name: str,
    old: bytes,
    new: bytes,
) -> None:
    assert OLD.count(old) == 1
    draft = NEW.replace(old, new)
    machine = Machine(monkeypatch, platform, OLD, OLD)
    assert settings(tmp_path, monkeypatch, draft, "--apply", typed=None) == 1
    out = capsys.readouterr().out
    assert out.startswith(f"refused: {name}: the installation was made from it\n")
    assert "needs a new installation" in out and machine.log == []
    # Counter-test: with nothing installed the same change is made.
    machine = Machine(monkeypatch, platform, OLD, None, installed=False)
    assert settings(tmp_path, monkeypatch, draft, "--apply") == 0
    assert machine.here == draft


@BOTH
def test_the_first_file_is_created_and_not_recorded(
    tmp_path: Path, monkeypatch: Patch, capsys: Out, platform: str
) -> None:
    machine = Machine(monkeypatch, platform, None, None, installed=False)
    assert settings(tmp_path, monkeypatch, OLD, "--apply") == 0
    assert machine.here == OLD
    assert machine.log == (["create"] if platform == "win32" else ["dd"])
    assert "nothing is recorded in a ledger" in capsys.readouterr().out


def test_the_first_file_may_come_before_wsl(
    tmp_path: Path, monkeypatch: Patch, capsys: Out
) -> None:
    machine = Machine(monkeypatch, "win32", None)
    machine.host.responders = [lambda _argv, _stdin: fail(1)]
    assert settings(tmp_path, monkeypatch, OLD, "--apply") == 0
    assert machine.here == OLD


def test_a_change_is_refused_when_the_runner_cannot_be_read(
    tmp_path: Path, monkeypatch: Patch, capsys: Out
) -> None:
    machine = Machine(monkeypatch, "win32", OLD, OLD)
    machine.host.responders = [lambda _argv, _stdin: fail(1)]
    assert settings(tmp_path, monkeypatch, NEW, "--apply", typed=None) == 1
    assert machine.log == [] and "cannot be read; nothing was changed" in capsys.readouterr().out


@BOTH
def test_a_change_is_refused_when_root_cannot_be_used(
    tmp_path: Path, monkeypatch: Patch, capsys: Out, platform: str
) -> None:
    """sudo without a ticket exits with 1, like `test` for a file that is not there: that must
    not pass for "nothing is installed"."""
    machine = Machine(monkeypatch, platform, OLD, OLD)
    answer = machine.respond

    def no_root(argv: tuple[str, ...], stdin: bytes | None) -> object:
        return answer(argv, stdin) if "--list" in argv else fail(1)

    machine.host.responders = [no_root]  # type: ignore[list-item]
    assert settings(tmp_path, monkeypatch, NEW, "--apply", typed=None) == 1
    assert "no command can be run as root" in capsys.readouterr().out and machine.log == []


@BOTH
def test_the_same_content_is_kept(
    tmp_path: Path, monkeypatch: Patch, capsys: Out, platform: str
) -> None:
    machine = Machine(monkeypatch, platform, OLD, OLD)
    assert settings(tmp_path, monkeypatch, OLD, "--apply", typed=None) == 0
    # Nothing is written; an entry left open by an earlier stop would be closed.
    assert machine.log == ["settings-close"] and "kept" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("stop", "code", "here", "runner"),
    [
        ("ledger-verify", 1, OLD, OLD),
        ("stage", 1, OLD, OLD),  # a window that is not elevated: before the ledger is written
        ("settings-record", 1, OLD, OLD),
        ("mv", 2, OLD, OLD),
        ("commit", 2, OLD, NEW),
        ("settings-close", 2, NEW, NEW),
    ],
)
def test_a_change_that_stops_is_finished_by_running_it_again(
    tmp_path: Path,
    monkeypatch: Patch,
    capsys: Out,
    stop: str,
    code: int,
    here: bytes,
    runner: bytes,
) -> None:
    machine = Machine(monkeypatch, "win32", OLD, OLD, fail_on=stop)
    assert settings(tmp_path, monkeypatch, NEW, "--apply") == code
    assert (machine.here, machine.runner) == (here, runner)
    assert "is in force" not in capsys.readouterr().out
    assert ("settings-record" in machine.log) == (stop not in ("ledger-verify", "stage"))
    machine.fail_on, machine.log = "", []
    assert settings(tmp_path, monkeypatch, NEW, "--apply") == 0
    assert (machine.here, machine.runner) == (NEW, NEW)
    # The runner already had it: the change is not recorded a second time.
    assert ("settings-record" in machine.log) == (stop not in ("commit", "settings-close"))
    assert machine.log[-1] == "settings-close"


def doctor(machine: Machine, monkeypatch: Patch, capsys: Out) -> dict[str, str]:
    """The three lines of the real doctor about the owner's settings, on this machine."""
    from agent_airlock.hosts import windows

    monkeypatch.setattr(windows, "doctor", lambda *a, **k: ())
    monkeypatch.setattr(linux, "doctor", lambda *a, **k: ())
    monkeypatch.setattr(windows, "real_runner", lambda argv: machine.host.run(list(argv)))
    monkeypatch.setattr(cli, "_caller", lambda: "someone")
    capsys.readouterr()
    cli.main(["doctor"])
    lines = [line.split() for line in capsys.readouterr().out.splitlines()]
    return {line[1]: line[0] for line in lines if len(line) == 2 and "owner_settings" in line[1]}


@BOTH
@pytest.mark.parametrize(
    ("step", "here", "runner"),
    [
        ("settings-record", OLD, OLD),
        ("mv", OLD, NEW),
        ("commit", NEW, NEW),
        ("settings-close", NEW, NEW),
    ],
)
def test_a_change_killed_after_any_step_leaves_whole_files_and_is_named(
    tmp_path: Path,
    monkeypatch: Patch,
    capsys: Out,
    platform: str,
    step: str,
    here: bytes,
    runner: bytes,
) -> None:
    """The kit's own commands answer here: the ledger, the gate's settings and doctor are real."""
    if platform == "linux" and step == "commit":
        pytest.skip("on Linux there is one file: no such step")
    file = tmp_path / "ledger.jsonl"
    machine = Machine(monkeypatch, platform, OLD, OLD, ledger_file=file)
    machine.killed_after = step
    assert (
        settings(tmp_path, monkeypatch, NEW, "--apply") == 2
    )  # Ctrl-C ends every command with a message
    # One whole file each, the old or the new; the gate accepts the one it has.
    assert (machine.here, machine.runner) == (here if machine.windows else runner, runner)
    assert machine.kit("ledger-verify")[0] == 0
    # The ledger says done only if it is, and doctor names what is not finished.
    finished = step == "settings-close"
    states = ["begun", "done"] if finished else ["begun"]
    assert [e.state for e in ledger.verify(file)] == states
    found = doctor(machine, monkeypatch, capsys)
    assert found["owner_settings_change_finished"] == ("ok" if finished else "wrong")
    if machine.windows:
        same = "ok" if here == runner else "wrong"
        assert found["runner_owner_settings_are_installed"] == same
    # The same command finishes it, with one line more and no second begun.
    machine.killed_after = ""
    assert settings(tmp_path, monkeypatch, NEW, "--apply") == 0
    assert (machine.here, machine.runner) == (NEW, NEW)
    assert [e.state for e in ledger.verify(file)] == ["begun", "done"]
    assert doctor(machine, monkeypatch, capsys)["owner_settings_change_finished"] == "ok"


@pytest.mark.parametrize("stop", ["", "ledger-verify", "settings-record", "mv", "commit"])
def test_a_missing_windows_file_appears_only_with_the_change(
    tmp_path: Path, monkeypatch: Patch, capsys: Out, stop: str
) -> None:
    """The runner host has a copy: if the change is refused there, no new file is left here."""
    file = tmp_path / "ledger.jsonl"
    machine = Machine(monkeypatch, "win32", None, OLD, fail_on=stop, ledger_file=file)
    assert (settings(tmp_path, monkeypatch, NEW, "--apply") == 0) == (stop == "")
    out = capsys.readouterr().out
    assert "this machine has no such file, but the runner host has one" in out
    assert "interrupted" not in out and "create" not in machine.log
    assert machine.here == (None if stop else NEW)
    assert ("discard" in machine.log) == (stop == "settings-record")
    machine.fail_on = ""
    assert settings(tmp_path, monkeypatch, NEW, "--apply") == 0
    assert (machine.here, machine.runner) == (NEW, NEW)
    assert [e.state for e in ledger.verify(file)] == ["begun", "done"]


@BOTH
@pytest.mark.parametrize(("step", "ended"), [("settings-record", "dropped"), ("mv", "done")])
def test_an_open_change_is_closed_before_another_begins(
    tmp_path: Path, monkeypatch: Patch, platform: str, step: str, ended: str
) -> None:
    file, third = tmp_path / "ledger.jsonl", NEW.replace(b"pids = 128", b"pids = 256")
    assert third != NEW
    machine = Machine(monkeypatch, platform, OLD, OLD, ledger_file=file)
    machine.killed_after = step
    assert settings(tmp_path, monkeypatch, NEW, "--apply") == 2
    machine.killed_after = ""
    assert settings(tmp_path, monkeypatch, third, "--apply") == 0
    assert (machine.here, machine.runner) == (third, third)
    between = pins.digest(NEW if ended == "done" else OLD)
    assert [(e.state, e.previous, e.sha256) for e in ledger.verify(file)] == [
        ("begun", pins.digest(OLD), pins.digest(NEW)),
        (ended, pins.digest(OLD), pins.digest(NEW)),
        ("begun", between, pins.digest(third)),
        ("done", between, pins.digest(third)),
    ]


@BOTH
def test_the_new_file_is_on_disk_before_the_rename_and_the_folder_before_done(
    tmp_path: Path, monkeypatch: Patch, capsys: Out, platform: str
) -> None:
    machine = Machine(monkeypatch, platform, OLD, OLD)
    assert settings(tmp_path, monkeypatch, NEW, "--apply") == 0
    calls = [argv for argv, _ in machine.host.calls]
    at = [next(i for i, argv in enumerate(calls) if word in argv)
          for word in ("conv=fsync", "mv", "sync", "settings-close")]  # fmt: skip
    assert at == sorted(at) and "dd" in calls[at[0]]
    machine = Machine(monkeypatch, platform, OLD, OLD)
    answer = machine.respond
    machine.host.responders = [
        lambda argv, stdin: fail(1) if "sync" in argv else answer(argv, stdin)  # type: ignore
    ]
    assert settings(tmp_path, monkeypatch, NEW, "--apply") == 2
    assert "settings-close" not in machine.log


def test_before_provisioning_the_file_is_replaced_without_a_ledger(
    tmp_path: Path, monkeypatch: Patch
) -> None:
    machine = Machine(monkeypatch, "linux", OLD, installed=False)
    assert settings(tmp_path, monkeypatch, NEW, "--apply") == 0
    assert machine.here == NEW and machine.log == ["dd", "mv"]


def test_an_open_change_is_not_read_from_a_ledger_others_can_write(
    ledger_path: Path, monkeypatch: Patch, capsys: Out
) -> None:
    def loose(_path: Path) -> None:
        raise zone.ZoneError("file_open_to_others")

    assert cli.main(["settings-open"]) == 0
    assert capsys.readouterr().out == "no change is open\n"
    monkeypatch.setattr(zone, "check_ledger", loose)
    assert cli.main(["settings-open"]) == 1
    assert "file_open_to_others" in capsys.readouterr().out


@BOTH
def test_a_change_given_up_is_recorded_as_dropped(
    tmp_path: Path, monkeypatch: Patch, capsys: Out, platform: str
) -> None:
    file = tmp_path / "ledger.jsonl"
    machine = Machine(monkeypatch, platform, OLD, OLD, ledger_file=file)
    machine.killed_after = "settings-record"
    assert (
        settings(tmp_path, monkeypatch, NEW, "--apply") == 2
    )  # Ctrl-C ends every command with a message
    machine.killed_after = ""
    assert settings(tmp_path, monkeypatch, OLD, typed=None) == 0  # a dry run records nothing
    assert len(ledger.verify(file)) == 1
    assert settings(tmp_path, monkeypatch, OLD, "--apply", typed=None) == 0
    assert [e.state for e in ledger.verify(file)] == ["begun", "dropped"]
    assert doctor(machine, monkeypatch, capsys)["owner_settings_change_finished"] == "ok"


@pytest.mark.parametrize(
    ("platform", "table"), [("linux", b"[hosts.linux]"), ("win32", b"[hosts.windows]")]
)
def test_only_the_table_of_this_platform_is_needed(
    tmp_path: Path, monkeypatch: Patch, capsys: Out, platform: str, table: bytes
) -> None:
    head, *hosts = OLD.split(b"\n[hosts.")
    one = {b"[hosts." + h.split(b"]")[0] + b"]": head + b"\n[hosts." + h for h in hosts}
    (other,) = set(one) - {table}
    monkeypatch.setattr(owner, "in_wsl", lambda: False)
    machine = Machine(monkeypatch, platform, None, installed=False)
    # The other platform's table alone: refused as a draft, and as a file already in place.
    assert settings(tmp_path, monkeypatch, one[other], "--apply", typed=None) == 1
    needed = f"missing table {table.decode()}"
    assert f"refused: the draft: {needed}" in capsys.readouterr().out and machine.log == []
    machine.here = one[other]
    assert (owner.state().status, owner.state().detail) == ("wrong", needed)
    assert cli.main(["ledger-verify", "x"]) == 1
    assert needed in capsys.readouterr().out
    # This platform's table alone is enough.
    machine.here = None
    assert settings(tmp_path, monkeypatch, one[table], "--apply") == 0
    assert owner.state().status == "ok"


def test_the_runner_instance_reads_a_file_with_the_windows_table_only(
    monkeypatch: Patch, tmp_path: Path, capsys: Out
) -> None:
    data = OLD[: OLD.index(b"\n[hosts.linux]")]
    machine = Machine(monkeypatch, "linux", data)
    monkeypatch.setattr(owner, "in_wsl", lambda: True)
    state = owner.state()
    assert state.status == "ok" and state.settings is not None
    assert cli.runner_user(cli.owner_config(state.settings), "root") == "runner"
    # There it is neither changed nor used to provision: that is done from Windows.
    assert settings(tmp_path, monkeypatch, OLD, "--apply", typed=None) == 1
    assert "change them there" in capsys.readouterr().out
    assert cli.main(["provision"]) == 1
    assert "missing table [hosts.linux]" in capsys.readouterr().out and machine.log == []


def test_a_file_that_is_not_trusted_is_not_repaired(
    tmp_path: Path, monkeypatch: Patch, capsys: Out
) -> None:
    machine = Machine(monkeypatch, "win32", OLD, OLD)

    def refuse(_name: str) -> bytes:
        raise pins.PinsError("others_can_write")

    monkeypatch.setattr(pins, "read_trusted", refuse)
    assert settings(tmp_path, monkeypatch, NEW, "--apply", typed=None) == 1
    assert machine.log == [] and machine.host.calls == []
    assert "refused: owner settings: others_can_write: " in capsys.readouterr().out


def test_a_draft_that_is_not_valid_and_a_bad_name_are_refused(
    tmp_path: Path, monkeypatch: Patch, capsys: Out
) -> None:
    machine = Machine(monkeypatch, "linux", OLD)
    assert settings(tmp_path, monkeypatch, b"[export]\n", "--apply", typed=None) == 1
    assert capsys.readouterr().out.startswith("refused: the draft: missing key in [export]")
    assert settings(tmp_path, monkeypatch, NEW, "--by", "A Name", typed=None) == 2
    assert machine.host.calls == []


# --- the ledger entry ------------------------------------------------------------------------


@pytest.fixture
def ledger_path(tmp_path: Path, monkeypatch: Patch) -> Path:
    path = tmp_path / "ledger.jsonl"
    monkeypatch.setattr(zone, "LEDGER_PATH", str(path))
    monkeypatch.setattr(zone, "check_ledger", lambda _path: None)
    monkeypatch.setattr(pins, "read_trusted", lambda _name: OLD)
    return path


def record(previous: bytes) -> int:
    return cli.main(
        [
            "settings-record",
            "--sha256",
            pins.digest(NEW),
            "--size",
            str(len(NEW)),
            "--previous",
            pins.digest(previous),
            "--by",
            "tester",
        ]
    )


def test_a_change_is_begun_once_and_closed_by_what_is_in_force(
    ledger_path: Path, monkeypatch: Patch, capsys: Out
) -> None:
    close = ["settings-close", "--by", "tester"]
    assert cli.main(close) == 0 and not ledger_path.exists()  # nothing open: nothing written
    assert record(OLD) == record(OLD) == 0
    (entry,) = ledger.verify(ledger_path)
    assert entry.state == "begun"
    monkeypatch.setattr(pins, "read_trusted", lambda _name: OLD + b"# other\n")
    assert cli.main(close) == 1  # neither the old nor the new file is in force
    assert len(ledger.verify(ledger_path)) == 1
    monkeypatch.setattr(pins, "read_trusted", lambda _name: NEW)
    assert cli.main(close) == cli.main(close) == 0
    assert [e.state for e in ledger.verify(ledger_path)] == ["begun", "done"]
    assert (entry.purpose, entry.direction, entry.file) == ("settings", "internal", "owner.toml")
    assert (entry.sha256, entry.previous) == (pins.digest(NEW), pins.digest(OLD))
    assert (entry.size, entry.by, entry.decision) == (len(NEW), "tester", "approved")


def test_a_change_from_settings_not_in_force_is_not_recorded(ledger_path: Path) -> None:
    assert record(NEW) == 1
    assert not ledger_path.exists()


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("previous", ""),
        ("previous", None),
        ("previous", "ab"),
        ("state", None),
        ("state", "finished"),
        ("state", "done"),  # of another change than the open one: see `size` below
        ("direction", "inbound"),
        ("commit", "ab" * 20),
        ("decision", "refused"),
        ("purpose", "code"),  # `previous` belongs to no other purpose
    ],
)
def test_other_forms_of_the_entry_are_refused(
    ledger_path: Path, field: str, value: str | None
) -> None:
    fields: dict[str, object] = {
        "direction": "internal", "purpose": "settings", "file": "owner.toml", "size": 1,
        "sha256": "ab" * 32, "commit": "", "image": "", "decision": "approved", "by": "tester",
        "previous": "cd" * 32, "state": "begun",
    }  # fmt: skip
    ledger.append(ledger_path, **fields)  # type: ignore[arg-type]
    fields["size"] = 2
    fields[field] = value
    with pytest.raises((ledger.LedgerError, ValueError)):
        ledger.append(ledger_path, **fields)  # type: ignore[arg-type]
    assert len(ledger.verify(ledger_path)) == 1


# --- Windows for real: replacing a file ---------------------------------------------------------


@pytest.mark.skipif(sys.platform != "win32", reason="Windows files")
def test_windows_staged_file_takes_the_place_of_the_old_one(
    tmp_path: Path, monkeypatch: Patch
) -> None:
    """The replacing itself, with files this test makes; the owner and access list need an
    elevated window and are shown in CI."""
    folder = str(tmp_path)
    (tmp_path / "owner.toml").write_bytes(OLD)
    (tmp_path / "owner.toml.new").write_bytes(b"left over")

    def create_at(where: str, data: bytes, name: str) -> None:
        with open(Path(where) / name, "xb") as stream:  # fails if a left-over file is still there
            stream.write(data)

    monkeypatch.setattr(windows_pins, "create_at", create_at)
    windows_pins.stage_at(folder, NEW, "owner.toml")
    assert (tmp_path / "owner.toml").read_bytes() == OLD
    windows_pins.commit_at(folder, "owner.toml")
    assert (tmp_path / "owner.toml").read_bytes() == NEW
    windows_pins.stage_at(folder, OLD, "owner.toml")
    windows_pins.discard_at(folder, "owner.toml")
    assert [p.name for p in tmp_path.iterdir()] == ["owner.toml"]
