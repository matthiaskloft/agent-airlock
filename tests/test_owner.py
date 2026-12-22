"""The owner's settings file and `airlock settings`, on a simulated host. Whether a place is
trusted is judged by the code of the pins file (test_pins.py); here, that it is asked."""

from __future__ import annotations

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
    for f in dataclasses.fields(one):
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
    ) -> None:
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
        monkeypatch.setattr(pins, "trusted_path", lambda name: "/place/" + name)
        monkeypatch.setattr(pins, "read_trusted", self.read)
        monkeypatch.setattr(windows_pins, "create", self.create)
        monkeypatch.setattr(windows_pins, "stage", self.stage)
        monkeypatch.setattr(windows_pins, "commit", self.commit)
        monkeypatch.setattr(windows_pins, "discard", lambda _: self.log.append("discard"))

    def read(self, _name: str) -> bytes:
        if self.here is None:
            raise pins.PinsError("missing")
        return self.here

    def _step(self, name: str) -> None:
        self.log.append(name)
        if self.fail_on == name:
            raise pins.PinsError("not_elevated")

    def create(self, data: bytes, _name: str) -> None:
        self._step("create")
        self.here = data

    def stage(self, data: bytes, _name: str) -> None:
        self._step("stage")
        self.staged = data

    def commit(self, _name: str) -> None:
        self._step("commit")
        self.here = self.staged

    def respond(self, argv: tuple[str, ...], stdin: bytes | None) -> object:
        if argv == ("wsl.exe", "--list", "--quiet"):
            return ok(u16("airlock-runner\r\n" if self.installed else "other\r\n"))
        if linux.LAUNCHER in argv:
            command = argv[argv.index(linux.LAUNCHER) + 1]
            self.log.append(command)
            return fail(1) if self.fail_on == command else ok(b"fine\n")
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
    on_linux = ["ledger-verify", "settings-record", "dd", "mv"]
    in_order = ["ledger-verify", "stage", "settings-record", "dd", "mv", "commit"]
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
    assert machine.log == [] and "kept" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("stop", "code", "here", "runner"),
    [
        ("ledger-verify", 1, OLD, OLD),
        ("stage", 1, OLD, OLD),  # a window that is not elevated: before the ledger is written
        ("settings-record", 1, OLD, OLD),
        ("mv", 2, OLD, OLD),
        ("commit", 2, OLD, NEW),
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
    assert ("settings-record" in machine.log) == (stop != "commit")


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


def test_a_change_is_one_ledger_entry(ledger_path: Path) -> None:
    assert record(OLD) == 0
    (entry,) = ledger.verify(ledger_path)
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
        "previous": "cd" * 32,
    }  # fmt: skip
    ledger.append(ledger_path, **fields)  # type: ignore[arg-type]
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
