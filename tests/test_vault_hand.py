"""The judging, refusals and cleaning of .github/vault_hand.py (run by hand by an owner)."""

from __future__ import annotations

import importlib.util
import os
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("vault_hand", ROOT / ".github" / "vault_hand.py")
assert _spec is not None and _spec.loader is not None
vh = importlib.util.module_from_spec(_spec)
sys.modules["vault_hand"] = vh
_spec.loader.exec_module(vh)

TABLE = "\n".join(
    (
        "mnt:[1]|99 61 0:52 / /srv/airlock-vault/disk ro,nosuid shared:2 - 9p x ro",
        "mnt:[2]|98 61 0:52 / /data ro - 9p x ro",
        "mnt:[2]|97 61 0:9 / /srv/airlock-vault rw - ext4 /dev/sdd rw",
    )
)
HELPER = (ROOT / ".github" / "vault_hand.ps1").read_text(encoding="ascii")
# Starting the script, even for its plan, is for CI: an owner's computer runs it by hand only.
in_ci = pytest.mark.skipif(os.environ.get("CI") != "true", reason="starts the script: CI only")


class Fake:
    def __init__(self, names: str = "", status: int = 0) -> None:
        self.names, self.status = names, status
        self.calls: list[list[str]] = []

    def __call__(self, argv, timeout=120, stdin=None):
        self.calls.append(list(argv))
        return (self.status, "") if "--version" in argv else (0, self.names)


def test_a_mount_is_found_by_place_and_followed_by_device() -> None:
    found = vh.mounted_at(TABLE, vh.MOUNT)
    assert found == [("mnt:[1]", "0:52", "ro,nosuid")]
    assert vh.holding(TABLE, "0:52") == vh.namespaces(TABLE) == {"mnt:[1]", "mnt:[2]"}
    assert vh.read_only(found)
    assert not vh.read_only([*found, ("mnt:[3]", "0:52", "rw,relatime")])
    assert not vh.read_only([])


def test_a_result_is_one_of_three_words(capsys: pytest.CaptureFixture[str]) -> None:
    for good in (True, False, None):
        vh.say("name", good)
    assert capsys.readouterr().out == "name = yes\nname = no\nname = not measured\n"


def test_only_fixed_words_are_taken_from_the_window() -> None:
    assert vh.read_pipe(b"letter=V\nready=1\nhalf") == {"letter": "V", "ready": "1"}
    for said in (b"letter=C\n", b"ready=2\n", b"other=1\n", b"error=C:\\x\n", b"ready\n"):
        with pytest.raises(vh.StopError):
            vh.read_pipe(said)


@in_ci
def test_without_apply_only_the_plan_is_shown(monkeypatch, capsys) -> None:
    monkeypatch.setattr(vh, "run", lambda *a, **k: pytest.fail("something was run"))
    assert vh.main([]) == 0
    assert "Nothing was changed." in capsys.readouterr().out


def test_an_existing_folder_or_instance_refuses(tmp_path: Path) -> None:
    with pytest.raises(vh.StopError, match="folder"):
        vh.refuse_existing(tmp_path, Fake())
    with pytest.raises(vh.StopError, match="instance"):
        vh.refuse_existing(tmp_path / "new", Fake("Ubuntu\r\nAirlock-Hand-Test"))
    with pytest.raises(vh.StopError, match="wsl_missing"):
        vh.refuse_existing(tmp_path / "new", Fake(status=1))
    vh.refuse_existing(tmp_path / "new", Fake("Ubuntu"))


def test_a_wrong_file_refuses(tmp_path: Path) -> None:
    (tmp_path / "disk").write_bytes(b"x")
    with pytest.raises(vh.StopError):
        vh.check_file(tmp_path / "disk", vh.IMAGE_SHA256, "code")


def test_a_changed_checkout_refuses_before_any_prompt() -> None:
    def changed(argv, timeout=120, stdin=None):
        return 0, " M .github/vault_hand.ps1" if "status" in argv else "abc"

    with pytest.raises(vh.StopError, match="changes"):
        vh.checkout_facts(changed)
    facts = vh.checkout_facts(lambda argv, **k: (0, "" if "status" in argv else "abc"))
    assert facts[0] == "commit = abc"
    assert [line.split(" = ")[0] for line in facts[1:]] == [
        "SHA-256 of vault_hand.py",
        "SHA-256 of vault_hand.ps1",
    ]


def test_cleaning_keeps_what_it_did_not_make(tmp_path: Path) -> None:
    folder = tmp_path / "test"
    folder.mkdir()
    (folder / vh.MARKER).write_text("x")
    (folder / "stop").write_text("x")
    (folder / "someone-elses").write_text("x")
    fake = Fake()
    assert not vh.clean(folder, fake)
    assert sorted(p.name for p in folder.iterdir()) == [vh.MARKER, "someone-elses"]
    assert fake.calls == []  # no instance disk in the folder: nothing is unregistered


def test_a_folder_without_the_marker_is_not_touched(tmp_path: Path) -> None:
    (tmp_path / "practice.vhdx").write_text("x")
    fake = Fake()
    assert not vh.clean(tmp_path, fake)
    assert [p.name for p in tmp_path.iterdir()] == ["practice.vhdx"]
    assert fake.calls == []


def test_cleaning_removes_its_own_instance(tmp_path: Path) -> None:
    folder = tmp_path / "test"
    (folder / "instance").mkdir(parents=True)
    (folder / "instance" / "ext4.vhdx").write_text("x")
    (folder / vh.MARKER).write_text("x")

    class Unregisters(Fake):
        def __call__(self, argv, timeout=120, stdin=None):
            (folder / "instance" / "ext4.vhdx").unlink()
            return super().__call__(argv, timeout, stdin)

    fake = Unregisters()
    assert vh.clean(folder, fake)
    assert fake.calls == [["wsl.exe", "--unregister", vh.DISTRO]]


def test_the_container_flags_are_the_kits() -> None:
    """A flag of the hand test that the kit does not use would measure something else."""
    source = (ROOT / "src" / "agent_airlock" / "runner.py").read_text(encoding="utf-8")
    argv = vh.container_argv("1000")
    for flag in argv[argv.index("run") + 1 :]:
        if flag.startswith("--") and not flag.startswith("--volume="):
            assert f'"{flag}"' in source, flag


def test_the_administrator_window_holds_no_call_that_could_destroy() -> None:
    for word in (
        "diskpart", "Format-", "BitLocker", "Clear-Disk", "Initialize-Disk", "Remove-Item",
        "Dismount", "Set-Disk", "Remove-Partition ", "-DriveLetter", "Set-Content", "Out-File",
        "AppendAllText", "WriteAll", "Test-Path", "$env:SystemRoot", "$env:USERPROFILE",
    ):  # fmt: skip
        assert word not in HELPER, word
    assert "Add-Type" not in HELPER.replace("No Add-Type", "")
    after_param = HELPER[HELPER.index("\n)\n") + 3 :]
    assert after_param.startswith("$env:PSModulePath = ")
    assert r'-notmatch "PhysicalDrive(\d+)$"' in HELPER


def test_both_ends_agree_on_names_words_and_the_disk() -> None:
    disk = (ROOT / ".github" / "vault_hand_disk.ps1").read_text(encoding="ascii")
    for shared in (vh.FOLDER, "practice.vhdx", "airlock-hand-", "HANDTEST", "256MB"):
        assert shared in HELPER
    assert vh.INVENTED in disk and "HANDTEST" in disk and "256MB" in disk
    assert 'GITHUB_ACTIONS -ne "true"' in disk
    for step in vh.STEPS:
        assert f'$step = "{step}"' in HELPER
    assert ", ".join(f'"{letter}"' for letter in vh.LETTERS) in HELPER


_wrapper = importlib.util.spec_from_file_location(
    "vault_hand_rehearsal", ROOT / ".github" / "vault_hand_rehearsal.py"
)
assert _wrapper is not None and _wrapper.loader is not None
rehearsal = importlib.util.module_from_spec(_wrapper)
_wrapper.loader.exec_module(rehearsal)


def test_the_rehearsal_reports_no_ordinary_answer_and_names_the_kill() -> None:
    assert rehearsal.printed(vh, vh.MOUNTED[0], True) == (vh.MOUNTED[0], None)
    assert rehearsal.printed(vh, vh.CLOSED, True) == (rehearsal.KILLED, True)
    assert rehearsal.failures({"a": True, "b": None, "c": False, rehearsal.FACTS[0]: False}) == [
        "b",
        "c",
    ]


@pytest.mark.skipif(sys.platform != "win32", reason="a Windows pipe")
def test_the_pipe_gives_what_a_client_writes() -> None:
    pipe = vh.Pipe()
    with open(rf"\\.\pipe\{pipe.name}", "wb", buffering=0) as client:
        client.write(b"letter=V\nready=1\n")
    pipe.reader.join(timeout=10)
    assert pipe.connected.is_set()
    assert pipe.facts() == {"letter": "V", "ready": "1"}


@pytest.mark.skipif(sys.platform != "win32", reason="Windows share modes")
def test_a_held_helper_can_be_read_and_not_changed(tmp_path: Path) -> None:
    script = tmp_path / "helper.ps1"
    script.write_text("x")
    handle = vh.hold_for_reading(script)
    assert script.read_text() == "x"
    with pytest.raises(PermissionError):
        script.write_text("y")
    with pytest.raises(PermissionError):
        script.unlink()
    vh.ctypes.WinDLL("kernel32").CloseHandle(vh.ctypes.c_void_p(handle))


@pytest.mark.skipif(sys.platform != "win32", reason="a Windows pipe")
def test_the_rehearsal_learns_the_client_of_a_pipe_while_it_stays_open() -> None:
    pipe = rehearsal.pipe_that_knows_its_client(vh)()
    with open(rf"\\.\pipe\{pipe.name}", "wb", buffering=0) as client:
        client.write(b"ready=1\n")
        assert vh.wait_for(lambda: pipe.facts(), 10)  # the reader now waits for more
        assert pipe.client == os.getpid()


def script_with_fakes(monkeypatch, run, asked=lambda step: ""):
    """The script's functions with no command, question or wait that is real."""
    said: list[tuple[str, bool | None]] = []
    monkeypatch.setattr(vh, "run", run)
    monkeypatch.setattr(vh, "say", lambda name, good: said.append((name, good)))
    monkeypatch.setattr(vh, "ask", lambda step, text: asked(step))
    return said


def test_each_answer_is_printed_before_the_next_step(monkeypatch) -> None:
    def run(argv, timeout=120, stdin=None):
        if "podman" in argv:
            raise KeyboardInterrupt  # breaks off at the container
        if vh.TABLES in argv:
            return 0, TABLE if mounted else "mnt:[1]|1 0 0:1 / / rw - ext4 x rw"
        mounted.append(1)
        return 0, ""

    mounted: list[int] = []
    said = script_with_fakes(monkeypatch, run)
    with pytest.raises(KeyboardInterrupt):
        vh.mount_round("1000", "V")
    assert said == [(vh.MOUNTED[0], True), (vh.MOUNTED[1], True)]


@pytest.mark.parametrize(("good", "umount", "names"), [(True, 0, False), (False, 1, True)])
def test_the_closed_window_and_the_mount_left_behind(monkeypatch, good, umount, names) -> None:
    reader = SimpleNamespace(is_alive=lambda: False)
    window = SimpleNamespace(pipe=SimpleNamespace(reader=reader, facts=dict))

    states = iter([False, True])  # attached right before, free afterwards
    said = script_with_fakes(monkeypatch, lambda argv, **k: (umount, ""))
    monkeypatch.setattr(vh, "opens_alone", lambda path: next(states))
    vh.closing(window, Path("disk"))
    assert said == [(vh.CLOSED, True)]
    monkeypatch.setattr(vh, "look", lambda: TABLE if names else "mnt:[1]|1 0 0:1 / / rw - e x rw")
    assert vh.unmount() is good
    assert vh.gone("0:52") is good


@pytest.mark.parametrize(
    ("running", "number", "answered", "expected"),
    [
        ([False, True], "0", (0, ""), [True, True]),
        ([False, True], "0", (None, ""), [True, False]),
        ([False], "1", (0, ""), [None, None]),
        ([True], "0", (0, ""), [None, None]),
    ],
)
def test_the_elevated_round(monkeypatch, running, number, answered, expected) -> None:
    states = iter(running)
    said = script_with_fakes(
        monkeypatch, lambda argv, **k: answered, lambda step: number if step == "admin" else ""
    )
    monkeypatch.setattr(vh, "running", lambda: next(states))
    vh.elevated_round()
    assert said == list(zip((vh.PODMAN_ELEVATED, vh.ANSWERS), expected, strict=True))


def test_the_window_ending_by_itself(monkeypatch, tmp_path: Path) -> None:
    (tmp_path / "disk").write_text("x")
    folder = tmp_path / vh.FOLDER

    class Window:
        def wait(self, key: str, seconds: float = 120) -> str:
            assert key != "done" or (folder / "stop").exists()
            return "1"

    states = iter([False, True])
    monkeypatch.setattr(vh, "Window", Window)
    monkeypatch.setattr(vh, "opens_alone", lambda path: next(states))
    monkeypatch.setattr(rehearsal.Path, "home", lambda: tmp_path)
    assert rehearsal.normal_end(vh, tmp_path / "disk")
    assert not folder.exists()


def test_a_step_that_hangs_is_named_and_ends_the_run(capsys) -> None:
    ended = threading.Event()
    watch = rehearsal.Watchdog(ended.set)
    watch.step("the first", 30)
    watch.step("the second", 0.05)  # replaces the first
    assert ended.wait(5)
    assert "no end of the step 'the second'" in capsys.readouterr().out


def test_every_command_step_has_a_limit_of_its_own() -> None:
    limits = {
        rehearsal.limit_for(vh, argv)
        for argv in (
            ["wsl.exe", "--import", "x"],
            ["wsl.exe", "--", "sh", "-c", "apt-get update"],
            [*vh.as_user("1000"), "podman", "import", "-", "i"],
            vh.container_argv("1000"),
            vh.inside(vh.USER, "sh", "-c", vh.ELEVATED),
        )
    }
    assert len(limits) == 5
    assert rehearsal.limit_for(vh, vh.inside("root", "true"))[1] == 60
