"""The holder and the use, against a fake runner instance (docs/formats.md, section 13)."""

from __future__ import annotations

import contextlib
import dataclasses
import os
import signal
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from agent_airlock import runner, vault, vault_hold, vault_inside
from agent_airlock.config import Vault, owner_config, parse_owner
from agent_airlock.files import ReadError

ID = "0123456789abcdef0123456789abcdef"
FOUND = Vault("rehearsal", r"D:\vaults\rehearsal.vhdx", ID, "data", True)
USER = vault_hold.RunnerUser("runner", 1000, 1001, "/srv/runner-user")
TEMPLATE = (Path(__file__).parents[1] / "templates" / "owner.toml").read_text(encoding="utf-8")

ROOT_LINE = "20 1 8:1 / / rw,relatime - ext4 /dev/sda rw"
PARENT_LINE = f"30 20 8:1 /srv/airlock-vault {vault.PARENT} rw shared:5 - ext4 /dev/sda rw"
# As WSL recorded `mount -t drvfs -o ro,... V:` on a disposable machine (/proc/<pid>/mountinfo):
# the path ends at the colon.
RECORDED = (
    "- 9p V: ro,aname=drvfs;path=V:;uid=1001;gid=1002;umask=077;symlinkroot=/mnt/,"
    "cache=0x5,access=client,msize=65536,trans=fd,rfd=3,wfd=3"
)
DRIVE = "40 30 0:60 / {point} {options},nosuid,nodev,noexec,relatime shared:292 " + RECORDED


def table(*lines: str) -> list[vault.Mount]:
    found = vault.parse_table("\n".join((ROOT_LINE, PARENT_LINE, *lines)))
    assert found is not None
    return found


def drive(point: str = vault.MOUNT, options: str = "ro") -> str:
    return DRIVE.format(point=point, options=options)


class Fake(vault_hold.System):
    """A runner instance: what is mounted, which containers there are, what lies on the disk."""

    def __init__(self) -> None:
        self.mounted: list[str] = []
        self.after_mount = [drive()]
        self.containers: list[tuple[str, str]] = []
        self.files = {
            f"{vault.MOUNT}/{vault.MARKER_NAME}": vault.marker("rehearsal", ID, FOUND.simulated)
        }
        self.folders = {f"{vault.MOUNT}/data"}
        self.ran: list[list[str]] = []
        self.locks: set[str] = set()
        self.held: set[str] = set()
        self.swap = "Filename\tType\tSize\tUsed\tPriority\n"
        self.run_is_open = False
        self.left: bool | None = False
        self.mount_code = 0
        self.stubborn = False  # an unmount that leaves the disk in another table
        self.podman_down = False
        self.unreadable = False
        self.images = True
        self.holding = False  # signals are held
        self.held_during: list[str] = []  # the commands run meanwhile

    @contextlib.contextmanager
    def signals_held(self) -> Iterator[None]:
        self.holding = True
        try:
            yield
        finally:
            self.holding = False

    def run(self, argv: list[str]) -> tuple[int, bytes]:
        self.ran.append(argv)
        if self.holding:
            self.held_during.append(argv[0])
        if argv[0] == "mount":
            if self.mount_code == 0:
                self.mounted = list(self.after_mount)
            return self.mount_code, b""
        if argv[0] == "umount":
            if not self.stubborn:
                self.mounted = []
            return 0, b""
        if argv[:3] == ["podman", "image", "exists"]:
            return (0 if self.images else 1), b""
        if "ps" in argv:
            if self.podman_down:
                return 125, b""
            return 0, "".join(f"{i} {s}\n" for i, s in self.containers).encode()
        if "rm" in argv:
            self.containers = [c for c in self.containers if c[0] not in argv]
            return 0, b""
        raise AssertionError(argv)

    def tables(self) -> list[list[vault.Mount]] | None:
        return None if self.unreadable else [table(*self.mounted), table()]

    def own_table(self) -> list[vault.Mount]:
        return table(*self.mounted)

    def swaps(self) -> str:
        return self.swap

    def read(self, path: str, limit: int) -> bytes:
        if path not in self.files:
            raise ReadError("absent")
        return self.files[path]

    def is_folder(self, path: str) -> bool:
        return path in self.folders

    def open_run(self) -> bool:
        return self.run_is_open

    def output_left(self) -> bool | None:
        return self.left

    @contextlib.contextmanager
    def lock(self, path: str, code: str, owner=None) -> Iterator[None]:
        assert (owner is USER) == path.startswith("/run/user/")
        if path in self.held:
            raise vault_hold.HoldError(code)
        self.locks.add(path)
        yield

    def sleep(self, seconds: float) -> None:
        pass


def serve(fake: Fake, *lines: str | None) -> tuple[int, list[str]]:
    said: list[str] = []
    words = iter(lines)
    status = vault_hold.serve(
        fake, FOUND, USER, 60, lambda _seconds: next(words, None), said.append
    )
    return status, said


def test_opening_and_closing() -> None:
    fake = Fake()
    assert serve(fake, "mount V", "release") == (0, ["ready", "mounted", "released"])
    assert [
        "mount", "-t", "drvfs", "-o", "ro,nosuid,nodev,noexec,uid=1000,gid=1001,umask=077",
        "V:", vault.MOUNT,
    ] in fake.ran  # fmt: skip
    assert fake.mounted == []
    assert fake.locks == {vault.LOCK_PATH, "/run/user/1000/agent-airlock-run.lock"}


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ({"swap": "Filename\n/x partition 1 0 -2\n"}, "swap_on"),
        ({"held": {"/run/user/1000/agent-airlock-run.lock"}}, "run_present"),
        ({"run_is_open": True}, "run_open"),
        ({"containers": [("a1", "running")]}, "run_present"),
        ({"podman_down": True}, "podman_unavailable"),
        ({"unreadable": True}, "tables_unreadable"),
        ({"mounted": [drive()]}, "place_busy"),
        ({"mounted": [drive("/mnt/x")]}, "drive_mounted"),
    ],
)
def test_each_refusal_before_anything_is_mounted(change: dict, code: str) -> None:
    fake = Fake()
    for name, value in change.items():
        setattr(fake, name, value)
    status, said = serve(fake, "mount V", "release")
    assert status == 1 and said[0] == f"error {code}" and "ready" not in said
    assert not any(argv[0] in ("mount", "umount") for argv in fake.ran)


def test_the_vault_lock_held_by_another_refuses() -> None:
    fake = Fake()
    fake.held = {vault.LOCK_PATH}
    assert serve(fake, "mount V") == (1, ["error vault_in_use"])


def test_a_parent_that_is_not_shared_refuses() -> None:
    fake = Fake()
    fake.own_table = lambda: vault.parse_table(ROOT_LINE) or []  # type: ignore[method-assign]
    assert serve(fake, "mount V") == (1, ["error parent_not_shared"])


def test_a_stopped_run_container_is_removed_before_the_mount() -> None:
    fake = Fake()
    fake.containers = [("a1", "created")]
    assert serve(fake, "mount V", "release")[0] == 0 and fake.containers == []


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ({"mount_code": 32}, "mount_failed"),
        ({"after_mount": []}, "mount_failed"),
        ({"after_mount": [drive(), drive()]}, "place_busy"),
        ({"after_mount": [drive(options="rw")]}, "mount_writable"),
        ({"after_mount": [drive(), drive("/data", "rw")]}, "mount_writable"),
        (
            {"after_mount": [drive().replace("9p V: ro,aname=drvfs;", "virtiofs x rw,")]},
            "drive_served_otherwise",
        ),
        ({"after_mount": [drive().replace("path=V:", "path=W:")]}, "drive_served_otherwise"),
        (
            {"after_mount": [drive(), drive("/mnt/x").replace("path=V:", "path=W:")]},
            "drive_served_otherwise",
        ),
        ({"after_mount": [drive(), drive("/mnt/x").replace("=drvfs", "=drvfsx")]}, None),
        ({"files": {}}, "marker_missing"),
        ({"files": {f"{vault.MOUNT}/{vault.MARKER_NAME}": b"airlock-vault 1\n"}}, "marker_differs"),
        ({"folders": set()}, "folder_missing"),
    ],
)
def test_each_refusal_of_the_mount_and_that_it_is_taken_away(change: dict, code) -> None:
    fake = Fake()
    for name, value in change.items():
        setattr(fake, name, value)
    status, said = serve(fake, "mount V", "release")
    if code is None:  # a 9p mount that is no drive is not looked at
        assert said == ["ready", "mounted", "released"]
        return
    assert status == 1 and said == ["ready", f"error {code}", "released"]
    assert fake.mounted == []


@pytest.mark.parametrize("word", ["release", None, "mount V; rm -rf /", "mount VV", "open"])
def test_anything_but_the_mount_word_mounts_nothing(word) -> None:
    fake = Fake()
    status, said = serve(fake, word)
    assert status == 1 and said[-1] == "released"
    assert not any(argv[0] == "mount" for argv in fake.ran)


@pytest.mark.parametrize("second", [None, "release", "again"])
def test_the_end_of_the_input_closes(second) -> None:
    fake = Fake()
    status, said = serve(fake, "mount V", second)
    assert said[-1] == "released" and fake.mounted == []
    assert status == (0 if second == "release" else 1)


@pytest.mark.parametrize("at", [0, 1])
def test_an_interruption_closes(at: int) -> None:
    fake = Fake()
    words = ["mount V"][:at]

    def read(_seconds: float) -> str:
        if words:
            return words.pop()
        raise KeyboardInterrupt

    said: list[str] = []
    assert vault_hold.serve(fake, FOUND, USER, 60, read, said.append) == 1
    assert said[-2:] == ["error interrupted", "released"] and fake.mounted == []


def test_a_disk_still_named_by_a_table_is_not_released() -> None:
    fake = Fake()
    fake.stubborn = True
    status, said = serve(fake, "mount V", "release")
    assert status == 1 and said[-1] == "not-released still_mounted"
    assert sum(argv[0] == "umount" for argv in fake.ran) == vault_hold.UNMOUNT_TRIES


def test_run_containers_are_removed_before_the_unmount_and_reported_if_they_stay() -> None:
    fake = Fake()
    words = iter(["mount V", "release"])

    def read(_seconds: float) -> str:
        word = next(words)
        if word == "release":
            fake.containers = [("b2", "running")]
        return word

    said: list[str] = []
    assert vault_hold.serve(fake, FOUND, USER, 60, read, said.append) == 0
    removed = next(i for i, argv in enumerate(fake.ran) if "rm" in argv)
    assert removed < next(i for i, argv in enumerate(fake.ran) if argv[0] == "umount")


def config():
    digest = "sha256:" + "0" * 64
    return owner_config(parse_owner(TEMPLATE)), digest


def used(monkeypatch, fake: Fake, stdout: bytes, outcome: str = "finished"):
    monkeypatch.setattr(runner, "run_lock", contextlib.nullcontext)
    monkeypatch.setattr(runner, "check_no_run", lambda _podman: None)
    started: list[list[str]] = []

    def supervise(argv, podman, name, seconds, cap):
        started.append(argv)
        return runner.RunResult(outcome, 0, stdout, b"secret name", False, False, False, name)

    said: list[str] = []
    code = vault_hold.use(fake, config()[0], FOUND, said.append, supervise)
    return code, said, started


def test_try_prints_only_its_own_lines(monkeypatch) -> None:
    fake = Fake()
    fake.mounted = [drive()]
    code, said, started = used(monkeypatch, fake, b"read yes\nwrite cannot\nentries 3\n")
    assert code == 0
    assert said == [
        "marker: yes",
        "container can read: yes",
        "container cannot write: yes",
        "entries at the top of /data: 3",
    ]
    assert all(vault_hold.TRY_LINES.fullmatch(line) for line in said)
    argv = started[0]
    assert f"--volume={vault.MOUNT}/data:/data:ro" in argv and "--network=none" in argv
    assert [a for a in argv if a.startswith("--volume")] == [argv[argv.index("--pull=never") + 1]]


@pytest.mark.parametrize(
    ("stdout", "outcome", "code", "line"),
    [
        (b"read no\nwrite cannot\nentries 0\n", "finished", 1, "container can read: no"),
        (b"read yes\nwrite can\nentries 1\n", "finished", 1, "container cannot write: no"),
        (b"read yes\nwrite cannot\nentries 1\nx\n", "finished", 1, "error container_failed"),
        (b"a file name\n", "finished", 1, "error container_failed"),
        (b"", "timed_out", 1, "error container_failed"),
    ],
)
def test_try_refuses_what_is_not_its_form(monkeypatch, stdout, outcome, code, line) -> None:
    fake = Fake()
    fake.mounted = [drive()]
    status, said, _ = used(monkeypatch, fake, stdout, outcome)
    assert status == code and line in said and not any("name" in s for s in said[:-1])


@pytest.mark.parametrize(
    ("mounted", "files", "code"),
    [
        ([], True, "mount_failed"),
        ([drive(options="rw")], True, "mount_writable"),
        ([drive()], False, "marker_missing"),
    ],
)
def test_no_container_starts_unless_mount_and_marker_hold(monkeypatch, mounted, files, code):
    fake = Fake()
    fake.mounted = mounted
    if not files:
        fake.files = {}
    status, said, started = used(monkeypatch, fake, b"")
    assert (status, said, started) == (1, [f"error {code}"], [])


def test_no_approved_image_in_the_store(monkeypatch) -> None:
    fake = Fake()
    fake.mounted, fake.images = [drive()], False
    assert used(monkeypatch, fake, b"")[1] == ["error image_missing"]


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="a POSIX shell and find")
@pytest.mark.parametrize("write", ["cannot", "can"])
def test_the_try_script_prints_three_lines_and_no_name(tmp_path: Path, write: str) -> None:
    data = tmp_path / "data"
    data.mkdir()
    (data / "a secret name").write_text("x")
    (data / "sub").mkdir()
    if write == "cannot":
        data.chmod(0o500)
    script = vault_hold.TRY_SCRIPT.replace("/data", str(data))
    done = subprocess.run(["sh", "-c", script], capture_output=True, check=False, timeout=60)
    data.chmod(0o700)
    assert done.stdout == f"read yes\nwrite {write}\nentries 2\n".encode()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="reads /proc")
def test_the_real_mount_tables_are_read_on_linux() -> None:
    system = vault_hold.System()
    tables = system.tables()
    assert tables and vault.parse_table(Path("/proc/self/mountinfo").read_text()) is not None
    assert not vault.place_taken(tables) and system.own_table()


@pytest.mark.parametrize(
    ("left", "code"), [(True, "output_unreleased"), (None, "output_unreadable")]
)
def test_a_vault_is_not_opened_while_the_output_area_holds_something(left, code) -> None:
    fake = Fake()
    fake.left = left
    with pytest.raises(vault_hold.HoldError, match=code):
        vault_hold.Holder(fake, FOUND, USER).ready()


@pytest.mark.parametrize("settings", [True, False])
def test_the_disk_and_the_settings_must_agree_on_invented_data(settings: bool) -> None:
    fake = Fake()
    found = dataclasses.replace(FOUND, simulated=settings)
    path = f"{vault.MOUNT}/{vault.MARKER_NAME}"
    fake.files[path] = vault.marker(found.label, found.id, not settings)
    with pytest.raises(vault_hold.HoldError, match="simulated_differs"):
        vault_hold.check_contents(fake, found)
    fake.files[path] = vault.marker(found.label, found.id, settings)
    vault_hold.check_contents(fake, found)


def test_the_marker_bytes_are_those_of_the_design() -> None:
    assert vault.marker("rehearsal", ID, True) == (
        f"airlock-vault 1\nlabel rehearsal\nid {ID}\nsimulated yes\n".encode()
    )


def test_the_closing_is_announced_before_anything_is_closed() -> None:
    fake = Fake()
    order: list[str] = []
    words = iter(["mount V", "release"])
    vault_hold.serve(
        fake, FOUND, USER, 60, lambda _seconds: next(words), order.append,
        closing=lambda: order.append(f"closing after {len(fake.ran)}"),
    )  # fmt: skip
    at = next(line for line in order if line.startswith("closing"))
    assert not any(argv[0] == "umount" for argv in fake.ran[: int(at.split()[-1])])


@pytest.mark.parametrize("reads_again", [True, False])
def test_the_unmount_runs_also_while_the_tables_cannot_be_read(reads_again: bool) -> None:
    fake = Fake()
    words = iter(["mount V", "release"])

    def read(_seconds: float) -> str:
        word = next(words)
        fake.unreadable = word == "release"
        return word

    def sleep(_seconds: float) -> None:
        fake.unreadable = not reads_again

    fake.sleep = sleep  # type: ignore[method-assign]
    said: list[str] = []
    vault_hold.serve(fake, FOUND, USER, 60, read, said.append)
    assert any(argv[0] == "umount" for argv in fake.ran) and fake.mounted == []
    assert said[-1] == ("released" if reads_again else "not-released tables_unreadable")


@pytest.mark.skipif(sys.platform == "win32", reason="flock and owners")
def test_a_lock_for_a_user_is_left_theirs_and_no_folder_is_made(tmp_path: Path) -> None:
    system = vault_hold.System()
    me = vault_hold.RunnerUser("me", os.getuid(), os.getgid(), str(tmp_path))
    with system.lock(str(tmp_path / "run.lock"), "run_present", me):
        assert (tmp_path / "run.lock").stat().st_uid == os.getuid()
    with (
        pytest.raises(vault_hold.HoldError),
        system.lock(str(tmp_path / "none" / "run.lock"), "run_present", me),
    ):
        pass
    assert not (tmp_path / "none").exists()


@pytest.mark.skipif(sys.platform == "win32", reason="signals of Linux")
def test_a_signal_during_the_closing_does_not_cut_it_short() -> None:
    before = {each: signal.getsignal(each) for each in vault_inside._signals()}
    fake = Fake()
    plain = fake.run

    def run(argv: list[str]) -> tuple[int, bytes]:
        if argv[0] == "umount":
            os.kill(os.getpid(), signal.SIGTERM)
        return plain(argv)

    fake.run = run  # type: ignore[method-assign]
    said: list[str] = []
    words = iter(["mount V", "release"])
    try:
        vault_inside._interrupt_once()
        vault_hold.serve(
            fake, FOUND, USER, 60, lambda _seconds: next(words), said.append,
            closing=vault_inside._ignore_signals,
        )  # fmt: skip
    finally:
        for each, handler in before.items():
            signal.signal(each, handler)
    assert fake.mounted == [] and said[-1] == "released"


@pytest.mark.parametrize("path", ["V:", "V:\\", "V:\\134"])
def test_the_drives_letter_is_read_with_and_without_a_backslash(path: str) -> None:
    (mount,) = [m for m in table(drive().replace("path=V:;", f"path={path};")) if m.drive]
    assert vault.served_as_expected(mount, "v") and not vault.served_as_expected(mount, "W")


@pytest.mark.parametrize("path", ["V:x", "V:\\data", "VV:"])
def test_a_path_below_a_drive_is_no_drives_root(path: str) -> None:
    (mount,) = [m for m in table(drive().replace("path=V:;", f"path={path};")) if m.drive]
    assert not vault.served_as_expected(mount, "V")


@pytest.mark.parametrize("code, looks", [(0, 1), (127, 2)])
def test_after_a_mount_that_did_not_succeed_one_look_is_not_enough(code: int, looks: int) -> None:
    fake = Fake()
    fake.mount_code = code
    holder = vault_hold.Holder(fake, FOUND, USER)
    with contextlib.suppress(vault_hold.HoldError):
        holder.mount("V")
    fake.mounted, seen = [], []
    plain = fake.tables
    fake.tables = lambda: seen.append(1) or plain()  # type: ignore[method-assign,func-returns-value]
    assert holder.release() is None and len(seen) == looks


def test_a_mount_that_appears_after_the_first_look_is_taken_away() -> None:
    fake = Fake()
    fake.mount_code = 127
    holder = vault_hold.Holder(fake, FOUND, USER)
    with pytest.raises(vault_hold.HoldError, match="mount_failed"):
        holder.mount("V")

    def late(_seconds: float) -> None:
        fake.sleep = lambda _s2: None  # type: ignore[method-assign]
        fake.mounted = [drive()]

    fake.sleep = late  # type: ignore[method-assign]
    assert holder.release() is None and fake.mounted == []


def test_each_try_of_the_closing_lists_the_containers_again() -> None:
    fake = Fake()
    fake.mounted, fake.stubborn = [drive()], True
    vault_hold.Holder(fake, FOUND, USER).release()
    assert sum("ps" in argv for argv in fake.ran) >= vault_hold.UNMOUNT_TRIES


def test_an_interruption_before_the_mount_ends_with_a_status_line() -> None:
    fake = Fake()

    def interrupted() -> str:
        raise KeyboardInterrupt

    fake.swaps = interrupted  # type: ignore[method-assign]
    said: list[str] = []
    assert vault_hold.serve(fake, FOUND, USER, 60, lambda _wait: None, said.append) == 1
    assert said == ["error interrupted"] and "interrupted" in vault.REFUSALS


@pytest.mark.parametrize("refused", ["read", "both"])
def test_a_table_that_may_not_be_read_is_no_answer(monkeypatch, refused: str) -> None:
    def read(_path: Path) -> bytes:
        raise PermissionError

    def readlink(_path: str) -> str:
        if refused == "both":
            raise PermissionError
        return "mnt:[1]"

    monkeypatch.setattr(vault_hold.glob, "glob", lambda _pattern: ["/proc/9/task/9"])
    monkeypatch.setattr(vault_hold.Path, "read_bytes", read)
    monkeypatch.setattr(vault_hold.os, "readlink", readlink)
    assert vault_hold.System().tables() is None


@pytest.mark.skipif(sys.platform == "win32", reason="process groups and signal masks")
def test_a_command_given_up_goes_with_what_it_started(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(vault_hold, "COMMAND_TIMEOUT", 1)
    mark = tmp_path / "late"
    code, _ = vault_hold.System().run(["sh", "-c", f"(sleep 3; : > {mark}) & wait"])
    time.sleep(4)
    assert code == 127 and not mark.exists()


@pytest.mark.skipif(sys.platform == "win32", reason="signal masks")
def test_signals_wait_until_the_block_ends() -> None:
    seen: list[str] = []
    before = signal.signal(signal.SIGTERM, lambda *_: seen.append("signal"))
    try:
        with vault_hold.System().signals_held():
            os.kill(os.getpid(), signal.SIGTERM)
            seen.append("inside")
    finally:
        signal.signal(signal.SIGTERM, before)
    assert seen == ["inside", "signal"]


def test_the_commands_get_the_kits_search_path(monkeypatch) -> None:
    given: dict[str, object] = {}

    def popen(argv, **kwargs):
        given.update(kwargs)
        raise OSError

    monkeypatch.setattr(vault_hold.subprocess, "Popen", popen)
    assert vault_hold.System().run(["mount"]) == (127, b"")
    assert given["env"]["PATH"] == vault_hold.FIXED_PATH and given["start_new_session"] is True


def test_the_unit_does_nothing_where_the_place_is_mounted_already() -> None:
    assert f"ConditionPathIsMountPoint=!{vault.PARENT}\n".encode() in vault.unit(1000)


def test_the_mount_command_runs_with_the_signals_held() -> None:
    fake = Fake()
    vault_hold.Holder(fake, FOUND, USER).mount("V")
    assert fake.held_during == ["mount"] and not fake.holding
