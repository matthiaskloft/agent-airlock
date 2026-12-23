"""Starting and supervising a run, with a stand-in podman (tests/fake_podman.py).

The real podman is checked in tests/product/test_podman_runner.py.
"""

from __future__ import annotations

import dataclasses
import json
import os
import socket
import stat
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import config as config_module
from agent_airlock import runner
from agent_airlock.config import Config, ExportRules, RunSettings, WindowsHost
from agent_airlock.runner import RunnerError, RunPaths

FAKE = (sys.executable, str(Path(__file__).with_name("fake_podman.py")))
NAME = "airlock-run-0123456789abcdef"
DIGEST = "sha256:" + "ab" * 32
RM = f"rm --force --time=0 --ignore {NAME}"
EXISTS = f"container exists {NAME}"
GOOD_INFO: dict[str, object] = {
    "host": {
        "cgroupVersion": "v2",
        "cgroupControllers": ["cpuset", "cpu", "io", "memory", "pids"],
        "security": {"rootless": True},
        "memTotal": 16 * 1024**3,
        "cpus": 8,
    },
    "version": {"Version": "4.9.3"},
}
linux_only = pytest.mark.skipif(sys.platform == "win32", reason="the runner host is POSIX")


@pytest.fixture(autouse=True)
def runtime_dir(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Path]:
    """The user's runtime folder, for the run lock, outside tmp_path (many tests use that as the
    output folder). Its own patch: survives monkeypatch.undo()."""
    folder = tmp_path_factory.mktemp("runtime")
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("XDG_RUNTIME_DIR", str(folder))
        yield folder


@pytest.fixture
def calls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    log = tmp_path / "calls.log"
    monkeypatch.setenv("FAKE_PODMAN_LOG", str(log))
    return log


def logged(log: Path) -> list[str]:
    return log.read_text(encoding="utf-8").splitlines() if log.exists() else []


def removed(log: Path) -> bool:
    """The container was removed by name and its absence confirmed, in this order."""
    lines = logged(log)
    return RM in lines and EXISTS in lines and lines.index(RM) < lines.index(EXISTS)


def supervise(time_limit: int = 30, log_bytes: int = 1024) -> runner.RunResult:
    return runner.supervise(
        [*FAKE, "run", "--timeout=" + str(time_limit)], FAKE, NAME, time_limit, log_bytes
    )


def short_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    """Allow time limits below config.MIN_TIME_LIMIT, so a timed-out run takes a second."""
    monkeypatch.setattr(config_module, "MIN_TIME_LIMIT", 1)


# --- supervise --------------------------------------------------------------------------------


def test_finished_run_keeps_its_messages(calls: Path) -> None:
    result = supervise()
    assert result.outcome == "finished" and result.exit_code == 0 and not result.backstop
    assert result.stdout.strip() == b"hello" and result.stderr.strip() == b"note"
    # Removed by name on every path, also after a normal end, and the removal confirmed.
    assert removed(calls)


def test_podman_client_dying_early_still_removes_the_container(
    calls: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAKE_PODMAN_MODE", "fail")
    result = supervise()
    assert result.outcome == "failed"
    assert removed(calls)


@pytest.mark.parametrize("code", [125, 126, 127])
@pytest.mark.parametrize("time_limit", [1, 30])
def test_reserved_codes_are_could_not_run(
    calls: Path, monkeypatch: pytest.MonkeyPatch, code: int, time_limit: int
) -> None:
    # Checked before the early window: also with a limit so short that any end is within it.
    monkeypatch.setenv("FAKE_PODMAN_MODE", "code")
    monkeypatch.setenv("FAKE_PODMAN_CODE", str(code))
    with pytest.raises(RunnerError, match="reserved_exit_code"):
        runner.supervise(
            [*FAKE, "run", "--volume=" + str(calls.parent) + ":/out:rw"],
            FAKE,
            NAME,
            time_limit,
            100,
        )
    assert removed(calls)


def test_failed_run(calls: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAKE_PODMAN_MODE", "fail")
    result = supervise(time_limit=10)
    assert result.outcome == "failed" and result.exit_code == 3


def test_messages_are_capped_and_drained(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAKE_PODMAN_MODE", "spew")
    result = supervise(log_bytes=1000)
    assert result.outcome == "finished"
    assert result.stdout == b"o" * 1000 and result.stdout_truncated
    assert result.stderr == b"e" * 1000 and result.stderr_truncated


def test_podman_timeout_is_a_timed_out_run(calls: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAKE_PODMAN_MODE", "timeout")
    result = supervise(time_limit=1)
    assert result.outcome == "timed_out" and result.exit_code == 137 and not result.backstop
    assert removed(calls)


def test_podman_ending_the_run_a_little_early_is_timed_out(
    calls: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAKE_PODMAN_MODE", "early")
    result = supervise(time_limit=3)
    assert result.outcome == "timed_out" and result.exit_code == 255


def test_backstop_kills_a_hanging_podman(calls: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAKE_PODMAN_MODE", "hang")
    monkeypatch.setattr(runner, "GRACE_SECONDS", 1)
    started = time.monotonic()
    result = supervise(time_limit=1)
    assert time.monotonic() - started < 30
    assert result.outcome == "timed_out" and result.backstop and result.exit_code is None
    assert removed(calls)


@pytest.mark.parametrize("exists", ["0", "125"])
def test_unconfirmed_removal_is_cleanup_failed(
    calls: Path, monkeypatch: pytest.MonkeyPatch, exists: str
) -> None:
    monkeypatch.setenv("FAKE_PODMAN_MODE", "timeout")
    monkeypatch.setenv("FAKE_PODMAN_EXISTS_CODE", exists)
    with pytest.raises(RunnerError, match="cleanup_failed") as caught:
        supervise(time_limit=1)
    assert not isinstance(caught.value, runner._RemovedError)


def test_rm_failing_for_a_container_already_gone_is_success(
    calls: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # rm --force can race podman's own --rm removal and fail; `container exists` decides.
    monkeypatch.setenv("FAKE_PODMAN_RM_CODE", "1")
    assert supervise().outcome == "finished"
    assert removed(calls)


def test_missing_podman_is_confirmed_removed(calls: Path) -> None:
    with pytest.raises(runner._RemovedError, match="podman_unavailable"):
        runner.supervise(["no-such-program-x7"], FAKE, NAME, 5, 100)
    assert removed(calls)


def failing_rm_spawn(monkeypatch: pytest.MonkeyPatch) -> None:
    """Spawning `podman rm` fails (EAGAIN, ENOMEM, EMFILE: a container can push towards them)."""
    real_start = runner._start

    def start(argv: list[str], cap: int) -> Any:
        if "rm" in argv:
            raise RunnerError("podman_unavailable")
        return real_start(argv, cap)

    monkeypatch.setattr(runner, "_start", start)


def test_rm_that_cannot_be_started_is_cleanup_failed(
    calls: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    failing_rm_spawn(monkeypatch)
    with pytest.raises(RunnerError, match="cleanup_failed") as caught:
        supervise()
    assert not isinstance(caught.value, runner._RemovedError)


def interrupt_the_wait(monkeypatch: pytest.MonkeyPatch, time_limit: int) -> None:
    """Ctrl-C arrives while the kit waits for the run."""
    real_wait = subprocess.Popen.wait

    def wait(self: subprocess.Popen[bytes], timeout: float | None = None) -> int:
        if timeout == time_limit + runner.GRACE_SECONDS:
            raise KeyboardInterrupt
        return real_wait(self, timeout)

    monkeypatch.setattr(subprocess.Popen, "wait", wait)


def test_interrupt_removes_the_container_and_is_raised_again(
    calls: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAKE_PODMAN_MODE", "hang")
    interrupt_the_wait(monkeypatch, 1000)
    started = time.monotonic()
    with pytest.raises(KeyboardInterrupt):
        supervise(time_limit=1000)
    assert time.monotonic() - started < 30  # the hanging client was killed
    assert removed(calls)


# --- check_podman -----------------------------------------------------------------------------


def with_info(monkeypatch: pytest.MonkeyPatch, info: object) -> None:
    monkeypatch.setenv("FAKE_PODMAN_INFO", info if isinstance(info, str) else json.dumps(info))


def changed(path: tuple[str, ...], value: object) -> dict[str, object]:
    info = json.loads(json.dumps(GOOD_INFO))
    node = info
    for key in path[:-1]:
        node = node[key]
    if value is None:
        del node[path[-1]]
    else:
        node[path[-1]] = value
    return info  # type: ignore[no-any-return]


@pytest.mark.parametrize("version", ["4.3.0", "4.9.3", "5.0.1", "10.0.0"])
def test_podman_info_accepted(monkeypatch: pytest.MonkeyPatch, version: str) -> None:
    with_info(monkeypatch, changed(("version", "Version"), version))
    runner.check_podman(FAKE, config().run)


@pytest.mark.parametrize(
    ("path", "value", "code"),
    [
        (("version", "Version"), "3.4.4", "podman_too_old"),
        (("version", "Version"), "4.0.0", "podman_too_old"),
        (("version", "Version"), "4.2.1", "podman_too_old"),
        (("version", "Version"), "4.3", "podman_too_old"),
        (("version", "Version"), "five", "podman_too_old"),
        (("version", "Version"), None, "podman_too_old"),
        (("host", "security", "rootless"), False, "not_rootless"),
        (("host", "security", "rootless"), "true", "not_rootless"),
        (("host", "cgroupVersion"), "v1", "no_cgroup_v2"),
        (("host", "cgroupControllers"), ["memory", "pids"], "controller_not_delegated"),
        (("host", "cgroupControllers"), ["cpu", "memory"], "controller_not_delegated"),
        (("host", "cgroupControllers"), ["cpu", "pids"], "controller_not_delegated"),
        (("host", "cgroupControllers"), "cpu memory pids", "controller_not_delegated"),
        (("host", "cgroupControllers"), None, "controller_not_delegated"),
        (("host", "memTotal"), None, "podman_unavailable"),
        (("host", "memTotal"), "16g", "podman_unavailable"),
        (("host", "memTotal"), 1024**3 - 1, "memory_above_host"),
        (("host", "memTotal"), 1024**3, "memory_above_host"),  # equal to the host: no limit
        (("host", "cpus"), 0, "podman_unavailable"),
        (("host", "cpus"), True, "podman_unavailable"),
    ],
)
def test_podman_info_refused(
    monkeypatch: pytest.MonkeyPatch, path: tuple[str, ...], value: object, code: str
) -> None:
    with_info(monkeypatch, changed(path, value))
    with pytest.raises(RunnerError, match=code):
        runner.check_podman(FAKE, config().run)


@pytest.mark.parametrize("text", ["not json", "[]", "{}", "\u00ff"])
def test_podman_info_unreadable(monkeypatch: pytest.MonkeyPatch, text: str) -> None:
    with_info(monkeypatch, text)
    with pytest.raises(RunnerError):
        runner.check_podman(FAKE, config().run)


def test_memory_needs_a_quarter_of_the_host_free(monkeypatch: pytest.MonkeyPatch) -> None:
    with_info(monkeypatch, changed(("host", "memTotal"), 4 * 1024**3))
    runner.check_podman(FAKE, config(memory="3g").run)
    with pytest.raises(RunnerError, match="memory_above_host"):
        runner.check_podman(FAKE, config(memory="3073m").run)


def test_cpus_need_a_quarter_of_the_host_free(monkeypatch: pytest.MonkeyPatch) -> None:
    with_info(monkeypatch, changed(("host", "cpus"), 1))
    runner.check_podman(FAKE, config(cpus="0.75").run)
    for cpus in ("0.76", "1"):
        with pytest.raises(RunnerError, match="cpus_above_host"):
            runner.check_podman(FAKE, config(cpus=cpus).run)


def test_podman_info_too_long(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runner, "INFO_LIMIT", 100)
    with_info(monkeypatch, json.dumps({**GOOD_INFO, "pad": "x" * 100}))
    with pytest.raises(RunnerError, match="podman_unavailable"):
        runner.check_podman(FAKE, config().run)


def test_no_other_run(calls: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner.check_no_run(FAKE)
    assert "ps --all --quiet --filter name=^airlock-run-" in logged(calls)
    monkeypatch.setenv("FAKE_PODMAN_PS", "0123abcd\n")
    with pytest.raises(RunnerError, match="other_run_present"):
        runner.check_no_run(FAKE)


# --- the output area --------------------------------------------------------------------------


class FakeFs:
    def __init__(self, blocks: int, files: int, frsize: int = 1024) -> None:
        self.f_blocks = blocks
        self.f_frsize = frsize
        self.f_files = files


def fake_statvfs(monkeypatch: pytest.MonkeyPatch, total: int, files: int = 64) -> None:
    monkeypatch.setattr(os, "statvfs", lambda _path: FakeFs(total // 1024, files), raising=False)


def test_output_area_within_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_statvfs(monkeypatch, 1 << 20, files=64)
    runner.check_output_area(tmp_path, 1 << 20, 64)


def test_output_area_too_large(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_statvfs(monkeypatch, (1 << 20) + 4096)
    with pytest.raises(RunnerError, match="output_area_too_large"):
        runner.check_output_area(tmp_path, 1 << 20, 64)


@pytest.mark.parametrize(("total", "files"), [(0, 64), (1 << 20, 0), (0, 0)])
def test_output_area_without_bounds_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, total: int, files: int
) -> None:
    # Linux reports no blocks for an uncapped tmpfs or a ramfs, and no inodes for nr_inodes=0.
    fake_statvfs(monkeypatch, total, files)
    with pytest.raises(RunnerError, match="output_area_unbounded"):
        runner.check_output_area(tmp_path, 1 << 20, 64)


def test_output_area_with_too_many_inodes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_statvfs(monkeypatch, 1 << 20, files=65)
    with pytest.raises(RunnerError, match="output_area_too_many_entries"):
        runner.check_output_area(tmp_path, 1 << 20, 64)


def test_output_area_unchecked_without_statvfs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delattr(os, "statvfs", raising=False)
    with pytest.raises(RunnerError, match="output_area_unchecked"):
        runner.check_output_area(tmp_path, 1 << 20, 64)


def test_output_area_not_empty(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_statvfs(monkeypatch, 4096)
    (tmp_path / "left.txt").write_bytes(b"x")
    with pytest.raises(RunnerError, match="output_area_not_empty"):
        runner.check_output_area(tmp_path, 1 << 20, 64)


def test_output_area_missing_or_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_statvfs(monkeypatch, 4096)
    with pytest.raises(RunnerError, match="output_area_missing"):
        runner.check_output_area(tmp_path / "absent", 1 << 20, 64)
    (tmp_path / "file").write_bytes(b"")
    with pytest.raises(RunnerError, match="output_area_not_folder"):
        runner.check_output_area(tmp_path / "file", 1 << 20, 64)


# --- check_output -----------------------------------------------------------------------------


def test_check_output_counts_every_file(tmp_path: Path) -> None:
    (tmp_path / "a").write_bytes(b"x" * 600)
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "b").write_bytes(b"x" * 400)
    runner.check_output(tmp_path, 1000, 64)
    with pytest.raises(RunnerError, match="output_too_large"):
        runner.check_output(tmp_path, 999, 64)


def test_check_output_counts_entries(tmp_path: Path) -> None:
    for number in range(20):
        (tmp_path / f"f{number}").write_bytes(b"")
    runner.check_output(tmp_path, 1000, 20)
    with pytest.raises(RunnerError, match="output_too_many_entries"):
        runner.check_output(tmp_path, 1000, 19)


@pytest.mark.skipif(sys.platform == "win32", reason="symbolic links need privileges on Windows")
def test_check_output_refuses_a_link(tmp_path: Path) -> None:
    (tmp_path / "link").symlink_to("/")
    with pytest.raises(RunnerError, match="output_not_regular"):
        runner.check_output(tmp_path, 1000, 64)


@linux_only
def test_check_output_refuses_a_pipe(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / "pipe")
    with pytest.raises(RunnerError, match="output_not_regular"):
        runner.check_output(tmp_path, 1000, 64)


@linux_only
def test_check_output_refuses_a_socket(tmp_path: Path) -> None:
    server = socket.socket(socket.AF_UNIX)
    try:
        server.bind(str(tmp_path / "sock"))
        with pytest.raises(RunnerError, match="output_not_regular"):
            runner.check_output(tmp_path, 1000, 64)
    finally:
        server.close()


@linux_only
def test_check_output_refuses_a_hard_link(tmp_path: Path) -> None:
    (tmp_path / "a").write_bytes(b"x")
    os.link(tmp_path / "a", tmp_path / "b")
    with pytest.raises(RunnerError, match="output_not_regular"):
        runner.check_output(tmp_path, 1000, 64)


class FakeEntry:
    """A directory entry (a device node needs root to make; its lstat is faked as well)."""

    def __init__(self, path: Path) -> None:
        self.path = str(path)
        self.name = path.name


class Listing(list[FakeEntry]):
    def __enter__(self) -> Listing:
        return self

    def __exit__(self, *_: object) -> None:
        return None


@pytest.mark.parametrize("kind", [stat.S_IFCHR, stat.S_IFBLK])
def test_check_output_refuses_a_device(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: int
) -> None:
    device = tmp_path / "dev"
    monkeypatch.setattr(os, "scandir", lambda _path: Listing([FakeEntry(device)]))
    monkeypatch.setattr(
        os, "lstat", lambda _path: os.stat_result((kind | 0o600, 1, 1, 1, 0, 0, 0, 0, 0, 0))
    )
    with pytest.raises(RunnerError, match="output_not_regular"):
        runner.check_output(tmp_path, 1000, 64)


@linux_only
@pytest.mark.parametrize(
    ("kind", "mode"),
    [
        ("file", 0o4644),  # set-user-id
        ("file", 0o2644),  # set-group-id
        ("file", 0o666),  # other-write
        ("file", 0o664),  # group-write
        ("folder", 0o1755),  # sticky
        ("folder", 0o777),
    ],
)
def test_check_output_refuses_special_and_write_bits(tmp_path: Path, kind: str, mode: int) -> None:
    item = tmp_path / "item"
    if kind == "file":
        item.write_bytes(b"x")
    else:
        item.mkdir()
    item.chmod(mode)
    with pytest.raises(RunnerError, match="output_bad_mode"):
        runner.check_output(tmp_path, 1000, 64)
    item.chmod(0o644 if kind == "file" else 0o755)
    runner.check_output(tmp_path, 1000, 64)


def test_check_output_out_of_memory_is_a_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def scandir(_path: object) -> None:
        raise MemoryError

    monkeypatch.setattr(os, "scandir", scandir)
    with pytest.raises(RunnerError, match="output_unreadable"):
        runner.check_output(tmp_path, 1000, 64)


@linux_only
def test_check_output_refuses_unreadable_and_deep_trees(tmp_path: Path) -> None:
    sys.path.insert(0, str(Path(__file__).parent))
    from fake_podman import make_deep

    (tmp_path / "locked").mkdir()
    (tmp_path / "locked").chmod(0o000)
    with pytest.raises(RunnerError, match="output_unreadable"):
        runner.check_output(tmp_path, 1 << 20, 4096)
    (tmp_path / "locked").chmod(0o700)
    make_deep(str(tmp_path / "locked"), 1200)
    with pytest.raises(RunnerError, match="output_unreadable"):
        runner.check_output(tmp_path, 1 << 20, 4096)
    runner.clear_output(tmp_path, 4096)


# --- clear_output -----------------------------------------------------------------------------


@linux_only
def test_clear_output_removes_unreadable_folders(tmp_path: Path) -> None:
    (tmp_path / "a").write_bytes(b"x")
    locked = tmp_path / "sub" / "locked"
    locked.mkdir(parents=True)
    (locked / "b").write_bytes(b"x")
    locked.chmod(0o000)
    (tmp_path / "sub").chmod(0o000)
    runner.clear_output(tmp_path, 64)
    assert list(tmp_path.iterdir()) == []


@linux_only
def test_clear_output_removes_a_tree_deeper_than_a_path(tmp_path: Path) -> None:
    sys.path.insert(0, str(Path(__file__).parent))
    from fake_podman import make_deep

    make_deep(str(tmp_path), 1200)  # 1200 names of 200 characters: far past PATH_MAX
    runner.clear_output(tmp_path, 4096)
    assert list(tmp_path.iterdir()) == []


@linux_only
def test_clear_output_removes_pipes_sockets_and_hard_links(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / "pipe")
    (tmp_path / "a").write_bytes(b"x")
    os.link(tmp_path / "a", tmp_path / "b")
    server = socket.socket(socket.AF_UNIX)
    try:
        server.bind(str(tmp_path / "sock"))
        runner.clear_output(tmp_path, 64)
    finally:
        server.close()
    assert list(tmp_path.iterdir()) == []


@linux_only
def test_clear_output_never_follows_a_link(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep").write_bytes(b"x")
    out = tmp_path / "out"
    (out / "sub").mkdir(parents=True)
    (out / "link").symlink_to(outside)
    (out / "sub" / "link").symlink_to(outside)
    runner.clear_output(out, 64)
    assert list(out.iterdir()) == [] and (outside / "keep").exists()


@linux_only
def test_clear_output_refuses_an_output_folder_that_is_a_link(tmp_path: Path) -> None:
    # Fails if O_NOFOLLOW is taken out of _DIR_FLAGS: the folder behind the link would be emptied.
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep").write_bytes(b"x")
    (tmp_path / "out").symlink_to(outside)
    with pytest.raises(RunnerError, match="cleanup_failed"):
        runner.clear_output(tmp_path / "out", 64)
    assert (outside / "keep").exists()


def identity(path: Path) -> tuple[int, int]:
    info = os.lstat(path)
    return info.st_dev, info.st_ino


@linux_only
def test_clear_output_never_changes_permissions_through_a_link(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The entry is a folder when listed and a link to a folder outside when its permissions are
    # given back: the open with O_NOFOLLOW refuses it, the outside folder keeps its mode.
    outside = tmp_path / "outside"
    outside.mkdir()
    outside.chmod(0o750)
    out = tmp_path / "out"
    (out / "a").mkdir(parents=True)
    real_open = os.open

    def swapping(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        if path == "a" and flags == runner._PATH_FLAGS and not (out / "a").is_symlink():
            (out / "a").rmdir()
            (out / "a").symlink_to(outside)
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", swapping)
    with pytest.raises(RunnerError, match="cleanup_failed"):
        runner.clear_output(out, 64)
    monkeypatch.undo()
    assert stat.S_IMODE(outside.stat().st_mode) == 0o750


@linux_only
def test_clear_output_enters_only_the_folder_it_checked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Fails if the identity check after entering a folder is taken out.
    out = tmp_path / "out"
    (out / "a").mkdir(parents=True)
    (out / "a" / "f").write_bytes(b"x")
    real_open = os.open
    swapped = {"done": False}

    def swapping(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        if path == "a" and flags == runner._DIR_FLAGS and not swapped["done"]:
            swapped["done"] = True
            (out / "a").rename(out / "moved")
            (out / "a").mkdir()
            (out / "a" / "g").write_bytes(b"x")
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", swapping)
    with pytest.raises(RunnerError, match="cleanup_failed"):
        runner.clear_output(out, 64)


@linux_only
def test_clear_output_never_climbs_out_of_a_moved_tree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Real folders: while the clean-up is two levels down, the tree above it is moved out of the
    # output folder. The climb then arrives at a folder that is not the one recorded on the way
    # down, and the clean-up stops instead of emptying the folder it arrived at. Fails if the
    # identity check of the climb is taken out.
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep").write_bytes(b"x")
    out = tmp_path / "out"
    (out / "a" / "b").mkdir(parents=True)
    (out / "a" / "b" / "f").write_bytes(b"x")
    deepest = identity(out / "a" / "b")
    real_scandir = os.scandir

    def moving(path: Any = ".") -> Any:
        if isinstance(path, int) and (out / "a").exists():
            info = os.fstat(path)
            if (info.st_dev, info.st_ino) == deepest:
                (out / "a").rename(outside / "a")
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", moving)
    with pytest.raises(RunnerError, match="cleanup_failed"):
        runner.clear_output(out, 64)
    monkeypatch.undo()
    assert (outside / "keep").exists()


class Counting:
    """os.scandir that counts the listings opened and the entries read from them."""

    def __init__(self) -> None:
        self.listings = 0
        self.entries = 0
        self._real = os.scandir

    def __call__(self, path: Any = ".") -> Any:
        self.listings += 1
        listing = self._real(path)
        counter = self

        class Wrapped:
            def __enter__(self) -> Wrapped:
                return self

            def __exit__(self, *_: object) -> None:
                listing.close()

            def __iter__(self) -> Iterator[os.DirEntry[str]]:
                for entry in listing:
                    counter.entries += 1
                    yield entry

        return Wrapped()


@linux_only
def test_clear_output_is_linear_in_the_number_of_folders(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 300 folders that are not empty: a clean-up that lists the parent again from the start
    # after each one reads about 300 * 300 / 2 entries; a linear one reads each entry once.
    folders = 300
    for number in range(folders):
        (tmp_path / f"d{number}").mkdir()
        (tmp_path / f"d{number}" / "f").write_bytes(b"x")
    counting = Counting()
    monkeypatch.setattr(os, "scandir", counting)
    runner.clear_output(tmp_path, 4 * folders)
    monkeypatch.undo()
    assert list(tmp_path.iterdir()) == []
    assert counting.entries <= 2 * folders + 2, counting.entries
    assert counting.listings <= 2 * folders + 2, counting.listings


@linux_only
def test_clear_output_stops_past_its_entry_budget(tmp_path: Path) -> None:
    for number in range(40):
        (tmp_path / f"f{number}").write_bytes(b"")
    with pytest.raises(RunnerError, match="cleanup_failed"):
        runner.clear_output(tmp_path, 16)  # reads at most 32 entries


def test_clear_output_out_of_memory_is_cleanup_failed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def scandir(_path: object) -> None:
        raise MemoryError

    monkeypatch.setattr(os, "scandir", scandir)
    with pytest.raises(RunnerError, match="cleanup_failed"):
        runner.clear_output(tmp_path, 64)


@linux_only
def test_clear_output_refuses_a_changed_tree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A climb that does not arrive at the folder recorded on the way down stops the clean-up.
    # Here the change is simulated: every fstat after the way down reports another inode.
    (tmp_path / "a" / "b").mkdir(parents=True)
    (tmp_path / "a" / "b" / "f").write_bytes(b"x")
    real_fstat = os.fstat
    calls = {"down": True}
    real_open = os.open

    def opening(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        if path == "..":
            calls["down"] = False
        return real_open(path, flags, *args, **kwargs)

    def shifted(fd: int) -> os.stat_result:
        info = real_fstat(fd)
        if not calls["down"]:
            return os.stat_result((info.st_mode, info.st_ino + 1, *tuple(info)[2:]))
        return info

    monkeypatch.setattr(os, "open", opening)
    monkeypatch.setattr(os, "fstat", shifted)
    with pytest.raises(RunnerError, match="cleanup_failed"):
        runner.clear_output(tmp_path, 64)
    monkeypatch.undo()
    assert (tmp_path / "a").exists()  # nothing removed above the changed level


# --- read_output ------------------------------------------------------------------------------


def config(**changes: object) -> Config:
    settings = RunSettings(
        entry=("tool",),
        steps=("a",),
        code=("analysis.R",),
        memory="1g",
        pids=64,
        cpus="1",
        time_limit=30,
        output_size="1k",
        output_entries=64,
        log_size="1k",
    )
    return Config(
        name="example",
        export=ExportRules(
            max_lines=10, estimate_digits=4, n_base=10, count_base=1, count_mask_below=10
        ),
        runs_per_day=0,
        run=dataclasses.replace(settings, **changes),
        image_digests=(DIGEST,),
        windows=WindowsHost(),
    )


def test_read_output_reads_within_the_smaller_limit(tmp_path: Path) -> None:
    (tmp_path / "export.tsv").write_bytes(b"x" * 1024)
    assert runner.read_output(tmp_path, "export.tsv", config(), 4096) == b"x" * 1024
    with pytest.raises(RunnerError, match="output_too_large"):
        runner.read_output(tmp_path, "export.tsv", config(), 1023)
    (tmp_path / "big.tsv").write_bytes(b"x" * 1025)
    with pytest.raises(RunnerError, match="output_too_large"):
        runner.read_output(tmp_path, "big.tsv", config(), 1 << 20)


@pytest.mark.parametrize("name", ["", "../x", "sub/x", ".hidden", "a\x00", "a b"])
def test_read_output_refuses_names(tmp_path: Path, name: str) -> None:
    with pytest.raises(RunnerError, match="bad_output_name"):
        runner.read_output(tmp_path, name, config(), 1024)


def test_read_output_absent(tmp_path: Path) -> None:
    with pytest.raises(RunnerError, match="output_absent"):
        runner.read_output(tmp_path, "export.tsv", config(), 1024)


# --- run_container (the runner host is Linux; paths are POSIX) --------------------------------


@pytest.fixture
def run_paths(tmp_path: Path) -> RunPaths:
    for name in ("code", "data", "out"):
        (tmp_path / name).mkdir()
    return RunPaths(*(str(tmp_path / name) for name in ("code", "data", "out")))


def started(log: Path) -> bool:
    return any(line.startswith("run") for line in logged(log))


def with_partial_output(monkeypatch: pytest.MonkeyPatch, run_paths: RunPaths) -> None:
    """A file in the output folder as if the container wrote it after the check."""
    (Path(run_paths.out) / "partial").write_bytes(b"x")
    monkeypatch.setattr(runner, "check_output_area", lambda _out, _limit, _entries: 0o755)


@linux_only
def test_run_refused_before_start_when_out_is_too_large(
    run_paths: RunPaths, calls: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_statvfs(monkeypatch, 1 << 30)
    with pytest.raises(RunnerError, match="output_area_too_large"):
        runner.run_container(config(), run_paths, DIGEST, podman=FAKE)
    assert not started(calls)


@linux_only
def test_run_refused_before_start_when_out_is_unbounded(
    run_paths: RunPaths, calls: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_statvfs(monkeypatch, 0)
    with pytest.raises(RunnerError, match="output_area_unbounded"):
        runner.run_container(config(), run_paths, DIGEST, podman=FAKE)
    assert not started(calls)


@linux_only
def test_run_refused_before_start_without_cpu_controller(
    run_paths: RunPaths, calls: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_statvfs(monkeypatch, 1024)
    with_info(monkeypatch, changed(("host", "cgroupControllers"), ["memory", "pids"]))
    with pytest.raises(RunnerError, match="controller_not_delegated"):
        runner.run_container(config(), run_paths, DIGEST, podman=FAKE)
    assert not started(calls)


@linux_only
def test_run_refused_while_another_run_exists(
    run_paths: RunPaths, calls: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_statvfs(monkeypatch, 1024)
    monkeypatch.setenv("FAKE_PODMAN_PS", "0123abcd\n")
    with pytest.raises(RunnerError, match="other_run_present"):
        runner.run_container(config(), run_paths, DIGEST, podman=FAKE)
    assert not started(calls)


@linux_only
def test_run_finished_keeps_output(run_paths: RunPaths, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_statvfs(monkeypatch, 1024)
    monkeypatch.setenv("FAKE_PODMAN_MODE", "write")
    monkeypatch.setenv("FAKE_PODMAN_SIZE", "1024")
    result = runner.run_container(config(), run_paths, DIGEST, podman=FAKE)
    assert result.outcome == "finished"
    assert (Path(run_paths.out) / "result.txt").stat().st_size == 1024


@linux_only
def test_run_output_above_cap_is_refused_and_removed(
    run_paths: RunPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The file system cap failed (the fake writes past it): the kit's own check still refuses.
    fake_statvfs(monkeypatch, 1024)
    monkeypatch.setenv("FAKE_PODMAN_MODE", "write")
    monkeypatch.setenv("FAKE_PODMAN_SIZE", "1025")
    result = runner.run_container(config(), run_paths, DIGEST, podman=FAKE)
    assert result.outcome == "output_refused"
    assert list(Path(run_paths.out).iterdir()) == []


@linux_only
def test_run_timed_out_leaves_no_output(
    run_paths: RunPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    short_limits(monkeypatch)
    monkeypatch.setenv("FAKE_PODMAN_MODE", "timeout")
    with_partial_output(monkeypatch, run_paths)
    result = runner.run_container(config(time_limit=1), run_paths, DIGEST, podman=FAKE)
    assert result.outcome == "timed_out"
    assert list(Path(run_paths.out).iterdir()) == []


@linux_only
@pytest.mark.parametrize(("mode", "entries"), [("hostile", 64), ("deep", 4096)])
def test_hostile_output_is_refused_removed_and_the_next_run_starts(
    run_paths: RunPaths, monkeypatch: pytest.MonkeyPatch, mode: str, entries: int
) -> None:
    fake_statvfs(monkeypatch, 1024, files=entries)
    out = Path(run_paths.out)
    out.chmod(0o751)
    monkeypatch.setenv("FAKE_PODMAN_MODE", mode)
    result = runner.run_container(config(output_entries=entries), run_paths, DIGEST, podman=FAKE)
    assert result.outcome == "output_refused"
    assert list(out.iterdir()) == []
    assert stat.S_IMODE(out.stat().st_mode) == 0o751  # its mode from before the run
    monkeypatch.setenv("FAKE_PODMAN_MODE", "ok")
    next_run = runner.run_container(config(output_entries=entries), run_paths, DIGEST, podman=FAKE)
    assert next_run.outcome == "finished"


def refused_next(monkeypatch: pytest.MonkeyPatch, run_paths: RunPaths) -> None:
    """The output folder was left as it was: the next run is refused before it starts."""
    assert [p.name for p in Path(run_paths.out).iterdir()] == ["partial"]
    monkeypatch.undo()
    fake_statvfs(monkeypatch, 1024)
    with pytest.raises(RunnerError, match="output_area_not_empty"):
        runner.run_container(config(), run_paths, DIGEST, podman=FAKE)


@linux_only
@pytest.mark.parametrize("failure", ["exists", "hang", "spawn"])
def test_unconfirmed_removal_leaves_the_output_untouched_and_reported(
    run_paths: RunPaths, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    monkeypatch.setenv("FAKE_PODMAN_MODE", "fail")
    if failure == "exists":
        monkeypatch.setenv("FAKE_PODMAN_EXISTS_CODE", "0")
    elif failure == "hang":
        monkeypatch.setenv("FAKE_PODMAN_RM_MODE", "hang")
        monkeypatch.setattr(runner, "PODMAN_CALL_SECONDS", 1)
    else:
        failing_rm_spawn(monkeypatch)
    with_partial_output(monkeypatch, run_paths)
    # The container may still be running: the kit does not touch a tree it may be changing.
    with pytest.raises(RunnerError, match="cleanup_failed"):
        runner.run_container(config(), run_paths, DIGEST, podman=FAKE)
    refused_next(monkeypatch, run_paths)


@linux_only
def test_interrupt_during_the_run_leaves_the_output_untouched(
    run_paths: RunPaths, calls: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAKE_PODMAN_MODE", "hang")
    interrupt_the_wait(monkeypatch, 1000)
    with_partial_output(monkeypatch, run_paths)
    with pytest.raises(KeyboardInterrupt):
        runner.run_container(config(time_limit=1000), run_paths, DIGEST, podman=FAKE)
    lines = logged(calls)
    assert any(line.startswith("rm --force --time=0 --ignore airlock-run-") for line in lines)
    assert any(line.startswith("container exists airlock-run-") for line in lines)
    refused_next(monkeypatch, run_paths)


@linux_only
@pytest.mark.parametrize("code", [125, 126, 127])
def test_reserved_code_leaves_no_output(
    run_paths: RunPaths, monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    fake_statvfs(monkeypatch, 1024)
    monkeypatch.setenv("FAKE_PODMAN_MODE", "code")
    monkeypatch.setenv("FAKE_PODMAN_CODE", str(code))
    with pytest.raises(RunnerError, match="reserved_exit_code") as caught:
        runner.run_container(config(), run_paths, DIGEST, podman=FAKE)
    assert type(caught.value) is RunnerError
    assert list(Path(run_paths.out).iterdir()) == []


# --- the run lock -----------------------------------------------------------------------------


@linux_only
def test_run_refused_while_another_process_holds_the_lock(
    run_paths: RunPaths, calls: Path, monkeypatch: pytest.MonkeyPatch, runtime_dir: Path
) -> None:
    import fcntl

    fake_statvfs(monkeypatch, 1024)
    with open(runtime_dir / runner.RUN_LOCK_NAME, "w") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        with pytest.raises(RunnerError, match="other_run_present"):
            runner.run_container(config(), run_paths, DIGEST, podman=FAKE)
    assert not started(calls)
    assert runner.run_container(config(), run_paths, DIGEST, podman=FAKE).outcome == "finished"


@linux_only
def test_the_lock_is_held_from_the_checks_to_the_end_of_the_run(
    run_paths: RunPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Two runs started together cannot both pass the checks: the second is refused while the
    # first is between its checks and its output check.
    fake_statvfs(monkeypatch, 1024)
    seen: list[str] = []
    real_supervise = runner.supervise
    real_check_output = runner.check_output

    def second_run() -> None:
        try:
            runner.run_container(config(), run_paths, DIGEST, podman=FAKE)
        except RunnerError as err:
            seen.append(str(err))

    def supervising(*args: Any) -> runner.RunResult:
        second_run()
        return real_supervise(*args)

    def checking(*args: Any) -> None:
        second_run()
        real_check_output(*args)

    monkeypatch.setattr(runner, "supervise", supervising)
    monkeypatch.setattr(runner, "check_output", checking)
    assert runner.run_container(config(), run_paths, DIGEST, podman=FAKE).outcome == "finished"
    assert seen == ["other_run_present", "other_run_present"]


@pytest.mark.parametrize("folder", [None, "", "relative/runtime"])
def test_run_lock_needs_an_absolute_runtime_folder(
    monkeypatch: pytest.MonkeyPatch, folder: str | None
) -> None:
    if folder is None:
        monkeypatch.delenv("XDG_RUNTIME_DIR")
    else:
        monkeypatch.setenv("XDG_RUNTIME_DIR", folder)
    with pytest.raises(RunnerError, match="run_lock_unavailable"), runner.run_lock():
        pass


@linux_only
def test_run_lock_never_follows_a_link(runtime_dir: Path, tmp_path: Path) -> None:
    target = tmp_path / "elsewhere"
    target.write_bytes(b"")
    (runtime_dir / runner.RUN_LOCK_NAME).symlink_to(target)
    with pytest.raises(RunnerError, match="run_lock_unavailable"), runner.run_lock():
        pass
