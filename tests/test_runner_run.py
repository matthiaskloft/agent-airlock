"""Starting and supervising a run, with a stand-in podman (tests/fake_podman.py).

The real podman is checked in tests/product/test_podman_runner.py.
"""

from __future__ import annotations

import dataclasses
import json
import os
import stat
import sys
import time
from pathlib import Path

import pytest

from agent_airlock import runner
from agent_airlock.config import Config, ExportRules, RunSettings, WindowsHost
from agent_airlock.runner import RunnerError, RunPaths

FAKE = (sys.executable, str(Path(__file__).with_name("fake_podman.py")))
NAME = "airlock-run-0123456789abcdef"
DIGEST = "sha256:" + "ab" * 32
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


@pytest.fixture
def calls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    log = tmp_path / "calls.log"
    monkeypatch.setenv("FAKE_PODMAN_LOG", str(log))
    return log


def logged(log: Path) -> list[str]:
    return log.read_text(encoding="utf-8").splitlines() if log.exists() else []


def supervise(time_limit: int = 30, log_bytes: int = 1024) -> runner.RunResult:
    return runner.supervise(
        [*FAKE, "run", "--timeout=" + str(time_limit)], FAKE, NAME, time_limit, log_bytes
    )


# --- supervise --------------------------------------------------------------------------------


def test_finished_run_keeps_its_messages(calls: Path) -> None:
    result = supervise()
    assert result.outcome == "finished" and result.exit_code == 0 and not result.backstop
    assert result.stdout.strip() == b"hello" and result.stderr.strip() == b"note"
    # Removed by name on every path, also after a normal end.
    assert f"rm --force --time=0 --ignore {NAME}" in logged(calls)


def test_podman_client_dying_early_still_removes_the_container(
    calls: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAKE_PODMAN_MODE", "fail")
    result = supervise()
    assert result.outcome == "failed"
    assert f"rm --force --time=0 --ignore {NAME}" in logged(calls)


@pytest.mark.parametrize("code", [125, 126, 127])
def test_podman_could_not_start_the_container(
    calls: Path, monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    monkeypatch.setenv("FAKE_PODMAN_MODE", "code")
    monkeypatch.setenv("FAKE_PODMAN_CODE", str(code))
    with pytest.raises(RunnerError, match="container_not_started"):
        runner.supervise(
            [*FAKE, "run", "--volume=" + str(calls.parent) + ":/out:rw"], FAKE, NAME, 30, 100
        )
    assert f"rm --force --time=0 --ignore {NAME}" in logged(calls)


def test_failed_run(calls: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAKE_PODMAN_MODE", "fail")
    result = supervise()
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
    assert f"rm --force --time=0 --ignore {NAME}" in logged(calls)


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
    assert f"rm --force --time=0 --ignore {NAME}" in logged(calls)


def test_failed_removal_is_could_not_run(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAKE_PODMAN_MODE", "timeout")
    monkeypatch.setenv("FAKE_PODMAN_RM_CODE", "1")
    with pytest.raises(RunnerError, match="cleanup_failed"):
        supervise(time_limit=1)


def test_missing_podman() -> None:
    with pytest.raises(RunnerError, match="podman_unavailable"):
        runner.supervise(["no-such-program-x7"], FAKE, NAME, 5, 100)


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


def test_podman_info_accepted(monkeypatch: pytest.MonkeyPatch) -> None:
    with_info(monkeypatch, GOOD_INFO)
    runner.check_podman(FAKE, config().run)


@pytest.mark.parametrize(
    ("path", "value", "code"),
    [
        (("version", "Version"), "3.4.4", "podman_too_old"),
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


def test_cpus_above_host_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    with_info(monkeypatch, changed(("host", "cpus"), 1))
    runner.check_podman(FAKE, config(cpus="1").run)
    with pytest.raises(RunnerError, match="cpus_above_host"):
        runner.check_podman(FAKE, config(cpus="1.01").run)


def test_podman_info_too_long(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runner, "INFO_LIMIT", 100)
    with_info(monkeypatch, json.dumps({**GOOD_INFO, "pad": "x" * 100}))
    with pytest.raises(RunnerError, match="podman_unavailable"):
        runner.check_podman(FAKE, config().run)


# --- the output area --------------------------------------------------------------------------


class FakeFs:
    def __init__(self, blocks: int, frsize: int = 4096) -> None:
        self.f_blocks = blocks
        self.f_frsize = frsize


def fake_statvfs(monkeypatch: pytest.MonkeyPatch, total: int) -> None:
    monkeypatch.setattr(os, "statvfs", lambda _path: FakeFs(total // 4096), raising=False)


def test_output_area_within_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_statvfs(monkeypatch, 1 << 20)
    runner.check_output_area(tmp_path, 1 << 20)


def test_output_area_too_large(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_statvfs(monkeypatch, (1 << 20) + 4096)
    with pytest.raises(RunnerError, match="output_area_too_large"):
        runner.check_output_area(tmp_path, 1 << 20)


def test_output_area_unchecked_without_statvfs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delattr(os, "statvfs", raising=False)
    with pytest.raises(RunnerError, match="output_area_unchecked"):
        runner.check_output_area(tmp_path, 1 << 20)


def test_output_area_not_empty(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_statvfs(monkeypatch, 4096)
    (tmp_path / "left.txt").write_bytes(b"x")
    with pytest.raises(RunnerError, match="output_area_not_empty"):
        runner.check_output_area(tmp_path, 1 << 20)


def test_output_area_missing_or_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_statvfs(monkeypatch, 4096)
    with pytest.raises(RunnerError, match="output_area_missing"):
        runner.check_output_area(tmp_path / "absent", 1 << 20)
    (tmp_path / "file").write_bytes(b"")
    with pytest.raises(RunnerError, match="output_area_not_folder"):
        runner.check_output_area(tmp_path / "file", 1 << 20)


def test_check_output_counts_every_file(tmp_path: Path) -> None:
    (tmp_path / "a").write_bytes(b"x" * 600)
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "b").write_bytes(b"x" * 400)
    runner.check_output(tmp_path, 1000)
    with pytest.raises(RunnerError, match="output_too_large"):
        runner.check_output(tmp_path, 999)


@pytest.mark.skipif(sys.platform == "win32", reason="symbolic links need privileges on Windows")
def test_check_output_refuses_a_link(tmp_path: Path) -> None:
    (tmp_path / "link").symlink_to("/")
    with pytest.raises(RunnerError, match="output_not_regular"):
        runner.check_output(tmp_path, 1000)


@linux_only
def test_clear_output_removes_unreadable_folders(tmp_path: Path) -> None:
    (tmp_path / "a").write_bytes(b"x")
    locked = tmp_path / "sub" / "locked"
    locked.mkdir(parents=True)
    (locked / "b").write_bytes(b"x")
    locked.chmod(0o000)
    (tmp_path / "sub").chmod(0o000)
    runner.clear_output(tmp_path)
    assert list(tmp_path.iterdir()) == []


@linux_only
def test_clear_output_removes_a_tree_deeper_than_a_path(tmp_path: Path) -> None:
    sys.path.insert(0, str(Path(__file__).parent))
    from fake_podman import make_deep

    make_deep(str(tmp_path), 1200)  # 1200 names of 200 characters: far past PATH_MAX
    runner.clear_output(tmp_path)
    assert list(tmp_path.iterdir()) == []


@linux_only
def test_check_output_refuses_unreadable_and_deep_trees(tmp_path: Path) -> None:
    sys.path.insert(0, str(Path(__file__).parent))
    from fake_podman import make_deep

    (tmp_path / "locked").mkdir()
    (tmp_path / "locked").chmod(0o000)
    with pytest.raises(RunnerError, match="output_unreadable"):
        runner.check_output(tmp_path, 1 << 20)
    (tmp_path / "locked").chmod(0o700)
    make_deep(str(tmp_path / "locked"), 1200)
    with pytest.raises(RunnerError, match="output_unreadable"):
        runner.check_output(tmp_path, 1 << 20)
    runner.clear_output(tmp_path)


@linux_only
def test_clear_output_never_follows_a_link(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep").write_bytes(b"x")
    out = tmp_path / "out"
    (out / "sub").mkdir(parents=True)
    (out / "link").symlink_to(outside)
    (out / "sub" / "link").symlink_to(outside)
    runner.clear_output(out)
    assert list(out.iterdir()) == [] and (outside / "keep").exists()


def config(**changes: object) -> Config:
    settings = RunSettings(
        entry=("tool",),
        steps=("a",),
        memory="1g",
        pids=64,
        cpus="1",
        time_limit=30,
        output_size="1k",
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


@linux_only
def test_run_refused_before_start_when_out_is_too_large(
    run_paths: RunPaths, calls: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_statvfs(monkeypatch, 1 << 30)
    with pytest.raises(RunnerError, match="output_area_too_large"):
        runner.run_container(config(), run_paths, DIGEST, podman=FAKE)
    assert not any(line.startswith("run") for line in logged(calls))


@linux_only
def test_run_refused_before_start_without_cpu_controller(
    run_paths: RunPaths, calls: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_statvfs(monkeypatch, 1024)
    with_info(monkeypatch, changed(("host", "cgroupControllers"), ["memory", "pids"]))
    with pytest.raises(RunnerError, match="controller_not_delegated"):
        runner.run_container(config(), run_paths, DIGEST, podman=FAKE)
    assert not any(line.startswith("run") for line in logged(calls))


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
    fake_statvfs(monkeypatch, 1024)
    monkeypatch.setenv("FAKE_PODMAN_MODE", "timeout")
    (Path(run_paths.out) / "partial").write_bytes(b"")  # written after the check, in effect
    monkeypatch.setattr(runner, "check_output_area", lambda _out, _limit: 0o755)
    result = runner.run_container(config(time_limit=1), run_paths, DIGEST, podman=FAKE)
    assert result.outcome == "timed_out"
    assert list(Path(run_paths.out).iterdir()) == []


@linux_only
@pytest.mark.parametrize("mode", ["hostile", "deep"])
def test_hostile_output_is_refused_removed_and_the_next_run_starts(
    run_paths: RunPaths, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    fake_statvfs(monkeypatch, 1024)
    out = Path(run_paths.out)
    out.chmod(0o751)
    monkeypatch.setenv("FAKE_PODMAN_MODE", mode)
    result = runner.run_container(config(), run_paths, DIGEST, podman=FAKE)
    assert result.outcome == "output_refused"
    assert list(out.iterdir()) == []
    assert stat.S_IMODE(out.stat().st_mode) == 0o751  # its mode from before the run
    monkeypatch.setenv("FAKE_PODMAN_MODE", "ok")
    assert runner.run_container(config(), run_paths, DIGEST, podman=FAKE).outcome == "finished"


@linux_only
@pytest.mark.parametrize("hang", [False, True])
def test_failed_removal_leaves_the_output_untouched_and_reported(
    run_paths: RunPaths, monkeypatch: pytest.MonkeyPatch, hang: bool
) -> None:
    fake_statvfs(monkeypatch, 1024)
    monkeypatch.setenv("FAKE_PODMAN_MODE", "timeout")
    if hang:
        monkeypatch.setenv("FAKE_PODMAN_RM_MODE", "hang")
        monkeypatch.setattr(runner, "PODMAN_CALL_SECONDS", 1)
    else:
        monkeypatch.setenv("FAKE_PODMAN_RM_CODE", "1")
    monkeypatch.setattr(runner, "check_output_area", lambda _out, _limit: 0o755)
    (Path(run_paths.out) / "partial").write_bytes(b"x")
    # The container may still be running: the kit does not touch a tree it may be changing.
    with pytest.raises(RunnerError, match="cleanup_failed"):
        runner.run_container(config(time_limit=1), run_paths, DIGEST, podman=FAKE)
    assert [p.name for p in Path(run_paths.out).iterdir()] == ["partial"]
    monkeypatch.undo()
    fake_statvfs(monkeypatch, 1024)
    with pytest.raises(RunnerError, match="output_area_not_empty"):
        runner.run_container(config(), run_paths, DIGEST, podman=FAKE)


@linux_only
def test_could_not_start_leaves_no_output(
    run_paths: RunPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_statvfs(monkeypatch, 1024)
    monkeypatch.setenv("FAKE_PODMAN_MODE", "code")
    monkeypatch.setenv("FAKE_PODMAN_CODE", "125")
    with pytest.raises(RunnerError, match="container_not_started"):
        runner.run_container(config(), run_paths, DIGEST, podman=FAKE)
    assert list(Path(run_paths.out).iterdir()) == []


@linux_only
def test_clear_output_refuses_a_changed_tree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A climb that does not arrive at the folder recorded on the way down stops the clean-up.
    (tmp_path / "a" / "b").mkdir(parents=True)
    (tmp_path / "a" / "b" / "f").write_bytes(b"x")
    real_fstat = os.fstat
    calls = {"n": 0}

    def shifted(fd: int) -> os.stat_result:
        calls["n"] += 1
        info = real_fstat(fd)
        if calls["n"] > 2:  # every fstat after the way down
            return os.stat_result((info.st_mode, info.st_ino + 1, *tuple(info)[2:]))
        return info

    monkeypatch.setattr(os, "fstat", shifted)
    with pytest.raises(RunnerError, match="cleanup_failed"):
        runner.clear_output(tmp_path)
    monkeypatch.undo()
    assert (tmp_path / "a").exists()  # nothing removed above the changed level
