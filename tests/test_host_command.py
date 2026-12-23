"""`RealHost` with harmless local commands (the Python running the tests), and argv quoting."""

from __future__ import annotations

import ctypes
import dataclasses
import hashlib
import sys
from pathlib import Path

import pytest
from test_windows_install import HOST, IMAGE, IMAGE_FILE, SETTINGS, SHA, World, make
from wslprobe import ENVIRON, SIGNATURE_ARGV

from agent_airlock import selftest
from agent_airlock.config import Config, ExportRules, RunSettings
from agent_airlock.files import ReadError, sha256_limited
from agent_airlock.hosts import command
from agent_airlock.hosts import windows_install as wi
from agent_airlock.hosts.command import NOT_STARTED, RealHost
from agent_airlock.runner import RunPaths, podman_argv

PY = sys.executable


def script(tmp_path: Path, text: str) -> str:
    path = tmp_path / "probe.py"
    path.write_text(text, encoding="ascii")
    return str(path)


def test_run_passes_stdin_and_returns_output_and_code(tmp_path: Path) -> None:
    s = script(
        tmp_path,
        "import sys\ndata = sys.stdin.buffer.read()\n"
        "sys.stdout.buffer.write(data[::-1])\nsys.stderr.write('e')\nsys.exit(3)\n",
    )
    done = RealHost().run([PY, s], stdin=b"abc")
    assert (done.returncode, done.stdout, done.stderr) == (3, b"cba", b"e")


def test_run_without_stdin_gets_end_of_file(tmp_path: Path) -> None:
    s = script(tmp_path, "import sys\nprint(len(sys.stdin.read()))\n")
    assert RealHost().run([PY, s]).stdout.strip() == b"0"


def test_output_above_the_cap_is_not_started(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(command, "MAX_OUTPUT", 1000)
    s = script(tmp_path, "import sys\nsys.stdout.write('x' * 100000)\n")
    assert RealHost().run([PY, s]) == command.CommandResult(NOT_STARTED, b"", b"")


def test_timeout_is_not_started(tmp_path: Path) -> None:
    s = script(tmp_path, "import time\ntime.sleep(30)\n")
    assert RealHost().run([PY, s], timeout=1).returncode == NOT_STARTED


def test_missing_program_is_not_started(tmp_path: Path) -> None:
    assert RealHost().run([str(tmp_path / "no-such-program")]).returncode == NOT_STARTED


def test_sha256_of_a_regular_file(tmp_path: Path) -> None:
    path = tmp_path / "image.tar"
    path.write_bytes(b"invented image")

    expected = hashlib.sha256(b"invented image").hexdigest()
    assert RealHost().sha256(str(path)) == expected
    assert sha256_limited(path, 100) == expected


def test_sha256_refuses_folders_links_and_large_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "image.tar"
    path.write_bytes(b"x" * 50)
    assert RealHost().sha256(str(tmp_path)) is None
    assert RealHost().sha256(str(tmp_path / "absent")) is None
    with pytest.raises(ReadError):
        sha256_limited(path, 49)
    monkeypatch.setattr(command, "MAX_IMAGE_BYTES", 10)
    assert RealHost().sha256(str(path)) is None
    link = tmp_path / "link.tar"
    try:
        link.symlink_to(path)
    except OSError:
        return  # this platform cannot make a link here
    monkeypatch.setattr(command, "MAX_IMAGE_BYTES", 100)
    assert RealHost().sha256(str(link)) is None


# --- quoting ---------------------------------------------------------------------------------


def _all_argv() -> list[list[str]]:
    """Every argv install and selftest pass to the host, with values from the tests."""
    host = make(World())
    plan = wi.make_plan(
        HOST,
        host,
        image_file=IMAGE_FILE,
        instances_dir="C:\\Air lock\\inst",
        environ=ENVIRON,
        image=IMAGE,
    )
    base, rest = wi.linux_plans(HOST, host, plan, SETTINGS)
    steps = [
        s
        for s in plan.steps + base.steps + rest.steps
        if s.make_folder is None and s.action is None
    ]
    commands = [list(step.argv) for step in steps]
    # The launch probe's own commands: its signature check, and every command the counter-test
    # and the agent's check run.
    agents = World()
    agents.new_instance(HOST.agent_distribution)
    probed = make(agents)
    wi.run_steps([s for s in plan.steps if s.action is not None], probed, lambda _line: None)
    commands += [list(argv) for argv, _ in probed.calls]
    commands.append(list(SIGNATURE_ARGV))
    commands += [list(step.unless) for step in steps if step.unless]
    config = Config(
        name="example",
        export=ExportRules(
            max_lines=1, estimate_digits=4, n_base=10, count_base=1, count_mask_below=10
        ),
        runs_per_day=0,
        run=RunSettings(
            entry=("true",),
            steps=("run",),
            code=("analysis.R",),
            memory="256m",
            pids=64,
            cpus="1",
            time_limit=60,
            output_size="64m",
            output_entries=1000,
            log_size="64k",
        ),
        image_digests=("sha256:" + "1f" * 32,),
        windows=HOST,
    )
    paths = RunPaths(code="/tmp/a/code", data="/tmp/a/data", out="/tmp/a/out")
    prefix = [
        "wsl.exe",
        "-d",
        "lab-runner",
        "-u",
        "bob",
        "--exec",
        "/usr/bin/env",
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    ]
    for text in (selftest.NETWORK_SCRIPT, selftest.PRIVILEGE_SCRIPT, selftest.SECRET_SCRIPT):
        run = dataclasses.replace(config.run, entry=("sh", "-c", text))
        argv = podman_argv(
            dataclasses.replace(config, run=run),
            paths,
            config.image_digests[0],
            "airlock-run-0123456789abcdef",
        )
        commands.append(prefix + argv)
    assert SHA  # the plan above verified the pinned hash
    return commands


@pytest.mark.skipif(sys.platform != "win32", reason="CommandLineToArgvW is Windows only")
def test_every_argv_survives_windows_quoting() -> None:
    """subprocess joins argv with list2cmdline; the program splits it again with the rules of
    CommandLineToArgvW. Each argument must come back unchanged (wsl.exe is assumed to split
    its command line by these rules; not checked against wsl.exe itself)."""
    split = ctypes.windll.shell32.CommandLineToArgvW  # type: ignore[attr-defined]
    split.restype = ctypes.POINTER(ctypes.c_wchar_p)
    split.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_int)]
    free = ctypes.windll.kernel32.LocalFree  # type: ignore[attr-defined]
    for argv in _all_argv():
        count = ctypes.c_int()
        result = split(command.display(argv), ctypes.byref(count))
        try:
            back = [result[i] for i in range(count.value)]
        finally:
            free(result)
        assert back == argv


def test_the_timeout_covers_writing_standard_input() -> None:
    """A process that never reads its input must not hold install past the timeout (found by
    review: the write used to block before the timed wait began)."""
    import time

    from agent_airlock.hosts.command import NOT_STARTED, RealHost

    child = [sys.executable, "-c", "import time; time.sleep(30)"]
    start = time.monotonic()
    done = RealHost().run(child, stdin=b"x" * (4 * 1024 * 1024), timeout=1)
    assert done.returncode == NOT_STARTED
    assert time.monotonic() - start < 15


def test_standard_input_still_arrives_whole() -> None:
    from agent_airlock.hosts.command import RealHost

    data = bytes(range(256)) * 4096  # 1 MiB
    child = [
        sys.executable,
        "-c",
        "import sys; sys.stdout.write(str(len(sys.stdin.buffer.read())))",
    ]
    done = RealHost().run(child, stdin=data, timeout=60)
    assert (done.returncode, done.stdout) == (0, str(len(data)).encode())


# --- the time limit where the command runs --------------------------------------------------


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        (
            ["wsl.exe", "-d", "lab", "-u", "bob", "--exec", "/usr/bin/env", "PATH=/usr/bin", "id"],
            [
                "wsl.exe", "-d", "lab", "-u", "bob", "--exec", "/usr/bin/env", "PATH=/usr/bin",
                "timeout", "--kill-after=10", "30", "id",
            ],
        ),
        (
            ["sudo", "-n", "-H", "-u", "bob", "--", "podman", "ps"],
            ["sudo", "-n", "-H", "-u", "bob", "--",
             "timeout", "--kill-after=10", "30", "podman", "ps"],
        ),
        (
            ["sudo", "-n", "apt-get", "update"],
            ["sudo", "-n", "timeout", "--kill-after=10", "30", "apt-get", "update"],
        ),
        (["wsl.exe", "--list", "--verbose"], ["wsl.exe", "--list", "--verbose"]),
        (["podman", "ps"], ["podman", "ps"]),
    ],
)  # fmt: skip
def test_commands_in_an_instance_or_as_root_carry_their_own_time_limit(
    argv: list[str], expected: list[str]
) -> None:
    assert command.bounded(argv, 30) == expected


def test_timeout_exit_of_the_inner_limit_is_not_started(monkeypatch: pytest.MonkeyPatch) -> None:
    """`timeout` answers 124 when it ended the command: that is not the command's own answer."""
    monkeypatch.setattr(command, "bounded", lambda argv, _t: [*argv, "extra"])
    script = "import sys; sys.exit(124)"
    done = RealHost().run([sys.executable, "-c", script], timeout=30)
    assert done.returncode == NOT_STARTED


def test_an_interrupted_run_ends_the_command_before_going_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Codex, round 9: on Ctrl-C the command (in its own session, so not signalled by the
    terminal) is ended before KeyboardInterrupt goes on; it never writes its file."""
    import subprocess
    import time

    late = tmp_path / "late"
    s = script(tmp_path, f"import time\ntime.sleep(2)\nopen({str(late)!r}, 'w').close()\n")
    real_wait = subprocess.Popen.wait
    calls: list[int] = []

    def wait(self: subprocess.Popen[bytes], timeout: float | None = None) -> int:
        calls.append(1)
        if len(calls) == 1:
            raise KeyboardInterrupt
        return real_wait(self, timeout)

    monkeypatch.setattr(subprocess.Popen, "wait", wait)
    with pytest.raises(KeyboardInterrupt):
        RealHost().run([PY, s], timeout=30)
    time.sleep(3)
    assert not late.exists()


@pytest.mark.skipif(sys.platform == "win32", reason="process groups are POSIX only")
def test_output_above_the_cap_ends_the_commands_children_too(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Codex, round 9: past the output cap the whole process group is killed, as on a timeout:
    a child must not finish its work after the run returned."""
    import time

    monkeypatch.setattr(command, "MAX_OUTPUT", 1000)
    late = tmp_path / "late"
    child = f"import time\ntime.sleep(2)\nopen({str(late)!r}, 'w').close()\n"
    s = script(
        tmp_path,
        "import subprocess, sys, time\n"
        f"subprocess.Popen([sys.executable, '-c', {child!r}])\n"
        "sys.stdout.write('x' * 100000)\nsys.stdout.flush()\ntime.sleep(5)\n",
    )
    assert RealHost().run([PY, s]).returncode == NOT_STARTED
    time.sleep(3)
    assert not late.exists()


@pytest.mark.skipif(sys.platform == "win32", reason="process groups are POSIX only")
def test_a_child_holding_the_output_open_is_ended_too(tmp_path: Path) -> None:
    """Codex, round 9: the command exits but a child keeps its output open; the run is given
    up (not started) and the child is ended before it, not left to finish its work."""
    import time

    late = tmp_path / "late"
    child = f"import time\ntime.sleep(10)\nopen({str(late)!r}, 'w').close()\n"
    s = script(
        tmp_path,
        f"import subprocess, sys\nsubprocess.Popen([sys.executable, '-c', {child!r}])\n",
    )
    start = time.monotonic()
    assert RealHost().run([PY, s]).returncode == NOT_STARTED
    assert time.monotonic() - start < 9  # the readers share one 5 s deadline
    time.sleep(12 - (time.monotonic() - start))
    assert not late.exists()
