"""The container run (docs/formats.md, section 7).

`podman_argv` is pure: it builds the command and starts nothing. `run_container` first checks that
every limit of the command can be enforced on this host and refuses to start otherwise; then it
starts the command, keeps at most `log_size` bytes of its stdout and of its stderr, stops it at the
time limit (podman's own `--timeout`, and a backstop of the kit's own if podman hangs), removes the
container by name on every path, and leaves no output behind when a run is cut off, could not
start or its output is refused.

The checks of the host and of the output folder use this machine's own podman and file system:
the kit runs inside the runner instance (docs/formats.md, section 7).
"""

from __future__ import annotations

import contextlib
import dataclasses
import errno
import json
import os
import re
import secrets
import stat
import subprocess
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any

from agent_airlock.config import (
    Config,
    RunSettings,
    cpu_hundredths,
    limit_problem,
    size_bytes,
)
from agent_airlock.files import ReadError, read_limited

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_NAME = re.compile(r"airlock-run-[0-9a-f]{16}")
_OUTPUT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_PODMAN_VERSION = re.compile(r"([0-9]{1,4})\.[0-9]{1,4}\.[0-9]{1,4}")
_CHUNK = 1 << 16
_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)

# Seconds the kit waits beyond the time limit before it kills podman itself (the backstop).
GRACE_SECONDS = 30
# conmon's timer may fire before the limit on the kit's clock (seen in CI: a 3 s run ended by
# podman before the kit counted 3 s). A run that ends non-zero within this many seconds of the
# limit is taken as timed out: fails closed.
EARLY_SECONDS = 2
# Seconds any other podman call (info, rm) may take.
PODMAN_CALL_SECONDS = 60
# `podman info` output is read up to this many bytes.
INFO_LIMIT = 1 << 20
# --log-driver=passthrough needs podman 4.0 or later.
MIN_PODMAN_MAJOR = 4
# cgroup v2 controllers that must be delegated to the user, one per limit of the command.
REQUIRED_CONTROLLERS = ("cpu", "memory", "pids")
# Podman's own exit codes: 125 podman failed, 126 the command cannot be invoked, 127 the command
# was not found. The container did not run; the run could not run.
NOT_STARTED_CODES = (125, 126, 127)

OUTCOMES = ("finished", "failed", "timed_out", "output_refused")
# Codes of a removal of the container that failed or hung: the container may still run.
_REMOVAL_FAILED = ("cleanup_failed", "podman_hung")


class RunnerError(Exception):
    """The run did not start or did not end cleanly. The message is a fixed code, never a value.

    After a RunnerError from `run_container`, nothing in the output folder may be read.
    """


@dataclass(frozen=True)
class RunPaths:
    code: str
    data: str
    out: str


@dataclass(frozen=True)
class RunResult:
    """How a run ended. `outcome` is one of OUTCOMES.

    `stdout` and `stderr` are the container's raw output, unchecked and unmasked: they may hold
    confidential data. They are for the data zone's own record and must never reach the agent
    zone; only an export that passed the gate does.
    """

    outcome: str
    exit_code: int | None  # podman's exit code; None when the kit killed podman
    stdout: bytes  # at most log_size bytes
    stderr: bytes
    stdout_truncated: bool
    stderr_truncated: bool
    backstop: bool  # the kit, not podman, ended the run
    name: str  # the container name


def _check_path(path: str) -> None:
    if type(path) is not str:
        raise RunnerError("bad_path")
    if not path.startswith("/") or path == "/":
        raise RunnerError("bad_path")
    # Printable ASCII only: refuses control characters, NUL and non-ASCII text.
    if any(not (0x20 <= ord(ch) <= 0x7E) for ch in path):
        raise RunnerError("bad_path")
    if ":" in path or "," in path:
        raise RunnerError("bad_path")
    # No empty, "." or ".." segment: the path must already be in canonical form.
    for segment in path[1:].split("/"):
        if segment in ("", ".", ".."):
            raise RunnerError("bad_path")


def _overlap(a: str, b: str) -> bool:
    # A Windows-backed mount ignores case: compare in ASCII lower case (paths are ASCII).
    a, b = a.lower(), b.lower()
    return a == b or b.startswith(a + "/") or a.startswith(b + "/")


def podman_argv(config: Config, paths: RunPaths, image_digest: str, name: str) -> list[str]:
    """Build the podman command line. Raises RunnerError."""
    if type(image_digest) is not str or _DIGEST.fullmatch(image_digest) is None:
        raise RunnerError("bad_digest")
    if image_digest not in config.image_digests:
        raise RunnerError("digest_not_approved")
    if type(name) is not str or _NAME.fullmatch(name) is None:
        raise RunnerError("bad_name")

    for path in (paths.code, paths.data, paths.out):
        _check_path(path)
    if (
        _overlap(paths.code, paths.data)
        or _overlap(paths.code, paths.out)
        or _overlap(paths.data, paths.out)
    ):
        raise RunnerError("paths_overlap")

    run = config.run
    problem = limit_problem(run)
    if problem is not None:
        raise RunnerError(f"bad_{problem}")
    entry = tuple(run.entry)
    if len(entry) == 0 or any(type(item) is not str for item in entry):
        raise RunnerError("bad_entry")
    if entry[0] == "" or any("\x00" in item for item in entry):
        raise RunnerError("bad_entry")

    return [
        "podman",
        "run",
        "--rm",
        f"--name={name}",
        # The container's stdout and stderr go straight to the pipes of the kit, which keeps at
        # most log_size bytes of each: no conmon log file, no journald.
        "--log-driver=passthrough",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        # Rootless podman maps the host user to root inside the container. This maps it to
        # the unprivileged container user instead, so that user can read the mounted folders
        # and write /out without the folders being opened to others on the host.
        "--userns=keep-id:uid=65534,gid=65534",
        "--user=65534:65534",
        "--tmpfs=/tmp:rw,noexec,nosuid,size=1g",
        f"--memory={run.memory}",
        # Equal to --memory: no swap on top of the memory limit.
        f"--memory-swap={run.memory}",
        f"--pids-limit={run.pids}",
        f"--cpus={run.cpus}",
        # conmon kills the container after this many seconds; the kit has its own backstop.
        f"--timeout={run.time_limit}",
        "--env=HOME=/tmp",
        "--workdir=/code",
        f"--volume={paths.code}:/code:ro",
        f"--volume={paths.data}:/data:ro",
        f"--volume={paths.out}:/out:rw",
        "--pull=never",
        # Podman otherwise copies the host's proxy variables into the container.
        "--http-proxy=false",
        image_digest,
        *entry,
    ]


class _Capped(threading.Thread):
    """Reads a pipe to its end; keeps the first `cap` bytes and discards the rest."""

    def __init__(self, stream: IO[bytes] | None, cap: int) -> None:
        super().__init__(daemon=True)
        self._stream = stream
        self._cap = cap
        self._lock = threading.Lock()
        self._data = bytearray()
        self._truncated = False

    def run(self) -> None:
        if self._stream is None:
            return
        fd = self._stream.fileno()
        try:
            while chunk := os.read(fd, _CHUNK):
                with self._lock:
                    room = self._cap - len(self._data)
                    self._data += chunk[: max(room, 0)]
                    if len(chunk) > room:
                        self._truncated = True
        except OSError:
            pass  # the pipe is gone; what was read is kept

    def result(self) -> tuple[bytes, bool]:
        with self._lock:
            return bytes(self._data), self._truncated


def _start(argv: Sequence[str], cap: int) -> tuple[subprocess.Popen[bytes], _Capped, _Capped]:
    try:
        proc = subprocess.Popen(
            list(argv), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
    except (OSError, ValueError):
        raise RunnerError("podman_unavailable") from None
    out, err = _Capped(proc.stdout, cap), _Capped(proc.stderr, cap)
    out.start()
    err.start()
    return proc, out, err


def _call(argv: Sequence[str], cap: int) -> tuple[int, bytes]:
    """Run a short podman command; its exit code and at most `cap` bytes of stdout."""
    proc, out, err = _start(argv, cap)
    try:
        code = proc.wait(timeout=PODMAN_CALL_SECONDS)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        raise RunnerError("podman_hung") from None
    out.join(PODMAN_CALL_SECONDS)
    err.join(PODMAN_CALL_SECONDS)
    data, truncated = out.result()
    if truncated:
        raise RunnerError("podman_unavailable")
    return code, data


def _field(data: Any, *keys: str) -> Any:
    for key in keys:
        if not isinstance(data, dict):
            return None
        data = data.get(key)
    return data


def check_podman(podman: Sequence[str], run: RunSettings) -> None:
    """Refuse a host where a limit of the command would not hold. Raises RunnerError.

    Reads `podman info --format json`: rootless podman 4.0 or later on cgroup v2, with the cpu,
    memory and pids controllers delegated to the user. Without a delegated controller the
    matching flag would be ignored or fail; the kit refuses to start instead of running unlimited.
    A memory or CPU limit above what the host has would be no limit: refused too.
    """
    code, data = _call([*podman, "info", "--format", "json"], INFO_LIMIT)
    if code != 0:
        raise RunnerError("podman_unavailable")
    try:
        info = json.loads(data.decode("utf-8", errors="strict"))
    except (ValueError, RecursionError):
        raise RunnerError("podman_unavailable") from None
    version = _field(info, "version", "Version")
    match = _PODMAN_VERSION.match(version) if type(version) is str else None
    if match is None or int(match.group(1)) < MIN_PODMAN_MAJOR:
        raise RunnerError("podman_too_old")
    if _field(info, "host", "security", "rootless") is not True:
        raise RunnerError("not_rootless")
    if _field(info, "host", "cgroupVersion") != "v2":
        raise RunnerError("no_cgroup_v2")
    controllers = _field(info, "host", "cgroupControllers")
    if not isinstance(controllers, list) or any(c not in controllers for c in REQUIRED_CONTROLLERS):
        raise RunnerError("controller_not_delegated")
    mem_total = _field(info, "host", "memTotal")
    cpus = _field(info, "host", "cpus")
    if type(mem_total) is not int or type(cpus) is not int or mem_total <= 0 or cpus <= 0:
        raise RunnerError("podman_unavailable")
    if size_bytes(run.memory) > mem_total:
        raise RunnerError("memory_above_host")
    hundredths = cpu_hundredths(run.cpus)
    if hundredths is None or hundredths > cpus * 100:
        raise RunnerError("cpus_above_host")


def check_output_area(out: Path, limit: int) -> int:
    """Refuse an output folder that could hold more than `limit` bytes; return its mode.

    Rootless podman cannot cap the size of a bound folder, so the cap comes from the host: the
    folder must be empty and lie on a file system no larger than the limit (a tmpfs of that size,
    or an empty folder on a disk image of that size). The kernel then refuses a write past the
    cap. The returned permission bits are restored after the run (the container may change them).
    Raises RunnerError.
    """
    try:
        info = os.lstat(out)
    except OSError:
        raise RunnerError("output_area_missing") from None
    if not stat.S_ISDIR(info.st_mode):
        raise RunnerError("output_area_not_folder")
    try:
        if os.listdir(out):
            raise RunnerError("output_area_not_empty")
    except OSError:
        raise RunnerError("output_area_unreadable") from None
    statvfs = getattr(os, "statvfs", None)
    if statvfs is None:
        raise RunnerError("output_area_unchecked")
    try:
        fs = statvfs(out)
    except OSError:
        raise RunnerError("output_area_unreadable") from None
    if fs.f_blocks * fs.f_frsize > limit:
        raise RunnerError("output_area_too_large")
    return stat.S_IMODE(info.st_mode)


def restore_output_root(out: Path, mode: int) -> None:
    """Give the output folder its permission bits from before the run. Raises RunnerError."""
    try:
        info = os.lstat(out)
        if not stat.S_ISDIR(info.st_mode):
            raise RunnerError("cleanup_failed")  # it was a folder before the run
        os.chmod(out, mode)
    except OSError:
        raise RunnerError("cleanup_failed") from None


def check_output(out: Path, limit: int) -> None:
    """Refuse output that is not folders and regular files or is above `limit` bytes in all.

    Any folder that cannot be read (the container may remove permissions or nest folders past
    the length of a path) refuses the output.
    """

    def fail(_err: OSError) -> None:
        raise RunnerError("output_unreadable")

    total = 0
    try:
        for root, dirs, files in os.walk(out, onerror=fail):
            for item in (*dirs, *files):
                try:
                    info = os.lstat(os.path.join(root, item))
                except OSError:
                    raise RunnerError("output_unreadable") from None
                if stat.S_ISREG(info.st_mode):
                    total += info.st_size
                elif not stat.S_ISDIR(info.st_mode):
                    raise RunnerError("output_not_regular")  # a link, a pipe, a device
            if total > limit:
                raise RunnerError("output_too_large")
    except RecursionError:
        raise RunnerError("output_unreadable") from None


def _identity(info: os.stat_result) -> tuple[int, int]:
    return info.st_dev, info.st_ino


def _empty_level(fd: int) -> str | None:
    """Remove files and empty folders in the open folder `fd`; return a folder left, if any."""
    with os.scandir(fd) as entries:
        items = [(entry.name, entry.is_dir(follow_symlinks=False)) for entry in entries]
    for name, is_dir in items:
        if not is_dir:
            os.unlink(name, dir_fd=fd)  # a file or a link; a link is removed, never followed
            continue
        # The container may leave a folder without permissions; the host user owns it (through
        # the user mapping) and gives them back. os.chmod with dir_fd follows a link, so the
        # entry is checked to be a folder right before and to be the same one right after.
        before = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if not stat.S_ISDIR(before.st_mode):
            raise RunnerError("cleanup_failed")
        os.chmod(name, 0o700, dir_fd=fd)
        after = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if not stat.S_ISDIR(after.st_mode) or _identity(after) != _identity(before):
            raise RunnerError("cleanup_failed")
        try:
            os.rmdir(name, dir_fd=fd)
        except OSError as err:
            if err.errno in (errno.ENOTEMPTY, errno.EEXIST):
                return name
            raise
    return None


def clear_output(out: Path) -> None:
    """Remove everything inside the output folder. Raises RunnerError.

    Holds against a folder the container made hostile: no link is followed, permissions are
    given back, and the tree is walked one open folder at a time by names relative to it, so
    neither the depth of the tree nor the length of a path limits it (no recursion, one open
    folder at a time). Each climb back up is checked against the folder recorded on the way
    down, so the walk cannot leave the output folder. Call it only once the removal of the
    container has been confirmed (nothing else changes the tree meanwhile), after
    `restore_output_root`.
    """
    if os.scandir not in os.supports_fd or os.open not in os.supports_dir_fd:
        raise RunnerError("cleanup_failed")
    try:
        fd = os.open(out, _DIR_FLAGS)
    except OSError:
        raise RunnerError("cleanup_failed") from None
    # The way down: for each level, the child's name and the identity of the folder holding it.
    down: list[tuple[str, tuple[int, int]]] = []
    try:
        while True:
            child = _empty_level(fd)
            if child is not None:
                here = _identity(os.fstat(fd))
                opened = os.open(child, _DIR_FLAGS, dir_fd=fd)
                os.close(fd)
                fd = opened
                down.append((child, here))
                continue
            if not down:
                break
            parent = os.open("..", _DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = parent
            name, expected = down.pop()
            if _identity(os.fstat(fd)) != expected:
                raise RunnerError("cleanup_failed")  # the tree changed: never walk outside it
            os.rmdir(name, dir_fd=fd)
        if os.listdir(out):
            raise RunnerError("cleanup_failed")
    except (OSError, RecursionError):
        raise RunnerError("cleanup_failed") from None
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)


def read_output(out: Path, name: str, config: Config, limit: int) -> bytes:
    """The bytes of one file in the output folder, read through `read_limited`.

    The limit is the smaller of `limit` and `run.output_size`. Raises RunnerError.
    """
    if type(name) is not str or _OUTPUT_NAME.fullmatch(name) is None:
        raise RunnerError("bad_output_name")
    if limit_problem(config.run) is not None:
        raise RunnerError("bad_output_size")
    try:
        return read_limited(out / name, min(limit, size_bytes(config.run.output_size)))
    except ReadError as err:
        raise RunnerError(f"output_{err}") from None


def _force_remove(podman: Sequence[str], name: str) -> None:
    code, _ = _call([*podman, "rm", "--force", "--time=0", "--ignore", name], INFO_LIMIT)
    if code != 0:
        raise RunnerError("cleanup_failed")


def supervise(
    argv: Sequence[str], podman: Sequence[str], name: str, time_limit: int, log_bytes: int
) -> RunResult:
    """Run `argv`, keep at most `log_bytes` of stdout and of stderr, and enforce the time limit.

    Podman's `--timeout` is the first stop. If podman has not ended `GRACE_SECONDS` after the
    limit, the kit kills podman. Then, on every path, the container is removed by name: a podman
    client that ended early may have left conmon and the container running.

    A run that ends with a non-zero code at or after `EARLY_SECONDS` before the limit, or that
    the kit killed, is timed out: conmon's timer may fire a little early. This also takes a run
    that failed on its own shortly before the limit as timed out: it fails closed.

    Raises RunnerError (`container_not_started` for podman's codes 125 to 127, `cleanup_failed`,
    `podman_hung`).
    """
    started = time.monotonic()
    proc, out, err = _start(argv, log_bytes)
    backstop = False
    code: int | None
    try:
        code = proc.wait(timeout=time_limit + GRACE_SECONDS)
    except subprocess.TimeoutExpired:
        backstop = True
        proc.kill()
        proc.wait()
        code = None
    elapsed = time.monotonic() - started
    # Also closes the pipes the container still holds, so the readers below end.
    _force_remove(podman, name)
    out.join(GRACE_SECONDS)
    err.join(GRACE_SECONDS)
    timed_out = backstop or (code != 0 and elapsed >= time_limit - EARLY_SECONDS)
    if not timed_out and code in NOT_STARTED_CODES:
        raise RunnerError("container_not_started")
    stdout, stdout_truncated = out.result()
    stderr, stderr_truncated = err.result()
    outcome = "timed_out" if timed_out else ("finished" if code == 0 else "failed")
    return RunResult(
        outcome=outcome,
        exit_code=code,
        stdout=stdout,
        stderr=stderr,
        stdout_truncated=stdout_truncated,
        stderr_truncated=stderr_truncated,
        backstop=backstop,
        name=name,
    )


def _discard(out: Path, mode: int) -> None:
    restore_output_root(out, mode)
    clear_output(out)


def run_container(
    config: Config, paths: RunPaths, image_digest: str, *, podman: Sequence[str] = ("podman",)
) -> RunResult:
    """Check every limit, run the container and supervise it. Raises RunnerError.

    `paths` are paths on this machine, which must be the runner host. A RunnerError means the
    run was not started, could not start, or did not end cleanly: could not run, and nothing in
    the output folder may be read (it is emptied where possible). A result with outcome
    `timed_out` or `output_refused` is a refusal; its output folder has been emptied.
    """
    name = "airlock-run-" + secrets.token_hex(8)
    argv = podman_argv(config, paths, image_digest, name)
    output_bytes = size_bytes(config.run.output_size)
    out = Path(paths.out)
    check_podman(podman, config.run)
    mode = check_output_area(out, output_bytes)
    try:
        result = supervise(
            [*podman, *argv[1:]],
            podman,
            name,
            config.run.time_limit,
            size_bytes(config.run.log_size),
        )
    except RunnerError as err:
        if str(err) in _REMOVAL_FAILED:
            # The container may still be running and changing the folder: it is left untouched
            # (a later run is refused, output_area_not_empty) and nothing in it may be read.
            raise RunnerError("cleanup_failed") from None
        # The container is gone or never started: empty the folder, report could not run.
        try:
            _discard(out, mode)
        except RunnerError:
            raise RunnerError("cleanup_failed") from None
        raise
    if result.outcome == "timed_out":
        _discard(out, mode)
        return result
    restore_output_root(out, mode)
    try:
        check_output(out, output_bytes)
    except RunnerError:
        clear_output(out)
        return dataclasses.replace(result, outcome="output_refused")
    return result
