"""The container run (docs/formats.md, section 7).

`podman_argv` is pure: it builds the command and starts nothing. `run_container` first checks that
every limit of the command can be enforced on this host and that no other run's container exists,
and refuses to start otherwise; then it starts the command, keeps at most `log_size` bytes of its
stdout and of its stderr, and stops it at the time limit (podman's own `--timeout`, and a backstop
of the kit's own if podman hangs). Whenever the wait for podman ends, whether normally, at the
backstop, or by an exception such as Ctrl-C inside the kit, the kit tries to remove the container
by name. The output folder is touched only after podman has confirmed that the container no longer
exists; otherwise it is left untouched, nothing in it may be read and the next run is refused. A
kit that is killed outright (SIGKILL, or SIGTERM without a handler) removes nothing: conmon's
`--timeout` still ends the container, and the next run is refused while it exists.

The checks of the host and of the output folder use this machine's own podman and file system:
by design the kit runs inside the runner instance (docs/formats.md, section 7).
"""

from __future__ import annotations

import contextlib
import dataclasses
import errno
import importlib
import json
import os
import re
import secrets
import stat
import subprocess
import threading
import time
from collections.abc import Callable, Iterator, Sequence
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
_PODMAN_VERSION = re.compile(r"([0-9]{1,4})\.([0-9]{1,4})\.[0-9]{1,4}")
_CHUNK = 1 << 16
# A folder opened to be read: never through a link (O_NOFOLLOW) and only a folder (O_DIRECTORY).
_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
# A folder opened only to be named (Linux O_PATH): needs no permission on it, so the kit can give
# its permissions back through /proc/self/fd/<fd> without ever following a link.
_O_PATH = getattr(os, "O_PATH", 0)
_PATH_FLAGS = _O_PATH | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
_PROC_FD = "/proc/self/fd"
# Fixed at import: the clean-up needs folder-relative calls (tests may wrap os.scandir).
_FD_CALLS = os.scandir in os.supports_fd and os.open in os.supports_dir_fd
# Permission bits refused in the output: set-user-id, set-group-id, sticky, group or other write.
_REFUSED_BITS = stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX | stat.S_IWGRP | stat.S_IWOTH

# Seconds the kit waits beyond the time limit before it kills podman itself (the backstop).
GRACE_SECONDS = 30
# conmon's timer may fire before the limit on the kit's clock (seen in CI: a 3 s run ended by
# podman before the kit counted 3 s). A run that ends non-zero within this many seconds of the
# limit is taken as timed out: fails closed. config.MIN_TIME_LIMIT (10) keeps this window small
# against the limit, so a run that fails early is still `failed`.
EARLY_SECONDS = 2
# Seconds any other podman call (info, ps, rm, container exists) may take.
PODMAN_CALL_SECONDS = 60
# `podman info` and `podman ps` output is read up to this many bytes.
INFO_LIMIT = 1 << 20
# --userns=keep-id:uid=...,gid=... needs podman 4.3 (passthrough logging needs 4.0).
MIN_PODMAN = (4, 3)
# cgroup v2 controllers that must be delegated to the user, one per limit of the command.
REQUIRED_CONTROLLERS = ("cpu", "memory", "pids")
# A run may use at most this share of the host's memory and of its CPUs: a limit equal to what
# the host has is no limit. Checked at run time against the host, not when the config is read.
HOST_SHARE = (3, 4)
# Exit codes podman uses for its own failures: 125 podman failed, 126 the command cannot be
# invoked, 127 the command was not found. The container may also exit with them itself; the two
# cannot be told apart. Either way the run counts as could not run and its output is discarded.
RESERVED_CODES = (125, 126, 127)

# The lock that lets only one run at a time on a runner, in the user's runtime folder
# ($XDG_RUNTIME_DIR, the same per-user scope as rootless podman's containers).
RUN_LOCK_NAME = "agent-airlock-run.lock"

OUTCOMES = ("finished", "failed", "timed_out", "output_refused")


class RunnerError(Exception):
    """The run did not start or did not end cleanly. The message is a fixed code, never a value.

    After a RunnerError from `run_container`, nothing in the output folder may be read.
    """


class _RemovedError(RunnerError):
    """Raised by `supervise` only after podman confirmed that the container no longer exists."""


@dataclass(frozen=True)
class RunPaths:
    code: str
    data: str
    out: str


@dataclass(frozen=True)
class RunResult:
    """How a run ended. `outcome` is one of OUTCOMES.

    Every field but `name` and `backstop` is chosen by the code in the container, which may be
    hostile and may have read confidential data: `stdout` and `stderr` are its raw output,
    unchecked and unmasked, and `exit_code` and `outcome` are values it can pick (it can exit
    with any code, or fail on purpose, to signal one bit at a time). They are for the data zone's
    own record and must never reach the agent zone unreduced; only an export that passed the
    gate does.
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


def _stop(proc: subprocess.Popen[bytes]) -> None:
    """Kill the podman client if it still runs and reap it."""
    if proc.poll() is None:
        proc.kill()
        proc.wait()


def _call(argv: Sequence[str], cap: int) -> tuple[int, bytes]:
    """Run a short podman command; its exit code and at most `cap` bytes of stdout."""
    proc, out, err = _start(argv, cap)
    try:
        code = proc.wait(timeout=PODMAN_CALL_SECONDS)
    except subprocess.TimeoutExpired:
        _stop(proc)
        raise RunnerError("podman_hung") from None
    finally:
        _stop(proc)  # also after Ctrl-C: no podman call outlives the kit's wait for it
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


def _within_share(value: int, host: int) -> bool:
    share, whole = HOST_SHARE
    return value * whole <= host * share


def check_podman(podman: Sequence[str], run: RunSettings) -> None:
    """Refuse a host where podman cannot apply a limit of the command. Raises RunnerError.

    Reads `podman info --format json`: rootless podman 4.3 or later on cgroup v2, with the cpu,
    memory and pids controllers delegated to the user. Without a delegated controller the
    matching flag would be ignored or fail; the kit refuses to start instead of running unlimited.
    `memory` and `cpus` may be at most HOST_SHARE of what the host reports: a limit equal to the
    host is no limit. This is checked here, at run time: the same approved config can be refused
    on another machine. What podman reports is trusted; that the kernel then holds each limit is
    shown by the product checks in CI, not by this function.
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
    if match is None or (int(match.group(1)), int(match.group(2))) < MIN_PODMAN:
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
    if not _within_share(size_bytes(run.memory), mem_total):
        raise RunnerError("memory_above_host")
    hundredths = cpu_hundredths(run.cpus)
    if hundredths is None or not _within_share(hundredths, cpus * 100):
        raise RunnerError("cpus_above_host")


def check_no_run(podman: Sequence[str]) -> None:
    """Refuse to start while any container of a run exists (`airlock-run-*`, running or not).

    A container left by an earlier run (its kit was killed, or its removal failed) may still be
    writing to an output folder. Raises RunnerError.
    """
    code, data = _call(
        [*podman, "ps", "--all", "--quiet", "--filter", "name=^airlock-run-"], INFO_LIMIT
    )
    if code != 0:
        raise RunnerError("podman_unavailable")
    if data.strip():
        raise RunnerError("other_run_present")


def check_output_area(out: Path, limit: int, entries: int) -> int:
    """Refuse an output folder that could hold more than `limit` bytes or `entries` files and
    folders; return its permission bits.

    Rootless podman cannot cap the size of a bound folder, so the cap comes from the host: the
    folder must be empty and lie on a file system no larger than the limit (a tmpfs of that size,
    or an empty folder on a disk image of that size) with at most `entries` inodes. The kernel
    then refuses a write past either cap. A file system that reports no size or no inode count
    (an uncapped tmpfs, ramfs) is refused. The returned permission bits are restored after the
    run (the container may change them). Raises RunnerError.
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
    if fs.f_blocks <= 0 or fs.f_frsize <= 0 or fs.f_files <= 0:
        raise RunnerError("output_area_unbounded")
    if fs.f_blocks * fs.f_frsize > limit:
        raise RunnerError("output_area_too_large")
    if fs.f_files > entries:
        raise RunnerError("output_area_too_many_entries")
    return stat.S_IMODE(info.st_mode)


def _chmod_folder(fd: int, name: str | Path, mode: int) -> tuple[int, int]:
    """Set the permission bits of the folder `name` (relative to `fd`, or absolute) to `mode`;
    return its identity. Never follows a link: the folder is opened with O_PATH | O_NOFOLLOW,
    which needs no permission on it, and changed through that open handle (Linux), so the folder
    checked is the folder changed. Raises OSError or RunnerError."""
    if not _O_PATH or not os.path.isdir(_PROC_FD):
        raise RunnerError("cleanup_failed")
    handle = os.open(name, _PATH_FLAGS, dir_fd=None if fd < 0 else fd)
    try:
        info = os.fstat(handle)
        if not stat.S_ISDIR(info.st_mode):
            raise RunnerError("cleanup_failed")
        os.chmod(f"{_PROC_FD}/{handle}", mode)
        return _identity(info)
    finally:
        os.close(handle)


def restore_output_root(out: Path, mode: int) -> None:
    """Give the output folder its permission bits from before the run. Raises RunnerError."""
    try:
        _chmod_folder(-1, out, mode)
    except (OSError, MemoryError):
        raise RunnerError("cleanup_failed") from None


def check_output(out: Path, limit: int, entries: int) -> None:
    """Refuse output that is not folders and regular files, above `limit` bytes in all, or more
    than `entries` files and folders.

    Refused as well: a file with more than one hard link, and set-user-id, set-group-id, sticky,
    group-write or other-write bits on anything. Any folder that cannot be read (the container
    may remove permissions or nest folders past the length of a path) refuses the output. The
    walk stops at the first refusal, so neither its time nor its memory grows past `entries`.
    """
    total = 0
    count = 0
    pending = [os.fspath(out)]
    try:
        while pending:
            with os.scandir(pending.pop()) as items:
                for item in items:
                    count += 1
                    if count > entries:
                        raise RunnerError("output_too_many_entries")
                    # lstat, not the entry's cached data: that has no link count on Windows.
                    info = os.lstat(item.path)
                    if stat.S_ISDIR(info.st_mode):
                        pending.append(item.path)
                    elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                        total += info.st_size
                        if total > limit:
                            raise RunnerError("output_too_large")
                    else:
                        raise RunnerError("output_not_regular")  # link, pipe, socket, device
                    # Windows reports no such bits (every file looks 0o666); the runner is POSIX.
                    if os.name == "posix" and info.st_mode & _REFUSED_BITS:
                        raise RunnerError("output_bad_mode")
    except (OSError, MemoryError, RecursionError):
        raise RunnerError("output_unreadable") from None


def _identity(info: os.stat_result) -> tuple[int, int]:
    return info.st_dev, info.st_ino


def _empty_level(fd: int, budget: list[int]) -> tuple[str, tuple[int, int]] | None:
    """Remove files and empty folders in the open folder `fd`, reading it lazily; stop at the
    first folder that is not empty and return its name and identity, or None.

    Every entry handled is removed, so a later listing of the same folder never sees it again:
    each entry is read once over the whole clean-up (linear), and no list of names is built.
    """
    with os.scandir(fd) as entries:
        for entry in entries:
            budget[0] -= 1
            if budget[0] < 0:
                raise RunnerError("cleanup_failed")
            if not entry.is_dir(follow_symlinks=False):
                os.unlink(entry.name, dir_fd=fd)  # a file or a link; a link is never followed
                continue
            # The container may leave a folder without permissions; the host user owns it
            # (through the user mapping) and gives them back.
            identity = _chmod_folder(fd, entry.name, 0o700)
            try:
                os.rmdir(entry.name, dir_fd=fd)
            except OSError as err:
                if err.errno in (errno.ENOTEMPTY, errno.EEXIST):
                    return entry.name, identity
                raise
    return None


def clear_output(out: Path, entries: int) -> None:
    """Remove everything inside the output folder. Raises RunnerError.

    Call it only after podman confirmed that the container no longer exists (nothing else changes
    the tree meanwhile), and after `restore_output_root`. Holds against a folder the container
    made hostile: no link is followed, permissions are given back, and the tree is walked one open
    folder at a time by names relative to it, so neither the depth of the tree nor the length of
    a path limits it. Each folder entered must be the one whose permissions were given back, and
    each climb back up must arrive at the folder recorded on the way down; otherwise it stops, so
    it never acts outside the output folder. It reads at most twice `entries` entries in all.
    """
    if not _FD_CALLS:
        raise RunnerError("cleanup_failed")
    try:
        fd = os.open(out, _DIR_FLAGS)
    except OSError:
        raise RunnerError("cleanup_failed") from None
    budget = [2 * entries]
    # The way down: for each level, the child's name and the identity of the folder holding it.
    down: list[tuple[str, tuple[int, int]]] = []
    try:
        while True:
            found = _empty_level(fd, budget)
            if found is not None:
                child, identity = found
                here = _identity(os.fstat(fd))
                opened = os.open(child, _DIR_FLAGS, dir_fd=fd)
                os.close(fd)
                fd = opened
                if _identity(os.fstat(fd)) != identity:
                    raise RunnerError("cleanup_failed")  # not the folder just checked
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
    except (OSError, MemoryError, RecursionError):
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


def remove_container(podman: Sequence[str], name: str) -> None:
    """Remove the container by name and confirm that it no longer exists. Raises RunnerError
    `cleanup_failed` unless `podman container exists` answers 1 (no such container).

    The exit code of `rm` itself is not relied on: `rm --force` can race podman's own `--rm`
    removal and fail although the container is gone (fixed in podman 4.4), and with `--ignore`
    it succeeds for a name that does not exist. Only the confirmation counts.
    """
    try:
        _call([*podman, "rm", "--force", "--time=0", "--ignore", name], INFO_LIMIT)
        code, _ = _call([*podman, "container", "exists", name], INFO_LIMIT)
    except (RunnerError, OSError, MemoryError):
        raise RunnerError("cleanup_failed") from None
    if code != 1:
        raise RunnerError("cleanup_failed")


def supervise(
    argv: Sequence[str], podman: Sequence[str], name: str, time_limit: int, log_bytes: int
) -> RunResult:
    """Run `argv`, keep at most `log_bytes` of stdout and of stderr, and enforce the time limit.

    Podman's `--timeout` is the first stop. If podman has not ended `GRACE_SECONDS` after the
    limit, the kit kills podman. Then, also after an exception in the wait (Ctrl-C), the podman
    client is stopped and the container removed by name (`remove_container`): a client that
    ended early may have left conmon and the container running.

    A result is returned, and `_RemovedError` raised, only once the removal is confirmed; any other
    exception means the container may still exist. An exception from the wait is raised again
    after the removal was tried.

    Podman's reserved codes (125 to 127) give `_RemovedError("reserved_exit_code")`. Otherwise a run
    that ends with a non-zero code at or after `EARLY_SECONDS` before the limit, or that the kit
    killed, is timed out: conmon's timer may fire a little early. This also takes a run that
    failed on its own shortly before the limit as timed out: it fails closed.
    """
    started = time.monotonic()
    try:
        proc, out, err = _start(argv, log_bytes)
    except RunnerError:
        remove_container(podman, name)  # podman never ran; confirmed all the same
        raise _RemovedError("podman_unavailable") from None
    backstop = False
    code: int | None = None
    interrupted: BaseException | None = None
    try:
        code = proc.wait(timeout=time_limit + GRACE_SECONDS)
    except subprocess.TimeoutExpired:
        backstop = True
    except BaseException as exc:  # Ctrl-C or anything else: remove first, then raise it again
        interrupted = exc
    elapsed = time.monotonic() - started
    try:
        _stop(proc)
        # Also closes the pipes the container still holds, so the readers below end.
        remove_container(podman, name)
    except BaseException:
        if interrupted is not None:
            raise interrupted from None
        raise
    if interrupted is not None:
        raise interrupted
    out.join(GRACE_SECONDS)
    err.join(GRACE_SECONDS)
    if not backstop and code in RESERVED_CODES:
        raise _RemovedError("reserved_exit_code")
    timed_out = backstop or (code != 0 and elapsed >= time_limit - EARLY_SECONDS)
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


@contextlib.contextmanager
def run_lock() -> Iterator[None]:
    """Hold the runner-wide lock: one run at a time, across processes. Raises RunnerError.

    An exclusive, non-blocking `flock` on RUN_LOCK_NAME in $XDG_RUNTIME_DIR. Another run holding
    it: `other_run_present`. No runtime folder, no `flock` (not POSIX), or a lock file that cannot
    be opened without following a link: `run_lock_unavailable`. The kernel drops the lock when
    the process ends, also when it is killed.
    """
    try:
        fcntl: Any = importlib.import_module("fcntl")
    except ImportError:
        raise RunnerError("run_lock_unavailable") from None
    folder = os.environ.get("XDG_RUNTIME_DIR", "")
    if not folder.startswith("/"):
        raise RunnerError("run_lock_unavailable")
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(os.path.join(folder, RUN_LOCK_NAME), flags, 0o600)
    except OSError:
        raise RunnerError("run_lock_unavailable") from None
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RunnerError("other_run_present") from None
        except OSError:
            raise RunnerError("run_lock_unavailable") from None
        yield
    finally:
        os.close(fd)  # also releases the lock


_RUN_NAME = re.compile(r"airlock-run-[0-9a-f]{16}")
OUTPUT_MODE = 0o700  # the output area's mode as provisioning mounts it


def clear_stuck(out: Path, entries: int, *, podman: Sequence[str] = ("podman",)) -> int:
    """After an interrupted run (Ctrl-C, a killed kit, `cleanup_failed`): remove every container
    of a run and empty the output folder. Returns the number of containers removed. Raises
    RunnerError.

    Holds the run lock, so it never acts while a run is going. Only containers named like a
    run's (`airlock-run-<16 hex>`) are touched, each removal is confirmed (`remove_container`),
    and the folder is emptied only after that, as `clear_output` requires. Nothing in the folder
    was checked, so nothing of value is lost: such output may never be read."""
    with run_lock():
        return clear_leftovers(out, entries, podman=podman)


def clear_leftovers(out: Path, entries: int, *, podman: Sequence[str] = ("podman",)) -> int:
    """`clear_stuck` for a caller that holds the run lock. A container left in any state
    (`Created`, running, stopped), as after a WSL stop, is removed."""
    code, data = _call(
        [*podman, "ps", "--all", "--format", "{{.Names}}", "--filter", "name=^airlock-run-"],
        INFO_LIMIT,
    )
    if code != 0:
        raise RunnerError("podman_unavailable")
    names = data.decode("ascii", "replace").split()
    if any(_RUN_NAME.fullmatch(n) is None for n in names):
        raise RunnerError("cleanup_failed")
    for name in names:
        remove_container(podman, name)
    restore_output_root(out, OUTPUT_MODE)
    clear_output(out, entries)
    return len(names)


def _discard(out: Path, mode: int, entries: int) -> None:
    restore_output_root(out, mode)
    clear_output(out, entries)


def run_container(
    config: Config, paths: RunPaths, image_digest: str, *, podman: Sequence[str] = ("podman",)
) -> RunResult:
    """Check every limit, run the container and supervise it. Raises RunnerError.

    `paths` are paths on this machine, which must be the runner host. A RunnerError means the
    run was not started, could not start, or did not end cleanly: could not run, and nothing in
    the output folder may be read. The folder is emptied only once the container's removal is
    confirmed; after `cleanup_failed`, or any other exception during the run (Ctrl-C), it is left
    untouched and the next run is refused until a person has cleared it. A result with outcome
    `timed_out` or `output_refused` is a refusal; its output folder has been emptied. A result
    with outcome `finished` or `failed` has output that passed `check_output`.

    The runner-wide lock (`run_lock`) is held from before the checks for another run's container
    and for an empty output folder until the output is checked or emptied: two runs can never
    pass those checks together, or share an output folder.
    """
    # Bad arguments are refused before the lock is taken.
    podman_argv(config, paths, image_digest, _RUN_PREFIX + "0" * 16)
    with run_lock():
        return locked_run(config, paths, image_digest, podman=podman)


_RUN_PREFIX = "airlock-run-"


def locked_run(
    config: Config,
    paths: RunPaths,
    image_digest: str,
    *,
    podman: Sequence[str] = ("podman",),
    before_start: Callable[[], None] | None = None,
) -> RunResult:
    """`run_container` for a caller that holds the run lock (`run_lock`) itself and keeps it for
    what it does with the output. `before_start` is called after every check, right before the
    container starts; if it raises, none starts."""
    name = _RUN_PREFIX + secrets.token_hex(8)
    argv = podman_argv(config, paths, image_digest, name)
    out = Path(paths.out)
    run = config.run
    output_bytes = size_bytes(run.output_size)
    check_podman(podman, run)
    check_no_run(podman)
    mode = check_output_area(out, output_bytes, run.output_entries)
    if before_start is not None:
        before_start()
    try:
        result = supervise(
            [*podman, *argv[1:]], podman, name, run.time_limit, size_bytes(run.log_size)
        )
    except _RemovedError as err:
        # The container is confirmed gone: empty the folder, report could not run.
        _discard(out, mode, run.output_entries)
        raise RunnerError(str(err)) from None
    except RunnerError:
        # The container may still be running and changing the folder: it is left untouched
        # (a later run is refused, other_run_present or output_area_not_empty) and nothing in it
        # may be read.
        raise RunnerError("cleanup_failed") from None
    if result.outcome == "timed_out":
        _discard(out, mode, run.output_entries)
        return result
    restore_output_root(out, mode)
    try:
        check_output(out, output_bytes, run.output_entries)
    except RunnerError:
        clear_output(out, run.output_entries)
        return dataclasses.replace(result, outcome="output_refused")
    return result
