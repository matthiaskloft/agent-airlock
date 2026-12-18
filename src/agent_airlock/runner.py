"""The container run (docs/formats.md, section 7).

`podman_argv` is pure: it builds the command and starts nothing. `run_container` first checks that
every limit of the command can be enforced on this host and refuses to start otherwise; then it
starts the command, keeps at most `log_size` bytes of its stdout and of its stderr, stops it at the
time limit (podman's own `--timeout`, and a backstop of the kit's own if podman hangs) and leaves
no output behind when a run is cut off or its output is refused.
"""

from __future__ import annotations

import dataclasses
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any

from agent_airlock.config import (
    MAX_LOG_BYTES,
    MAX_PIDS,
    MAX_TIME_LIMIT,
    MEMORY_PATTERN,
    MIN_PIDS,
    MIN_TIME_LIMIT,
    Config,
    cpus_allowed,
    size_bytes,
)
from agent_airlock.files import ReadError, read_limited

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_MEMORY = re.compile(MEMORY_PATTERN)
_NAME = re.compile(r"airlock-run-[0-9a-f]{16}")
_OUTPUT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_PODMAN_VERSION = re.compile(r"([0-9]{1,4})\.[0-9]{1,4}\.[0-9]{1,4}")
_CHUNK = 1 << 16

# Seconds the kit waits beyond the time limit before it kills podman itself (the backstop).
GRACE_SECONDS = 30
# Seconds any other podman call (info, rm) may take.
PODMAN_CALL_SECONDS = 60
# `podman info` output is read up to this many bytes.
INFO_LIMIT = 1 << 20
# --log-driver=passthrough needs podman 4.0 or later.
MIN_PODMAN_MAJOR = 4
# cgroup v2 controllers that must be delegated to the user, one per limit of the command.
REQUIRED_CONTROLLERS = ("cpu", "memory", "pids")

OUTCOMES = ("finished", "failed", "timed_out", "output_refused")


class RunnerError(Exception):
    """The run did not start or did not end cleanly. The message is a fixed code, never a value."""


@dataclass(frozen=True)
class RunPaths:
    code: str
    data: str
    out: str


@dataclass(frozen=True)
class RunResult:
    """How a run ended. `outcome` is one of OUTCOMES."""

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


def _size(value: object) -> int | None:
    if type(value) is not str:
        return None
    try:
        return size_bytes(value)
    except ValueError:
        return None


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
    if type(run.memory) is not str or _MEMORY.fullmatch(run.memory) is None:
        raise RunnerError("bad_memory")
    if type(run.pids) is not int or not MIN_PIDS <= run.pids <= MAX_PIDS:
        raise RunnerError("bad_pids")
    if not cpus_allowed(run.cpus):
        raise RunnerError("bad_cpus")
    if type(run.time_limit) is not int or not MIN_TIME_LIMIT <= run.time_limit <= MAX_TIME_LIMIT:
        raise RunnerError("bad_time_limit")
    if _size(run.output_size) is None:
        raise RunnerError("bad_output_size")
    log_bytes = _size(run.log_size)
    if log_bytes is None or log_bytes > MAX_LOG_BYTES:
        raise RunnerError("bad_log_size")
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


def check_podman(podman: Sequence[str]) -> None:
    """Refuse a host where a limit of the command would not hold. Raises RunnerError.

    Reads `podman info --format json`: rootless podman 4.0 or later on cgroup v2, with the cpu,
    memory and pids controllers delegated to the user. Without a delegated controller the
    matching flag would be ignored or fail; the kit refuses to start instead of running unlimited.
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


def check_output_area(out: Path, limit: int) -> None:
    """Refuse an output folder that could hold more than `limit` bytes. Raises RunnerError.

    Rootless podman cannot cap the size of a bound folder, so the cap comes from the host: the
    folder must be empty and lie on a file system no larger than the limit (a tmpfs or a disk
    image of that size, set up by the host). The kernel then refuses a write past the cap.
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


def check_output(out: Path, limit: int) -> None:
    """Refuse output that is not folders and regular files or is above `limit` bytes in all."""

    def fail(_err: OSError) -> None:
        raise RunnerError("output_unreadable")

    total = 0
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


def clear_output(out: Path) -> None:
    """Remove everything inside the output folder, never following a link. Raises RunnerError."""
    try:
        with os.scandir(out) as entries:
            items = list(entries)
        for entry in items:
            if entry.is_dir(follow_symlinks=False):
                # The container may leave a folder without write permission; its owner (the
                # host user, through the user mapping) may give it back. Links are skipped;
                # each folder is opened before os.walk lists it.
                os.chmod(entry.path, 0o700)
                for root, dirs, _files in os.walk(entry.path):
                    for sub in dirs:
                        if not os.path.islink(os.path.join(root, sub)):
                            os.chmod(os.path.join(root, sub), 0o700)
                shutil.rmtree(entry.path)
            else:
                os.unlink(entry.path)
        if os.listdir(out):
            raise RunnerError("cleanup_failed")
    except (OSError, RecursionError):
        raise RunnerError("cleanup_failed") from None


def read_output(out: Path, name: str, config: Config, limit: int) -> bytes:
    """The bytes of one file in the output folder, read through `read_limited`.

    The limit is the smaller of `limit` and `run.output_size`. Raises RunnerError.
    """
    if type(name) is not str or _OUTPUT_NAME.fullmatch(name) is None:
        raise RunnerError("bad_output_name")
    output_bytes = _size(config.run.output_size)
    if output_bytes is None:
        raise RunnerError("bad_output_size")
    try:
        return read_limited(out / name, min(limit, output_bytes))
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
    limit, the kit kills podman. A run that ends with a non-zero code at or after the limit, or
    that the kit killed, is timed out; the container is then removed by name.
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
    timed_out = backstop or (code != 0 and elapsed >= time_limit)
    if timed_out:
        # Also closes the pipes the container still holds, so the readers below end.
        _force_remove(podman, name)
    out.join(GRACE_SECONDS)
    err.join(GRACE_SECONDS)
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


def run_container(
    config: Config, paths: RunPaths, image_digest: str, *, podman: Sequence[str] = ("podman",)
) -> RunResult:
    """Check every limit, run the container and supervise it. Raises RunnerError.

    `paths` are paths on this host (the runner host). A RunnerError means the run was not
    started, or its clean-up failed: could not run. A result with outcome `timed_out` or
    `output_refused` is a refusal; its output folder has been emptied.
    """
    name = "airlock-run-" + secrets.token_hex(8)
    argv = podman_argv(config, paths, image_digest, name)
    output_bytes = size_bytes(config.run.output_size)
    out = Path(paths.out)
    check_podman(podman)
    check_output_area(out, output_bytes)
    result = supervise(
        [*podman, *argv[1:]], podman, name, config.run.time_limit, size_bytes(config.run.log_size)
    )
    if result.outcome == "timed_out":
        clear_output(out)
        return result
    try:
        check_output(out, output_bytes)
    except RunnerError:
        clear_output(out)
        return dataclasses.replace(result, outcome="output_refused")
    return result
