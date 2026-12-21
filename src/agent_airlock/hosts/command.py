"""The one interface through which `install` and `selftest` touch the host.

Every command is an argument list and is started without a shell on Windows; no shell string
is built. Inside a WSL instance commands are started with `wsl.exe ... --exec`, which runs them
without the instance's shell (with `--` the rest of the line would go to that shell). Tests
substitute a fake that records the calls and returns recorded outputs.
"""

from __future__ import annotations

import contextlib
import os
import signal
import subprocess
import threading
import time
from collections.abc import Sequence
from pathlib import Path
from typing import IO, Protocol

from agent_airlock.files import ReadError, read_limited, sha256_limited
from agent_airlock.hosts.windows import CommandResult

# Return code reported when a command could not be started, timed out or printed too much.
NOT_STARTED = 127
# Most bytes kept from each of stdout and stderr; a command that prints more is stopped.
MAX_OUTPUT = 8 * 1024 * 1024
# Largest image file that is hashed.
MAX_IMAGE_BYTES = 16 * 1024 * 1024 * 1024


class Host(Protocol):
    """What `install` and `selftest` may do on the host. Nothing else touches it."""

    def run(
        self, argv: list[str], *, stdin: bytes | None = None, timeout: int = 60
    ) -> CommandResult: ...

    def exists(self, path: str) -> bool:
        """Whether anything (file, folder, link) is at this path of the host."""
        ...

    def sha256(self, path: str) -> str | None:
        """SHA-256 in lower-case hex of a regular file; None if it is not one or unreadable."""
        ...

    def read_bytes(self, path: str, limit: int) -> bytes | None:
        """The bytes of a regular file of at most `limit` bytes; None otherwise."""
        ...

    def make_folder(self, path: str) -> bool:
        """Create a folder that does not exist yet, with any missing parents. False if anything
        is at the path already or it cannot be made: nothing existing is touched."""
        ...


def _drain(
    stream: IO[bytes], keep: list[bytes], over: threading.Event, proc: subprocess.Popen[bytes]
) -> None:
    """Read a stream to its end, keeping at most MAX_OUTPUT bytes; set `over` beyond that."""
    size = 0
    while chunk := stream.read(1 << 16):
        if size + len(chunk) > MAX_OUTPUT:
            over.set()
            _kill(proc)  # the whole group: a child must not go on after the run is given up
            continue  # keep reading so the process is not blocked on a full pipe
        keep.append(chunk)
        size += len(chunk)


def _kill(proc: subprocess.Popen[bytes]) -> None:
    """Kill the process and, on POSIX, its whole process group."""
    if os.name == "posix":
        killpg = getattr(os, "killpg", None)
        if killpg is not None:
            with contextlib.suppress(OSError):
                killpg(proc.pid, getattr(signal, "SIGKILL", 9))
    proc.kill()


def _stop(proc: subprocess.Popen[bytes]) -> None:
    """End the process when the run is interrupted (Ctrl-C): SIGTERM to its group first, which
    `sudo` and `timeout` pass on to the command (SIGKILL they cannot), then SIGKILL."""
    killpg = getattr(os, "killpg", None)
    if os.name == "posix" and killpg is not None:
        with contextlib.suppress(OSError):
            killpg(proc.pid, getattr(signal, "SIGTERM", 15))
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=STOP_GRACE)
    _kill(proc)
    proc.wait()


STOP_GRACE = 5


def _feed(stream: IO[bytes], data: bytes) -> None:
    try:
        stream.write(data)
        stream.close()
    except (OSError, ValueError):
        pass  # the process ended or was killed; its return code tells


# coreutils' timeout ends a command at its time limit (and kills it 10 s later if it ignores
# the signal); it exits 124 or 137 then.
KILL_AFTER = 10
TIMED_OUT = (124, 137)


def bounded(argv: Sequence[str], timeout: int) -> list[str]:
    """`argv` with the time limit enforced where the command itself runs.

    Killing `wsl.exe` on Windows (or `sudo`, which cannot pass SIGKILL on) leaves the command
    running inside the instance or as root. So a command inside an instance (after the fixed
    `env PATH=...` of windows.wsl_exec) or behind `sudo -n` is started through `timeout`."""
    argv = list(argv)
    limit = ["timeout", f"--kill-after={KILL_AFTER}", str(timeout)]
    if (
        len(argv) > 8
        and argv[:2] == ["wsl.exe", "-d"]
        and argv[3] == "-u"
        and argv[5:7] == ["--exec", "/usr/bin/env"]
        and argv[7].startswith("PATH=")
    ):
        return [*argv[:8], *limit, *argv[8:]]
    if len(argv) > 6 and argv[:4] == ["sudo", "-n", "-H", "-u"] and argv[5] == "--":
        return [*argv[:6], *limit, *argv[6:]]
    if len(argv) > 2 and argv[:2] == ["sudo", "-n"] and argv[2] != "-H":
        return [*argv[:2], *limit, *argv[2:]]
    return argv


class RealHost:
    """The real host: subprocess without a shell, and the local file system."""

    def run(
        self, argv: list[str], *, stdin: bytes | None = None, timeout: int = 60
    ) -> CommandResult:
        command = bounded(argv, timeout)
        inner = command != list(argv)
        try:
            proc = subprocess.Popen(
                command,
                stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                # Its own process group on POSIX, so that a timeout ends its children too.
                start_new_session=os.name == "posix",
            )
        except (OSError, ValueError):
            return CommandResult(NOT_STARTED, b"", b"")
        assert proc.stdout is not None and proc.stderr is not None
        out: list[bytes] = []
        err: list[bytes] = []
        over = threading.Event()
        readers = [
            threading.Thread(target=_drain, args=(proc.stdout, out, over, proc), daemon=True),
            threading.Thread(target=_drain, args=(proc.stderr, err, over, proc), daemon=True),
        ]
        if stdin is not None and proc.stdin is not None:
            # Written by a thread, so that the timeout covers the transfer too: a process that
            # stops reading would otherwise block this write for ever.
            readers.append(threading.Thread(target=_feed, args=(proc.stdin, stdin), daemon=True))
        for reader in readers:
            reader.start()
        try:
            # With an inner limit, the command's own timeout ends it first.
            code = proc.wait(timeout=timeout + (KILL_AFTER + 5 if inner else 0))
        except subprocess.TimeoutExpired:
            _kill(proc)
            proc.wait()
            for reader in readers:
                reader.join(timeout=5)
            return CommandResult(NOT_STARTED, b"", b"")
        except BaseException:
            # Ctrl-C: the child is in its own session and gets no SIGINT from the terminal; it
            # is ended before the interruption goes on, so a retry cannot overlap it.
            _stop(proc)
            raise
        # One deadline for all readers: a child holding the output open is given 5 s in all.
        deadline = time.monotonic() + 5
        for reader in readers:
            reader.join(timeout=max(0.0, deadline - time.monotonic()))
        if any(reader.is_alive() for reader in readers):
            # A child that kept the output open outlives the command: its group is ended
            # before the run is given up, so it cannot go on changing the host.
            _kill(proc)
            for reader in readers:
                reader.join(timeout=5)
            return CommandResult(NOT_STARTED, b"", b"")
        if over.is_set():
            return CommandResult(NOT_STARTED, b"", b"")
        if inner and code in TIMED_OUT:
            return CommandResult(NOT_STARTED, b"", b"")
        return CommandResult(code, b"".join(out), b"".join(err))

    def exists(self, path: str) -> bool:
        p = Path(path)
        return p.exists() or p.is_symlink()

    def sha256(self, path: str) -> str | None:
        try:
            return sha256_limited(Path(path), MAX_IMAGE_BYTES)
        except ReadError:
            return None

    def read_bytes(self, path: str, limit: int) -> bytes | None:
        try:
            return read_limited(Path(path), limit)
        except ReadError:
            return None

    def make_folder(self, path: str) -> bool:
        if self.exists(path):
            return False
        try:
            Path(path).mkdir(parents=True, exist_ok=False)
        except OSError:
            return False
        return True


def display(argv: list[str]) -> str:
    """A command as one line for a person to read. Never executed."""
    return subprocess.list2cmdline(argv)
