"""The one interface through which `install` and `selftest` touch the host.

Every command is an argument list and is started without a shell on Windows; no shell string
is built. Inside a WSL instance commands are started with `wsl.exe ... --exec`, which runs them
without the instance's shell (with `--` the rest of the line would go to that shell). Tests
substitute a fake that records the calls and returns recorded outputs.
"""

from __future__ import annotations

import subprocess
import threading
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
            proc.kill()
            continue  # keep reading so the process is not blocked on a full pipe
        keep.append(chunk)
        size += len(chunk)


def _feed(stream: IO[bytes], data: bytes) -> None:
    try:
        stream.write(data)
        stream.close()
    except (OSError, ValueError):
        pass  # the process ended or was killed; its return code tells


class RealHost:
    """The real host: subprocess without a shell, and the local file system."""

    def run(
        self, argv: list[str], *, stdin: bytes | None = None, timeout: int = 60
    ) -> CommandResult:
        try:
            proc = subprocess.Popen(
                list(argv),
                stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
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
            code = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            for reader in readers:
                reader.join(timeout=5)
            return CommandResult(NOT_STARTED, b"", b"")
        for reader in readers:
            reader.join(timeout=5)
        if over.is_set() or any(reader.is_alive() for reader in readers):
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
