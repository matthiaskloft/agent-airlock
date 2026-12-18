"""The one interface through which `install` and `selftest` touch the host.

Every command is an argument list; no shell is ever started and no shell string is built. Tests
substitute a fake that records the calls and returns recorded outputs.
"""

from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path
from typing import Protocol

from agent_airlock.hosts.windows import CommandResult

# Return code reported when a command could not be started or timed out.
NOT_STARTED = 127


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


class RealHost:
    """The real host: subprocess without a shell, and the local file system."""

    def run(
        self, argv: list[str], *, stdin: bytes | None = None, timeout: int = 60
    ) -> CommandResult:
        try:
            done = subprocess.run(
                list(argv),
                input=stdin if stdin is not None else b"",
                capture_output=True,
                timeout=timeout,
                check=False,
            )
        except (subprocess.TimeoutExpired, OSError):
            return CommandResult(NOT_STARTED, b"", b"")
        return CommandResult(done.returncode, done.stdout, done.stderr)

    def exists(self, path: str) -> bool:
        p = Path(path)
        return p.exists() or p.is_symlink()

    def sha256(self, path: str) -> str | None:
        p = Path(path)
        if p.is_symlink() or not p.is_file():
            return None
        digest = hashlib.sha256()
        try:
            with p.open("rb") as handle:
                while chunk := handle.read(1 << 20):
                    digest.update(chunk)
        except OSError:
            return None
        return digest.hexdigest()


def display(argv: list[str]) -> str:
    """A command as one line for a person to read. Never executed."""
    return subprocess.list2cmdline(argv)
