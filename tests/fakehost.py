"""A fake host for `install` and `selftest`: records every call, answers from a table."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from agent_airlock.hosts import agent_room
from agent_airlock.hosts.windows import CommandResult

Responder = Callable[[tuple[str, ...], bytes | None], CommandResult | None]

# Words that make a command a change to the host. A dry run must issue none of them.
CHANGING = frozenset(
    {
        "--import",
        "strip",  # agent_room.PRIVILEGED_SCRIPT removing set-uid bits
        "--terminate",
        "--unregister",
        "useradd",
        "usermod",
        "apt-get",
        "tee",
        "rm",
        "dd",
        "systemctl",
        "loginctl",
        "chmod",
        "chown",
        "install",
        "venv",
        "make-folder",
    }
)


def ok(out: bytes = b"") -> CommandResult:
    return CommandResult(0, out, b"")


def fail(code: int = 1, out: bytes = b"") -> CommandResult:
    return CommandResult(code, out, b"")


def u16(text: str) -> bytes:
    return text.encode("utf-16-le")


@dataclass
class FakeHost:
    responders: list[Responder] = field(default_factory=list)
    paths: set[str] = field(default_factory=set)
    hashes: dict[str, str] = field(default_factory=dict)
    files: dict[str, bytes] = field(default_factory=dict)
    calls: list[tuple[tuple[str, ...], bytes | None]] = field(default_factory=list)
    limits: list[tuple[tuple[str, ...], int]] = field(default_factory=list)  # each call's timeout

    def run(
        self, argv: list[str], *, stdin: bytes | None = None, timeout: int = 60
    ) -> CommandResult:
        assert isinstance(argv, list) and all(type(a) is str for a in argv)
        key = tuple(argv)
        self.calls.append((key, stdin))
        self.limits.append((key, timeout))
        for responder in self.responders:
            result = responder(key, stdin)
            if result is not None:
                return result
        return fail(99)

    def exists(self, path: str) -> bool:
        return path in self.paths

    def sha256(self, path: str) -> str | None:
        return self.hashes.get(path)

    def read_bytes(self, path: str, limit: int) -> bytes | None:
        data = self.files.get(path)
        return data if data is not None and len(data) <= limit else None

    def make_folder(self, path: str) -> bool:
        self.calls.append((("make-folder", path), None))
        if path in self.paths:
            return False
        self.paths.add(path)
        return True

    def listing_limits(self) -> list[int]:
        """The time limits of the set-uid listings made since the last call of this."""
        found = [
            limit
            for argv, limit in self.limits
            if agent_room.PRIVILEGED_SCRIPT in argv and "list" in argv
        ]
        self.limits.clear()
        return found

    def changing_calls(self) -> list[tuple[str, ...]]:
        return [argv for argv, _ in self.calls if CHANGING & set(argv)]
