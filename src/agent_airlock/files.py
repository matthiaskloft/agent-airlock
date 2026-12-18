"""Reading a file the gate was given (docs/formats.md, "Reading files").

Only a regular file that is not a symbolic link is read, and never more than its limit: the
path is checked with `lstat`, opened without following a link and without blocking, checked
again with `fstat` on the open handle, and read up to the limit plus one byte.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_BINARY", 0)
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
)
_CHUNK = 1 << 16


class ReadError(Exception):
    """The file is not read. The message is one of READ_CODES, never a path or content."""


READ_CODES = ("absent", "unreadable", "not_regular", "too_large")


def read_limited(path: Path, limit: int) -> bytes:
    """The bytes of a regular file of at most `limit` bytes. Raises ReadError."""
    try:
        before = os.lstat(path)
    except FileNotFoundError:
        raise ReadError("absent") from None
    except (OSError, ValueError, TypeError):  # ValueError: a path with a null byte
        raise ReadError("unreadable") from None
    if not stat.S_ISREG(before.st_mode):
        raise ReadError("not_regular")  # a link, a folder, a pipe, a device
    if before.st_size > limit:
        raise ReadError("too_large")
    try:
        fd = os.open(path, _FLAGS)
    except FileNotFoundError:
        raise ReadError("absent") from None
    except (OSError, ValueError):  # also a link put in place after lstat (O_NOFOLLOW)
        raise ReadError("unreadable") from None
    try:
        after = os.fstat(fd)
        if not stat.S_ISREG(after.st_mode):
            raise ReadError("not_regular")
        if (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino):
            raise ReadError("unreadable")  # the path was swapped between lstat and open
        if after.st_size > limit:
            raise ReadError("too_large")
        chunks: list[bytes] = []
        total = 0
        while total <= limit:
            chunk = os.read(fd, min(_CHUNK, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    except OSError:
        raise ReadError("unreadable") from None
    finally:
        os.close(fd)
    if total > limit:  # the file grew after fstat
        raise ReadError("too_large")
    return b"".join(chunks)
