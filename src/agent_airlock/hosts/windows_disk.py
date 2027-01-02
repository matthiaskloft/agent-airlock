"""Whether a disk file is attached, asked of the file itself (docs/formats.md, section 13.5):
a disk file that is not attached can be opened for one caller alone, an attached one cannot,
with or without administrator's rights."""

from __future__ import annotations

import ctypes
import time
from collections.abc import Callable

_GENERIC_READ = 0x80000000
_OPEN_EXISTING = 3
_ATTRIBUTE_NORMAL = 0x80
_NOT_FOUND = (2, 3)
# A virus scanner holds a file briefly: ask again for this long before taking it for attached.
RETRY_SECONDS = 5.0
RETRY_PAUSE = 0.5


def open_alone(path: str) -> int:
    """Open the file sharing it with no one and close it again: 0, or Windows' error code."""
    k = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined,unused-ignore]
    k.CreateFileW.restype = ctypes.c_void_p
    k.CreateFileW.argtypes = (
        ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32,
        ctypes.c_uint32, ctypes.c_void_p,
    )  # fmt: skip
    k.CloseHandle.argtypes = (ctypes.c_void_p,)
    handle = k.CreateFileW(path, _GENERIC_READ, 0, None, _OPEN_EXISTING, _ATTRIBUTE_NORMAL, None)
    if handle == ctypes.c_void_p(-1).value:
        return int(ctypes.get_last_error())  # type: ignore[attr-defined,unused-ignore]
    k.CloseHandle(handle)
    return 0


# Another handle is on the file, as an attachment holds one.
IN_USE = (32, 33)


def open_error(
    path: str,
    ask: Callable[[str], int] = open_alone,
    sleep: Callable[[float], None] = time.sleep,
) -> int:
    """0 if the file could be opened alone or there is no such file, else Windows' error code of
    the last try. One of IN_USE: taken for attached."""
    error = 0
    for _ in range(int(RETRY_SECONDS / RETRY_PAUSE)):
        error = ask(path)
        if error == 0 or error in _NOT_FOUND:
            return 0
        sleep(RETRY_PAUSE)
    return error
