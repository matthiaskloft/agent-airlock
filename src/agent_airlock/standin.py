"""The stand-in data of a preview: from a folder to a folder (docs/formats.md, section 12.2).

The data are invented; nothing here can tell invented data from real data. `pack` turns a folder
into a byte stream on the owner's side, `write` checks the stream again on the runner host and
writes the files itself into a new folder. The hash of the stream covers every name and byte.

`pack` reads with the owner's rights, so nothing outside the folder may reach the stream, also
while another process changes the folder. A path is therefore never resolved twice. On POSIX
each folder and file is opened from its parent's descriptor without following a link, and
folders are listed from their descriptor. Windows has no such call in Python: there the handle
of each opened file is asked for its final path, which must be the top folder's plus the
file's relative path, before and after the read, and every fact about the file is taken from
that handle.
"""

from __future__ import annotations

import hashlib
import os
import stat
import sys
from collections.abc import Sequence
from pathlib import Path

from agent_airlock import code

MIB = 1024 * 1024
MAX_FILES = 1000
MAX_ENTRIES = 2000  # files and folders
MAX_FILE_BYTES = 16 * MIB
MAX_BYTES = 64 * MIB
HEADER = b"airlock-standin 1\n"
# The files, and for each a line of at most this length (a size and a path).
_LINE = 32 + code.MAX_PATH_CHARS
MAX_STREAM_BYTES = len(HEADER) + MAX_BYTES + MAX_FILES * _LINE

REASONS: dict[str, str] = {
    "not_a_folder": "the stand-in data are not a plain folder",
    "unreadable": "the stand-in folder cannot be read",
    "changed": "the stand-in folder changed while it was read",
    "empty": "the stand-in folder holds no file",
    "link": "there is a link in the stand-in folder",
    "not_regular": "there is something in the stand-in folder that is not a file or a folder",
    "hard_link": "a file in the stand-in folder has more than one hard link",
    "name_not_allowed": "a name in the stand-in folder is not plain",
    "case_collision": "two paths in the stand-in folder differ only in case",
    "too_many_files": "the stand-in folder holds too many files or folders",
    "file_too_large": "a file in the stand-in folder is too large",
    "too_large": "the stand-in folder holds too much in all",
    "bad_stream": "the stand-in data sent are not in their form",
    "write_failed": "the data folder could not be written",
}


class StandinError(Exception):
    """The message is a code of REASONS. No name or byte of the folder is ever part of it."""


def digest(stream: bytes) -> str:
    """The hash recorded for a preview: of the stream, so of every name and byte."""
    return hashlib.sha256(stream).hexdigest()


def _paths_problem(paths: Sequence[str]) -> str | None:
    """Why these relative paths cannot be written, or None. `/` separates the parts."""
    seen: dict[str, str] = {}  # lower case -> as written, of folders and files
    files: set[str] = set()
    for path in paths:
        parts = path.split("/")
        if len(path) > code.MAX_PATH_CHARS or not all(code.plain_name(part) for part in parts):
            return "name_not_allowed"
        for depth in range(1, len(parts) + 1):
            prefix = "/".join(parts[:depth])
            if seen.setdefault(prefix.lower(), prefix) != prefix:
                return "case_collision"
        files.add(path)
    if any("/".join(p.split("/")[:d]) in files for p in paths for d in range(1, p.count("/") + 1)):
        return "name_not_allowed"  # one path is both a file and a folder
    return "too_many_files" if len(seen) > MAX_ENTRIES else None


# --- packing -------------------------------------------------------------------------------


_CHUNK = 1 << 16


def _linked(info: os.stat_result) -> bool:
    """A symbolic link, or on Windows any reparse point (as `code.is_link`)."""
    reparse = getattr(info, "st_file_attributes", 0) & 0x400
    return stat.S_ISLNK(info.st_mode) or bool(reparse)


class _Tally:
    """What the walk has seen. Every refusal that needs only the facts of an entry is made
    here, before anything of it is read."""

    def __init__(self) -> None:
        self.entries = 0
        self.files = 0
        self.total = 0

    def folder(self, name: str, path: str, info: os.stat_result) -> bool:
        """True for a folder, False for a file that may be read."""
        self.entries += 1
        if self.entries > MAX_ENTRIES:
            raise StandinError("too_many_files")
        if not code.plain_name(name) or len(path) > code.MAX_PATH_CHARS:
            raise StandinError("name_not_allowed")
        if _linked(info):
            raise StandinError("link")
        if stat.S_ISDIR(info.st_mode):
            return True
        if not stat.S_ISREG(info.st_mode):
            raise StandinError("not_regular")
        if info.st_nlink > 1:
            raise StandinError("hard_link")
        if info.st_size > MAX_FILE_BYTES:
            raise StandinError("file_too_large")
        self.files += 1
        self.total += info.st_size
        if self.files > MAX_FILES:
            raise StandinError("too_many_files")
        if self.total > MAX_BYTES:
            raise StandinError("too_large")
        return False


def _read(fd: int, checked: os.stat_result) -> bytes:
    """The bytes of the open file, which must be the one `lstat` saw, with that size."""
    opened = os.fstat(fd)
    same = stat.S_ISREG(opened.st_mode) and os.path.samestat(opened, checked)
    if not same or opened.st_nlink > 1:
        raise StandinError("changed")
    chunks: list[bytes] = []
    left = checked.st_size + 1  # one more, to see a file that grew
    while left > 0 and (chunk := os.read(fd, min(_CHUNK, left))):
        chunks.append(chunk)
        left -= len(chunk)
    data = b"".join(chunks)
    if len(data) != checked.st_size:
        raise StandinError("changed")
    return data


if sys.platform == "win32":
    import ctypes
    import msvcrt
    from ctypes import wintypes

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    ]  # fmt: skip
    _kernel32.CreateFileW.restype = wintypes.HANDLE
    _kernel32.GetFinalPathNameByHandleW.argtypes = [
        wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD,
    ]  # fmt: skip
    _kernel32.GetFinalPathNameByHandleW.restype = wintypes.DWORD
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

    def _handle(path: str) -> int:
        """A handle for reading. A link at the last part is opened itself, not followed."""
        # GENERIC_READ; share read, write, delete; OPEN_EXISTING; OPEN_REPARSE_POINT and
        # BACKUP_SEMANTICS (needed for a folder).
        handle = _kernel32.CreateFileW(path, 0x80000000, 7, None, 3, 0x02200000, None)
        if handle is None or handle == wintypes.HANDLE(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        return int(handle)

    def _final_path(handle: int) -> str:
        buffer = ctypes.create_unicode_buffer(32768)
        length = _kernel32.GetFinalPathNameByHandleW(handle, buffer, len(buffer), 0)
        if not 0 < length < len(buffer):
            raise ctypes.WinError(ctypes.get_last_error())
        return buffer.value

    def _open_file(place: str, expected: str) -> int:
        """A descriptor of the file at `place`, only if it really lies at `expected`."""
        try:
            handle = _handle(place)
        except PermissionError:
            raise StandinError("unreadable") from None
        except OSError:
            raise StandinError("changed") from None
        try:
            if _final_path(handle) != expected:
                raise StandinError("changed")  # a folder on the way became a link
            return msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
        except BaseException:
            _kernel32.CloseHandle(handle)
            raise

    def _walk(top: Path) -> list[tuple[str, bytes]]:
        """Every file below `top` as (relative path, bytes)."""
        handle = _handle(str(top))
        try:
            real = _final_path(handle).rstrip("\\")
        finally:
            _kernel32.CloseHandle(handle)
        found: list[tuple[str, bytes]] = []
        tally = _Tally()
        todo = [("", real + "\\")]
        while todo:
            prefix, folder = todo.pop()
            with os.scandir(folder) as items:
                for item in items:
                    path = prefix + item.name
                    expected = real + "\\" + path.replace("/", "\\")
                    seen = os.lstat(item.path)  # only to tell a folder or a link from a file
                    if stat.S_ISDIR(seen.st_mode) or _linked(seen):
                        tally.folder(item.name, path, seen)  # refuses a link
                        todo.append((path + "/", expected))
                        continue
                    fd = _open_file(expected, expected)
                    try:
                        # The facts of what is open: the path may have led elsewhere for `lstat`.
                        info = os.fstat(fd)
                        if tally.folder(item.name, path, info):
                            raise StandinError("changed")
                        data = _read(fd, info)
                        # The count first: with one name left, the path asked after it says
                        # whether that name is the one inside. A removed name is reported as
                        # removed.
                        links = os.fstat(fd).st_nlink
                        if links != 1 or _final_path(msvcrt.get_osfhandle(fd)) != expected:
                            raise StandinError("changed")
                        found.append((path, data))
                    finally:
                        os.close(fd)
        return found

else:

    def _open_at(name: str, parent: int, flags: int) -> int:
        """Open `name` in the folder `parent`, without following a link."""
        try:
            return os.open(name, flags | os.O_NOFOLLOW, dir_fd=parent)
        except PermissionError:
            raise StandinError("unreadable") from None
        except OSError:
            raise StandinError("changed") from None

    def _walk_folder(fd: int, prefix: str, found: list[tuple[str, bytes]], tally: _Tally) -> None:
        with os.scandir(fd) as items:
            for item in items:
                info = os.stat(item.name, dir_fd=fd, follow_symlinks=False)
                path = prefix + item.name
                if tally.folder(item.name, path, info):
                    child = _open_at(item.name, fd, os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        if not os.path.samestat(os.fstat(child), info):
                            raise StandinError("changed")
                        _walk_folder(child, path + "/", found, tally)
                    finally:
                        os.close(child)
                    continue
                child = _open_at(item.name, fd, os.O_RDONLY | os.O_NONBLOCK)
                try:
                    found.append((path, _read(child, info)))
                finally:
                    os.close(child)

    def _walk(top: Path) -> list[tuple[str, bytes]]:
        """Every file below `top` as (relative path, bytes)."""
        found: list[tuple[str, bytes]] = []
        fd = os.open(top, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            _walk_folder(fd, "", found, _Tally())
        finally:
            os.close(fd)
        return found


def pack(folder: Path) -> bytes:
    """The stream of the files of `folder`. Raises StandinError."""
    try:
        if not folder.is_dir() or code.is_link(folder):
            raise StandinError("not_a_folder")
        found = _walk(folder)
    except OSError:
        raise StandinError("unreadable") from None
    return stream_of(found)


def stream_of(files: Sequence[tuple[str, bytes]]) -> bytes:
    """The stream of these files, each (path with `/`, bytes). The limits of number and size are
    the caller's to check before it holds the content; `parse` checks them again."""
    found = sorted(files)
    if not found:
        raise StandinError("empty")
    problem = _paths_problem([path for path, _ in found])
    if problem is not None:
        raise StandinError(problem)
    parts = [HEADER]
    for path, data in found:
        parts.append(f"{len(data)} {path}\n".encode("ascii"))
        parts.append(data)
    return b"".join(parts)


# --- receiving -----------------------------------------------------------------------------


def parse(stream: bytes) -> list[tuple[str, int, int]]:
    """The files of a stream as (path, start, size), after checking all of it: the exact form,
    the order, the limits and the names. Raises StandinError."""
    if len(stream) > MAX_STREAM_BYTES:
        raise StandinError("too_large")
    if not stream.startswith(HEADER):
        raise StandinError("bad_stream")
    found: list[tuple[str, int, int]] = []
    at = len(HEADER)
    total = 0
    while at < len(stream):
        end = stream.find(b"\n", at, at + _LINE)
        if end < 0:
            raise StandinError("bad_stream")
        size_text, space, raw = stream[at:end].partition(b" ")
        canonical = size_text.isdigit() and (size_text == b"0" or not size_text.startswith(b"0"))
        if not space or not canonical or len(size_text) > 10 or not raw.isascii():
            raise StandinError("bad_stream")
        size = int(size_text)
        path = raw.decode("ascii")
        if found and path <= found[-1][0]:
            raise StandinError("bad_stream")  # in order, each path once
        if size > MAX_FILE_BYTES:
            raise StandinError("file_too_large")
        total += size
        if len(found) >= MAX_FILES:
            raise StandinError("too_many_files")
        if total > MAX_BYTES:
            raise StandinError("too_large")
        at = end + 1 + size
        if at > len(stream):
            raise StandinError("bad_stream")
        found.append((path, end + 1, size))
    if not found:
        raise StandinError("empty")
    problem = _paths_problem([path for path, _, _ in found])
    if problem is not None:
        raise StandinError(problem)
    return found


def write(stream: bytes, target: Path) -> None:
    """Check the stream and write its files into the new folder `target`, read-only (files 0400,
    folders 0500). Nothing is written before all of it is checked. Raises StandinError."""
    found = parse(stream)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        os.mkdir(target, 0o700)
        folders = {target}
        for path, start, size in found:
            parts = path.split("/")
            place = target
            for part in parts[:-1]:
                place = place / part
                if place not in folders:
                    os.mkdir(place, 0o700)
                    folders.add(place)
            with open(os.open(place / parts[-1], flags, 0o600), "wb") as out:
                out.write(memoryview(stream)[start : start + size])
            os.chmod(place / parts[-1], 0o400)
        for folder in sorted(folders, key=lambda f: len(f.parts), reverse=True):
            os.chmod(folder, 0o500)
    except OSError:
        raise StandinError("write_failed") from None


__all__ = ["REASONS", "StandinError", "digest", "pack", "parse", "stream_of", "write"]
