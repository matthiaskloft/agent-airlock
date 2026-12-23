"""The stand-in data of a preview: from a folder to a folder (docs/formats.md, section 12.2).

The data are invented; nothing here can tell invented data from real data. `pack` turns a folder
into a byte stream on the owner's side, `write` checks the stream again on the runner host and
writes the files itself into a new folder. The hash of the stream covers every name and byte.
"""

from __future__ import annotations

import hashlib
import os
import stat
from collections.abc import Sequence
from pathlib import Path

from agent_airlock import code
from agent_airlock.files import ReadError, read_limited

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


_Found = tuple[str, Path, os.stat_result]


def _walk(top: Path) -> tuple[list[_Found], list[tuple[Path, os.stat_result]]]:
    """Every file below `top` as (relative path, place, `lstat`), by path, and every folder
    with its `lstat`. Count and sizes are refused here, before anything of a file is read."""
    found: list[_Found] = []
    folders = [(top, os.lstat(top))]
    entries = 0
    total = 0
    todo: list[tuple[str, Path]] = [("", top)]
    while todo:
        prefix, folder = todo.pop()
        with os.scandir(folder) as items:
            for item in items:
                entries += 1
                if entries > MAX_ENTRIES:
                    raise StandinError("too_many_files")
                if not code.plain_name(item.name):
                    raise StandinError("name_not_allowed")
                if code.is_link(item.path):
                    raise StandinError("link")
                # lstat, not the entry's cached data: that has no link count on Windows.
                info = os.lstat(item.path)
                path = prefix + item.name
                if len(path) > code.MAX_PATH_CHARS:
                    raise StandinError("name_not_allowed")
                if stat.S_ISDIR(info.st_mode):
                    folders.append((Path(item.path), info))
                    todo.append((path + "/", Path(item.path)))
                    continue
                if not stat.S_ISREG(info.st_mode):
                    raise StandinError("not_regular")
                if info.st_nlink > 1:
                    raise StandinError("hard_link")
                if info.st_size > MAX_FILE_BYTES:
                    raise StandinError("file_too_large")
                total += info.st_size
                if len(found) >= MAX_FILES:
                    raise StandinError("too_many_files")
                if total > MAX_BYTES:
                    raise StandinError("too_large")
                found.append((path, Path(item.path), info))
    return sorted(found, key=lambda f: f[0]), folders


def _unchanged(folders: list[tuple[Path, os.stat_result]]) -> bool:
    """Each folder is still the one that was listed, and no link."""
    return all(
        not code.is_link(place) and os.path.samestat(os.lstat(place), before)
        for place, before in folders
    )


def pack(folder: Path) -> bytes:
    """The stream of the files of `folder`. Raises StandinError."""
    try:
        if not folder.is_dir() or code.is_link(folder):
            raise StandinError("not_a_folder")
        found, folders = _walk(folder)
    except OSError:
        raise StandinError("unreadable") from None
    if not found:
        raise StandinError("empty")
    problem = _paths_problem([path for path, _, _ in found])
    if problem is not None:
        raise StandinError(problem)
    parts = [HEADER]
    for path, place, info in found:
        try:
            # Bound to what the walk checked: a file or a parent swapped for a link since then
            # opens another file. One that grew is refused too.
            data = read_limited(place, info.st_size, same=info)
        except ReadError:
            raise StandinError("changed") from None
        parts.append(f"{len(data)} {path}\n".encode("ascii"))
        parts.append(data)
    try:
        if not _unchanged(folders):
            raise StandinError("changed")
    except OSError:
        raise StandinError("changed") from None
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


__all__ = ["REASONS", "StandinError", "digest", "pack", "parse", "write"]
