"""The runner host's fixed place for the ledger, the shapes to approve, the project files they
were shown under and the settings of each approval (docs/formats.md, section 9.1),
and the check that only the calling user can write there.

The check is about ownership and mode, not only location: the folders above are root's and
writable by root alone, the folder itself and the ledger are the calling user's and closed to
everyone else. It is made whenever a command is given the fixed ledger or keeps a shape; a ledger
anywhere else (the self-test's temporary one) is the caller's own affair and is not checked.
"""

from __future__ import annotations

import os
import stat
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path, PurePosixPath

from agent_airlock.pins import Stat, folders_above, folders_problem

LEDGER_DIR = "/var/lib/airlock"
LEDGER_PATH = LEDGER_DIR + "/ledger.jsonl"
SHAPES_DIR = LEDGER_DIR + "/shapes"
PROJECTS_DIR = LEDGER_DIR + "/projects"  # project files as sent, each under its own hash
APPROVED_DIR = LEDGER_DIR + "/approved"  # the settings of each approval, readable
KEPT_DIRS = (SHAPES_DIR, PROJECTS_DIR, APPROVED_DIR)
# The parent of the folders a run's code is written to (agent_airlock/code.py). On disk, so that
# an interrupted call's leftover is found and removed by the next one.
CODE_DIR = LEDGER_DIR + "/code"
DATA_DIR = LEDGER_DIR + "/data"  # the same for the stand-in data of a preview

# Every reason the fixed place is refused, in words. The codes of the folders above it are
# those of the pins file.
REASONS = {
    "missing": "the folder does not exist (install or provision makes it)",
    "unreadable": "the folder or the file cannot be examined",
    "folder_is_not_a_plain_folder": "a folder above it is a link or not a folder",
    "folder_owner_is_not_root": "a folder above it is not root's",
    "folder_others_can_write": "an account other than root may write a folder above it",
    "own_folder_is_not_a_plain_folder": "the folder is a link or not a folder",
    "own_folder_is_not_yours": "the folder does not belong to the user running this command",
    "own_folder_open_to_others": "another account may read or write the folder",
    "file_is_not_a_regular_file": "the ledger or lock file is a link or not a regular file",
    "file_is_not_yours": "the ledger or lock file is not owned by the user running this command",
    "file_open_to_others": "another account may read or write the ledger or lock file",
}
_OTHERS = stat.S_IRWXG | stat.S_IRWXO


class ZoneError(Exception):
    """The fixed place is not used. The message is one of the codes in REASONS."""


def shape_path(digest: str) -> str:
    """Where a shape is kept: under its own hash, so that no caller chooses a name."""
    return f"{SHAPES_DIR}/{digest}.shape"


def project_path(digest: str) -> str:
    """Where a project's file is kept, as sent from Windows: under its own hash."""
    return f"{PROJECTS_DIR}/{digest}.toml"


def approved_path(digest: str) -> str:
    """Where the settings of an approval are kept: under its binding hash."""
    return f"{APPROVED_DIR}/{digest}.json"


def problem(
    above: Sequence[Stat], own: Sequence[Stat], file: Stat | None, *, uid: int, root: int = 0
) -> str | None:
    """Why the place is not the calling user's alone, or None. `above` are the folders over it
    from `/` down, `own` its folders, `file` the ledger if it exists; each as lstat saw it."""
    code = folders_problem(above, owner=root)
    if code is not None:
        return code
    for folder in own:
        if not stat.S_ISDIR(folder.st_mode):
            return "own_folder_is_not_a_plain_folder"
        if folder.st_uid != uid:
            return "own_folder_is_not_yours"
        if folder.st_mode & _OTHERS:
            return "own_folder_open_to_others"
    if file is None:
        return None
    if not stat.S_ISREG(file.st_mode):
        return "file_is_not_a_regular_file"
    if file.st_uid != uid:
        return "file_is_not_yours"
    if file.st_mode & _OTHERS:
        return "file_open_to_others"
    return None


def check_place(
    path: str, *, uid: int, base: str = LEDGER_DIR, top: str = "/", root: int = 0
) -> None:
    """Refuse `path` (a file below `base`) unless its place is `uid`'s alone. The file itself
    may be missing. Raises ZoneError. `base`, `top` and `root` differ only in tests."""
    folders = folders_above(path, top)
    split = folders.index(base)
    try:
        stats = [os.lstat(folder) for folder in folders]
    except FileNotFoundError:
        raise ZoneError("missing") from None
    except OSError:
        raise ZoneError("unreadable") from None
    file: Stat | None
    try:
        file = os.lstat(path)
    except FileNotFoundError:
        file = None
    except OSError:
        raise ZoneError("unreadable") from None
    code = problem(stats[:split], stats[split:], file, uid=uid, root=root)
    if code is not None:
        raise ZoneError(code)


def _uid() -> int:
    if sys.platform == "win32":
        raise ZoneError("unreadable")  # the place exists on the runner host only
    return os.geteuid()


def is_ledger(path: Path) -> bool:
    """`path` is the fixed ledger, written as the launcher writes it."""
    return PurePosixPath(path.as_posix()) == PurePosixPath(LEDGER_PATH)


def check_ledger(path: Path) -> None:
    """Before the fixed ledger is read or written: its place must be the caller's alone."""
    if is_ledger(path):
        check_place(LEDGER_PATH, uid=_uid())


def write_whole(folder: str, name: str, data: bytes) -> None:
    """Write `data` as `folder/name`, whole or not at all. A file of that name can only be the
    same (the name is a hash) or a damaged one, so it is replaced."""
    handle, part = tempfile.mkstemp(dir=folder, prefix=".part-")  # mode 0600
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(part, f"{folder}/{name}")
    except OSError:
        Path(part).unlink(missing_ok=True)
        raise


def keep(path: str, data: bytes) -> None:
    """Keep a file at `path`, one of the paths above, for a later command. Raises ZoneError or
    OSError."""
    check_place(path, uid=_uid())
    folder, name = path.rsplit("/", 1)
    write_whole(folder, name, data)


def check_code_dir(*, base: str = LEDGER_DIR, top: str = "/", root: int = 0) -> None:
    """Before a code folder is made: CODE_DIR and the folders over it must be the caller's alone,
    and so its lock file, if there is one. Raises ZoneError. `base`, `top` and `root` differ
    only in tests."""
    folder = base + CODE_DIR.removeprefix(LEDGER_DIR)
    check_place(folder + "/.lock", uid=_uid(), base=base, top=top, root=root)


def check_data_dir(*, base: str = LEDGER_DIR, top: str = "/", root: int = 0) -> None:
    """The same for DATA_DIR, before a data folder is made. Raises ZoneError."""
    folder = base + DATA_DIR.removeprefix(LEDGER_DIR)
    check_place(folder + "/.lock", uid=_uid(), base=base, top=top, root=root)


def kept_project(path: Path) -> bool:
    """`path` is a project's file in the fixed folder, as the launcher on Windows names it."""
    return PurePosixPath(path.as_posix()).parent == PurePosixPath(PROJECTS_DIR)


def check_kept(path: Path) -> None:
    """Before a kept file is read: its place must be the caller's alone. Raises ZoneError."""
    check_place(path.as_posix(), uid=_uid())
