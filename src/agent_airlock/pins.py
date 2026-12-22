"""The owner's pins file (docs/formats.md, section 1.1): the hashes `install` trusts.

The distribution image and the kit's wheel are pinned here, not in the project's `airlock.toml`,
which an agent may edit. The file lives outside every project, in one fixed place per host, and
is read only if no account but the administrator's could have written it: the kit looks at who
owns the file and every folder above it and at who may write them, not only at where it lies.
`airlock.toml` names which entry to use and nothing more.

- Linux (also inside the runner instance of a Windows host): LINUX_PATH, root's, mode 0644, in
  folders that are root's and not writable by group or others, up to `/`.
- Windows: `pins.toml` in the folder `agent-airlock` of the machine's program-data folder
  (hosts/windows_pins.py): owned by Administrators or SYSTEM, and no other account may write.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
import stat
import sys
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Protocol

LINUX_DIR = "/etc/agent-airlock"
FILE_NAME = "pins.toml"
LINUX_PATH = LINUX_DIR + "/" + FILE_NAME
# The pins file is refused above this size, before it is parsed.
MAX_PINS_BYTES = 64 * 1024

NAME_PATTERN = "[a-z0-9][a-z0-9._-]{0,63}"
# https only, a plain lower-case host name, no user part, no query, no fragment and no %
# (a printed download line must mean the same in cmd.exe and PowerShell).
URL_PATTERN = (
    "https://[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?(?::[1-9][0-9]{0,4})?/[A-Za-z0-9._~/+-]{1,1000}"
)
HEX64_PATTERN = "[0-9a-f]{64}"
# A pure-Python wheel of this kit, as built by `uv build`; no path part.
WHEEL_PATTERN = "agent_airlock-[0-9][0-9A-Za-z.+]{0,40}-py3-none-any[.]whl"
# Most entries of each kind: bounds what a dry run prints.
MAX_ENTRIES = 32


class PinsError(Exception):
    """The pins file is missing, could have been written by another account, or is not valid.
    The message is a fixed code from this module, never file content."""


@dataclass(frozen=True)
class ImagePin:
    """A distribution image `install` may create the instances from."""

    name: str
    url: str
    sha256: str
    checksums: str  # the vendor's own list of hashes, for the owner to compare against


@dataclass(frozen=True)
class KitPin:
    """A wheel of this kit that provisioning may install in the runner host."""

    name: str
    wheel: str
    sha256: str


@dataclass(frozen=True)
class Pins:
    images: tuple[ImagePin, ...] = ()
    kits: tuple[KitPin, ...] = ()

    def image(self, name: str | None) -> ImagePin | None:
        return next((p for p in self.images if p.name == name), None)

    def kit(self, name: str | None) -> KitPin | None:
        return next((p for p in self.kits if p.name == name), None)


def _entries(data: dict[str, Any], key: str, keys: tuple[str, ...]) -> list[tuple[str, ...]]:
    """The entries of [image] or [kit]: each a table named by NAME_PATTERN with exactly `keys`,
    every value a string. Returns (name, *values in the order of keys)."""
    table = data.get(key, {})
    if type(table) is not dict or len(table) > MAX_ENTRIES:
        raise PinsError("not_valid")
    found = []
    for name, entry in table.items():
        if re.fullmatch(NAME_PATTERN, name, re.ASCII) is None:
            raise PinsError("not_valid")
        if type(entry) is not dict or set(entry) != set(keys):
            raise PinsError("not_valid")
        if any(type(entry[k]) is not str for k in keys):
            raise PinsError("not_valid")
        found.append((name, *(entry[k] for k in keys)))
    return found


def _match(pattern: str, value: str) -> str:
    if re.fullmatch(pattern, value, re.ASCII) is None:
        raise PinsError("not_valid")
    return value


def parse_pins(data: bytes) -> Pins:
    """Parse and validate the bytes of a pins file. Raises PinsError."""
    if type(data) is not bytes:
        raise PinsError("not_valid")
    if len(data) > MAX_PINS_BYTES:
        raise PinsError("too_large")
    try:
        parsed = tomllib.loads(data.decode("utf-8", errors="strict"))
    except (ValueError, RecursionError):  # not UTF-8, not TOML, a huge number, deep nesting
        raise PinsError("not_valid") from None
    if set(parsed) - {"image", "kit"}:
        raise PinsError("not_valid")
    images = tuple(
        ImagePin(name, _match(URL_PATTERN, url), _match(HEX64_PATTERN, sha), _match(URL_PATTERN, c))
        for name, url, sha, c in _entries(parsed, "image", ("url", "sha256", "checksums"))
    )
    kits = tuple(
        KitPin(name, _match(WHEEL_PATTERN, wheel), _match(HEX64_PATTERN, sha))
        for name, wheel, sha in _entries(parsed, "kit", ("wheel", "sha256"))
    )
    return Pins(images, kits)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Stat(Protocol):
    """The two fields of `os.stat_result` the check reads."""

    @property
    def st_mode(self) -> int: ...
    @property
    def st_uid(self) -> int: ...


# Write permission of the group or of others. A POSIX access list that lets a named user write
# shows in the group bits (they hold the list's mask), so it is covered.
LOOSE = stat.S_IWGRP | stat.S_IWOTH


def folders_problem(folders: Sequence[Stat], *, owner: int = 0) -> str | None:
    """Why one of these folders (as lstat saw them) is not the administrator's alone, or None."""
    for folder in folders:
        if not stat.S_ISDIR(folder.st_mode):
            return "folder_is_not_a_plain_folder"
        if folder.st_uid != owner:
            return "folder_owner_is_not_root"
        if folder.st_mode & LOOSE:
            return "folder_others_can_write"
    return None


def posix_problem(folders: Sequence[Stat], file: Stat, *, owner: int = 0) -> str | None:
    """Why a pins file is not the administrator's alone, or None. `folders` are the folders
    above it from the top down, each as lstat saw it (so a symbolic link is not a folder);
    `file` is the opened file itself."""
    problem = folders_problem(folders, owner=owner)
    if problem is not None:
        return problem
    if not stat.S_ISREG(file.st_mode):
        return "not_a_regular_file"
    if file.st_uid != owner:
        return "owner_is_not_root"
    if file.st_mode & LOOSE:
        return "others_can_write"
    return None


def folders_above(path: str, top: str = "/") -> list[str]:
    """Every folder from `top` down to the one holding `path`. Both are absolute, normal POSIX
    paths, and `path` lies below `top`."""
    top = top.rstrip("/")
    parts = path[len(top) :].strip("/").split("/")[:-1]
    chain = [top or "/"]
    for part in parts:
        chain.append(chain[-1].rstrip("/") + "/" + part)
    return chain


def read_posix(path: str = LINUX_PATH, *, owner: int = 0, top: str = "/") -> bytes:
    """The bytes of the pins file at `path`, only if it and every folder from `top` down are
    `owner`'s and not writable by anyone else. The file is opened once, without following a
    link, and checked and read through that one descriptor. Raises PinsError.

    `owner` and `top` are root and `/` except in tests, which have no root."""
    folders = []
    for folder in folders_above(path, top):
        try:
            folders.append(os.lstat(folder))
        except FileNotFoundError:
            raise PinsError("missing") from None
        except OSError:
            raise PinsError("unreadable") from None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        raise PinsError("missing") from None
    except OSError:  # a symbolic link (ELOOP), or no permission
        raise PinsError("not_a_regular_file" if os.path.islink(path) else "unreadable") from None
    try:
        problem = posix_problem(folders, os.fstat(fd), owner=owner)
        if problem is not None:
            raise PinsError(problem)
        with os.fdopen(os.dup(fd), "rb") as stream:
            data = stream.read(MAX_PINS_BYTES + 1)
    except OSError:
        raise PinsError("unreadable") from None
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)
    if len(data) > MAX_PINS_BYTES:
        raise PinsError("too_large")
    return data


def place_problem(path: str = LINUX_PATH, *, owner: int = 0, top: str = "/") -> str | None:
    """Before the file is created: why a folder that already exists above its place is not the
    administrator's alone, or None. Folders that do not exist yet are not looked at."""
    folders = []
    for folder in folders_above(path, top):
        try:
            folders.append(os.lstat(folder))
        except FileNotFoundError:
            break
        except OSError:
            return "unreadable"
    return folders_problem(folders, owner=owner)


# The owner's other file in the same folder, under the same checks (agent_airlock/owner.py).
OWNER_FILE_NAME = "owner.toml"


def trusted_path(name: str = FILE_NAME) -> str:
    """Where this host's pins file lies, or the owner's other file. Raises PinsError if the
    place cannot be named."""
    if sys.platform == "win32":
        from agent_airlock.hosts import windows_pins

        return windows_pins.pins_path(name)
    return LINUX_DIR + "/" + name


def read_trusted(name: str = FILE_NAME) -> bytes:
    """The bytes of that file, only if no account but the administrator's could have written
    it. Raises PinsError with the reason."""
    if sys.platform == "win32":
        from agent_airlock.hosts import windows_pins

        return windows_pins.read(name)
    return read_posix(LINUX_DIR + "/" + name)


def write_attempt(path: str) -> str:
    """Try what the pins file rules out: open it for writing as the calling user. Nothing is
    written either way. Returns `refused`, `opened` or `not_attempted` (root: every file opens
    for root, so the attempt would show nothing; Windows: the owner's window may be elevated)."""
    if sys.platform == "win32":
        return "not_attempted"
    if os.geteuid() == 0:
        return "not_attempted"
    try:
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0))
    except PermissionError:
        return "refused"
    except OSError:
        return "not_attempted"
    os.close(fd)
    return "opened"


@dataclass(frozen=True)
class Ace:
    """One entry of a Windows access list, as read from the file's security descriptor."""

    kind: int  # 0 allows, 1 denies; any other kind is not understood
    flags: int
    mask: int
    sid: str


@dataclass(frozen=True)
class Security:
    """Who owns a Windows file or folder and who may do what with it."""

    owner: str  # a SID in its string form
    aces: tuple[Ace, ...] | None  # None: no access list, which lets everyone do everything
    directory: bool
    reparse: bool  # a link or junction


# Administrators (the group) and SYSTEM. Well-known SIDs, the same on every Windows.
ADMIN_SIDS = frozenset({"S-1-5-32-544", "S-1-5-18"})
# TrustedInstaller, which owns folders of Windows itself; accepted for the folder above only.
TRUSTED_INSTALLER = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
ACE_ALLOW = 0
ACE_DENY = 1
ACE_INHERIT_ONLY = 0x08
# Everything another account may hold on the pins file and its folder: read, list, traverse.
# Any other bit (write, append, delete, change the access list or the owner, a generic write
# or all) is a way to change the pins.
READ_MASK = 0x001200A9 | 0x80000000 | 0x20000000
# On the folder above: the rights that let an account remove or replace the pins folder (delete
# a child, delete, change the access list or the owner, generic all). Creating new files beside
# it, which Windows lets every user do there, changes nothing in the pins folder.
REPLACE_MASK = 0x40 | 0x00010000 | 0x00040000 | 0x00080000 | 0x10000000


def windows_problem(security: Security, role: str) -> str | None:
    """Why a Windows file (`role` file), the folder holding it (folder) or the folder above
    that (parent) lets an account other than the administrator's change the pins, or None."""
    is_file = role == "file"
    if security.reparse or security.directory == is_file:
        return "not_a_regular_file" if is_file else "folder_is_not_a_plain_folder"
    if security.aces is None:
        return "no_access_list"
    if any(ace.kind not in (ACE_ALLOW, ACE_DENY) for ace in security.aces):
        return "access_list_not_understood"
    allowed = [ace for ace in security.aces if ace.kind == ACE_ALLOW]
    if role == "parent":
        trusted = ADMIN_SIDS | {TRUSTED_INSTALLER}
        if security.owner not in trusted or any(
            ace.sid not in trusted and not ace.flags & ACE_INHERIT_ONLY and ace.mask & REPLACE_MASK
            for ace in allowed
        ):
            return "parent_lets_others_replace"
        return None
    if security.owner not in ADMIN_SIDS:
        return "owner_is_not_administrators" if is_file else "folder_owner_is_not_administrators"
    if any(ace.sid not in ADMIN_SIDS and ace.mask & ~READ_MASK for ace in allowed):
        return "others_can_write" if is_file else "folder_others_can_write"
    return None


# What each refusal means, for the person reading it. Keys are the codes of this module and of
# hosts/windows_pins.py; the text is fixed.
REASONS = {
    "missing": "there is no pins file yet (`airlock pins --from <draft>` creates it)",
    "unreadable": "the pins file or a folder above it cannot be read",
    "too_large": "the pins file is larger than 64 KiB",
    "not_valid": "the pins file is not a valid pins file (docs/formats.md, section 1.1)",
    "not_a_regular_file": "the pins file is a link or not a regular file",
    "owner_is_not_root": "the pins file is not root's",
    "others_can_write": "an account other than the administrator's may write the pins file",
    "folder_is_not_a_plain_folder": "a folder above the pins file is a link or not a folder",
    "folder_owner_is_not_root": "a folder above the pins file is not root's",
    "folder_others_can_write": (
        "an account other than the administrator's may write a folder above the pins file"
    ),
    "owner_is_not_administrators": "the pins file is not owned by Administrators or SYSTEM",
    "folder_owner_is_not_administrators": (
        "the pins folder is not owned by Administrators or SYSTEM"
    ),
    "no_access_list": "the pins file or its folder has no access list: everyone may write",
    "access_list_not_understood": (
        "the access list of the pins file or its folder holds an entry of a kind the kit does"
        " not know; it is not trusted"
    ),
    "parent_lets_others_replace": (
        "the program-data folder lets an account other than the administrator's remove or"
        " replace the pins folder"
    ),
    "no_program_data": "Windows did not name the machine's program-data folder",
    "not_elevated": (
        "the pins file can only be created from an elevated (Administrator) window; nothing"
        " was written"
    ),
    "exists": "something is already at the place of the pins file; nothing is overwritten",
    "not_created": "the pins file could not be created",
}


def reason(code: str, name: str = FILE_NAME) -> str:
    text = REASONS.get(code, "the pins file could not be checked")
    if name == OWNER_FILE_NAME:
        text = OWNER_REASONS.get(code, text.replace("pins file", "owner settings file"))
        text = text.replace("pins folder", "folder of the owner's files")
    return text


# Where the words above would mislead for the owner settings file.
OWNER_REASONS = {
    "missing": (
        "there is no owner settings file yet (`airlock settings --from <draft>` creates it);"
        " nothing is assumed in its place"
    ),
    "not_valid": "the owner settings file is not valid (docs/formats.md, section 1.2)",
}
