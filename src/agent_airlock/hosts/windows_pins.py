"""The pins file on Windows: where it lies, who owns it and who may write it, and how it is
created (agent_airlock/pins.py has the format and the judgement; docs/install-windows.md).

Everything here asks Windows itself through its own interfaces and reads structured answers:
the program-data folder from the known-folder table (not from an environment variable, which
the caller's session sets), the owner and the access list from the security descriptor of the
opened file. Nothing is parsed from a program's printed text, and no program is started.

The file is opened once; its owner and access list are read from that handle, and so are its
bytes: what is judged is what is read.
"""

from __future__ import annotations

import ctypes
import struct
import sys
from ctypes import POINTER, byref, c_int, c_ubyte, c_uint16, c_uint32, c_void_p, c_wchar_p
from typing import Any

from agent_airlock.pins import (
    FILE_NAME,
    MAX_PINS_BYTES,
    Ace,
    PinsError,
    Security,
    windows_problem,
)

FOLDER_NAME = "agent-airlock"
# What `create` gives the folder and the file: owner and group Administrators; an access list
# that inherits nothing from above (P); full access for Administrators (BA) and SYSTEM (SY);
# read and execute (0x1200a9) for Users (BU), so that the owner's ordinary window and the kit
# can read the pins. The folder's entries are inherited by what is made in it (OICI).
FOLDER_SDDL = "O:BAG:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)"
FILE_SDDL = "O:BAG:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x1200a9;;;BU)"
ACCESS_IN_WORDS = (
    "owner: Administrators. May write: Administrators and SYSTEM. May read: Users."
    " Nothing is inherited from the folder above."
)

_GENERIC_READ = 0x80000000
_GENERIC_WRITE = 0x40000000
_READ_CONTROL = 0x00020000
_SYNCHRONIZE = 0x00100000
_FILE_READ_ATTRIBUTES = 0x80
_SHARE_READ = 1
_SHARE_ALL = 7
_CREATE_NEW = 1
_REPLACE_EXISTING = 1
_WRITE_THROUGH = 8
_OPEN_EXISTING = 3
_ATTRIBUTE_NORMAL = 0x80
_BACKUP_SEMANTICS = 0x02000000  # needed to open a folder
_OPEN_REPARSE_POINT = 0x00200000  # open a link itself, never what it points at
_ATTRIBUTE_DIRECTORY = 0x10
_ATTRIBUTE_REPARSE_POINT = 0x400
_SE_FILE_OBJECT = 1
_OWNER_AND_DACL = 0x1 | 0x4
_NOT_FOUND = (2, 3)  # ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND
_EXISTS = (80, 183)  # ERROR_FILE_EXISTS, ERROR_ALREADY_EXISTS
# ERROR_ACCESS_DENIED, ERROR_PRIVILEGE_NOT_HELD, ERROR_INVALID_OWNER: what Windows answers when
# a window that is not elevated tries to make something owned by Administrators.
_NOT_ELEVATED = (5, 1314, 1307)


class _Guid(ctypes.Structure):
    _fields_ = (("a", c_uint32), ("b", c_uint16), ("c", c_uint16), ("d", c_ubyte * 8))


class _FileInfo(ctypes.Structure):  # BY_HANDLE_FILE_INFORMATION; a FILETIME is two DWORDs
    _fields_ = (
        ("attributes", c_uint32),
        ("times", c_uint32 * 6),
        ("serial", c_uint32),
        ("size_high", c_uint32),
        ("size_low", c_uint32),
        ("links", c_uint32),
        ("index", c_uint32 * 2),
    )


class _SecurityAttributes(ctypes.Structure):
    _fields_ = (("length", c_uint32), ("descriptor", c_void_p), ("inherit", c_int))


# FOLDERID_ProgramData
_PROGRAM_DATA = (0x62AB5D82, 0xFDC1, 0x4DC3, (0xA9, 0xDD, 0x07, 0x0D, 0x1D, 0x49, 0x5D, 0x97))
_INVALID = c_void_p(-1).value


def _libraries() -> tuple[Any, Any]:
    """kernel32 and advapi32 with the argument types of every function used (handles and
    pointers are 64 bits wide; without the types ctypes would cut them to 32)."""
    if sys.platform != "win32":
        raise PinsError("no_program_data")
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    a = ctypes.WinDLL("advapi32", use_last_error=True)
    k.CreateFileW.argtypes = (
        c_wchar_p, c_uint32, c_uint32, c_void_p, c_uint32, c_uint32, c_void_p,
    )  # fmt: skip
    k.CreateFileW.restype = c_void_p
    k.CreateDirectoryW.argtypes = (c_wchar_p, c_void_p)
    k.CloseHandle.argtypes = (c_void_p,)
    k.GetFileInformationByHandle.argtypes = (c_void_p, POINTER(_FileInfo))
    k.ReadFile.argtypes = (c_void_p, c_void_p, c_uint32, POINTER(c_uint32), c_void_p)
    k.WriteFile.argtypes = (c_void_p, c_void_p, c_uint32, POINTER(c_uint32), c_void_p)
    k.FlushFileBuffers.argtypes = (c_void_p,)
    k.LocalFree.argtypes = (c_void_p,)
    k.LocalFree.restype = c_void_p
    a.GetSecurityInfo.argtypes = (
        c_void_p, c_uint32, c_uint32, POINTER(c_void_p), c_void_p, POINTER(c_void_p), c_void_p,
        POINTER(c_void_p),
    )  # fmt: skip
    a.GetSecurityInfo.restype = c_uint32
    a.ConvertSidToStringSidW.argtypes = (c_void_p, POINTER(c_void_p))
    a.GetAce.argtypes = (c_void_p, c_uint32, POINTER(c_void_p))
    a.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = (
        c_wchar_p, c_uint32, POINTER(c_void_p), c_void_p,
    )  # fmt: skip
    return k, a


def program_data() -> str:
    """The machine's program-data folder, as Windows' known-folder table names it."""
    if sys.platform != "win32":
        raise PinsError("no_program_data")
    shell = ctypes.WinDLL("shell32", use_last_error=True)
    ole = ctypes.WinDLL("ole32", use_last_error=True)
    shell.SHGetKnownFolderPath.argtypes = (POINTER(_Guid), c_uint32, c_void_p, POINTER(c_void_p))
    shell.SHGetKnownFolderPath.restype = c_uint32
    ole.CoTaskMemFree.argtypes = (c_void_p,)
    a, b, c, d = _PROGRAM_DATA
    guid = _Guid(a, b, c, (c_ubyte * 8)(*d))
    found = c_void_p()
    code = shell.SHGetKnownFolderPath(byref(guid), 0, None, byref(found))
    try:
        if code != 0 or not found.value:
            raise PinsError("no_program_data")
        path = ctypes.wstring_at(found.value)
    finally:
        ole.CoTaskMemFree(found)
    if not path or len(path) > 200:
        raise PinsError("no_program_data")
    return path.rstrip("\\")


def pins_folder() -> str:
    return program_data() + "\\" + FOLDER_NAME


def pins_path(name: str = FILE_NAME) -> str:
    return pins_folder() + "\\" + name


def _last_error() -> int:
    """The error code of the last call. Fails closed on another system."""
    if sys.platform != "win32":
        raise PinsError("unreadable")
    return ctypes.get_last_error()


def _open(k: Any, path: str, access: int, share: int) -> int:
    handle = k.CreateFileW(
        path, access, share, None, _OPEN_EXISTING, _BACKUP_SEMANTICS | _OPEN_REPARSE_POINT, None
    )
    if handle is None or handle == _INVALID:
        raise PinsError("missing" if _last_error() in _NOT_FOUND else "unreadable")
    return int(handle)


def _sid_text(k: Any, a: Any, sid: int | None) -> str:
    text = c_void_p()
    if not sid or not a.ConvertSidToStringSidW(sid, byref(text)) or not text.value:
        raise PinsError("unreadable")
    try:
        return ctypes.wstring_at(text.value)
    finally:
        k.LocalFree(text)


def _security(k: Any, a: Any, handle: int) -> Security:
    """Owner, access list and kind of an opened file or folder."""
    info = _FileInfo()
    if not k.GetFileInformationByHandle(handle, byref(info)):
        raise PinsError("unreadable")
    owner = c_void_p()
    dacl = c_void_p()
    descriptor = c_void_p()
    code = a.GetSecurityInfo(
        handle, _SE_FILE_OBJECT, _OWNER_AND_DACL, byref(owner), None, byref(dacl), None,
        byref(descriptor),
    )  # fmt: skip
    if code != 0 or not descriptor.value:
        raise PinsError("unreadable")
    try:
        aces: tuple[Ace, ...] | None = None
        if dacl.value:
            # ACL: revision, a spare byte, its size, the number of entries, a spare word.
            (count,) = struct.unpack_from("<H", ctypes.string_at(dacl.value, 8), 4)
            found = []
            for index in range(count):
                entry = c_void_p()
                if not a.GetAce(dacl, index, byref(entry)) or not entry.value:
                    raise PinsError("unreadable")
                # Every entry starts with its kind, flags and size. The two kinds the kit
                # understands go on with the rights and the SID; of any other kind only the
                # kind is kept, and the judgement refuses it.
                kind, flags, _size, mask = struct.unpack("<BBHI", ctypes.string_at(entry.value, 8))
                sid = _sid_text(k, a, entry.value + 8) if kind in (0, 1) else ""
                found.append(Ace(kind, flags, mask, sid))
            aces = tuple(found)
        return Security(
            owner=_sid_text(k, a, owner.value),
            aces=aces,
            directory=bool(info.attributes & _ATTRIBUTE_DIRECTORY),
            reparse=bool(info.attributes & _ATTRIBUTE_REPARSE_POINT),
        )
    finally:
        k.LocalFree(descriptor)


def security_of(path: str) -> Security:
    """Owner and access list of the file or folder at `path` (a link itself, not its target)."""
    k, a = _libraries()
    handle = _open(k, path, _READ_CONTROL | _FILE_READ_ATTRIBUTES | _SYNCHRONIZE, _SHARE_ALL)
    try:
        return _security(k, a, handle)
    finally:
        k.CloseHandle(handle)


def read_at(folder: str, parent: str | None, name: str = FILE_NAME) -> bytes:
    """The bytes of `pins.toml` (or the owner's other file, `name`) in `folder`, only if the
    file and the folder are the administrator's alone and `parent` (the folder above, None in
    tests) lets no one else replace the folder. Raises PinsError."""
    k, a = _libraries()
    for path, role in ((parent, "parent"), (folder, "folder")):
        if path is None:
            continue
        problem = windows_problem(security_of(path), role)
        if problem is not None:
            raise PinsError(problem)
    handle = _open(k, folder + "\\" + name, _GENERIC_READ, _SHARE_READ)
    try:
        problem = windows_problem(_security(k, a, handle), "file")
        if problem is not None:
            raise PinsError(problem)
        data = b""
        buffer = ctypes.create_string_buffer(1 << 16)
        got = c_uint32()
        while len(data) <= MAX_PINS_BYTES:
            if not k.ReadFile(handle, buffer, len(buffer), byref(got), None):
                raise PinsError("unreadable")
            if got.value == 0:
                break
            data += buffer.raw[: got.value]
    finally:
        k.CloseHandle(handle)
    if len(data) > MAX_PINS_BYTES:
        raise PinsError("too_large")
    return data


def read(name: str = FILE_NAME) -> bytes:
    """The bytes of this machine's pins file, or of the owner's other file, only if it is
    trusted. Raises PinsError."""
    parent = program_data()
    return read_at(parent + "\\" + FOLDER_NAME, parent, name)


def _attributes(k: Any, a: Any, sddl: str) -> tuple[_SecurityAttributes, c_void_p]:
    descriptor = c_void_p()
    if not a.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, byref(descriptor), None):
        raise PinsError("not_created")
    return _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), descriptor, 0), descriptor


def create_at(folder: str, data: bytes, name: str = FILE_NAME) -> None:
    """Create `folder` (if it is missing) and `pins.toml` (or `name`) in it, each born with its
    owner and access list (FOLDER_SDDL, FILE_SDDL): there is no moment at which either is open
    to another account. Never overwrites: an existing file is an error, and an existing folder
    is used only if it is already the administrator's alone. Raises PinsError; `not_elevated`
    when Windows refuses to make something owned by Administrators."""
    k, a = _libraries()
    attributes, descriptor = _attributes(k, a, FOLDER_SDDL)
    try:
        if not k.CreateDirectoryW(folder, byref(attributes)):
            error = _last_error()
            if error in _NOT_ELEVATED:
                raise PinsError("not_elevated")
            if error not in _EXISTS:
                raise PinsError("not_created")
            problem = windows_problem(security_of(folder), "folder")
            if problem is not None:
                raise PinsError(problem)
    finally:
        k.LocalFree(descriptor)
    attributes, descriptor = _attributes(k, a, FILE_SDDL)
    try:
        handle = k.CreateFileW(
            folder + "\\" + name, _GENERIC_WRITE, 0, byref(attributes), _CREATE_NEW,
            _ATTRIBUTE_NORMAL | _OPEN_REPARSE_POINT, None,
        )  # fmt: skip
        error = _last_error()
    finally:
        k.LocalFree(descriptor)
    if handle is None or handle == _INVALID:
        if error in _EXISTS:
            raise PinsError("exists")
        raise PinsError("not_elevated" if error in _NOT_ELEVATED else "not_created")
    try:
        written = c_uint32()
        done = k.WriteFile(handle, data, len(data), byref(written), None)
        if not done or written.value != len(data) or not k.FlushFileBuffers(handle):
            raise PinsError("not_created")
    finally:
        k.CloseHandle(handle)


def _safe_folder() -> str:
    parent = program_data()
    problem = windows_problem(security_of(parent), "parent")
    if problem is not None:
        raise PinsError(problem)
    return parent + "\\" + FOLDER_NAME


def create(data: bytes, name: str = FILE_NAME) -> None:
    """Create this machine's pins file, or the owner's other file. Raises PinsError."""
    create_at(_safe_folder(), data, name)


def stage_at(folder: str, data: bytes, name: str) -> None:
    """First half of replacing the owner's file `name`: write the new content beside it as
    `<name>.new`, born with the owner and access list of the file itself. `name` is untouched,
    and a window that is not elevated fails here. A `.new` left by an interrupted change is
    removed first. Raises PinsError."""
    k, _ = _libraries()
    k.DeleteFileW.argtypes = (c_wchar_p,)
    if not k.DeleteFileW(folder + "\\" + name + ".new"):
        error = _last_error()
        if error not in _NOT_FOUND:
            raise PinsError("not_elevated" if error in _NOT_ELEVATED else "not_created")
    create_at(folder, data, name + ".new")


def commit_at(folder: str, name: str) -> None:
    """Second half: put `<name>.new` in the place of `name` in one step. It keeps its own owner
    and access list. Raises PinsError."""
    k, _ = _libraries()
    k.MoveFileExW.argtypes = (c_wchar_p, c_wchar_p, c_uint32)
    path = folder + "\\" + name
    if not k.MoveFileExW(path + ".new", path, _REPLACE_EXISTING | _WRITE_THROUGH):
        raise PinsError("not_elevated" if _last_error() in _NOT_ELEVATED else "not_created")


def discard_at(folder: str, name: str) -> None:
    """Remove `<name>.new` after a change that was not made. Raises nothing."""
    k, _ = _libraries()
    k.DeleteFileW.argtypes = (c_wchar_p,)
    k.DeleteFileW(folder + "\\" + name + ".new")


def stage(data: bytes, name: str) -> None:
    stage_at(_safe_folder(), data, name)


def commit(name: str) -> None:
    commit_at(_safe_folder(), name)


def discard(name: str) -> None:
    discard_at(pins_folder(), name)
