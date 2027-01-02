"""The search for agent programs on Windows before and while a vault is open (docs/formats.md,
section 13.8). A reminder against mistakes, not a wall: it goes by names.

Nothing here opens a vault. `judge` is a pure function over a list of processes; `processes`
reads that list from Windows without administrator's rights and changes nothing. No command line,
path or argument leaves this module: a finding names a program of the list, or a script host
with its process number."""

from __future__ import annotations

import ctypes
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass

# The programs of Claude (desktop and command line), Codex, Cursor, Windsurf, Copilot's command
# line, Gemini's command line and aider, by the file name of their process.
LISTED = (
    "claude.exe",
    "codex.exe",
    "cursor.exe",
    "windsurf.exe",
    "copilot.exe",
    "gemini.exe",
    "aider.exe",
)
SCRIPT_HOSTS = (
    "node.exe",
    "bun.exe",
    "deno.exe",
    "python.exe",
    "pythonw.exe",
    "py.exe",
    "powershell.exe",
    "pwsh.exe",
)


@dataclass(frozen=True)
class Process:
    pid: int
    name: str  # the file name of the program
    owner: str | None  # the account's SID, or None if it cannot be read
    command: tuple[str, ...] | None  # read for script hosts alone; None if it cannot be read


@dataclass(frozen=True)
class Finding:
    """Why a vault may not be opened, or must be closed."""

    code: str  # agent_running, processes_unreadable or command_unreadable
    programs: tuple[str, ...] = ()  # names from the list; for command_unreadable the script host
    pid: int | None = None


# --- which script a script host runs ----------------------------------------------------------

# Options that take the next word as their value, so that it is not taken for the script.
_NODE_VALUES = frozenset(
    (
        *("-r", "--require", "--import", "--loader", "--experimental-loader"),
        *("-C", "--conditions", "--env-file", "--title"),
    )
)
_NODE_INLINE = frozenset(("-e", "--eval", "-p", "--print"))
_PYTHON_VALUES = frozenset(("-W", "-X", "--check-hash-based-pycs"))
_RUNNERS = frozenset(("run", "x", "exec"))  # bun and deno name the script after one of these
# The package folders and names of the listed command lines that come as scripts.
_PACKAGES = (
    ("claude.exe", "@anthropic-ai/claude-code"),
    ("codex.exe", "@openai/codex"),
    ("copilot.exe", "@github/copilot"),
    ("gemini.exe", "@google/gemini-cli"),
)
_SCRIPT = re.compile(
    r"(claude|codex|copilot|gemini|aider)(-script\.pyw?|\.(c?js|mjs|ts|pyw?|ps1))?"
)


def _node(words: Sequence[str]) -> list[str]:
    """The words that can be the script. Which options take a value is not all known here, so
    the first word after an option may be its value: then the next one counts too. In doubt a
    program is found rather than missed."""
    found: list[str] = []
    at, doubtful = 0, False
    while at < len(words):
        word = words[at]
        if word in _NODE_INLINE:
            break
        if word == "--":
            return found + list(words[at + 1 : at + 2])
        if word.startswith("-"):
            doubtful = word not in _NODE_VALUES and "=" not in word
            at += 2 if word in _NODE_VALUES else 1
            continue
        if word not in _RUNNERS:
            found.append(word)
            if not doubtful:
                break
        doubtful = False
        at += 1
    return found


def _python(words: Sequence[str]) -> tuple[str | None, str | None]:
    """The script, or the module of `-m`."""
    at = 0
    while at < len(words):
        word = words[at]
        if word == "-c":
            break
        if word.startswith("-m"):
            module = word[2:] or (words[at + 1] if at + 1 < len(words) else "")
            return None, module or None
        if not word.startswith("-"):
            return word, None
        at += 2 if word in _PYTHON_VALUES else 1
    return None, None


def _powershell(words: Sequence[str]) -> str | None:
    """The script of `-File`, or a first word that is a script. Code given with `-Command` is not
    read: the program it starts is a process of its own."""
    at = 0
    while at < len(words):
        word = words[at].lower()
        if word.startswith(("-", "/")):
            option = word[1:]
            if option and "file".startswith(option):
                return words[at + 1] if at + 1 < len(words) else None
            if option and ("command".startswith(option) or "encodedcommand".startswith(option)):
                return None
            # An option's value is passed over by the next turn: it is not a script's name.
        elif word.endswith(".ps1"):
            return words[at]
        at += 1
    return None


def script_program(host: str, command: Sequence[str]) -> str | None:
    """The listed program that a script host's command line runs, or None. Only the script or
    module that runs is looked at, never another part of the line."""
    host, words = host.lower(), list(command[1:])
    if host in ("python.exe", "pythonw.exe", "py.exe"):
        script, module = _python(words)
        if module is not None:
            return "aider.exe" if module.split(".")[0] == "aider" else None
    elif host in ("powershell.exe", "pwsh.exe"):
        script = _powershell(words)
    else:
        return next(filter(None, map(_listed_script, _node(words))), None)
    return None if script is None else _listed_script(script)


def _listed_script(script: str) -> str | None:
    """The listed program that this script, or package named like one, belongs to."""
    path = script.replace("\\", "/").lower()
    for program, package in _PACKAGES:
        # As `bun x` and deno name a package: with `npm:`, a version or a path inside it.
        named = rf"(npm:/?)?{re.escape(package)}(@[^/]*)?(/.*)?"
        if f"/node_modules/{package}/" in path or re.fullmatch(named, path):
            return program
    if "/site-packages/aider/" in path:
        return "aider.exe"
    found = _SCRIPT.fullmatch(path.rsplit("/", 1)[-1])
    return f"{found.group(1)}.exe" if found else None


# --- judging a list of processes --------------------------------------------------------------


def judge(
    processes: Sequence[Process], me: str, extra: Sequence[str], skip: frozenset[int]
) -> Finding | None:
    """What stands against an open vault, or None. `me` is the owner's SID, `extra` the names the
    owner's settings add, `skip` the process numbers of the launcher and of the helper it started
    (it holds both, so their numbers are nobody else's)."""
    listed = {name.lower(): name for name in (*LISTED, *extra)}
    running: set[str] = set()
    unreadable: Process | None = None
    for process in processes:
        name = process.name.lower()
        # An owner that cannot be read counts as the owner's, for the names looked for; other
        # processes of that kind are the system's, and are passed over.
        if process.pid in skip or process.owner not in (me, None):
            continue
        if name in listed:
            running.add(listed[name])
        if name not in SCRIPT_HOSTS:
            continue
        if process.command is None:
            unreadable = unreadable or process
        elif (program := script_program(name, process.command)) is not None:
            running.add(program)
    if running:
        return Finding("agent_running", tuple(sorted(running, key=str.lower)))
    if unreadable is not None:
        return Finding("command_unreadable", (unreadable.name.lower(),), unreadable.pid)
    return None


# --- reading the list from Windows ------------------------------------------------------------


class _Entry(ctypes.Structure):  # PROCESSENTRY32W
    _fields_ = [
        ("size", ctypes.c_uint32),
        ("usage", ctypes.c_uint32),
        ("pid", ctypes.c_uint32),
        ("heap", ctypes.c_size_t),
        ("module", ctypes.c_uint32),
        ("threads", ctypes.c_uint32),
        ("parent", ctypes.c_uint32),
        ("priority", ctypes.c_long),
        ("flags", ctypes.c_uint32),
        ("name", ctypes.c_wchar * 260),
    ]


class _Text(ctypes.Structure):  # UNICODE_STRING
    _fields_ = [
        ("length", ctypes.c_uint16),
        ("capacity", ctypes.c_uint16),
        ("buffer", ctypes.c_void_p),
    ]


_QUERY_LIMITED = 0x1000  # PROCESS_QUERY_LIMITED_INFORMATION
_TOKEN_QUERY = 0x8
_TOKEN_USER = 1
_COMMAND_LINE = 60  # ProcessCommandLineInformation
_GONE = 87  # no process of this number any more
_NO_MORE = 18


class _Windows:
    """The calls, declared once. Made on Windows only."""

    def __init__(self) -> None:
        library = ctypes.WinDLL  # type: ignore[attr-defined,unused-ignore]
        self.k = library("kernel32", use_last_error=True)
        self.a = library("advapi32", use_last_error=True)
        self.n = library("ntdll")
        self.s = library("shell32", use_last_error=True)
        handle, number, pointer = ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p
        out = ctypes.POINTER
        for function, result, arguments in (
            (self.k.CreateToolhelp32Snapshot, handle, (number, number)),
            (self.k.Process32FirstW, ctypes.c_int, (handle, out(_Entry))),
            (self.k.Process32NextW, ctypes.c_int, (handle, out(_Entry))),
            (self.k.OpenProcess, handle, (number, ctypes.c_int, number)),
            (self.k.GetCurrentProcess, handle, ()),
            (self.k.CloseHandle, ctypes.c_int, (handle,)),
            (self.k.LocalFree, pointer, (pointer,)),
            (self.a.OpenProcessToken, ctypes.c_int, (handle, number, out(handle))),
            (
                self.a.GetTokenInformation,
                ctypes.c_int,
                (handle, ctypes.c_int, pointer, number, out(number)),
            ),
            (self.a.ConvertSidToStringSidW, ctypes.c_int, (pointer, out(ctypes.c_void_p))),
            (
                self.n.NtQueryInformationProcess,
                ctypes.c_long,
                (handle, ctypes.c_int, pointer, number, out(number)),
            ),
            (
                self.s.CommandLineToArgvW,
                out(ctypes.c_wchar_p),
                (ctypes.c_wchar_p, out(ctypes.c_int)),
            ),
        ):
            function.restype, function.argtypes = result, arguments

    def sid(self, process: int) -> str | None:
        token = ctypes.c_void_p()
        if not self.a.OpenProcessToken(process, _TOKEN_QUERY, ctypes.byref(token)):
            return None
        try:
            buffer = ctypes.create_string_buffer(256)
            size = ctypes.c_uint32()
            if not self.a.GetTokenInformation(
                token, _TOKEN_USER, buffer, len(buffer), ctypes.byref(size)
            ):
                return None
            # TOKEN_USER starts with the pointer to the SID.
            sid = ctypes.c_void_p.from_buffer(buffer).value
            text = ctypes.c_void_p()
            if not self.a.ConvertSidToStringSidW(sid, ctypes.byref(text)) or not text.value:
                return None
            try:
                return ctypes.wstring_at(text.value)
            finally:
                self.k.LocalFree(text)
        finally:
            self.k.CloseHandle(token)

    def command(self, process: int) -> tuple[str, ...] | None:
        size = ctypes.c_uint32()
        self.n.NtQueryInformationProcess(process, _COMMAND_LINE, None, 0, ctypes.byref(size))
        if not ctypes.sizeof(_Text) <= size.value <= 1 << 18:
            return None
        buffer = ctypes.create_string_buffer(size.value)
        if self.n.NtQueryInformationProcess(
            process, _COMMAND_LINE, buffer, size, ctypes.byref(size)
        ):
            return None
        text = _Text.from_buffer(buffer)
        if not text.buffer or not text.length:
            return None
        line = ctypes.wstring_at(text.buffer, text.length // 2)
        count = ctypes.c_int()
        words = self.s.CommandLineToArgvW(line, ctypes.byref(count))
        if not words:
            return None
        try:
            return tuple(words[i] for i in range(count.value))
        finally:
            self.k.LocalFree(ctypes.cast(words, ctypes.c_void_p))


def processes() -> tuple[str, tuple[Process, ...]] | None:
    """This account's SID and every process, or None if the list cannot be read whole. Command
    lines are read for script hosts alone."""
    windows = _Windows()
    me = windows.sid(windows.k.GetCurrentProcess())
    snapshot = windows.k.CreateToolhelp32Snapshot(2, 0)  # TH32CS_SNAPPROCESS
    if me is None or snapshot in (None, ctypes.c_void_p(-1).value):
        return None
    found: list[Process] = []
    try:
        entry = _Entry()
        entry.size = ctypes.sizeof(_Entry)
        more = windows.k.Process32FirstW(snapshot, ctypes.byref(entry))
        while more:
            handle = windows.k.OpenProcess(_QUERY_LIMITED, False, entry.pid)
            if handle:
                try:
                    command = None
                    if entry.name.lower() in SCRIPT_HOSTS:
                        command = windows.command(handle)
                    found.append(Process(entry.pid, entry.name, windows.sid(handle), command))
                finally:
                    windows.k.CloseHandle(handle)
            elif ctypes.get_last_error() != _GONE:  # type: ignore[attr-defined,unused-ignore]
                found.append(Process(entry.pid, entry.name, None, None))
            more = windows.k.Process32NextW(snapshot, ctypes.byref(entry))
        if ctypes.get_last_error() != _NO_MORE or not found:  # type: ignore[attr-defined,unused-ignore]
            return None
    finally:
        windows.k.CloseHandle(snapshot)
    return me, tuple(found)


def look(
    extra: Sequence[str],
    skip: frozenset[int],
    listing: Callable[[], tuple[str, tuple[Process, ...]] | None] = processes,
) -> Finding | None:
    """One look: what stands against an open vault, or None."""
    try:
        read = listing()
    except OSError:
        read = None
    if read is None:
        return Finding("processes_unreadable")
    me, found = read
    return judge(found, me, extra, skip)
