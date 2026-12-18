"""Doctor for a Windows host (docs/formats.md, section 8). Issues only read commands."""

from __future__ import annotations

import configparser
import json
import re
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from agent_airlock.config import WindowsHost

OK = "ok"
MISSING = "missing"
WRONG = "wrong"

CHECK_NAMES: tuple[str, ...] = (
    "wsl_installed",
    "agent_distribution_exists",
    "agent_distribution_wsl2",
    "agent_automount_off",
    "agent_interop_off",
    "agent_user_exists",
    "agent_user_no_sudo",
    "agent_drives_not_mounted",
    "runner_distribution_exists",
    "runner_distribution_wsl2",
    "runner_user_exists",
    "runner_user_no_sudo",
    "runner_podman_rootless",
)

_DISTRIBUTION_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", re.ASCII)
_USER_RE = re.compile(r"[a-z_][a-z0-9_-]{0,31}", re.ASCII)
_WSL = "wsl.exe"
_UID_RE = re.compile(r"(0|[1-9][0-9]{0,9})\n?", re.ASCII)
_GROUP_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}", re.ASCII)
_DRIVE_RE = re.compile(r"[A-Za-z]", re.ASCII)
# Membership in any of these groups gives root or a way to it.
PRIVILEGED_GROUPS = frozenset(
    {"root", "sudo", "admin", "wheel", "adm", "docker", "podman", "lxd", "incus"}
)
# Sections and keys of /etc/wsl.conf that the doctor reads.
_CONF_NAMES = ("automount", "interop", "enabled", "appendWindowsPath")
_CONF_SECTIONS = ("automount", "interop")
_CONF_KEY_LINE = re.compile(r"([^=:]*)([=:]).*")
_CONF_SECTION_LINE = re.compile(r"\[([^\]]*)\]")
# Bytes allowed in /etc/wsl.conf: printable ASCII, tab and line feed; a carriage return only
# right before a line feed (a file written on Windows).
_CONF_BYTES = re.compile(rb"(?:[\x20-\x7e\t\n]|\r\n)*")
_IDS_RE = re.compile(r"(0|[1-9][0-9]{0,9})( (0|[1-9][0-9]{0,9}))*\n?", re.ASCII)
# A Windows drive mount in /proc/mounts: type drvfs, or 9p served as drvfs (WSL's documented
# form; not yet checked against a real instance). Other 9p mounts of WSL are not drives.
_DRVFS_OPTION = re.compile(r"(?:^|[,;])aname=drvfs(?:[,;]|$)")
# Run as the checked user with `sh -c`: prints present or absent, exits 0.
SUDO_PROBE = "if command -v sudo >/dev/null 2>&1; then echo present; else echo absent; fi"


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: bytes
    stderr: bytes


Runner = Callable[[Sequence[str]], CommandResult]


@dataclass(frozen=True)
class Check:
    name: str
    status: str


def real_runner(argv: Sequence[str]) -> CommandResult:
    """Run a command without a shell. Timeout or OSError give return code 127."""
    try:
        done = subprocess.run(list(argv), capture_output=True, timeout=30, check=False)
    except (subprocess.TimeoutExpired, OSError):
        return CommandResult(127, b"", b"")
    return CommandResult(done.returncode, done.stdout, done.stderr)


def _decode_wsl(data: bytes) -> str | None:
    """Decode UTF-16LE output of wsl.exe; None on any problem (odd length, bad units)."""
    if len(data) % 2:
        return None
    if data.startswith(b"\xff\xfe"):
        data = data[2:]
    try:
        text = data.decode("utf-16-le")
    except UnicodeDecodeError:
        return None
    return text.replace("﻿", "").replace("\x00", "")


def _decode_utf8(data: bytes) -> str | None:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _listed_names(run: Runner) -> frozenset[str] | None:
    result = run([_WSL, "--list", "--quiet"])
    if result.returncode != 0:
        return None
    text = _decode_wsl(result.stdout)
    if text is None:
        return None
    return frozenset(line.strip() for line in text.splitlines() if line.strip())


def _listed_versions(run: Runner) -> dict[str, list[str]] | None:
    result = run([_WSL, "--list", "--verbose"])
    if result.returncode != 0:
        return None
    text = _decode_wsl(result.stdout)
    if text is None:
        return None
    versions: dict[str, list[str]] = {}
    for line in text.splitlines()[1:]:
        tokens = line.split()
        if tokens and tokens[0] == "*":
            tokens = tokens[1:]
        if len(tokens) < 2:
            continue
        versions.setdefault(tokens[0], []).append(tokens[-1])
    return versions


def _inside(name: str, user: str, command: Sequence[str]) -> list[str]:
    return [_WSL, "-d", name, "-u", user, "--exec", *command]


def _conf_text_strict(text: str) -> bool:
    """Whether the raw text leaves no room for WSL's parser to read it differently."""
    section = ""
    seen: set[tuple[str, str]] = set()
    for line in text.splitlines():
        stripped = line.strip()
        if stripped == "" or stripped[0] in "#;":
            continue
        if line[0] in " \t":
            return False  # a continuation line for configparser, perhaps not for WSL
        if line.startswith("["):
            match = _CONF_SECTION_LINE.fullmatch(stripped)
            if match is None:
                return False
            name = match.group(1)
            if name.lower() == "default":
                return False  # configparser would hand its keys to every other section
            key: tuple[str, str] = (name, "")
            section = name
        else:
            match = _CONF_KEY_LINE.fullmatch(line)
            if match is None or match.group(2) != "=":
                return False
            name = match.group(1).strip()
            key = (section, name)
        if any(name != c and name.lower() == c.lower() for c in _CONF_NAMES):
            return False
        if key[0] in _CONF_SECTIONS:
            if key in seen:
                return False
            seen.add(key)
    return True


def _read_conf(run: Runner, dist: str) -> configparser.ConfigParser | str:
    """The parsed /etc/wsl.conf, or a status string (missing or wrong) if it cannot be used."""
    result = run(_inside(dist, "root", ["cat", "/etc/wsl.conf"]))
    if result.returncode != 0:
        return MISSING
    if _CONF_BYTES.fullmatch(result.stdout) is None:
        return WRONG
    text = _decode_utf8(result.stdout)
    if text is None or not _conf_text_strict(text):
        return WRONG
    parser = configparser.ConfigParser(interpolation=None)
    parser.optionxform = str  # type: ignore[assignment,method-assign]  # keys are case-sensitive
    try:
        parser.read_string(text)
    except configparser.Error:
        return WRONG
    return parser


def _conf_false(conf: configparser.ConfigParser, section: str, key: str) -> str:
    if not conf.has_section(section) or not conf.has_option(section, key):
        return MISSING
    value = conf.get(section, key)
    # Exactly lower-case false: WSL's own reading of other spellings is not established.
    return OK if value.strip(" \t") == "false" else WRONG


def _combine(*statuses: str) -> str:
    if all(s == OK for s in statuses):
        return OK
    return WRONG if WRONG in statuses else MISSING


class _Host:
    """The checks for one distribution; each method returns a status."""

    def __init__(
        self,
        run: Runner,
        dist: str,
        user: str,
        listed: frozenset[str] | None,
        versions: dict[str, list[str]] | None,
        *,
        shares_distribution: bool = False,
    ) -> None:
        self.run = run
        self.dist = dist
        self.user = user
        self.listed = listed
        self.versions = versions
        self.shares = shares_distribution
        self.dist_valid = _DISTRIBUTION_RE.fullmatch(dist) is not None
        self.user_valid = _USER_RE.fullmatch(user) is not None
        self._exists: str | None = None
        self._user_exists: str | None = None

    def distribution_exists(self) -> str:
        if self._exists is None:
            if not self.dist_valid or self.shares:
                self._exists = WRONG
            elif self.listed is None:
                self._exists = MISSING
            else:
                self._exists = OK if self.dist in self.listed else MISSING
        return self._exists

    def _usable(self) -> str | None:
        """None if commands may be run in the distribution, else the status to report."""
        return None if self.distribution_exists() == OK else self.distribution_exists()

    def wsl2(self) -> str:
        if (blocked := self._usable()) is not None:
            return blocked
        if self.versions is None or self.dist not in self.versions:
            return MISSING
        return OK if all(v == "2" for v in self.versions[self.dist]) else WRONG

    def conf_status(self, section_keys: Sequence[tuple[str, str]]) -> str:
        if (blocked := self._usable()) is not None:
            return blocked
        conf = _read_conf(self.run, self.dist)
        if isinstance(conf, str):
            return conf
        return _combine(*(_conf_false(conf, s, k) for s, k in section_keys))

    def user_exists(self) -> str:
        if self._user_exists is None:
            if (blocked := self._usable()) is not None:
                self._user_exists = blocked
            elif not self.user_valid:
                self._user_exists = WRONG
            else:
                result = self.run(_inside(self.dist, "root", ["id", "-u", self.user]))
                if result.returncode != 0:
                    self._user_exists = MISSING
                else:
                    # The uid must be a decimal number above 0: uid 0 is root under any name.
                    text = _decode_utf8(result.stdout)
                    match = None if text is None else _UID_RE.fullmatch(text)
                    ok = match is not None and int(match.group(1)) > 0
                    self._user_exists = OK if ok else WRONG
        return self._user_exists

    def _groups_unprivileged(self) -> bool:
        result = self.run(_inside(self.dist, "root", ["id", "-nG", self.user]))
        if result.returncode != 0:
            return False
        text = _decode_utf8(result.stdout)
        if text is None:
            return False
        groups = text.split()
        if not groups or any(_GROUP_RE.fullmatch(g) is None for g in groups):
            return False
        if any(g in PRIVILEGED_GROUPS for g in groups):
            return False
        # By number as well: gid 0 is root's group under any name.
        for option in ("-G", "-g"):
            result = self.run(_inside(self.dist, "root", ["id", option, self.user]))
            if result.returncode != 0:
                return False
            text = _decode_utf8(result.stdout)
            if text is None or _IDS_RE.fullmatch(text) is None:
                return False
            if any(int(gid) == 0 for gid in text.split()):
                return False
        return True

    def no_sudo(self) -> str:
        if self.user_exists() != OK:
            return self.user_exists()
        if not self._groups_unprivileged():
            return WRONG
        # Whether the user finds a sudo at all. The script is a fixed text; its answer is one
        # of two fixed words, so a failure of wsl.exe itself can never read as "absent".
        probe = self.run(_inside(self.dist, self.user, ["sh", "-c", SUDO_PROBE]))
        if probe.returncode != 0:
            return WRONG
        if probe.stdout == b"absent\n":
            return OK  # no sudo on the user's PATH
        if probe.stdout != b"present\n":
            return WRONG
        result = self.run(_inside(self.dist, self.user, ["sudo", "-n", "true"]))
        # Exit code 1 is what sudo gives when it needs a password; any other code could be a
        # failure of wsl.exe itself and does not prove that sudo is refused.
        return OK if result.returncode == 1 else WRONG

    def drives_not_mounted(self) -> str:
        if (blocked := self._usable()) is not None:
            return blocked
        # Every single-letter entry of /mnt is a possible drive mount and must be empty. A
        # missing /mnt or any failure means the state cannot be established: wrong.
        result = self.run(_inside(self.dist, "root", ["ls", "-A", "/mnt"]))
        if result.returncode != 0:
            return WRONG
        text = _decode_utf8(result.stdout)
        if text is None:
            return WRONG
        for entry in text.splitlines():
            if _DRIVE_RE.fullmatch(entry) is None:
                continue
            inner = self.run(_inside(self.dist, "root", ["ls", "-A", "/mnt/" + entry]))
            if inner.returncode != 0 or inner.stdout != b"":
                return WRONG
        # A drive can be mounted anywhere, not only under /mnt.
        mounts = self.run(_inside(self.dist, "root", ["cat", "/proc/mounts"]))
        if mounts.returncode != 0:
            return WRONG
        text = _decode_utf8(mounts.stdout)
        if text is None or text == "":
            return WRONG
        for line in text.splitlines():
            fields = line.split(" ")
            if len(fields) < 4:
                return WRONG
            kind, options = fields[2], fields[3]
            if kind == "drvfs" or (kind == "9p" and _DRVFS_OPTION.search(options)):
                return WRONG
        return OK

    def podman_rootless(self) -> str:
        if self.user_exists() != OK:
            return self.user_exists()
        result = self.run(_inside(self.dist, self.user, ["podman", "info", "--format", "json"]))
        if result.returncode != 0:
            return WRONG
        text = _decode_utf8(result.stdout)
        if text is None:
            return WRONG
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            return WRONG
        try:
            rootless = data["host"]["security"]["rootless"]
        except (KeyError, TypeError, IndexError):
            return WRONG
        return OK if rootless is True else WRONG


def doctor(windows: WindowsHost, run: Runner) -> tuple[Check, ...]:
    """Report all checks in the order of CHECK_NAMES. Only reads; never raises for bad output."""
    installed = run([_WSL, "--version"]).returncode == 0
    listed = _listed_names(run) if installed else None
    versions = _listed_versions(run) if installed else None
    same = windows.agent_distribution.lower() == windows.runner_distribution.lower()
    agent = _Host(run, windows.agent_distribution, windows.agent_user, listed, versions)
    runner = _Host(
        run,
        windows.runner_distribution,
        windows.runner_user,
        listed,
        versions,
        shares_distribution=same,
    )
    if not installed:
        statuses = [MISSING] * len(CHECK_NAMES)
    else:
        statuses = [
            OK,
            agent.distribution_exists(),
            agent.wsl2(),
            agent.conf_status([("automount", "enabled")]),
            agent.conf_status([("interop", "enabled"), ("interop", "appendWindowsPath")]),
            agent.user_exists(),
            agent.no_sudo(),
            agent.drives_not_mounted(),
            runner.distribution_exists(),
            runner.wsl2(),
            runner.user_exists(),
            runner.no_sudo(),
            runner.podman_rootless(),
        ]
    return tuple(Check(n, s) for n, s in zip(CHECK_NAMES, statuses, strict=True))
