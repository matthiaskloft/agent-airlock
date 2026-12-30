"""Doctor for a Windows host (docs/formats.md, section 8). Issues only read commands."""

from __future__ import annotations

import configparser
import ipaddress
import os
import re
import subprocess
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import TYPE_CHECKING

from agent_airlock.config import WindowsHost
from agent_airlock.hosts import agent_room

if TYPE_CHECKING:
    from agent_airlock.hosts import linux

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
    "agent_wsl_conf_exact",
    "agent_default_user",
    "agent_wsl_files_owned",
    "agent_no_shared_mounts",
    "agent_uid_unique",
    "agent_boot_files_exact",
    "agent_home_gated",
    "agent_net_rules_loaded",
    "agent_no_route_to_root",
    "runner_distribution_exists",
    "runner_distribution_wsl2",
    "runner_automount_off",
    "runner_interop_off",
    "runner_systemd_on",
    "runner_user_exists",
    "runner_user_no_sudo",
    "runner_no_route_to_root",
    "runner_drives_not_mounted",
    "runner_wsl_conf_exact",
    "runner_default_user",
    "runner_wsl_files_owned",
    "runner_no_shared_mounts",
    "runner_vault_parent_shared",
    "runner_no_listeners",
)
# Mounts that WSL itself puts into every instance: the agent instance removes them at every
# start (hosts/agent_room.py), the runner instance keeps them. Reported for the runner, never
# part of its "intact" (docs/install-windows.md, known limits).
SHARE_CHECKS = ("runner_no_shared_mounts",)
# The checks of what the Linux half set up in the runner instance (hosts/linux.py), reported
# here with the prefix runner_. linux.CHECK_NAMES without user_exists, which is checked above
# (a copy: linux imports this module; a test keeps the two equal).
LINUX_CHECK_NAMES: tuple[str, ...] = (
    "systemd_running",
    "podman_version",
    "git_version",
    "subids",
    "linger",
    "runtime_dir",
    "cgroup_delegated",
    "podman_rootless",
    "output_area",
    "kit_installed",
    "install_files_owned",
)
# What the Windows half alone makes of the runner instance: these must be ok for install to
# keep an existing runner instance and run the Linux half in it again. The set-uid files are
# removed by the Linux half (after the packages), which a run stopped before it does again.
WINDOWS_RUNNER_CHECKS = tuple(
    n
    for n in CHECK_NAMES
    if n.startswith("runner_")
    # The vault's mount point is the Linux half's, like the listeners' rules: a kept runner
    # instance of an older kit gets it when that half runs again.
    and n not in (*SHARE_CHECKS, "runner_no_route_to_root", "runner_vault_parent_shared")
)
ALL_CHECK_NAMES = CHECK_NAMES + tuple("runner_" + n for n in LINUX_CHECK_NAMES)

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
_CONF_NAMES = ("automount", "interop", "enabled", "appendWindowsPath", "boot", "systemd")
_CONF_SECTIONS = ("automount", "interop", "boot")
_CONF_KEY_LINE = re.compile(r"([^=:]*)([=:]).*")
_CONF_SECTION_LINE = re.compile(r"\[([^\]]*)\]")
# Bytes allowed in /etc/wsl.conf: printable ASCII, tab and line feed; a carriage return only
# right before a line feed (a file written on Windows).
_CONF_BYTES = re.compile(rb"(?:[\x20-\x7e\t\n]|\r\n)*")
_IDS_RE = re.compile(r"(0|[1-9][0-9]{0,9})( (0|[1-9][0-9]{0,9}))*\n?", re.ASCII)
# A Windows drive mount in a mount table, in each way WSL serves one: type drvfs; 9p served as
# drvfs; virtiofs, whose line names no drive letter, so every virtiofs mount counts but WSL's
# own folder of Windows drivers. Other 9p mounts of WSL are not drives.
_DRVFS_OPTION = re.compile(r"(?:^|[,;])aname=drvfs(?:[,;]|$)")
_WSL_VIRTIOFS = ("/usr/lib/wsl/drivers",)
# The letter a drive served as drvfs names. `mount -t drvfs X:` records `path=X:` and no more;
# WSL's own drives record a backslash behind it, which /proc/mounts prints as \134.
_DRVFS_LETTER = re.compile(r"(?:^|[,;])aname=drvfs;path=([A-Za-z]):(?:\\134|\\)?(?=[,;]|$)")


def drive_letter(options: str) -> str | None:
    """The drive letter a mount's options name, or None."""
    found = _DRVFS_LETTER.search(options)
    return None if found is None else found.group(1).upper()


# Prints the mount table of every process and thread, run as root: a table shows only what its
# own thread can reach, so one table answers for no other. A thread that has gone is passed
# over; for one that is there and cannot be read a line `unreadable` is printed, which is no line
# of a table. Lines that are alike are sent once, sorted. Two lines that are no table lines say
# that the listing is whole: `complete`, sorted in with the rest, after the last table was read,
# and `end`, the last line, after the sort. No double quotes: it is handed through wsl.exe as it is.
MOUNT_TABLES_SCRIPT = (
    "(for t in /proc/[0-9]*/task/[0-9]*; do cat $t/mounts 2>/dev/null && continue; "
    "readlink $t/ns/mnt >/dev/null 2>&1 && echo unreadable; done; "
    "cat /proc/self/mounts && echo complete) | LC_ALL=C sort -u && echo end"
)


def is_drive_mount(point: str, kind: str, options: str) -> bool:
    """Whether a line of a mount table, by its mount point, type and options, is a drive."""
    if kind == "drvfs":
        return True
    if kind == "9p":
        return _DRVFS_OPTION.search(options) is not None
    return kind == "virtiofs" and point not in _WSL_VIRTIOFS


# Files install writes in each instance (root's, mode 0644). The probe record exists only in
# an agent instance made by an install that ran the counter-test.
CONF_PATH = "/etc/wsl.conf"
MARKER_PATH = "/etc/agent-airlock-instance"
RECORD_PATH = "/etc/agent-airlock-probe"

# The mounts an instance may have: what WSL 2 itself mounts for the system (observed in
# /proc/mounts on WSL 3.0.5 with automount and interop off; systemd adds the kernel's own
# file systems). An allow-list by mount point and type: any other mount is reported, among them
# every share with Windows (9p of any aname, drvfs, virtiofs: drives, /usr/lib/wsl/drivers),
# the tmpfs /mnt/wsl that all instances share, WSLg (/mnt/wslg, /tmp/.X11-unix) and the GPU
# libraries WSL lays over from Windows (/usr/lib/wsl/lib).
EXPECTED_MOUNTS: dict[str, tuple[str, ...]] = {
    "/": ("ext4",),
    "/init": ("rootfs",),
    "/dev": ("devtmpfs",),
    "/dev/pts": ("devpts",),
    "/dev/shm": ("tmpfs",),
    "/dev/mqueue": ("mqueue",),
    "/dev/hugepages": ("hugetlbfs",),
    "/sys": ("sysfs",),
    "/sys/fs/cgroup": ("cgroup2",),
    "/sys/kernel/debug": ("debugfs",),
    "/sys/kernel/tracing": ("tracefs",),
    "/sys/kernel/config": ("configfs",),
    "/sys/kernel/security": ("securityfs",),
    "/sys/fs/fuse/connections": ("fusectl",),
    "/sys/fs/bpf": ("bpf",),
    "/sys/fs/pstore": ("pstore",),
    "/proc": ("proc",),
    "/proc/sys/fs/binfmt_misc": ("binfmt_misc", "autofs"),
    "/run": ("tmpfs",),
    "/run/lock": ("tmpfs",),
    "/run/shm": ("tmpfs",),
    "/run/user": ("tmpfs",),
}
EXPECTED_MOUNT_PATTERNS: tuple[tuple[re.Pattern[str], tuple[str, ...]], ...] = (
    (re.compile(r"/run/user/[1-9][0-9]{0,9}", re.ASCII), ("tmpfs",)),
    (re.compile(r"/run/credentials/[A-Za-z0-9@._:-]{1,128}", re.ASCII), ("tmpfs", "ramfs")),
    # WSL's own read-only kernel modules and headers (disks of the WSL installation).
    (re.compile(r"(?:/usr)?/lib/modules/[A-Za-z0-9._+-]{1,128}", re.ASCII), ("overlay",)),
    (re.compile(r"/usr/src/linux-headers-[A-Za-z0-9._+-]{1,128}", re.ASCII), ("ext4",)),
)
_SHARE_TYPES = ("9p", "drvfs", "virtiofs", "cifs", "smb3", "nfs", "nfs4")
_WSL_SHARES = (
    ("/mnt/wslg", "WSLg"),
    ("/tmp/.X11-unix", "WSLg X socket"),
    ("/mnt/wsl", "shared by all instances"),
    ("/usr/lib/wsl", "from Windows"),
)


def unexpected_mounts(text: str, extra: Sequence[tuple[str, str]] = ()) -> list[str] | None:
    """Every mount of /proc/mounts not on the allow-list, as `<point> <type> (<what>)`; None if
    the text is not a mount table. `extra` adds (point, type) pairs, such as the output area."""
    found: list[str] = []
    lines = text.splitlines()
    if not lines:
        return None
    for line in lines:
        fields = line.split(" ")
        if len(fields) != 6:
            return None
        point, kind = fields[1], fields[2]
        allowed = EXPECTED_MOUNTS.get(point, ())
        allowed += tuple(t for p, t in extra if p == point)
        if not allowed:
            allowed = next((t for r, t in EXPECTED_MOUNT_PATTERNS if r.fullmatch(point)), ())
        if kind in allowed and "\\" not in point:
            continue
        what = next(
            (label for root, label in _WSL_SHARES if point == root or point.startswith(root + "/")),
            "a share" if kind in _SHARE_TYPES or kind.startswith("fuse") else "not on the list",
        )
        shown = "".join(c if " " < c <= "~" else "?" for c in point)[:120]
        found.append(f"{shown} {kind[:32]} ({what})")
    return found


def wsl_conf(default_user: str, *, systemd: bool = False, boot_command: str = "") -> bytes:
    """The /etc/wsl.conf install writes, byte for byte; doctor compares the file with it.

    The runner's starts systemd (`systemd=True`): the output area is a systemd mount unit, and
    rootless podman needs the user's systemd manager for cgroup delegation. With systemd, fstab
    is read by systemd itself whatever mountFsTab says; mountFsTab stays false, nothing is put
    in /etc/fstab, and the mount checks read /proc/mounts, which covers any mount.

    The agent's has one fixed `[boot] command` (`boot_command`, agent_room.BOOT_PATH): WSL runs
    it as root at every start; it closes WSL's shared channels for that instance alone.
    """
    if _USER_RE.fullmatch(default_user) is None or default_user == "root":
        raise ValueError("user name is not allowed")
    if boot_command not in ("", agent_room.BOOT_PATH):
        raise ValueError("boot command is not allowed")
    boot_lines = ("systemd = true\n" if systemd else "") + (
        f"command = {boot_command}\n" if boot_command else ""
    )
    boot = f"[boot]\n{boot_lines}\n" if boot_lines else ""
    return (
        "# Written by agent-airlock install. Changing it can undo the isolation.\n"
        f"{boot}"
        "[automount]\n"
        "enabled = false\n"
        "mountFsTab = false\n"
        "\n"
        "[interop]\n"
        "enabled = false\n"
        "appendWindowsPath = false\n"
        "\n"
        "[user]\n"
        f"default = {default_user}\n"
    ).encode("ascii")


def owned_probe(path: str, mode: str, kind: str = "f", owner: str = "root") -> tuple[str, ...]:
    """A find that prints `path` exactly when it is of this type, owned by `owner` (user and
    group) and has exactly this mode; exits 1 if the path does not exist. Links are not
    followed."""
    return ("find", path, "-maxdepth", "0", "-type", kind, "-user", owner, "-group", owner,
            "-perm", mode, "-print")  # fmt: skip


def owned_status(done: CommandResult, path: str, *, optional: bool = False) -> str:
    if done.returncode == 1:
        return OK if optional else MISSING
    if done.returncode != 0:
        return WRONG
    return OK if done.stdout == f"{path}\n".encode() else WRONG


def folders_to(paths: Sequence[str]) -> tuple[str, ...]:
    """Every folder from "/" down to those the paths lie in: whoever may write to one of them
    can put another file or folder in place of what lies below."""
    return tuple(sorted({str(folder) for path in paths for folder in PurePosixPath(path).parents}))


# Every folder of the agent instance that the kit writes into, and every folder above it.
AGENT_FOLDERS = folders_to(
    (
        agent_room.BOOT_PATH,
        agent_room.NFT_PATH,
        agent_room.SHELL_PATH,
        "/etc/wsl.conf",
        agent_room.HOME_PATH,
        agent_room.DATA_PATH,  # the agent user's own; the folders above it are root's
    )
)


def folder_probe(folders: Sequence[str]) -> tuple[str, ...]:
    """A find that prints each of these folders (folders_to: every parent is among them) that
    is there and is not a folder (no link) of root's that only root can write to, and exits 0.
    It starts at "/" and enters listed folders only, so one that does not exist is passed over:
    what makes it, is root."""
    listed = [word for folder in folders for word in ("-o", "-path", folder)][1:]
    wrong = ("(", "!", "-type", "d", "-o", "!", "-user", "root", "-o", "-perm", "/022", ")")
    return ("find", "/", "(", *listed, ")", "(", *wrong, "-print", "-o", "-true", ")",
            "-o", "-prune")  # fmt: skip


def folder_refusal(returncode: int, stdout: bytes, instance: str = "") -> str | None:
    """What to say about the output of folder_probe, or None if every folder is as it has to
    be. `install`, `provision`, `update` and `doctor` say the same."""
    where = f" in {instance}" if instance else ""
    if returncode != 0:
        return f"the folders root writes into cannot be looked at{where}"
    if stdout == b"":
        return None
    # find lists in the file system's own order: name the first by path, a parent before its own.
    folder = min(stdout.splitlines()).decode("ascii", "replace")
    return (
        f"{folder}{where} is not a folder of root's that only root can write to; find out why"
        " before anything is written there as root (what to do: docs/install-linux.md and"
        ' docs/install-windows.md, "A folder is refused")'
    )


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
    # What was found, for a person: information, never read by the kit. Each is one line of
    # printable ASCII (_shown), to be printed behind a prefix of the caller's.
    found: tuple[str, ...] = ()


# The listing of set-uid files reads every file of an instance's root file system, twice if a
# folder changed under it: it has a limit of its own.
COMMAND_TIMEOUT = 60
LISTING_TIMEOUT = 300


def command_timeout(argv: Sequence[str]) -> int:
    """The time limit of one of doctor's commands, in seconds."""
    return LISTING_TIMEOUT if agent_room.PRIVILEGED_SCRIPT in argv else COMMAND_TIMEOUT


def real_runner(argv: Sequence[str]) -> CommandResult:
    """Run a command without a shell. Timeout or OSError give return code 127."""
    try:
        done = subprocess.run(
            list(argv), capture_output=True, timeout=command_timeout(argv), check=False
        )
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


def listed_names(run: Runner) -> frozenset[str] | None:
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


# A command started by `wsl.exe --exec` gets a search path without /usr/sbin (observed on
# WSL 3.0.5: `useradd` was not found). Every command inside an instance is therefore started
# through env with this fixed path, so it never depends on the instance's own PATH.
FIXED_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def wsl_exec(name: str, user: str) -> tuple[str, ...]:
    """The prefix of every command inside an instance: no shell, a fixed search path."""
    return (_WSL, "-d", name, "-u", user, "--exec", "/usr/bin/env", f"PATH={FIXED_PATH}")


def _inside(name: str, user: str, command: Sequence[str]) -> list[str]:
    return [*wsl_exec(name, user), *command]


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


def _conf_true(conf: configparser.ConfigParser, section: str, key: str) -> str:
    if not conf.has_section(section) or not conf.has_option(section, key):
        return MISSING
    return OK if conf.get(section, key).strip(" \t") == "true" else WRONG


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
        self.uid = 0
        self.listeners_found: tuple[str, ...] = ()
        self.folders: tuple[str, ...] = ()  # checked with files_owned
        self.folders_found: tuple[str, ...] = ()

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

    def conf_status(self, section_keys: Sequence[tuple[str, str]], *, want: str = "false") -> str:
        if (blocked := self._usable()) is not None:
            return blocked
        conf = _read_conf(self.run, self.dist)
        if isinstance(conf, str):
            return conf
        read = _conf_false if want == "false" else _conf_true
        return _combine(*(read(conf, s, k) for s, k in section_keys))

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
                    if match is not None:
                        self.uid = int(match.group(1))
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

    def conf_exact(self, *, systemd: bool, boot_command: str = "") -> str:
        """/etc/wsl.conf holds exactly what install writes: no other section or key (such as
        [user] default = root or [boot] command) can be in it."""
        if (blocked := self._usable()) is not None:
            return blocked
        if not self.user_valid or self.user == "root":
            return WRONG
        result = self.run(_inside(self.dist, "root", ["cat", CONF_PATH]))
        if result.returncode != 0:
            return MISSING
        expected = wsl_conf(self.user, systemd=systemd, boot_command=boot_command)
        return OK if result.stdout == expected else WRONG

    def default_user(self) -> str:
        """Who a plain `wsl.exe -d <instance>` session runs as: the checked user, never root."""
        if self.user_exists() != OK:
            return self.user_exists()
        result = self.run([_WSL, "-d", self.dist, "--exec", "/usr/bin/id", "-u"])
        if result.returncode != 0:
            return WRONG
        return OK if result.stdout == f"{self.uid}\n".encode() else WRONG

    def files_owned(self, *, probe_record: bool) -> str:
        """The files install writes in the instance are root's, mode 0644 (never left to the
        umask)."""
        if (blocked := self._usable()) is not None:
            return blocked
        wanted = [(CONF_PATH, False), (MARKER_PATH, False)]
        if probe_record:
            wanted.append((RECORD_PATH, True))
        statuses = [
            owned_status(
                self.run(_inside(self.dist, "root", owned_probe(path, "0644"))),
                path,
                optional=optional,
            )
            for path, optional in wanted
        ]
        if self.folders:
            done = self.run(_inside(self.dist, "root", folder_probe(self.folders)))
            problem = folder_refusal(done.returncode, done.stdout, self.dist)
            if problem is not None:
                self.folders_found = (problem,)
                statuses.append(WRONG)
        return _combine(*statuses)

    def mounts(self) -> list[str] | None:
        """Mounts not on the allow-list, None if /proc/mounts cannot be read."""
        result = self.run(_inside(self.dist, "root", ["cat", "/proc/mounts"]))
        if result.returncode != 0:
            return None
        text = _decode_utf8(result.stdout)
        return None if text is None else unexpected_mounts(text, self.extra_mounts)

    def no_shared_mounts(self) -> str:
        if (blocked := self._usable()) is not None:
            return blocked
        found = self.mounts()
        return WRONG if found is None or found else OK

    extra_mounts: tuple[tuple[str, str], ...] = ()

    # --- the agent instance's hardening (hosts/agent_room.py) ------------------------------

    def uid_unique(self, other: _Host) -> str:
        """The agent user has the fixed agent_room.AGENT_UID and no subordinate ids (other
        uids it could own sockets under, which the rules would not match), and no user of the
        other instance has the uid (`getent passwd <uid>` exits 2 there: no such entry).
        Without the other instance there is no user there to share it."""
        if self.user_exists() != OK:
            return self.user_exists()
        if self.uid != agent_room.AGENT_UID:
            return WRONG
        owners = {self.user, str(self.uid)}
        for table in ("/etc/subuid", "/etc/subgid"):
            done = self.run(_inside(self.dist, "root", ["cat", table]))
            if done.returncode != 0:
                absent = self.run(_inside(self.dist, "root", ["test", "-e", table]))
                if absent.returncode != 1:
                    return WRONG
                continue
            text = _decode_utf8(done.stdout)
            if text is None or any(line.split(":", 1)[0] in owners for line in text.splitlines()):
                return WRONG
        if other.distribution_exists() == MISSING:
            return OK
        if (blocked := other._usable()) is not None:
            return blocked
        done = self.run(_inside(other.dist, "root", ["getent", "passwd", str(self.uid)]))
        return OK if done.returncode == 2 else WRONG

    def wait_ready(self) -> bool:
        return self._usable() is None and wait_ready(self.run, self.dist)

    def boot_files_exact(self) -> str:
        """The boot script, the rule file and the agent user's shell are byte for byte what
        install writes, root's, modes 0755, 0644 and 0755, and the shell is the user's."""
        if (blocked := self._usable()) is not None:
            return blocked
        if self.user_exists() != OK:
            return self.user_exists()
        entry = self.run(_inside(self.dist, "root", ["getent", "passwd", self.user]))
        fields = (_decode_utf8(entry.stdout) or "").rstrip("\n").split(":")
        statuses = [
            OK if entry.returncode == 0 and fields[-1:] == [agent_room.SHELL_PATH] else WRONG
        ]
        for path, data, mode in (
            (agent_room.BOOT_PATH, agent_room.BOOT_SCRIPT, "0755"),
            (agent_room.NFT_PATH, agent_room.NFT_RULES, "0644"),
            (agent_room.SHELL_PATH, agent_room.SHELL_SCRIPT, "0755"),
        ):
            done = self.run(_inside(self.dist, "root", ["cat", path]))
            if done.returncode != 0:
                statuses.append(MISSING)
                continue
            statuses.append(OK if done.stdout == data else WRONG)
            statuses.append(
                owned_status(self.run(_inside(self.dist, "root", owned_probe(path, mode))), path)
            )
        return _combine(*statuses)

    def home_gated(self, ready: bool) -> str:
        """The agent user's home sits behind its boot script (hosts/agent_room.py): the home in
        /etc/passwd is HOME_PATH; the vault is root's (0700) and the data in it the user's
        (0700); beneath the mount HOME_PATH is root's, 0755 and empty (seen in a private mount
        namespace); and, once the boot script has finished, the data is mounted there."""
        if (blocked := self._usable()) is not None:
            return blocked
        if self.user_exists() != OK:
            return self.user_exists()
        entry = self.run(_inside(self.dist, "root", ["getent", "passwd", self.user]))
        fields = (_decode_utf8(entry.stdout) or "").rstrip("\n").split(":")
        statuses = [
            OK if entry.returncode == 0 and fields[5:6] == [agent_room.HOME_PATH] else WRONG
        ]
        for path, owner in ((agent_room.VAULT_PATH, "root"), (agent_room.DATA_PATH, self.user)):
            probe = owned_probe(path, "0700", "d", owner)
            statuses.append(owned_status(self.run(_inside(self.dist, "root", probe)), path))
        beneath = self.run(
            _inside(
                self.dist,
                "root",
                ["unshare", "--mount", "--propagation", "private", "/bin/sh", "-c",
                 agent_room.UNDER_HOME],
            )
        )  # fmt: skip
        home_line = f"{agent_room.HOME_PATH}\n".encode()
        statuses.append(OK if beneath.returncode == 0 and beneath.stdout == home_line else WRONG)
        if not ready:
            return _combine(*statuses, WRONG)
        source = self.run(
            _inside(
                self.dist,
                "root",
                ["findmnt", "-n", "-r", "-o", "SOURCE", "-M", agent_room.HOME_PATH],
            )
        )
        text = (_decode_utf8(source.stdout) or "").rstrip("\n")
        if source.returncode != 0:
            statuses.append(MISSING)
        else:
            statuses.append(OK if text.endswith(f"[{agent_room.DATA_PATH}]") else WRONG)
        return _combine(*statuses)

    def net_rules_loaded(self, ready: bool) -> str:
        """The boot script has finished (its marker is there) and the agent's table is loaded
        in the shared network namespace now: `nft list table` shows the hook, the exemption of
        every other uid and the loopback refusal."""
        if (blocked := self._usable()) is not None:
            return blocked
        if not ready:
            return WRONG
        family, table = agent_room.NFT_TABLE
        done = self.run(_inside(self.dist, "root", ["nft", "list", "table", family, table]))
        if done.returncode != 0:
            return MISSING
        text = _decode_utf8(done.stdout)
        if text is None:
            return WRONG
        lines = {" ".join(line.split()) for line in text.splitlines()}
        return OK if all(want in lines for want in agent_room.NFT_LOADED_LINES) else WRONG

    def no_route_to_root(self, *, runner: bool = False) -> str:
        """Beyond sudo and groups (no_sudo): root's and the user's passwords are locked (so su
        cannot work), and no regular file on the root file system has a set-uid or set-gid bit
        or a file capability beyond PRIVILEGED_ALLOWED (none): install removed them all, so
        sudo, su, mount, fusermount3 and the like cannot raise anyone's privileges. The scan
        must report how many files it looked at, at least PRIVILEGED_MIN_SCANNED: an empty
        answer is not taken for a clean system.

        In the `runner` instance the two programs rootless podman needs are allowed, with their
        exact mode, and files of ordinary accounts (container images) are not looked at."""
        if self.user_exists() != OK:
            return self.user_exists()
        shadow = self.run(_inside(self.dist, "root", ["getent", "shadow", "root", self.user]))
        text = _decode_utf8(shadow.stdout) if shadow.returncode == 0 else None
        if text is None:
            return WRONG
        entries = [line.split(":") for line in text.splitlines()]
        if len(entries) != 2 or any(len(e) < 2 or not e[1].startswith(("!", "*")) for e in entries):
            return WRONG
        return privileged_status(
            self.run(
                _inside(
                    self.dist, "root",
                    ["python3", "-I", "-c", agent_room.PRIVILEGED_SCRIPT, "list",
                     *(["system"] if runner else [])],
                )
            ),
            agent_room.RUNNER_PRIVILEGED_ALLOWED if runner else agent_room.PRIVILEGED_ALLOWED,
        )  # fmt: skip

    def no_listeners(self) -> str:
        """No process of this instance listens on TCP or UDP, or on an abstract Unix socket,
        in the network namespace all instances share, but systemd-resolved's stub on
        127.0.0.53 and 127.0.0.54 port 53 (which the agent user's rules refuse)."""
        if (blocked := self._usable()) is not None:
            return blocked
        done = self.run(
            _inside(self.dist, "root", ["ss", "-H", "-l", "-n", "-p", "-t", "-u", "-x"])
        )
        if done.returncode != 0:
            return MISSING
        text = _decode_utf8(done.stdout)
        found = None if text is None else unexpected_listeners(text)
        if text is None or found is None:
            self.listeners_found = ("a line of the listing of sockets could not be read",)
            return WRONG
        # The runner's systemd always listens on Unix sockets of its own: a listing with no
        # line naming a process shows that `ss -p` did not see this instance's processes.
        if not any("users:(" in line for line in text.splitlines()):
            self.listeners_found = ("no line of the listing of sockets names a process",)
            return WRONG
        more = len(found) - MAX_FOUND
        self.listeners_found = (
            *found[:MAX_FOUND],
            *([f"and {more} more"] if more > 0 else []),
        )
        return WRONG if found else OK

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
        # A drive can be mounted anywhere, not only under /mnt, and in any mount namespace
        # of any process or thread.
        mounts = self.run(_inside(self.dist, "root", ["sh", "-c", MOUNT_TABLES_SCRIPT]))
        if mounts.returncode != 0:
            return WRONG
        text = _decode_utf8(mounts.stdout)
        if text is None:
            return WRONG
        lines = text.splitlines()
        if not lines or lines.pop() != "end" or "complete" not in lines:
            return WRONG
        tables = [line for line in lines if line != "complete"]
        if not tables:
            return WRONG
        drives: list[list[str]] = []
        for line in tables:
            fields = line.split(" ")
            if len(fields) < 4:
                return WRONG
            if is_drive_mount(fields[1], fields[2], fields[3]):
                drives.append(fields)
        if not drives:
            return OK
        if not self._open_vault(drives):
            return WRONG
        self.drives_found = ("vault open",)
        # The allow-list of mounts lets the open vault through as well.
        from agent_airlock import vault

        self.extra_mounts = (*self.extra_mounts, (vault.MOUNT, "9p"))
        return OK

    drives_found: tuple[str, ...] = ()
    holds_vaults = False  # the runner instance alone

    def _open_vault(self, drives: Sequence[Sequence[str]]) -> bool:
        """Whether every drive mount of every table is the open vault: the runner instance's
        place or a container's /data of it, served as 9p, read-only, all of one letter, while
        a holder has the vault lock."""
        if not self.holds_vaults:
            return False
        from agent_airlock import vault

        letters = set()
        for fields in drives:
            point, kind, options = fields[1], fields[2], fields[3]
            letter = drive_letter(options)
            if point not in (vault.MOUNT, "/data") or kind != "9p" or letter is None:
                return False
            if options.split(",")[0] != "ro":
                return False
            letters.add(letter)
        if len(letters) != 1:
            return False
        # flock would make a lock file that is not there: looked for first. It takes a free lock
        # for an instant. That happens only while a drive is mounted and no holder has the lock,
        # and a holder starting then is refused for the mounted drive anyway.
        if self.run(_inside(self.dist, "root", ["test", "-f", vault.LOCK_PATH])).returncode != 0:
            return False
        held = self.run(
            _inside(
                self.dist, "root",
                ["flock", "--nonblock", "--conflict-exit-code", "3", vault.LOCK_PATH, "true"],
            )
        )  # fmt: skip
        return held.returncode == 3

    def vault_parent_shared(self) -> str:
        """The folder a vault is mounted below is a shared mount, as the unit install writes
        makes it: without it Podman would not see a vault mounted after its start."""
        if (blocked := self._usable()) is not None:
            return blocked
        from agent_airlock import vault

        done = self.run(
            _inside(self.dist, "root", ["findmnt", "-n", "-o", "PROPAGATION", vault.PARENT])
        )
        if done.returncode == 1:
            return MISSING
        return OK if done.returncode == 0 and done.stdout == b"shared\n" else WRONG


_RESOLVED_STUB = ("127.0.0.53:53", "127.0.0.54:53")
# How long doctor and the self-test wait for the agent instance's boot script.
READY_TRIES = 40
READY_PAUSE = 0.5
PAUSE: Callable[[float], None] = time.sleep


def wait_ready(run: Runner, dist: str) -> bool:
    """Wait (at most READY_TRIES * READY_PAUSE seconds) for the agent instance's boot-script
    marker: WSL starts commands while the script still runs, so a look before it would see the
    shares and miss the rules (observed)."""
    for attempt in range(READY_TRIES):
        done = run(_inside(dist, "root", ["test", "-e", agent_room.READY_PATH]))
        if done.returncode == 0:
            return True
        if done.returncode != 1:
            return False
        if attempt + 1 < READY_TRIES:
            PAUSE(READY_PAUSE)
    return False


AGENT_REFUSED = (
    "refused: the agent instance is not closed off: its boot script has not finished within"
    f" {READY_TRIES * READY_PAUSE:g} s, or failed (then its marker never appears). Nothing was"
    " started. See `airlock doctor`."
)


# The Windows host's IPv4 addresses with their prefix lengths, one `<address>/<prefix>` a line.
ADDRESSES_COMMAND = (
    "Get-NetIPAddress -AddressFamily IPv4 | ForEach-Object { $_.IPAddress + '/' + $_.PrefixLength }"
)


def addresses_argv(powershell: str) -> list[str]:
    return [powershell, "-NoProfile", "-NonInteractive", "-Command", ADDRESSES_COMMAND]


def host_interfaces(
    run: Runner, environ: Mapping[str, str]
) -> list[ipaddress.IPv4Interface] | None:
    """The Windows host's IPv4 addresses and networks (loopback left out), or None if they
    cannot be read."""
    from agent_airlock.hosts import windows_probe  # here: windows_probe imports this module

    powershell = windows_probe._powershell(environ)
    if powershell is None:
        return None
    done = run(addresses_argv(powershell))
    text = _decode_utf8(done.stdout) if done.returncode == 0 else None
    if text is None:
        return None
    found: list[ipaddress.IPv4Interface] = []
    for line in text.split():
        try:
            interface = ipaddress.IPv4Interface(line)
        except ValueError:
            return None
        if not interface.ip.is_loopback and interface not in found:
            found.append(interface)
    return found or None


def host_blocks(interfaces: Sequence[ipaddress.IPv4Interface]) -> list[str]:
    """What `airlock agent` adds to the agent's blocked set: each address of the Windows host
    and each of its networks (a prefix of 8 or longer), as far as no private range holds it."""
    private = [ipaddress.IPv4Network(n) for n in agent_room.PRIVATE4]
    wanted: list[ipaddress.IPv4Network] = []
    for interface in interfaces:
        for net in (ipaddress.IPv4Network(f"{interface.ip}/32"), interface.network):
            if net.prefixlen < 8 or any(net.subnet_of(p) for p in private):
                continue
            if not any(net.subnet_of(w) for w in wanted):
                wanted = [w for w in wanted if not w.subnet_of(net)] + [net]
    return sorted(str(n) for n in wanted)


def agent_session(windows: WindowsHost, command: Sequence[str]) -> list[str]:
    """The session `airlock agent` starts: as the agent user, through its login shell (which
    waits for the marker too), in its home; a command, if given, runs through that shell."""
    argv = [_WSL, "-d", windows.agent_distribution, "-u", windows.agent_user]
    argv += ["--cd", agent_room.HOME_PATH]
    return [*argv, "--", *command] if command else argv


ADDRESSES_REFUSED = (
    "refused: the Windows host's addresses cannot be read (Get-NetIPAddress), so they cannot be"
    " added to the agent user's refused addresses. Nothing was started."
)
BLOCK_REFUSED = (
    "refused: the Windows host's addresses could not be added to the agent user's refused"
    " addresses (nft in the agent instance). Nothing was started. See `airlock doctor`."
)


def start_agent(
    windows: WindowsHost,
    run: Runner,
    start: Callable[[list[str]], int],
    out: Callable[[str], None],
    command: Sequence[str] = (),
    environ: Mapping[str, str] | None = None,
) -> int:
    """`airlock agent`: start the agent instance (as root, so that no process of the agent user
    exists before the marker), wait for its boot script's marker, add the Windows host's own
    addresses and networks to the agent user's refused addresses (WSL cannot see them in NAT
    mode; on a network with public addresses no private range holds them), and only then start
    the agent's session. Any step failing: refused (exit 1), nothing started. Otherwise the
    session's own exit code."""
    if not wait_ready(run, windows.agent_distribution):
        out(AGENT_REFUSED)
        return 1
    interfaces = host_interfaces(run, os.environ if environ is None else environ)
    if interfaces is None:
        out(ADDRESSES_REFUSED)
        return 1
    blocks = host_blocks(interfaces)
    if blocks:
        family, table = agent_room.NFT_TABLE
        added = run(
            _inside(
                windows.agent_distribution,
                "root",
                ["nft", "add", "element", family, table, agent_room.BLOCKED_SET,
                 "{ " + ", ".join(blocks) + " }"],
            )
        )  # fmt: skip
        if added.returncode != 0:
            out(BLOCK_REFUSED)
            return 1
    shown = ", ".join(blocks) or "none beyond the private ranges"
    out(f"the Windows host's addresses refused to the agent user: {shown}")
    return start(agent_session(windows, command))


def privileged_status(done: CommandResult, allowed: Mapping[str, str]) -> str:
    """OK when agent_room.PRIVILEGED_SCRIPT's listing names no file but the allowed ones (path
    and exact mode) and
    ends with a scan of at least PRIVILEGED_MIN_SCANNED files."""
    text = _decode_utf8(done.stdout) if done.returncode == 0 else None
    if text is None or not text.endswith("\n"):
        return WRONG
    lines = text.splitlines()
    last = lines[-1].split(" ")
    if len(last) != 2 or last[0] != "scanned" or not last[1].isdigit():
        return WRONG
    if int(last[1]) < agent_room.PRIVILEGED_MIN_SCANNED:
        return WRONG
    for line in lines[:-1]:
        words = line.split(" ", 2)
        if len(words) != 3 or words[0] != "privileged":
            return WRONG
        if allowed.get(words[2]) != words[1]:
            return WRONG
    return OK


MAX_FOUND = 10
MAX_FOUND_CHARS = 200


def _shown(text: str) -> str:
    """Text from inside an instance (a process may name itself and its sockets as it likes) as
    part of one line: printable ASCII, anything else as `?`, of bounded length."""
    clean = "".join(c if " " <= c <= "~" else "?" for c in text)
    return clean if len(clean) <= MAX_FOUND_CHARS else clean[: MAX_FOUND_CHARS - 3] + "..."


def unexpected_listeners(text: str) -> list[str] | None:
    """From `ss -H -l -n -p -t -u -x` in an instance: the listeners of that instance's own
    processes (the lines with `users:`; the namespace is shared, so other instances' sockets
    are listed without a process) that another instance could reach: any TCP or UDP socket but
    systemd-resolved's stub, and any abstract Unix socket (a name starting with @). Sockets on
    the instance's own file system are not reachable from another instance's mount namespace.
    Each as kind, address and what ss says of its processes, as text for a person (_shown).
    None if a line cannot be read."""
    found = []
    for line in text.splitlines():
        if not line.strip():
            continue
        fields = line.split()
        if len(fields) < 5:
            return None
        if "users:(" not in line:
            continue
        kind, local = fields[0], fields[4]
        users = line[line.index("users:(") :].rstrip()
        if kind in ("tcp", "udp"):
            address = re.sub(r"%[^:]*:", ":", local)
            if address in _RESOLVED_STUB and "systemd-resolve" in line:
                continue
            found.append(_shown(f"{kind} {address} {users}"))
        elif kind.startswith("u_") and local.startswith("@"):
            found.append(_shown(f"{kind} {local[:80]} {users}"))
    return found


def doctor(
    windows: WindowsHost, run: Runner, expected: linux.Expected | None = None
) -> tuple[Check, ...]:
    """Report all checks in the order of CHECK_NAMES, then, with `expected`, the checks of the
    Linux half in the runner instance (ALL_CHECK_NAMES). Only reads; never raises for bad
    output."""
    from agent_airlock.hosts import linux as linux_host

    checks = _windows_checks(windows, run)
    if expected is None:
        return checks
    needed = ("runner_distribution_exists", "runner_user_exists")
    runner_usable = all(c.status == OK for c in checks if c.name in needed)
    if not runner_usable:
        return checks + tuple(Check("runner_" + n, MISSING) for n in LINUX_CHECK_NAMES)
    target = linux_host.wsl_target(windows.runner_distribution, windows.runner_user)
    found = {c.name: c for c in linux_host.doctor(target, run, expected)}
    return checks + tuple(
        Check("runner_" + n, found[n].status, found[n].found) for n in LINUX_CHECK_NAMES
    )


def _windows_checks(windows: WindowsHost, run: Runner) -> tuple[Check, ...]:
    installed = run([_WSL, "--version"]).returncode == 0
    listed = listed_names(run) if installed else None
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
    from agent_airlock import vault

    runner.extra_mounts = (("/srv/airlock/out", "tmpfs"), (vault.PARENT, "ext4"))
    runner.holds_vaults = True
    # The agent user's home, which its boot script bind-mounts from the instance's own disk.
    agent.extra_mounts = ((agent_room.HOME_PATH, "ext4"),)
    agent.folders = AGENT_FOLDERS
    if not installed:
        statuses = [MISSING] * len(CHECK_NAMES)
    else:
        # Before anything is read in the agent instance: its boot script must have finished.
        ready = agent.wait_ready()
        statuses = [
            OK,
            agent.distribution_exists(),
            agent.wsl2(),
            agent.conf_status([("automount", "enabled")]),
            agent.conf_status([("interop", "enabled"), ("interop", "appendWindowsPath")]),
            agent.user_exists(),
            agent.no_sudo(),
            agent.drives_not_mounted(),
            agent.conf_exact(systemd=False, boot_command=agent_room.BOOT_PATH),
            agent.default_user(),
            agent.files_owned(probe_record=True),
            agent.no_shared_mounts(),
            agent.uid_unique(runner),
            agent.boot_files_exact(),
            agent.home_gated(ready),
            agent.net_rules_loaded(ready),
            agent.no_route_to_root(),
            runner.distribution_exists(),
            runner.wsl2(),
            runner.conf_status([("automount", "enabled")]),
            runner.conf_status([("interop", "enabled"), ("interop", "appendWindowsPath")]),
            runner.conf_status([("boot", "systemd")], want="true"),
            runner.user_exists(),
            runner.no_sudo(),
            runner.no_route_to_root(runner=True),
            runner.drives_not_mounted(),
            runner.conf_exact(systemd=True),
            runner.default_user(),
            runner.files_owned(probe_record=False),
            runner.no_shared_mounts(),
            runner.vault_parent_shared(),
            runner.no_listeners(),
        ]
    found = {
        "agent_wsl_files_owned": agent.folders_found,
        "runner_drives_not_mounted": runner.drives_found,
        "runner_no_listeners": runner.listeners_found,
    }
    return tuple(Check(n, s, found.get(n, ())) for n, s in zip(CHECK_NAMES, statuses, strict=True))
