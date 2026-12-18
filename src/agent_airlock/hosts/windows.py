"""Doctor for a Windows host (docs/formats.md, section 8). Issues only read commands."""

from __future__ import annotations

import configparser
import re
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from agent_airlock.config import WindowsHost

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
    "runner_distribution_exists",
    "runner_distribution_wsl2",
    "runner_automount_off",
    "runner_interop_off",
    "runner_systemd_on",
    "runner_user_exists",
    "runner_user_no_sudo",
    "runner_drives_not_mounted",
    "runner_wsl_conf_exact",
    "runner_default_user",
    "runner_wsl_files_owned",
    "runner_no_shared_mounts",
)
# Mounts that WSL itself puts into every instance and that install cannot remove (WSLg,
# /mnt/wsl, the Windows driver folder): reported, never part of "intact" (owner decision
# pending, docs/install-windows.md, known limits).
SHARE_CHECKS = ("agent_no_shared_mounts", "runner_no_shared_mounts")
# The checks of what the Linux half set up in the runner instance (hosts/linux.py), reported
# here with the prefix runner_. linux.CHECK_NAMES without user_exists, which is checked above
# (a copy: linux imports this module; a test keeps the two equal).
LINUX_CHECK_NAMES: tuple[str, ...] = (
    "systemd_running",
    "podman_version",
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
# keep an existing runner instance and run the Linux half in it again.
WINDOWS_RUNNER_CHECKS = tuple(
    n for n in CHECK_NAMES if n.startswith("runner_") and n not in SHARE_CHECKS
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
# A Windows drive mount in /proc/mounts: type drvfs, or 9p served as drvfs (WSL's documented
# form; not yet checked against a real instance). Other 9p mounts of WSL are not drives.
_DRVFS_OPTION = re.compile(r"(?:^|[,;])aname=drvfs(?:[,;]|$)")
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


def wsl_conf(default_user: str, *, systemd: bool = False) -> bytes:
    """The /etc/wsl.conf install writes, byte for byte; doctor compares the file with it.

    The runner's starts systemd (`systemd=True`): the output area is a systemd mount unit, and
    rootless podman needs the user's systemd manager for cgroup delegation. With systemd, fstab
    is read by systemd itself whatever mountFsTab says; mountFsTab stays false, nothing is put
    in /etc/fstab, and the mount checks read /proc/mounts, which covers any mount.
    """
    if _USER_RE.fullmatch(default_user) is None or default_user == "root":
        raise ValueError("user name is not allowed")
    boot = "[boot]\nsystemd = true\n\n" if systemd else ""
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
        done = subprocess.run(list(argv), capture_output=True, timeout=60, check=False)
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

    def conf_exact(self, *, systemd: bool) -> str:
        """/etc/wsl.conf holds exactly what install writes: no other section or key (such as
        [user] default = root or [boot] command) can be in it."""
        if (blocked := self._usable()) is not None:
            return blocked
        if not self.user_valid or self.user == "root":
            return WRONG
        result = self.run(_inside(self.dist, "root", ["cat", CONF_PATH]))
        if result.returncode != 0:
            return MISSING
        return OK if result.stdout == wsl_conf(self.user, systemd=systemd) else WRONG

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
    found = {c.name: c.status for c in linux_host.doctor(target, run, expected)}
    return checks + tuple(Check("runner_" + n, found[n]) for n in LINUX_CHECK_NAMES)


def _windows_checks(windows: WindowsHost, run: Runner) -> tuple[Check, ...]:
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
    runner.extra_mounts = (("/srv/airlock/out", "tmpfs"),)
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
            agent.conf_exact(systemd=False),
            agent.default_user(),
            agent.files_owned(probe_record=True),
            agent.no_shared_mounts(),
            runner.distribution_exists(),
            runner.wsl2(),
            runner.conf_status([("automount", "enabled")]),
            runner.conf_status([("interop", "enabled"), ("interop", "appendWindowsPath")]),
            runner.conf_status([("boot", "systemd")], want="true"),
            runner.user_exists(),
            runner.no_sudo(),
            runner.drives_not_mounted(),
            runner.conf_exact(systemd=True),
            runner.default_user(),
            runner.files_owned(probe_record=False),
            runner.no_shared_mounts(),
        ]
    return tuple(Check(n, s) for n, s in zip(CHECK_NAMES, statuses, strict=True))
