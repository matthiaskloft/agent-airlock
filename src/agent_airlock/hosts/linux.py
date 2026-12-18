"""The runner host on Linux: its fixed layout, the files provisioning writes, and its doctor.

The same code serves a plain Linux machine (commands run locally, as root or through `sudo -n`)
and the runner instance of a Windows host (commands run through `wsl.exe -d <instance> -u <user>
--exec`, docs/install-windows.md). Either way it is a `Target`: two argument prefixes, one that
runs a command as root and one that runs it as the runner user.

Layout (docs/install-linux.md):

- the kit: a root-owned virtual environment under KIT_DIR, installed from a pinned wheel; the
  runner user can run it but not change it.
- the launcher LAUNCHER: runs the kit with the fixed configuration CONFIG_PATH.
- the output area OUTPUT_AREA: a tmpfs mounted by a systemd unit, with `size=` and `nr_inodes=`
  no larger than the project's output_size and output_entries, owned by the runner user, mode
  0700. A tmpfs reports both caps exactly; it is emptied when the host stops.
- the ledger folder LEDGER_DIR, owned by the runner user, mode 0700.
- cgroup v2 controllers cpu, memory and pids delegated to the runner user's systemd manager,
  which lingers (it runs without a login, as a command started by wsl.exe has none).
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from agent_airlock.hosts.windows import MISSING, OK, WRONG, Check, CommandResult

KIT_DIR = "/opt/airlock"
VENV = KIT_DIR + "/venv"
WHEEL_DIR = KIT_DIR + "/wheels"
CONFIG_DIR = "/etc/airlock"
CONFIG_PATH = CONFIG_DIR + "/airlock.toml"
KIT_PIN_PATH = CONFIG_DIR + "/kit.sha256"  # written last: provisioning finished
LAUNCHER = "/usr/local/bin/airlock"
OUTPUT_AREA = "/srv/airlock/out"
# systemd names a mount unit after its mount point; the path holds no character it escapes.
OUTPUT_UNIT = "srv-airlock-out.mount"
OUTPUT_UNIT_PATH = "/etc/systemd/system/" + OUTPUT_UNIT
DELEGATE_PATH = "/etc/systemd/system/user@.service.d/agent-airlock-delegate.conf"
LEDGER_DIR = "/var/lib/airlock"
LINGER_DIR = "/var/lib/systemd/linger"

# Debian-family packages. podman must be at least MIN_PODMAN (Ubuntu 24.04 has 4.9).
PACKAGES = ("podman", "uidmap", "dbus-user-session", "python3-venv")
# The oldest podman the runner accepts. Mirrors runner.MIN_PODMAN of PR #2 (4.3); becomes an
# import of it once that is on main.
MIN_PODMAN = (4, 3)
CONTROLLERS = ("cpu", "memory", "pids")
SUBID_RANGE = "100000-165535"

CHECK_NAMES: tuple[str, ...] = (
    "systemd_running",
    "user_exists",
    "podman_version",
    "subids",
    "linger",
    "cgroup_delegated",
    "podman_rootless",
    "output_area",
    "kit_installed",
)

_USER_RE = re.compile(r"[a-z_][a-z0-9_-]{0,31}", re.ASCII)
_UID_RE = re.compile(r"([1-9][0-9]{0,9})\n?", re.ASCII)
_PODMAN_VERSION = re.compile(r"podman version ([0-9]{1,4})\.([0-9]{1,4})\.[0-9]{1,6}\S*\n?")
_STAT_FS = re.compile(r"([0-9]{1,20}) ([0-9]{1,20}) ([0-9]{1,20})\n?", re.ASCII)
_STAT_DIR = re.compile(r"([0-9]{1,10}) ([0-7]{1,4})\n?", re.ASCII)
WHEEL_NAME = re.compile(r"agent_airlock-[0-9][0-9A-Za-z.+]{0,40}-py3-none-any\.whl", re.ASCII)

Runner = Callable[[Sequence[str]], CommandResult]


@dataclass(frozen=True)
class Target:
    """How commands reach the Linux host: as root, and as the runner user."""

    user: str
    root_prefix: tuple[str, ...]
    user_prefix: tuple[str, ...]
    instance: str = ""  # the WSL instance, if the host is one

    def root(self, *command: str) -> tuple[str, ...]:
        return (*self.root_prefix, *command)

    def as_user(self, *command: str) -> tuple[str, ...]:
        return (*self.user_prefix, *command)


def local_target(user: str, *, is_root: bool) -> Target:
    """This machine. As root commands run directly; otherwise through `sudo -n` (no prompt)."""
    if is_root:
        return Target(user, (), ("runuser", "-u", user, "--"))
    return Target(user, ("sudo", "-n"), ("sudo", "-n", "-u", user, "--"))


def wsl_target(instance: str, user: str) -> Target:
    """The runner instance of a Windows host, reached with `wsl.exe --exec` (no shell)."""
    return Target(
        user,
        ("wsl.exe", "-d", instance, "-u", "root", "--exec"),
        ("wsl.exe", "-d", instance, "-u", user, "--exec"),
        instance,
    )


def valid_user(user: str) -> bool:
    return type(user) is str and _USER_RE.fullmatch(user) is not None and user != "root"


def page_capped(size: int, page: int) -> int:
    """The tmpfs size to ask for: `size` rounded down to whole pages (a tmpfs rounds up)."""
    return size - size % page


def delegate_conf() -> bytes:
    return (
        "# Written by agent-airlock install. Lets each user's systemd manager, and so rootless\n"
        "# podman, limit CPU, memory and processes of a run.\n"
        "[Service]\n"
        f"Delegate={' '.join(CONTROLLERS)}\n"
    ).encode("ascii")


def output_unit(size: int, entries: int, uid: int | str, gid: int | str) -> bytes:
    """The mount unit of the output area. `size` must already be whole pages; uid and gid are
    numbers, or placeholders in a dry run where the user does not exist yet."""
    options = f"size={size},nr_inodes={entries},mode=0700,uid={uid},gid={gid},nosuid,nodev,noexec"
    return (
        "# Written by agent-airlock install. The output area of runs: its size and number of\n"
        "# entries are capped by the kernel, as the runner requires.\n"
        "[Unit]\n"
        "Description=agent-airlock output area\n"
        "\n"
        "[Mount]\n"
        "What=tmpfs\n"
        f"Where={OUTPUT_AREA}\n"
        "Type=tmpfs\n"
        f"Options={options}\n"
        "\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    ).encode("ascii")


def launcher() -> bytes:
    return (
        "#!/bin/sh\n"
        "# Written by agent-airlock install. Runs the kit with its fixed configuration and the\n"
        "# runtime folder rootless podman needs (a command started by wsl.exe has none).\n"
        'XDG_RUNTIME_DIR="/run/user/$(id -u)"\n'
        "export XDG_RUNTIME_DIR\n"
        f'exec {VENV}/bin/airlock --config {CONFIG_PATH} "$@"\n'
    ).encode("ascii")


def kit_pin(wheel: str, sha256: str) -> bytes:
    """The record of the installed kit, in the form `sha256sum --check` reads."""
    return f"{sha256}  {WHEEL_DIR}/{wheel}\n".encode("ascii")


def parse_podman_version(stdout: bytes) -> tuple[int, int] | None:
    try:
        text = stdout.decode("ascii")
    except UnicodeDecodeError:
        return None
    match = _PODMAN_VERSION.fullmatch(text)
    return None if match is None else (int(match.group(1)), int(match.group(2)))


def podman_new_enough(stdout: bytes) -> bool:
    found = parse_podman_version(stdout)
    return found is not None and found >= MIN_PODMAN


def parse_uid(stdout: bytes) -> int | None:
    """A uid above 0 from `id -u` or `id -g`; uid 0 is root under any name."""
    try:
        text = stdout.decode("ascii")
    except UnicodeDecodeError:
        return None
    match = _UID_RE.fullmatch(text)
    return None if match is None else int(match.group(1))


@dataclass(frozen=True)
class Expected:
    """What the doctor compares against: the project's limits and the pinned kit."""

    output_size: int  # bytes
    output_entries: int
    wheel: str
    wheel_sha256: str


class _Doctor:
    def __init__(self, target: Target, run: Runner, expected: Expected) -> None:
        self.t = target
        self.run = run
        self.expected = expected
        self._uid: int | str | None = "unread"

    def _ok(self, argv: Sequence[str]) -> CommandResult:
        return self.run(list(argv))

    def systemd_running(self) -> str:
        # sd_booted(): systemd is the init system exactly when this folder exists.
        code = self._ok(self.t.root("test", "-d", "/run/systemd/system")).returncode
        return OK if code == 0 else MISSING if code == 1 else WRONG

    def uid(self) -> int | None:
        if self._uid == "unread":
            if not valid_user(self.t.user):
                self._uid = None
            else:
                done = self._ok(self.t.root("id", "-u", self.t.user))
                self._uid = parse_uid(done.stdout) if done.returncode == 0 else None
        return self._uid if isinstance(self._uid, int) else None

    def user_exists(self) -> str:
        if not valid_user(self.t.user):
            return WRONG
        return OK if self.uid() is not None else MISSING

    def podman_version(self) -> str:
        done = self._ok(self.t.root("podman", "--version"))
        if done.returncode != 0:
            return MISSING
        return OK if podman_new_enough(done.stdout) else WRONG

    def subids(self) -> str:
        if self.uid() is None:
            return MISSING
        for path in ("/etc/subuid", "/etc/subgid"):
            code = self._ok(self.t.root("grep", "-q", "-e", f"^{self.t.user}:", path)).returncode
            if code != 0:
                return MISSING if code == 1 else WRONG
        return OK

    def linger(self) -> str:
        if self.uid() is None:
            return MISSING
        code = self._ok(self.t.root("test", "-f", f"{LINGER_DIR}/{self.t.user}")).returncode
        return OK if code == 0 else MISSING if code == 1 else WRONG

    def cgroup_delegated(self) -> str:
        uid = self.uid()
        if uid is None:
            return MISSING
        path = f"/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/cgroup.controllers"
        done = self._ok(self.t.root("cat", path))
        if done.returncode != 0:
            return MISSING
        try:
            found = set(done.stdout.decode("ascii").split())
        except UnicodeDecodeError:
            return WRONG
        return OK if set(CONTROLLERS) <= found else WRONG

    def podman_rootless(self) -> str:
        uid = self.uid()
        if uid is None:
            return MISSING
        done = self._ok(
            self.t.as_user(
                "env", f"XDG_RUNTIME_DIR=/run/user/{uid}", "podman", "info", "--format", "json"
            )
        )
        if done.returncode != 0:
            return WRONG
        try:
            data = json.loads(done.stdout.decode("utf-8"))
            host = data["host"]
            rootless = host["security"]["rootless"]
            version = host["cgroupVersion"]
            controllers = host["cgroupControllers"]
        except (ValueError, KeyError, TypeError, IndexError, RecursionError):
            return WRONG
        if rootless is not True or version != "v2" or type(controllers) is not list:
            return WRONG
        return OK if set(CONTROLLERS) <= set(map(str, controllers)) else WRONG

    def output_area(self) -> str:
        uid = self.uid()
        if uid is None:
            return MISSING
        # %b total blocks, %S fundamental block size (f_frsize), %c total inodes: what the
        # runner reads with statvfs.
        done = self._ok(self.t.root("stat", "--file-system", "--format=%b %S %c", OUTPUT_AREA))
        if done.returncode != 0:
            return MISSING
        match = _STAT_FS.fullmatch(done.stdout.decode("ascii", "replace"))
        if match is None:
            return WRONG
        blocks, frsize, inodes = (int(g) for g in match.groups())
        if blocks <= 0 or frsize <= 0 or inodes <= 0:
            return WRONG
        if blocks * frsize > self.expected.output_size or inodes > self.expected.output_entries:
            return WRONG
        mine = self._ok(self.t.root("stat", "--format=%u %a", OUTPUT_AREA))
        found = _STAT_DIR.fullmatch(mine.stdout.decode("ascii", "replace"))
        if mine.returncode != 0 or found is None:
            return WRONG
        if int(found.group(1)) != uid or found.group(2) != "700":
            return WRONG
        # Empty: nothing at depth one (find prints the first entry it meets, if any).
        listing = self._ok(
            self.t.root("find", OUTPUT_AREA, "-mindepth", "1", "-maxdepth", "1", "-print", "-quit")
        )
        return OK if listing.returncode == 0 and listing.stdout == b"" else WRONG

    def kit_installed(self) -> str:
        exp = self.expected
        if WHEEL_NAME.fullmatch(exp.wheel) is None:
            return WRONG
        pin = self._ok(self.t.root("cat", KIT_PIN_PATH))
        if pin.returncode != 0:
            return MISSING
        if pin.stdout != kit_pin(exp.wheel, exp.wheel_sha256):
            return WRONG
        script = self._ok(self.t.root("cat", LAUNCHER))
        if script.returncode != 0 or script.stdout != launcher():
            return WRONG
        # The wheel on disk still has the pinned hash.
        check = self._ok(self.t.root("sha256sum", "--check", "--strict", "--quiet", KIT_PIN_PATH))
        return OK if check.returncode == 0 else WRONG


def doctor(target: Target, run: Runner, expected: Expected) -> tuple[Check, ...]:
    """The checks of a provisioned runner host, in the order of CHECK_NAMES. Only reads."""
    d = _Doctor(target, run, expected)
    statuses = [
        d.systemd_running(),
        d.user_exists(),
        d.podman_version(),
        d.subids(),
        d.linger(),
        d.cgroup_delegated(),
        d.podman_rootless(),
        d.output_area(),
        d.kit_installed(),
    ]
    return tuple(Check(n, s) for n, s in zip(CHECK_NAMES, statuses, strict=True))


def caller_target(user: str, caller: str, *, is_root: bool) -> Target:
    """For read-only checks run on the host itself: as the caller, with no sudo where it is not
    needed. Inside the runner host the caller is usually the runner user (the launcher)."""
    if caller == user:
        return Target(user, (), ())
    if is_root:
        return Target(user, (), ("runuser", "-u", user, "--"))
    return Target(user, (), ("sudo", "-n", "-u", user, "--"))
