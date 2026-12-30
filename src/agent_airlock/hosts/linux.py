"""The runner host on Linux: its fixed layout, the files provisioning writes, and its doctor.

The same code serves a plain Linux machine (commands run locally, as root or through `sudo -n`)
and the runner instance of a Windows host (commands run through `wsl.exe -d <instance> -u <user>
--exec`, docs/install-windows.md). Either way it is a `Target`: two argument prefixes, one that
runs a command as root and one that runs it as the runner user.

Layout (docs/install-linux.md):

- the kit: a root-owned virtual environment under KIT_DIR, installed from a pinned wheel; the
  runner user can run it but not change it.
- the launcher LAUNCHER: runs the kit in a clean environment. The owner's settings have one fixed
  place (OWNER_PATH), which no argument changes; the project's file comes with each request.
- the output area OUTPUT_AREA: a tmpfs mounted by a systemd unit, with `size=` and `nr_inodes=`
  no larger than the owner's output_size and output_entries, owned by the runner user, mode
  0700. A tmpfs reports both caps exactly; it is emptied when the host stops.
- the ledger folder LEDGER_DIR and in it zone.KEPT_DIRS, zone.CODE_DIR and zone.DATA_DIR, owned by
  the runner user, mode 0700.
- cgroup v2 controllers cpu, memory and pids delegated to the runner user's systemd manager,
  which lingers (it runs without a login, as a command started by wsl.exe has none).
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from agent_airlock import owner, pins, runner, vault, zone
from agent_airlock.code import git_new_enough
from agent_airlock.hosts.windows import (
    FIXED_PATH,
    MISSING,
    OK,
    WRONG,
    Check,
    CommandResult,
    folder_probe,
    folder_refusal,
    folders_to,
    owned_probe,
    owned_status,
    wsl_exec,
)

KIT_DIR = "/opt/airlock"
VENV = KIT_DIR + "/venv"
KIT_ENTRY = VENV + "/bin/airlock"  # what the launcher runs
WHEEL_DIR = KIT_DIR + "/wheels"
CONFIG_DIR = "/etc/airlock"
KIT_PIN_PATH = CONFIG_DIR + "/kit.sha256"  # written last: provisioning finished
LAUNCHER = "/usr/local/bin/airlock"
# The owner's pins file. On a plain Linux machine the owner creates it (`airlock pins`); in the
# runner instance of a Windows host the Windows half installs a copy of the Windows one.
PINS_DIR = pins.LINUX_DIR
PINS_PATH = pins.LINUX_PATH
OWNER_PATH = owner.LINUX_PATH  # the owner's settings, beside the pins, made the same way
OUTPUT_AREA = "/srv/airlock/out"
# systemd names a mount unit after its mount point; the path holds no character it escapes.
OUTPUT_UNIT = "srv-airlock-out.mount"
OUTPUT_UNIT_PATH = "/etc/systemd/system/" + OUTPUT_UNIT
DELEGATE_DIR = "/etc/systemd/system/user@.service.d"
DELEGATE_PATH = DELEGATE_DIR + "/agent-airlock-delegate.conf"
LEDGER_DIR = zone.LEDGER_DIR
SHAPES_DIR = zone.SHAPES_DIR  # shapes kept for approve, inside the ledger folder
USER_DIRS = (LEDGER_DIR, *zone.KEPT_DIRS, zone.CODE_DIR, zone.DATA_DIR)  # the runner user's, 0700
LINGER_DIR = "/var/lib/systemd/linger"

# Debian-family packages. podman must be at least MIN_PODMAN (Ubuntu 24.04 has 4.9), git at
# least code.MIN_GIT (Ubuntu 24.04 has 2.43).
PACKAGES = ("podman", "uidmap", "dbus-user-session", "python3-venv", "git")
# The oldest podman and the controllers the runner accepts: the runner's own values.
MIN_PODMAN = runner.MIN_PODMAN
CONTROLLERS = runner.REQUIRED_CONTROLLERS
# Sub-ids: each user's range must be its own. A range shared with another user would let that
# user's containers and the runner's share ids. No fixed range is used: an existing one is kept
# only if it overlaps no other user's, otherwise the next free range after all others is taken.
SUBID_COUNT = 65536
SUBID_FLOOR = 100000
SUBID_FILES = ("/etc/subuid", "/etc/subgid")
_SUBID_LINE = re.compile(r"([a-z_][a-z0-9_-]{0,31}|[0-9]{1,10}):([0-9]{1,10}):([1-9][0-9]{0,9})")

CHECK_NAMES: tuple[str, ...] = (
    "systemd_running",
    "user_exists",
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

_USER_RE = re.compile(r"[a-z_][a-z0-9_-]{0,31}", re.ASCII)
_UID_RE = re.compile(r"([1-9][0-9]{0,9})\n?", re.ASCII)
_PODMAN_VERSION = re.compile(r"podman version ([0-9]{1,4})\.([0-9]{1,4})\.[0-9]{1,6}\S*\n?")
_HOME = re.compile(r"/[A-Za-z0-9._/-]{0,200}", re.ASCII)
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
    """This machine. As root commands run directly; otherwise through `sudo -n` (no prompt).

    As the user: `runuser` sets HOME from the password file; `sudo` needs -H for that (Ubuntu's
    sudo keeps the caller's HOME, and podman then fails reading the caller's ~/.config)."""
    if is_root:
        return Target(user, (), ("runuser", "-u", user, "--"))
    return Target(user, ("sudo", "-n"), ("sudo", "-n", "-H", "-u", user, "--"))


def wsl_target(instance: str, user: str) -> Target:
    """The runner instance of a Windows host, reached with `wsl.exe --exec` (no shell)."""
    return Target(
        user,
        wsl_exec(instance, "root"),
        wsl_exec(instance, user),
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


def venv_path(sha256: str) -> str:
    """The folder `update` builds the environment of the wheel with this hash in. A virtual
    environment cannot be moved, so an update builds beside the installed one (VENV, or an
    earlier one of these) and the launcher chooses."""
    return f"{VENV}-{sha256[:16]}"


def entry_of(venv: str) -> str:
    return venv + "/bin/airlock"


def launcher(venv: str = VENV) -> bytes:
    return (
        "#!/bin/sh\n"
        "# Written by agent-airlock install. Runs the kit in a clean\n"
        "# environment: nothing of the caller's (PYTHONPATH, XDG_CONFIG_HOME, ...) reaches it,\n"
        "# only the search path, HOME from the password file and the runtime folder rootless\n"
        "# podman needs (a command started by wsl.exe has none).\n"
        "# --config names the project's file, which may only stay within the owner's settings;\n"
        "# those have one fixed place, which no argument changes.\n"
        "uid=$(/usr/bin/id -u)\n"
        'home=$(/usr/bin/getent passwd "$uid" | /usr/bin/cut -d: -f6)\n'
        f'exec /usr/bin/env -i PATH={FIXED_PATH} HOME="$home" LANG=C.UTF-8 \\\n'
        f'  XDG_RUNTIME_DIR="/run/user/$uid" {entry_of(venv)} "$@"\n'
    ).encode("ascii")


def live_venv(script: bytes, sha256: str) -> str | None:
    """The environment the launcher runs, if the launcher is exactly one the kit writes for the
    wheel with this hash: install's (VENV) or update's (venv_path). Otherwise None."""
    return next((v for v in (VENV, venv_path(sha256)) if script == launcher(v)), None)


_KIT_PIN = re.compile(r"([0-9a-f]{64})  " + WHEEL_DIR + r"/([^\n]{1,200})\n", re.ASCII)


def installed_kit(data: bytes) -> tuple[str, str] | None:
    """The wheel's file name and SHA-256 that KIT_PIN_PATH records, or None if it is not in the
    form kit_pin writes."""
    match = _KIT_PIN.fullmatch(data.decode("ascii", "replace"))
    if match is None or WHEEL_NAME.fullmatch(match.group(2)) is None:
        return None
    return match.group(2), match.group(1)


def wheel_version(wheel: str) -> str:
    """The version in a wheel's file name (WHEEL_NAME)."""
    return wheel.split("-")[1]


KIT_PATHS = (KIT_DIR, CONFIG_DIR, LAUNCHER)  # root's alone: the runner user writes none


def find_loose(paths: tuple[str, ...] = KIT_PATHS) -> tuple[str, ...]:
    """Prints the first path of the kit not owned by root or writable by group or others, or a
    symbolic link that may lead out of the kit.

    A symbolic link's own mode is always 0777 and means nothing (the virtual environment has
    links such as bin/python), so a link is checked for its owner and its target: `find` never
    follows links, so a link is allowed only where it cannot lead to a file the runner user may
    change: relative without `..` (it stays inside the kit, whose every file this same command
    checks), or absolute into `/usr` (the system's Python, root's by the distribution). Any
    other link (absolute elsewhere, or with `..`) is printed. `-lname` matches without treating
    `/` specially, so `/usr/*` covers every depth."""
    return ("find", *paths, "(", "!", "-user", "root",
            "-o", "(", "!", "-type", "l", "-perm", "/022", ")",
            "-o", "(", "-type", "l", "(", "-lname", "/*", "!", "-lname", "/usr/*",
            "-o", "-lname", "*..*", ")", ")",
            ")", "-print", "-quit")  # fmt: skip


# Every folder of the runner host that the kit writes into, and every folder above it.
_WRITTEN_FOLDERS = folders_to(
    (
        DELEGATE_PATH,
        OUTPUT_UNIT_PATH,
        PINS_PATH,
        KIT_PIN_PATH,
        LAUNCHER,
        f"{WHEEL_DIR}/wheel",  # the wheel and, above it, the environments
        LEDGER_DIR,  # root makes it for the runner user: only what lies above it is root's
        OUTPUT_AREA,  # the mount point, likewise
    )
)
# And /home, above the runner user's home: nothing is written there as root, but whoever can
# write to it can put another home in place of that user's.
# And, in a Windows host's runner instance, the folder a vault is mounted below.
ROOT_FOLDERS = tuple(sorted({*_WRITTEN_FOLDERS, "/home", vault.PARENT}))


def owned_files(wheel: str) -> tuple[tuple[str, str, str], ...]:
    """Every file and folder provisioning creates, with its type and exact mode; all root's
    except USER_DIRS (the runner user's). The virtual environment is checked by
    find_loose: nothing in it may be another user's or writable by group or others."""
    return (
        (DELEGATE_DIR, "d", "0755"),
        (DELEGATE_PATH, "f", "0644"),
        (OUTPUT_UNIT_PATH, "f", "0644"),
        (KIT_DIR, "d", "0755"),
        (WHEEL_DIR, "d", "0755"),
        (f"{WHEEL_DIR}/{wheel}", "f", "0644"),
        (CONFIG_DIR, "d", "0755"),
        (PINS_DIR, "d", "0755"),
        (PINS_PATH, "f", "0644"),
        (OWNER_PATH, "f", "0644"),
        (KIT_PIN_PATH, "f", "0644"),
        (LAUNCHER, "f", "0755"),
        *((folder, "d", "0700") for folder in USER_DIRS),
    )


def kit_pin(wheel: str, sha256: str) -> bytes:
    """The record of the installed kit, in the form `sha256sum --check` reads."""
    return f"{sha256}  {WHEEL_DIR}/{wheel}\n".encode("ascii")


Subids = list[tuple[str, int, int]]  # owner (name or uid), first id, count


def parse_subids(data: bytes) -> Subids | None:
    """The entries of /etc/subuid or /etc/subgid; None if any line is not in the plain form."""
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        return None
    entries: Subids = []
    for line in text.splitlines():
        if line == "":
            continue
        match = _SUBID_LINE.fullmatch(line)
        if match is None:
            return None
        entries.append((match.group(1), int(match.group(2)), int(match.group(3))))
    return entries


def subid_status(entries: Subids, user: str, uid: int) -> str:
    """ok: the user has a range of at least SUBID_COUNT ids that overlaps no one else's, and no
    other. missing: none. wrong: overlap, a short range, or more than one."""
    mine = [(s, c) for owner, s, c in entries if owner in (user, str(uid))]
    others = [(s, c) for owner, s, c in entries if owner not in (user, str(uid))]
    if not mine:
        return MISSING
    if len(mine) != 1 or mine[0][1] < SUBID_COUNT:
        return WRONG
    start, count = mine[0]
    for other_start, other_count in others:
        if start < other_start + other_count and other_start < start + count:
            return WRONG
    return OK


def free_subid_start(*tables: Subids) -> int:
    """The first id after every range in the tables, rounded up to a whole SUBID_COUNT."""
    end = max([SUBID_FLOOR] + [s + c for table in tables for _, s, c in table])
    return -(-end // SUBID_COUNT) * SUBID_COUNT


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

    def home(self) -> str | None:
        """The user's home folder from the password file (getent), or None."""
        done = self._ok(self.t.root("getent", "passwd", self.t.user))
        fields = done.stdout.decode("ascii", "replace").rstrip("\n").split(":")
        if done.returncode != 0 or len(fields) != 7 or _HOME.fullmatch(fields[5]) is None:
            return None
        return fields[5]

    def user_exists(self) -> str:
        if not valid_user(self.t.user):
            return WRONG
        return OK if self.uid() is not None else MISSING

    def podman_version(self) -> str:
        done = self._ok(self.t.root("podman", "--version"))
        if done.returncode != 0:
            return MISSING
        return OK if podman_new_enough(done.stdout) else WRONG

    def git_version(self) -> str:
        done = self._ok(self.t.root("git", "--version"))
        if done.returncode != 0:
            return MISSING
        return OK if git_new_enough(done.stdout) else WRONG

    def subids(self) -> str:
        uid = self.uid()
        if uid is None:
            return MISSING
        statuses = []
        for path in SUBID_FILES:
            done = self._ok(self.t.root("cat", path))
            if done.returncode != 0:
                return MISSING
            entries = parse_subids(done.stdout)
            if entries is None:
                return WRONG
            statuses.append(subid_status(entries, self.t.user, uid))
        if all(s == OK for s in statuses):
            return OK
        return WRONG if WRONG in statuses else MISSING

    def linger(self) -> str:
        if self.uid() is None:
            return MISSING
        code = self._ok(self.t.root("test", "-f", f"{LINGER_DIR}/{self.t.user}")).returncode
        return OK if code == 0 else MISSING if code == 1 else WRONG

    def runtime_dir(self) -> str:
        """/run/user/<uid>, which the user's systemd manager keeps while it lingers: rootless
        podman's runtime folder and the place of the runner's run lock (runner.run_lock)."""
        uid = self.uid()
        if uid is None:
            return MISSING
        # find prints the path only if it is a folder (not a link: find does not follow it),
        # of the user, with mode exactly 700; nothing in it depends on the language.
        path = f"/run/user/{uid}"
        done = self._ok(
            self.t.root(
                "find",
                path,
                "-maxdepth",
                "0",
                "-type",
                "d",
                "-uid",
                str(uid),
                "-perm",
                "700",
                "-print",
            )
        )
        if done.returncode != 0:
            return MISSING
        return OK if done.stdout == f"{path}\n".encode() else WRONG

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
        home = self.home()
        if home is None:
            return WRONG
        # A clean environment, as the launcher gives the kit: the caller's XDG_CONFIG_HOME and
        # the like must not decide which configuration podman reads. Started in / : podman
        # changes into the current folder, which the user may not be allowed to enter.
        done = self._ok(
            self.t.as_user(
                "env",
                "-i",
                "-C",
                "/",
                f"PATH={FIXED_PATH}",
                f"HOME={home}",
                f"XDG_RUNTIME_DIR=/run/user/{uid}",
                "podman",
                "info",
                "--format",
                "json",
            )
        )
        if done.returncode != 0:
            return WRONG
        try:
            data = json.loads(done.stdout.decode("utf-8"))
            host = data["host"]
            rootless = host["security"]["rootless"]
            version = host["cgroupVersion"]
            manager = host["cgroupManager"]
            controllers = host["cgroupControllers"]
        except (ValueError, KeyError, TypeError, IndexError, RecursionError):
            return WRONG
        # The systemd manager makes each container's scope under user@<uid>.service; the
        # controllers are those podman finds delegated to the user (observed on GitHub's Ubuntu
        # machine: reported as cpu memory pids while podman itself ran in a system service).
        if rootless is not True or version != "v2" or manager != "systemd":
            return WRONG
        if type(controllers) is not list:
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
        # Empty: nothing at depth one (find prints the first entry it meets, if any). Listed as
        # the runner user, its owner: the area is mode 0700, so a caller reading without sudo
        # (caller_target) cannot list it, and root is not needed.
        listing = self._ok(
            self.t.as_user(
                "find", OUTPUT_AREA, "-mindepth", "1", "-maxdepth", "1", "-print", "-quit"
            )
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
        venv = None if script.returncode != 0 else live_venv(script.stdout, exp.wheel_sha256)
        if venv is None:
            return WRONG
        # The wheel on disk still has the pinned hash.
        check = self._ok(self.t.root("sha256sum", "--check", "--strict", "--quiet", KIT_PIN_PATH))
        if check.returncode != 0:
            return WRONG
        # Nothing of the kit belongs to another user or can be written by group or others.
        loose = self._ok(self.t.root(*find_loose()))
        if loose.returncode != 0 or loose.stdout != b"":
            return WRONG
        # The installed entry point the launcher runs (a file test: nothing of the kit is run).
        entry = self._ok(self.t.root("test", "-x", entry_of(venv)))
        return OK if entry.returncode == 0 else WRONG

    def install_files_owned(self) -> str:
        """Owner and exact mode of every file and folder provisioning creates."""
        if WHEEL_NAME.fullmatch(self.expected.wheel) is None or not valid_user(self.t.user):
            return WRONG
        statuses = []
        for path, kind, mode in owned_files(self.expected.wheel):
            holder = self.t.user if path in USER_DIRS else "root"
            # The other folders of the user lie in the ledger folder, mode 0700: a caller reading
            # without sudo (caller_target) cannot see them, so their owner is asked, as in
            # output_area.
            below = path in USER_DIRS and path != LEDGER_DIR
            reach = self.t.as_user if below else self.t.root
            done = self._ok(reach(*owned_probe(path, mode, kind, holder)))
            statuses.append(owned_status(done, path))
        if all(s == OK for s in statuses):
            return OK
        return WRONG if WRONG in statuses else MISSING


def doctor(target: Target, run: Runner, expected: Expected) -> tuple[Check, ...]:
    """The checks of a provisioned runner host, in the order of CHECK_NAMES. Only reads."""
    d = _Doctor(target, run, expected)
    statuses = [
        d.systemd_running(),
        d.user_exists(),
        d.podman_version(),
        d.git_version(),
        d.subids(),
        d.linger(),
        d.runtime_dir(),
        d.cgroup_delegated(),
        d.podman_rootless(),
        d.output_area(),
        d.kit_installed(),
        d.install_files_owned(),
    ]
    done = run(list(target.root(*folder_probe(ROOT_FOLDERS))))
    problem = folder_refusal(done.returncode, done.stdout, target.instance)
    checks = tuple(Check(n, s) for n, s in zip(CHECK_NAMES, statuses, strict=True))
    if problem is None:
        return checks
    return tuple(
        Check(c.name, WRONG, (problem,)) if c.name == "install_files_owned" else c for c in checks
    )


def caller_target(user: str, caller: str, *, is_root: bool) -> Target:
    """For read-only checks run on the host itself: as the caller, with no sudo where it is not
    needed. Inside the runner host the caller is usually the runner user (the launcher)."""
    if caller == user:
        return Target(user, (), ())
    if is_root:
        return Target(user, (), ("runuser", "-u", user, "--"))
    return Target(user, (), ("sudo", "-n", "-H", "-u", user, "--"))
