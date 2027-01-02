"""A simulated Debian-family Linux host whose state follows the commands provisioning issues.

It answers commands without their prefix: `handle(user, argv, stdin)`. `LocalLinux` puts it
behind `sudo -n` (a plain Linux machine); the Windows world of test_windows_install puts one
behind `wsl.exe -d <instance> -u <user> --exec` per instance.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field

from fakehost import fail, ok

from agent_airlock import vault
from agent_airlock.hosts import agent_room, linux, windows
from agent_airlock.hosts.plan import UMASK_SCRIPT
from agent_airlock.hosts.windows import SUDO_PROBE, CommandResult

MOUNTS = b"none / ext4 rw,relatime 0 0\nproc /proc proc rw,nosuid 0 0\n"
NEW_PODMAN = b"podman version 4.9.3\n"
NEW_GIT = b"git version 2.43.0\n"
CGROUP_ROOT = "/sys/fs/cgroup/cgroup.controllers"


def unwrapped(cmd: tuple[str, ...]) -> tuple[int | None, tuple[str, ...]]:
    """The umask a command is run under (plan.under_umask) and the command itself."""
    if tuple(cmd[:4]) != ("python3", "-I", "-c", UMASK_SCRIPT):
        return None, cmd
    return int(cmd[4], 8), cmd[5:]


PARENT_PROPAGATION = ("findmnt", "-n", "-o", "PROPAGATION", vault.PARENT)


@dataclass
class LinuxWorld:
    systemd: bool = True
    cgroup2: bool = True
    apt: bool = True
    page: int = 4096
    podman_after_apt: bytes = NEW_PODMAN
    git_after_apt: bytes = NEW_GIT
    sudo_present: bool = False
    fail_on: str | None = None  # a word: the first command holding it fails with 1
    grep_code: int | None = None  # the answer of every sub-id probe, if set
    files: dict[str, bytes] = field(default_factory=dict)
    dirs: set[str] = field(default_factory=set)
    users: dict[str, int] = field(default_factory=dict)
    # /etc/subuid and /etc/subgid: owner -> (first id, count)
    subuid: dict[str, tuple[int, int]] = field(default_factory=dict)
    subgid: dict[str, tuple[int, int]] = field(default_factory=dict)
    podman: bytes | None = None  # `podman --version` output once installed
    git: bytes | None = None  # `git --version` output once installed
    mounted: bool = False
    closed_umask: bool = False  # root's umask 0077
    loose_umask: bool = False  # root's umask lets pip make group- or world-writable files
    loose: set[str] = field(default_factory=set)  # paths not root's alone
    umask: int | None = None  # the running command's own (plan.under_umask); None: root's
    ever_writable: set[str] = field(default_factory=set)  # created group- or world-writable
    pip_folder: tuple[str, int] | None = None  # owner and mode of the environment as pip ran
    pip_leaves_loose: bool = False  # pip leaves a file others can write, whatever the umask
    links: dict[str, str] = field(default_factory=dict)  # symbolic links: target
    # Owner and mode of what provisioning creates, as the kernel would keep them: dd and
    # parents made by `install -d` take root's umask (022, or 0 with loose_umask).
    meta: dict[str, tuple[str, int]] = field(default_factory=dict)
    packages: bool = False  # every package installed (dpkg-query shows ii)
    absent: set[str] = field(default_factory=set)  # but these
    nft_loaded: bool = False  # the agent's table is in the (shared) network namespace
    shells: dict[str, str] = field(default_factory=dict)
    homes: dict[str, str] = field(default_factory=dict)  # useradd --home-dir
    home_mounted: bool = False  # the agent's boot script bind-mounted its home
    setid_left: bool = False  # a set-uid file install did not strip (the image has some)
    log: list[tuple[str, ...]] = field(default_factory=list)

    def __post_init__(self) -> None:
        # Folders of a stock Debian-family system; nothing of the kit's own.
        self.dirs |= {"/etc", "/etc/systemd/system", "/usr/local/bin", "/var/lib", "/opt", "/srv"}
        self.dirs.add(linux.LINGER_DIR)
        if self.systemd:
            self.dirs.add("/run/systemd/system")
        if self.cgroup2:
            self.files[CGROUP_ROOT] = b"cpuset cpu io memory pids\n"
        if self.apt:
            self.files["/usr/bin/apt-get"] = b""

    # --- helpers -------------------------------------------------------------------------

    def _unit_options(self) -> dict[str, str]:
        unit = self.files.get(linux.OUTPUT_UNIT_PATH, b"").decode()
        match = re.search(r"^Options=(.*)$", unit, re.MULTILINE)
        if match is None:
            return {}
        return dict(o.split("=", 1) if "=" in o else (o, "") for o in match.group(1).split(","))

    def _delegated(self) -> bool:
        return linux.DELEGATE_PATH in self.files

    def _sha_check(self, listing: bytes) -> CommandResult:
        for line in listing.decode().splitlines():
            digest, path = line.split("  ", 1)
            data = self.files.get(path)
            if data is None or hashlib.sha256(data).hexdigest() != digest:
                return fail(1)
        return ok()

    def _new(self, path: str, *, folder: bool) -> None:
        self.meta[path] = ("root", (0o777 if folder else 0o666) & ~self.mask())
        if self.meta[path][1] & 0o022:
            self.ever_writable.add(path)

    def mask(self) -> int:
        if self.umask is not None:
            return self.umask
        if self.closed_umask:
            return 0o077
        return 0 if self.loose_umask else 0o022

    def _installed(self, venv: str) -> None:
        """What pip leaves behind in the environment `venv`."""
        self.pip_folder = self.meta.get(venv)
        for path in (f"{venv}/bin/airlock", f"{venv}/bin/python"):
            self.files[path] = b""
        self._new(f"{venv}/bin/airlock", folder=False)
        if self.mask() & 0o022 != 0o022 or self.pip_leaves_loose:
            self.loose.add(f"{venv}/bin/airlock")

    def _owned(self, cmd: tuple[str, ...]) -> CommandResult:
        """`find <path> -maxdepth 0 -type <k> -user <o> -group <o> -perm <mode> -print`."""
        path, kind, owner, mode = cmd[1], cmd[5], cmd[7], int(cmd[11], 8)
        if path in self.links:  # find does not follow it: it is there, and it is no folder
            return ok(f"{path}\n".encode() if kind == "l" else b"")
        exists = path in self.files or path in self.dirs
        if not exists:
            return fail(1)
        is_dir = path in self.dirs
        found = self.meta.get(path, ("root", 0o755 if is_dir else 0o644))
        match = (kind == "d") == is_dir and found == (owner, mode)
        return ok(f"{path}\n".encode() if match else b"")

    # --- the commands --------------------------------------------------------------------

    def handle(self, user: str, cmd: tuple[str, ...], stdin: bytes | None) -> CommandResult | None:
        self.umask, cmd = unwrapped(cmd)
        return self.command(user, cmd, stdin)

    def command(self, user: str, cmd: tuple[str, ...], stdin: bytes | None) -> CommandResult | None:
        self.log.append(cmd)
        if self.fail_on is not None and self.fail_on in cmd:
            return fail(1)
        name = cmd[0]
        if cmd[:3] == ("find", "/", "("):  # windows.folder_probe
            listed = [cmd[i + 1] for i, word in enumerate(cmd) if word == "-path"]
            assert cmd == windows.folder_probe(listed)
            loose = []
            for path in listed:
                owner, mode = self.meta.get(path, ("root", 0o755))
                there = path in self.dirs
                if path in self.links or (there and (owner != "root" or mode & 0o022)):
                    loose.append(path)
            return ok("".join(f"{p}\n" for p in loose).encode())
        if name == "test":
            flag, path = cmd[1], cmd[2]
            path = self.links.get(path, path)  # test follows links
            found = {
                "-d": path in self.dirs,
                "-e": path in self.dirs
                or path in self.files
                or path in ("/etc/subuid", "/etc/subgid"),
                "-f": path in self.files,
                "-x": path in self.files,
            }[flag]
            return ok() if found else fail(1)
        if cmd == ("cat", "/proc/mounts"):
            return ok(MOUNTS)
        if cmd == ("sh", "-c", windows.MOUNT_TABLES_SCRIPT):
            return ok(MOUNTS + b"complete\nend\n")
        if cmd in (("cat", "/etc/subuid"), ("cat", "/etc/subgid")):
            table = self.subuid if cmd[1] == "/etc/subuid" else self.subgid
            return ok("".join(f"{o}:{s}:{c}\n" for o, (s, c) in table.items()).encode())
        if name == "cat":
            path = cmd[1]
            if path.endswith("/cgroup.controllers") and path != CGROUP_ROOT:
                uid = path.split("user@")[1].split(".")[0]
                lingering = any(
                    f"{linux.LINGER_DIR}/{u}" in self.files
                    for u, i in self.users.items()
                    if str(i) == uid
                )
                if not lingering:
                    return fail(1)
                return ok(b"cpu memory pids\n" if self._delegated() else b"memory pids\n")
            data = self.files.get(path)
            return fail(1) if data is None else ok(data)
        if name == "dd":
            path = cmd[1].removeprefix("of=")
            assert cmd[2:] == ("conv=excl", "status=none") and stdin is not None
            if path in self.files or path in self.dirs:
                return fail(1)
            if path.rsplit("/", 1)[0] not in self.dirs:  # dd makes no folder
                return fail(1)
            self.files[path] = stdin
            self._new(path, folder=False)
            return ok()
        if name == "getent" and cmd[1] == "passwd":
            uid = self.users.get(cmd[2])
            if uid is None:
                return fail(2)
            shell = self.shells.get(cmd[2], "/bin/sh")
            home = self.homes.get(cmd[2], f"/var/lib/{cmd[2]}")
            return ok(f"{cmd[2]}:x:{uid}:{uid}::{home}:{shell}\n".encode())
        if name == "env" and "podman" in cmd and "info" in cmd:
            assert cmd[1:4] == ("-i", "-C", "/"), cmd  # a clean environment, started in /
            assert any(a.startswith("HOME=/") for a in cmd), cmd
        if name == "id":
            uid = self.users.get(cmd[2])
            if uid is None:
                return fail(1)
            if cmd[1] in ("-u", "-g", "-G"):
                return ok(f"{uid}\n".encode())
            return ok(cmd[2].encode() + b"\n")  # -nG: the user's own group only
        if cmd == ("getconf", "PAGESIZE"):
            return ok(f"{self.page}\n".encode())
        if name == "useradd":
            self.shells[cmd[-1]] = cmd[cmd.index("--shell") + 1]
            if "--home-dir" in cmd:
                assert "--no-create-home" in cmd and "--create-home" not in cmd
                self.homes[cmd[-1]] = cmd[cmd.index("--home-dir") + 1]
            if "--uid" in cmd:
                assert "SUB_UID_COUNT=0" in cmd and "SUB_GID_COUNT=0" in cmd
                self.users[cmd[-1]] = int(cmd[cmd.index("--uid") + 1])
                return ok()
            self.users[cmd[-1]] = 1000 + len(self.users)
            return ok()  # like useradd without SUB_UID_* in login.defs: no sub-ids
        if name == "env" and "apt-get" in cmd:
            if "install" in cmd:
                if "podman" in cmd:  # the agent instance's apt installs nft, not podman
                    self.podman = self.podman_after_apt
                if "git" in cmd:
                    self.git = self.git_after_apt
                self.absent -= set(cmd)
                self.packages = True
            return ok()
        if name == "dpkg-query":
            assert cmd[1:3] == ("-W", "-f=${db:Status-Abbrev}\\n"), cmd
            present = self.packages and not self.absent & set(cmd[3:])
            return ok(b"ii \n" * len(cmd[3:])) if present else fail(1)
        if cmd == ("git", "--version"):
            return ok(self.git) if self.git is not None else fail(127)
        if cmd == ("podman", "--version"):
            return ok(self.podman) if self.podman is not None else fail(127)
        if name == "grep":
            if self.grep_code is not None:
                return CommandResult(self.grep_code, b"", b"")
            who = cmd[3].removeprefix("^").removesuffix(":")
            have = self.subuid if cmd[4] == "/etc/subuid" else self.subgid
            return ok() if who in have else fail(1)
        if name == "usermod":
            first, last = (int(x) for x in cmd[2].split("-"))
            table = self.subuid if cmd[1] == "--add-subuids" else self.subgid
            table[cmd[3]] = (first, last - first + 1)
            return ok()
        if cmd == ("systemctl", "daemon-reload"):
            return ok()
        if cmd == ("systemctl", "enable", "--now", linux.OUTPUT_UNIT):
            if linux.OUTPUT_UNIT_PATH not in self.files:
                return fail(1)
            self.mounted = True
            self.dirs.add(linux.OUTPUT_AREA)
            return ok()
        if cmd == ("systemctl", "enable", "--now", vault.UNIT):
            return ok() if vault.UNIT_PATH in self.files else fail(1)
        if cmd == PARENT_PROPAGATION:
            return ok(b"shared\n") if vault.UNIT_PATH in self.files else fail(1)
        if cmd[:2] == ("loginctl", "enable-linger"):
            self.files[f"{linux.LINGER_DIR}/{cmd[2]}"] = b""
            return ok()
        if name in ("chown", "chmod", "install"):  # nothing of root's inside the ledger folder
            assert not any(a.startswith(linux.LEDGER_DIR + "/") for a in cmd), cmd
        if name == "mkdir":
            assert cmd[1:4] == ("-m", "0700", "--") and user != "root", (user, cmd)
            path = cmd[4]
            if path in self.dirs or path in self.files or path in self.links:
                return fail(1)
            if self.meta.get(path.rsplit("/", 1)[0], ("root", 0))[0] != user:
                return fail(1)
            self.dirs.add(path)
            self.meta[path] = (user, 0o700)
            return ok()
        if cmd[:2] == ("install", "-d"):  # makes missing parents too, under the umask
            assert cmd[2:8] == ("-m", cmd[3], "-o", cmd[5], "-g", cmd[5]), cmd
            for named in cmd[8:]:
                path = named.rsplit("/", 1)[0]
                while path and path not in self.dirs:
                    self.dirs.add(path)
                    self._new(path, folder=True)
                    path = path.rsplit("/", 1)[0]
                self.dirs.add(named)
                self.meta[named] = (cmd[5], int(cmd[3], 8))
            return ok()
        if name == "chown":
            owner = cmd[1].split(":")[0]
            self.meta[cmd[2]] = (owner, self.meta.get(cmd[2], ("root", 0o644))[1])
            return ok()
        if name == "chmod":
            if cmd[1:3] == ("-R", "go-w"):
                self.loose = {p for p in self.loose if not p.startswith(cmd[3:])}
                for path, (owner, mode) in list(self.meta.items()):
                    if path.startswith(cmd[3:]):
                        self.meta[path] = (owner, mode & ~0o022)
                return ok()
            self.meta[cmd[2]] = (self.meta.get(cmd[2], ("root", 0))[0], int(cmd[1], 8))
            return ok()
        if name == "sha256sum":
            source = stdin if cmd[-1] == "-" else self.files.get(cmd[-1])
            return fail(1) if source is None else self._sha_check(source)
        if cmd[:4] == ("python3", "-I", "-m", "venv"):
            if cmd[4] not in self.dirs:  # venv leaves a folder's mode as it is
                self.dirs.add(cmd[4])
                self._new(cmd[4], folder=True)
                if self.mask() & 0o022 != 0o022:
                    self.loose.add(cmd[4])
            return ok()
        if name == f"{linux.VENV}/bin/python":
            assert cmd[1:4] == ("-I", "-m", "pip")  # isolated: no module from the caller's folder
            if linux.VENV not in self.dirs or cmd[-1] not in self.files:
                return fail(1)
            self._installed(linux.VENV)
            return ok()
        if name == "tee":
            assert stdin is not None
            if cmd[1] not in self.files:
                self._new(cmd[1], folder=False)
            self.files[cmd[1]] = stdin
            return ok(stdin)
        if cmd[:2] == ("rm", "-rf"):
            gone = cmd[-1]
            for held in (self.files, self.meta):
                for path in [p for p in held if p == gone or p.startswith(gone + "/")]:
                    del held[path]
            for paths in (self.dirs, self.loose):
                paths -= {p for p in paths if p == gone or p.startswith(gone + "/")}
            return ok()
        if cmd[:2] == ("stat", "--file-system"):
            if not self.mounted:
                return fail(1)
            opts = self._unit_options()
            size, entries = int(opts["size"]), int(opts["nr_inodes"])
            return ok(f"{-(-size // self.page)} {self.page} {entries}\n".encode())
        if name == "find" and cmd[2:] == (
            "-maxdepth",
            "0",
            "-type",
            "d",
            "-user",
            "root",
            "-print",
        ):
            path = cmd[1]
            if path in self.links:
                return ok()
            if path not in self.dirs and path not in self.files:
                return fail(1)
            mine = path in self.dirs and self.meta.get(path, ("root", 0))[0] == "root"
            return ok(f"{path}\n".encode() if mine else b"")
        if name == "find" and cmd[1].startswith("/run/user/"):
            assert cmd[2:] == (
                "-maxdepth",
                "0",
                "-type",
                "d",
                "-uid",
                cmd[1][10:],
                "-perm",
                "700",
                "-print",
            )
            # The user's runtime folder exists while its systemd manager runs (lingering).
            uid = int(cmd[1].removeprefix("/run/user/"))
            user = next((u for u, i in self.users.items() if i == uid), None)
            if user is None or f"{linux.LINGER_DIR}/{user}" not in self.files:
                return fail(1)
            return ok(f"{cmd[1]}\n".encode())
        if cmd[:2] == ("stat", "--format=%u %a"):
            if not self.mounted:
                return fail(1)
            return ok(f"{self._unit_options()['uid']} 700\n".encode())
        if name == "find" and "-lname" in cmd:
            paths = cmd[1 : cmd.index("(")]
            assert cmd == linux.find_loose(paths) and set(paths) <= set(linux.KIT_PATHS)
            under = [
                p
                for p, (o, m) in self.meta.items()
                if p.startswith(paths) and (o != "root" or m & 0o022)
            ]
            # As find_loose's -lname tests: absolute outside /usr, or with "..".
            leaving = [
                p
                for p, target in self.links.items()
                if p.startswith(paths)
                and ((target.startswith("/") and not target.startswith("/usr/")) or ".." in target)
            ]
            first = sorted(self.loose | set(under) | set(leaving))[:1]
            return ok("".join(f"{p}\n" for p in first).encode())
        if name == "find" and cmd[2:5] == ("-maxdepth", "0", "-type") and "-perm" in cmd:
            if cmd[1].startswith(linux.LEDGER_DIR + "/") and user not in (
                "root",
                self.meta.get(linux.LEDGER_DIR, ("root", 0))[0],
            ):
                return fail(1)  # the ledger folder is mode 0700: others cannot look inside
            return self._owned(cmd)
        if name == "find":
            if not self.mounted:
                return fail(1)
            # The area is mode 0700: only root and its owner can list it.
            owner = int(self._unit_options()["uid"])
            return ok() if user == "root" or self.users.get(user) == owner else fail(1)
        if name == "env" and "podman" in cmd:
            if self.podman is None:
                return fail(127)
            # As real podman: the controllers delegated to the user, and the systemd manager
            # only while the user's systemd runs (lingering).
            user_manager = any(p.startswith(f"{linux.LINGER_DIR}/") for p in self.files)
            controllers = ["cpu", "memory", "pids"] if self._delegated() else ["memory", "pids"]
            info = {
                "host": {
                    "security": {"rootless": True},
                    "cgroupVersion": "v2",
                    "cgroupControllers": controllers,
                    "cgroupManager": "systemd" if user_manager else "cgroupfs",
                }
            }
            return ok(json.dumps(info).encode())
        if cmd[:2] == ("getent", "shadow"):
            return ok("".join(f"{n}:!:19000:0:99999:7:::\n" for n in cmd[2:]).encode())
        if cmd[:4] == ("python3", "-I", "-c", agent_room.PRIVILEGED_SCRIPT):
            left = b"privileged 0o4755 /usr/bin/sudo\n" if self.setid_left else b""
            if cmd[5:6] == ("system",):  # the runner instance: what podman needs is listed
                kept = agent_room.RUNNER_PRIVILEGED_ALLOWED
                assert cmd[4] == "list" or cmd[6:] == tuple(kept), cmd
                left += "".join(f"privileged {m} {p}\n" for p, m in kept.items()).encode()
            if cmd[4] == "strip":
                self.setid_left = False
            return ok(left + b"scanned 48211\n")
        if cmd == ("nft", "list", "table", *agent_room.NFT_TABLE):
            if not self.nft_loaded:
                return fail(1)
            lines = "".join(f"\t\t{line}\n" for line in agent_room.NFT_LOADED_LINES[1:])
            return ok(f"table inet airlock_agent {{\n\tchain output {{\n{lines}\t}}\n}}\n".encode())
        if cmd[:5] == ("unshare", "--mount", "--propagation", "private", "/bin/sh"):
            assert cmd[5:] == ("-c", agent_room.UNDER_HOME), cmd
            home = agent_room.HOME_PATH
            empty = not any(p.startswith(home + "/") for p in self.files | dict.fromkeys(self.dirs))
            good = home in self.dirs and self.meta.get(home) == ("root", 0o755) and empty
            return ok(f"{home}\n".encode() if good else b"")
        if cmd[0] == "findmnt":
            assert cmd == ("findmnt", "-n", "-r", "-o", "SOURCE", "-M", agent_room.HOME_PATH)
            return (
                ok(f"/dev/sdc[{agent_room.DATA_PATH}]\n".encode()) if self.home_mounted else fail(1)
            )
        if cmd[0] == "ss":  # systemd's own socket, as every running instance has
            return ok(
                b"u_str LISTEN 0 4096 /run/systemd/private 1234 * 0"
                b' users:(("systemd",pid=1,fd=40))\n'
            )
        if cmd[:2] == ("sh", "-c") and cmd[2] == SUDO_PROBE:
            return ok(b"present\n" if self.sudo_present else b"absent\n")
        if cmd[:2] == ("sudo", "-n"):
            return fail(1)
        if cmd[:2] == ("ls", "-A"):
            return ok(b"wsl\n")
        return None


@dataclass
class LocalLinux:
    """A plain Linux machine reached by a user with `sudo -n` (linux.local_target)."""

    world: LinuxWorld

    def responder(self, argv: tuple[str, ...], stdin: bytes | None) -> CommandResult | None:
        if len(argv) > 6 and argv[:4] == ("sudo", "-n", "-H", "-u") and argv[5] == "--":
            return self.world.handle(argv[4], argv[6:], stdin)
        assert argv[:3] != ("sudo", "-n", "-u"), "as the user, sudo must set HOME (-H)"
        if argv[:2] == ("sudo", "-n"):
            return self.world.handle("root", argv[2:], stdin)
        return None


@dataclass
class CallerLinux:
    """The same machine, run by an unprivileged caller without sudo for reading
    (linux.caller_target): plain commands run as `caller`, `sudo -n -H -u` as the user."""

    world: LinuxWorld
    caller: str = "owner"

    def responder(self, argv: tuple[str, ...], stdin: bytes | None) -> CommandResult | None:
        if argv[:1] == ("sudo",):
            return LocalLinux(self.world).responder(argv, stdin)
        return self.world.handle(self.caller, argv, stdin)
