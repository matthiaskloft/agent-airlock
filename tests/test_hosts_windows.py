"""Doctor for a Windows host, run against a fake runner with hand-made outputs."""

from __future__ import annotations

import contextlib
import errno
import io
import os
import secrets
import stat
import subprocess
import sys
import types
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path

import pytest

from agent_airlock import vault
from agent_airlock.config import WindowsHost
from agent_airlock.hosts import agent_room, windows
from agent_airlock.hosts.windows import (
    AGENT_FOLDERS,
    CHECK_NAMES,
    COMMAND_TIMEOUT,
    LISTING_TIMEOUT,
    MOUNT_TABLES_SCRIPT,
    SHARE_CHECKS,
    SUDO_PROBE,
    WRONG,
    CommandResult,
    command_timeout,
    doctor,
    folder_probe,
    folder_refusal,
    folders_to,
    real_runner,
    unexpected_mounts,
    wsl_conf,
)

AGENT_D = "lab-agents"
RUNNER_D = "lab-runner"
AGENT_U = "alice"
RUNNER_U = "bob"
HOST = WindowsHost(AGENT_D, RUNNER_D, AGENT_U, RUNNER_U)

# What install writes, byte for byte (the runner's starts systemd).
GOOD_CONF = wsl_conf(AGENT_U, boot_command=agent_room.BOOT_PATH).decode()
AGENT_UID = agent_room.AGENT_UID
# `nft list table inet airlock_agent` as nft prints a loaded table (shape; doctor reads three
# lines of it).
NFT_LISTING = (
    "table inet airlock_agent {\n"
    "\tchain output {\n"
    "\t\ttype filter hook output priority filter; policy accept;\n"
    f"\t\tmeta skuid {AGENT_UID} jump agent\n"
    "\t}\n"
    "\tchain agent {\n"
    '\t\toifname "lo" reject\n'
    "\t\treject with icmpv6 port-unreachable\n"
    "\t\tip daddr @blocked4 reject with icmp port-unreachable\n"
    "\t\taccept\n"
    "\t}\n"
    "}\n"
).encode()
SHADOW = b"root:*:19000:0:99999:7:::\nalice:!:19000:0:99999:7:::\n"
# agent_room.PRIVILEGED_SCRIPT's listing after install removed every set-uid bit.
SETID = b"scanned 48211\n"
# In the runner instance: the two programs rootless podman needs are left.
RUNNER_SETID = (
    b"privileged 0o4755 /usr/bin/newgidmap\nprivileged 0o4755 /usr/bin/newuidmap\n" + SETID
)
# `ss -H -l -n -p -t -u -x` in the runner instance: systemd-resolved's stub only.
LISTENERS = (
    b'udp UNCONN 0 0 127.0.0.54:53 0.0.0.0:* users:(("systemd-resolve",pid=80,fd=19))\n'
    b'tcp LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=80,fd=15))\n'
    b'u_str LISTEN 0 4096 /run/systemd/private 1234 * 0 users:(("systemd",pid=1,fd=40))\n'
    b"tcp LISTEN 0 128 127.0.0.1:631 0.0.0.0:*\n"
)
GOOD_RUNNER_CONF = wsl_conf(RUNNER_U, systemd=True).decode()
# Hand-made variants for the key checks; none is the exact file, so wsl_conf_exact is wrong.
KEY_CONF = "[automount]\nenabled = false\n\n[interop]\nenabled = false\nappendWindowsPath = false\n"
GOOD_CONF_TAIL = "[interop]\nenabled=false\nappendWindowsPath=false\n"
# Only mounts on the allow-list: an instance without WSL's shares (a host where the owner has
# switched them off; not the default).
MOUNTS = (
    "/dev/sdd / ext4 rw,relatime,discard,errors=remount-ro,data=ordered 0 0\n"
    "rootfs /init rootfs ro,size=1999360k,nr_inodes=499840 0 0\n"
    "none /dev devtmpfs rw,nosuid,relatime,size=1999360k,nr_inodes=499840,mode=755 0 0\n"
    "proc /proc proc rw,nosuid,nodev,noexec,noatime 0 0\n"
    "none /run/user tmpfs rw,nosuid,nodev,noexec,noatime,mode=755 0 0\n"
    "cgroup2 /sys/fs/cgroup cgroup2 rw,nosuid,nodev,noexec,relatime,nsdelegate 0 0\n"
)
# As real WSL 3.0.5 showed them with automount and interop off (the WSL trial in CI): WSL's
# own shares are there in every instance.
OBSERVED_MOUNTS = MOUNTS + (
    "none /mnt/wsl tmpfs rw,relatime 0 0\n"
    "drivers /usr/lib/wsl/drivers 9p ro,nosuid,nodev,noatime,aname=drivers;fmask=222;dmask=222,"
    "cache=0x5,access=client,msize=65536,trans=fd,rfd=8,wfd=8 0 0\n"
    "none /mnt/wslg tmpfs rw,relatime 0 0\n"
    "/dev/sdd /mnt/wslg/distro ext4 ro,relatime,discard,errors=remount-ro,data=ordered 0 0\n"
    "none /usr/lib/wsl/lib overlay rw,nosuid,nodev,noatime,lowerdir=/gpu_lib_packaged:"
    "/gpu_lib_inbox,upperdir=/gpu_lib/rw/upper,workdir=/gpu_lib/rw/work,uuid=on 0 0\n"
    "none /tmp/.X11-unix tmpfs ro,relatime 0 0\n"
)
FILES = {
    AGENT_D: {
        "/etc/wsl.conf",
        "/etc/agent-airlock-instance",
        "/etc/agent-airlock-probe",
        agent_room.BOOT_PATH,
        agent_room.NFT_PATH,
        agent_room.SHELL_PATH,
    },
    RUNNER_D: {"/etc/wsl.conf", "/etc/agent-airlock-instance"},
}


def u16(text: str, bom: bool = True) -> bytes:
    return (b"\xff\xfe" if bom else b"") + text.encode("utf-16-le")


def listing(rows: list[tuple[str, str, str]], header: str) -> str:
    lines = [f"  {header}"]
    lines += [f"{'*' if i == 0 else ' '} {n}   {s}   {v}" for i, (n, s, v) in enumerate(rows)]
    return "\r\n".join(lines) + "\r\n"


def ok(out: bytes = b"") -> CommandResult:
    return CommandResult(0, out, b"")


def fail(code: int = 1, out: bytes = b"") -> CommandResult:
    return CommandResult(code, out, b"")


PRIVILEGED_LIST = ["python3", "-I", "-c", agent_room.PRIVILEGED_SCRIPT, "list"]
RUNNER_PRIVILEGED_LIST = [*PRIVILEGED_LIST, "system"]
VAULT_PROBE = ["find", agent_room.VAULT_PATH, "-maxdepth", "0", "-type", "d", "-user", "root",
               "-group", "root", "-perm", "0700", "-print"]  # fmt: skip
DATA_PROBE = ["find", agent_room.DATA_PATH, "-maxdepth", "0", "-type", "d", "-user", AGENT_U,
              "-group", AGENT_U, "-perm", "0700", "-print"]  # fmt: skip
BENEATH = ["unshare", "--mount", "--propagation", "private", "/bin/sh", "-c",
           agent_room.UNDER_HOME]  # fmt: skip
PROPAGATION = ["findmnt", "-n", "-o", "PROPAGATION", vault.PARENT]
FINDMNT = ["findmnt", "-n", "-r", "-o", "SOURCE", "-M", agent_room.HOME_PATH]


@dataclass
class Fake:
    """A fake host; every field can be turned into a fault."""

    version: CommandResult = field(default_factory=ok)
    quiet: CommandResult | None = None
    verbose: CommandResult | None = None
    vault_parent: CommandResult = field(default_factory=lambda: ok(b"shared\n"))
    agent_conf: CommandResult = field(default_factory=lambda: ok(GOOD_CONF.encode()))
    agent_id: CommandResult = field(default_factory=lambda: ok(f"{AGENT_UID}\n".encode()))
    agent_groups: CommandResult = field(default_factory=lambda: ok(b"alice users\n"))
    agent_gids: CommandResult = field(default_factory=lambda: ok(b"1000 100\n"))
    agent_gid: CommandResult = field(default_factory=lambda: ok(b"1000\n"))
    agent_sudo: CommandResult = field(default_factory=fail)
    agent_probe: CommandResult = field(default_factory=lambda: ok(b"present\n"))
    agent_mounts: CommandResult = field(default_factory=lambda: ok(MOUNTS.encode()))
    listing_ends: bool = True  # False: the listing of all tables is cut off
    agent_mnt: CommandResult = field(default_factory=lambda: ok(b"c\nwsl\nwslg\n"))
    agent_drive: CommandResult = field(default_factory=ok)
    runner_id: CommandResult = field(default_factory=lambda: ok(b"1001\n"))
    runner_groups: CommandResult = field(default_factory=lambda: ok(b"bob\n"))
    runner_gids: CommandResult = field(default_factory=lambda: ok(b"1001\n"))
    runner_gid: CommandResult = field(default_factory=lambda: ok(b"1001\n"))
    runner_sudo: CommandResult = field(default_factory=fail)
    runner_probe: CommandResult = field(default_factory=lambda: ok(b"present\n"))
    runner_conf: CommandResult = field(default_factory=lambda: ok(GOOD_RUNNER_CONF.encode()))
    runner_mounts: CommandResult = field(default_factory=lambda: ok(MOUNTS.encode()))
    runner_mnt: CommandResult = field(default_factory=lambda: ok(b"wsl\n"))
    runner_drive: CommandResult = field(default_factory=ok)
    # A plain `wsl.exe -d <instance> --exec id -u`: who the default user is.
    agent_default: CommandResult = field(default_factory=lambda: ok(f"{AGENT_UID}\n".encode()))
    # The agent instance's hardening (hosts/agent_room.py).
    boot: CommandResult = field(default_factory=lambda: ok(agent_room.BOOT_SCRIPT))
    rules: CommandResult = field(default_factory=lambda: ok(agent_room.NFT_RULES))
    loaded: CommandResult = field(default_factory=lambda: ok(NFT_LISTING))
    uid_taken: CommandResult = field(default_factory=lambda: fail(2))
    shadow: CommandResult = field(default_factory=lambda: ok(SHADOW))
    setid: CommandResult = field(default_factory=lambda: ok(SETID))
    runner_setid: CommandResult = field(default_factory=lambda: ok(RUNNER_SETID))
    listeners: CommandResult = field(default_factory=lambda: ok(LISTENERS))
    subuid: CommandResult = field(default_factory=lambda: ok(b"bob:100000:65536\n"))
    ready: CommandResult = field(default_factory=ok)
    passwd: CommandResult = field(
        default_factory=lambda: ok(
            f"alice:x:{AGENT_UID}:{AGENT_UID}::{agent_room.HOME_PATH}:{agent_room.SHELL_PATH}\n".encode()
        )
    )
    shell: CommandResult = field(default_factory=lambda: ok(agent_room.SHELL_SCRIPT))
    # The home behind the boot script: vault and data folders, the folder beneath the mount,
    # the mount's source.
    vault: CommandResult = field(default_factory=lambda: ok(f"{agent_room.VAULT_PATH}\n".encode()))
    data: CommandResult = field(default_factory=lambda: ok(f"{agent_room.DATA_PATH}\n".encode()))
    beneath: CommandResult = field(default_factory=lambda: ok(f"{agent_room.HOME_PATH}\n".encode()))
    home_source: CommandResult = field(
        default_factory=lambda: ok(f"/dev/sdc[{agent_room.DATA_PATH}]\n".encode())
    )
    runner_default: CommandResult = field(default_factory=lambda: ok(b"1001\n"))
    # Paths that are root's with mode 0644; a path in `loose` exists with another mode.
    files: dict[str, set[str]] = field(
        default_factory=lambda: {k: set(v) for k, v in FILES.items()}
    )
    loose: set[str] = field(default_factory=set)
    bom: bool = True
    rows: list[tuple[str, str, str]] = field(
        default_factory=lambda: [(AGENT_D, "Running", "2"), (RUNNER_D, "Stopped", "2")]
    )
    header: str = "NAME STATE VERSION"
    calls: list[list[str]] = field(default_factory=list)

    agent_folders: CommandResult = field(default_factory=lambda: ok(b""))

    def __call__(self, argv: Sequence[str]) -> CommandResult:
        a = list(argv)
        self.calls.append(a)
        if a == ["wsl.exe", "--version"]:
            return self.version
        if a == ["wsl.exe", "--list", "--quiet"]:
            if self.quiet is not None:
                return self.quiet
            return ok(u16("\r\n".join(r[0] for r in self.rows) + "\r\n", self.bom))
        if a == ["wsl.exe", "--list", "--verbose"]:
            if self.verbose is not None:
                return self.verbose
            return ok(u16(listing(self.rows, self.header), self.bom))
        if a[:2] == ["wsl.exe", "-d"] and a[3:] == ["--exec", "/usr/bin/id", "-u"]:
            return self.agent_default if a[2] == AGENT_D else self.runner_default
        if a[:2] == ["wsl.exe", "-d"] and a[3] == "-u" and a[5] == "--exec":
            assert a[6:8] == [
                "/usr/bin/env",
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            ], a  # the fixed search path
            return self._inside(a[2], a[8:])
        return fail(99)

    def _inside(self, dist: str, cmd: list[str]) -> CommandResult:
        agent = dist == AGENT_D
        if cmd == ["cat", "/etc/wsl.conf"]:
            return self.agent_conf if agent else self.runner_conf
        if cmd[:2] == ["id", "-u"]:
            return self.agent_id if agent else self.runner_id
        if cmd[:2] == ["id", "-nG"]:
            return self.agent_groups if agent else self.runner_groups
        if cmd[:2] == ["id", "-G"]:
            return self.agent_gids if agent else self.runner_gids
        if cmd[:2] == ["id", "-g"]:
            return self.agent_gid if agent else self.runner_gid
        if cmd == ["cat", "/proc/mounts"]:
            return self.agent_mounts if agent else self.runner_mounts
        if cmd == ["sh", "-c", MOUNT_TABLES_SCRIPT]:
            found = self.agent_mounts if agent else self.runner_mounts
            end = b"complete\nend\n" if self.listing_ends else b""
            return CommandResult(found.returncode, found.stdout + end, found.stderr)
        if cmd[:3] == ["find", "/", "("]:  # windows.folder_probe
            return self.agent_folders if agent else ok(b"")
        if cmd == ["sh", "-c", SUDO_PROBE]:
            return self.agent_probe if agent else self.runner_probe
        if cmd == ["sudo", "-n", "true"]:
            return self.agent_sudo if agent else self.runner_sudo
        if cmd == ["ls", "-A", "/mnt"]:
            return self.agent_mnt if agent else self.runner_mnt
        if cmd[:2] == ["ls", "-A"] and len(cmd) == 3 and cmd[2].startswith("/mnt/"):
            return self.agent_drive if agent else self.runner_drive
        if cmd == ["cat", agent_room.BOOT_PATH]:
            return self.boot
        if cmd == ["cat", agent_room.NFT_PATH]:
            return self.rules
        if cmd == ["nft", "list", "table", "inet", "airlock_agent"]:
            return self.loaded
        if cmd == ["getent", "passwd", str(AGENT_UID)]:
            return self.uid_taken
        if cmd[:2] == ["getent", "shadow"]:
            return self.shadow
        if cmd == PRIVILEGED_LIST and agent:
            return self.setid
        if cmd == RUNNER_PRIVILEGED_LIST and not agent:
            return self.runner_setid
        if cmd == ["ss", "-H", "-l", "-n", "-p", "-t", "-u", "-x"]:
            return self.listeners
        if cmd in (["cat", "/etc/subuid"], ["cat", "/etc/subgid"]):
            return self.subuid
        if cmd == ["test", "-e", agent_room.READY_PATH]:
            return self.ready
        if cmd[:2] == ["test", "-e"]:
            return fail(1)
        if cmd == ["getent", "passwd", AGENT_U]:
            return self.passwd
        if cmd == ["cat", agent_room.SHELL_PATH]:
            return self.shell
        if cmd == VAULT_PROBE:
            return self.vault
        if cmd == DATA_PROBE:
            return self.data
        if cmd == BENEATH:
            return self.beneath
        if cmd == FINDMNT:
            return self.home_source
        if cmd == PROPAGATION:
            return self.vault_parent
        expected_mode = (
            "0755" if cmd[1:2] in ([agent_room.BOOT_PATH], [agent_room.SHELL_PATH]) else "0644"
        )
        if cmd[0] == "find" and cmd[2:] == [
            "-maxdepth", "0", "-type", "f", "-user", "root", "-group", "root", "-perm",
            expected_mode, "-print",
        ]:  # fmt: skip
            if cmd[1] in self.loose:
                return ok()
            return ok(f"{cmd[1]}\n".encode()) if cmd[1] in self.files[dist] else fail(1)
        return fail(98)


def statuses(fake: Fake, host: WindowsHost = HOST) -> dict[str, str]:
    result = doctor(host, fake)
    assert tuple(c.name for c in result) == CHECK_NAMES
    return {c.name: c.status for c in result}


def all_ok(s: dict[str, str]) -> bool:
    return all(v == "ok" for v in s.values())


def test_all_ok() -> None:
    assert all_ok(statuses(Fake()))


def test_check_names_fixed() -> None:
    assert len(CHECK_NAMES) == 32
    assert CHECK_NAMES[0] == "wsl_installed"
    assert CHECK_NAMES[-1] == "runner_no_listeners"
    assert SHARE_CHECKS == ("runner_no_shared_mounts",)


def test_wsl_shares_as_observed_are_reported() -> None:
    """Real WSL puts /mnt/wsl, WSLg and Windows folders into every instance: not all green."""
    s = statuses(Fake(agent_mounts=ok(OBSERVED_MOUNTS.encode())))
    assert s["agent_no_shared_mounts"] == "wrong"
    assert all(v == "ok" for k, v in s.items() if k != "agent_no_shared_mounts")
    found = unexpected_mounts(OBSERVED_MOUNTS)
    assert found == [
        "/mnt/wsl tmpfs (shared by all instances)",
        "/usr/lib/wsl/drivers 9p (from Windows)",
        "/mnt/wslg tmpfs (WSLg)",
        "/mnt/wslg/distro ext4 (WSLg)",
        "/usr/lib/wsl/lib overlay (from Windows)",
        "/tmp/.X11-unix tmpfs (WSLg X socket)",
    ]


@pytest.mark.parametrize(
    ("line", "what"),
    [
        ("x /data 9p rw,aname=other;path=x 0 0", "/data 9p (a share)"),
        ("x /srv/v virtiofs rw 0 0", "/srv/v virtiofs (a share)"),
        ("C: /mnt/c drvfs rw 0 0", "/mnt/c drvfs (a share)"),
        ("x /opt/f fuse.sshfs rw 0 0", "/opt/f fuse.sshfs (a share)"),
        ("none /var/tmp tmpfs rw 0 0", "/var/tmp tmpfs (not on the list)"),
        ("/dev/sde / ext4 rw 0 0", None),  # the root again: allowed
        ("none /srv/airlock/out tmpfs rw 0 0", "/srv/airlock/out tmpfs (not on the list)"),
        ("none /run/user/1000/x tmpfs rw 0 0", "/run/user/1000/x tmpfs (not on the list)"),
        ("none /a\\040b tmpfs rw 0 0", "/a\\040b tmpfs (not on the list)"),
        # observed on Ubuntu 24.04 under WSL 3.0.5: the kernel's modules, by both paths
        ("none /usr/lib/modules/6.18.58.1-microsoft-standard-WSL2 overlay rw 0 0", None),
        ("none /lib/modules/6.18.58.1-microsoft-standard-WSL2 overlay rw 0 0", None),
        ("none /usr/lib/modules/x tmpfs rw 0 0", "/usr/lib/modules/x tmpfs (not on the list)"),
    ],
)
def test_allow_list_reports_every_other_mount(line: str, what: str | None) -> None:
    found = unexpected_mounts(MOUNTS + line + "\n")
    assert found == ([] if what is None else [what])


def test_output_area_allowed_only_in_the_runner_instance() -> None:
    line = "none /srv/airlock/out tmpfs rw,size=1m 0 0\n"
    s = statuses(
        Fake(agent_mounts=ok((MOUNTS + line).encode()), runner_mounts=ok((MOUNTS + line).encode()))
    )
    assert s["agent_no_shared_mounts"] == "wrong"
    assert s["runner_no_shared_mounts"] == "ok"


@pytest.mark.parametrize("result", [fail(1), ok(b""), ok(b"short\n"), ok(b"\xff\n")])
def test_mount_table_unclear_is_wrong(result: CommandResult) -> None:
    assert statuses(Fake(agent_mounts=result))["agent_no_shared_mounts"] == "wrong"


@pytest.mark.parametrize(
    "conf",
    [
        GOOD_CONF.replace("[user]\ndefault = alice\n", ""),  # no default user: root
        GOOD_CONF.replace("default = alice", "default = root"),
        GOOD_CONF + "\n[boot]\ncommand = mount -t drvfs C: /srv/c\n",
        GOOD_CONF.replace("mountFsTab = false", "mountFsTab = true"),
        GOOD_CONF + "# a comment\n",
    ],
)
def test_wsl_conf_must_be_exactly_what_install_writes(conf: str) -> None:
    s = statuses(Fake(agent_conf=ok(conf.encode())))
    assert s["agent_wsl_conf_exact"] == "wrong"


@pytest.mark.parametrize("found", [ok(b"0\n"), ok(b"1001\n"), ok(b""), fail(1)])
def test_default_user_must_be_the_checked_user(found: CommandResult) -> None:
    assert statuses(Fake(agent_default=found))["agent_default_user"] == "wrong"


def test_files_install_writes_must_be_roots_with_mode_0644() -> None:
    s = statuses(Fake(loose={"/etc/wsl.conf"}))
    assert s["agent_wsl_files_owned"] == "wrong" and s["runner_wsl_files_owned"] == "wrong"
    none = Fake()
    none.files[RUNNER_D].discard("/etc/agent-airlock-instance")
    assert statuses(none)["runner_wsl_files_owned"] == "missing"
    no_record = Fake()
    no_record.files[AGENT_D].discard("/etc/agent-airlock-probe")
    assert statuses(no_record)["agent_wsl_files_owned"] == "ok"  # optional: older installs
    assert statuses(Fake(loose={"/etc/agent-airlock-probe"}))["agent_wsl_files_owned"] == "wrong"


def test_wsl_absent_runs_nothing_else() -> None:
    fake = Fake(version=fail(127))
    assert set(statuses(fake).values()) == {"missing"}
    assert fake.calls == [["wsl.exe", "--version"]]


def test_no_distributions_german_message() -> None:
    msg = u16("Das Windows-Subsystem für Linux hat keine installierten Distributionen.\r\n")
    fake = Fake(quiet=fail(1, msg), verbose=fail(1, msg))
    s = statuses(fake)
    assert s["wsl_installed"] == "ok"
    assert all(v == "missing" for k, v in s.items() if k != "wsl_installed")
    assert not any("-d" in c for c in fake.calls)


def test_message_text_not_taken_for_names() -> None:
    msg = u16(f"{AGENT_D}\r\n{RUNNER_D}\r\n")
    s = statuses(Fake(quiet=fail(1, msg), verbose=fail(1, msg)))
    assert s["agent_distribution_exists"] == "missing"
    assert s["runner_distribution_exists"] == "missing"


AGENT_SIDE = {n for n in CHECK_NAMES if n.startswith("agent_")}
RUNNER_SIDE = {n for n in CHECK_NAMES if n.startswith("runner_")}

SINGLE_FAULTS: list[tuple[str, Fake, set[str]]] = [
    ("wsl_installed", Fake(version=fail(1)), set(CHECK_NAMES)),
    (
        "agent_distribution_exists",
        Fake(rows=[(RUNNER_D, "Running", "2")]),
        AGENT_SIDE,
    ),
    (
        "agent_distribution_wsl2",
        Fake(rows=[(AGENT_D, "Running", "1"), (RUNNER_D, "Running", "2")]),
        set(),
    ),
    (
        "agent_automount_off",
        Fake(agent_conf=ok(b"[automount]\nenabled = true\n" + GOOD_CONF_TAIL.encode())),
        {"agent_wsl_conf_exact"},
    ),
    (
        "agent_interop_off",
        Fake(agent_conf=ok(b"[automount]\nenabled=false\n[interop]\nenabled=false\n")),
        {"agent_wsl_conf_exact"},
    ),
    (
        "agent_user_exists",
        Fake(agent_id=fail(1)),
        {
            "agent_user_no_sudo",
            "agent_default_user",
            "agent_uid_unique",
            "agent_no_route_to_root",
            "agent_boot_files_exact",
            "agent_home_gated",
        },
    ),
    ("agent_user_no_sudo", Fake(agent_sudo=ok()), set()),
    ("agent_drives_not_mounted", Fake(agent_drive=ok(b"Users\nWindows\n")), set()),
    (
        "agent_wsl_conf_exact",
        Fake(agent_conf=ok(GOOD_CONF.replace(agent_room.BOOT_PATH, "/bin/true").encode())),
        set(),
    ),
    ("agent_default_user", Fake(agent_default=ok(b"0\n")), set()),
    ("agent_wsl_files_owned", Fake(loose={"/etc/agent-airlock-probe"}), set()),
    ("agent_no_shared_mounts", Fake(agent_mounts=ok(OBSERVED_MOUNTS.encode())), set()),
    ("agent_uid_unique", Fake(uid_taken=ok(b"bob:x:47000:47000::/var/lib/bob:/bin/sh\n")), set()),
    ("agent_boot_files_exact", Fake(boot=ok(agent_room.BOOT_SCRIPT + b"true\n")), set()),
    ("agent_net_rules_loaded", Fake(loaded=fail(1)), set()),
    (
        "agent_no_route_to_root",
        Fake(shadow=ok(b"root::1:0:99999:7:::\nalice:!:1::::::\n")),
        {"runner_no_route_to_root"},  # the fake answers both instances alike
    ),
    (
        "runner_distribution_exists",
        Fake(rows=[(AGENT_D, "Running", "2")]),
        RUNNER_SIDE,
    ),
    (
        "runner_distribution_wsl2",
        Fake(rows=[(AGENT_D, "Running", "2"), (RUNNER_D, "Running", "1")]),
        set(),
    ),
    (
        "runner_automount_off",
        Fake(
            runner_conf=ok(
                b"[boot]\nsystemd=true\n[automount]\nenabled=true\n" + GOOD_CONF_TAIL.encode()
            )
        ),
        {"runner_wsl_conf_exact"},
    ),
    (
        "runner_interop_off",
        Fake(runner_conf=ok(b"[boot]\nsystemd=true\n[automount]\nenabled=false\n[interop]\n")),
        {"runner_wsl_conf_exact"},
    ),
    ("runner_systemd_on", Fake(runner_conf=ok(KEY_CONF.encode())), {"runner_wsl_conf_exact"}),
    (
        "runner_user_exists",
        Fake(runner_id=fail(1)),
        {"runner_user_no_sudo", "runner_no_route_to_root", "runner_default_user"},
    ),
    ("runner_user_no_sudo", Fake(runner_sudo=ok()), set()),
    ("runner_no_route_to_root", Fake(runner_setid=ok(SETID[:-1])), set()),
    ("runner_drives_not_mounted", Fake(runner_mnt=ok(b"c\n"), runner_drive=ok(b"x\n")), set()),
    ("runner_wsl_conf_exact", Fake(runner_conf=ok(GOOD_CONF.encode())), {"runner_systemd_on"}),
    ("runner_default_user", Fake(runner_default=ok(b"1000\n")), set()),
    (
        "runner_wsl_files_owned",
        Fake(loose={"/etc/agent-airlock-instance"}),
        {"agent_wsl_files_owned"},
    ),
    ("runner_no_shared_mounts", Fake(runner_mounts=ok(OBSERVED_MOUNTS.encode())), set()),
    ("runner_vault_parent_shared", Fake(vault_parent=ok(b"private\n")), set()),
    (
        "runner_no_listeners",
        Fake(
            listeners=ok(
                b'tcp LISTEN 0 5 127.0.0.1:8080 0.0.0.0:* users:(("python3",pid=9,fd=3))\n'
            )
        ),
        set(),
    ),
]


@pytest.mark.parametrize(
    ("name", "fake", "dependent"), SINGLE_FAULTS, ids=[f[0] for f in SINGLE_FAULTS]
)
def test_single_fault(name: str, fake: Fake, dependent: set[str]) -> None:
    s = statuses(fake)
    assert s[name] != "ok"
    for other, status in s.items():
        if other != name and other not in dependent:
            assert status == "ok", other
    for dep in dependent:
        assert s[dep] != "ok", dep


def test_dependent_checks_missing_without_distribution() -> None:
    fake = Fake(rows=[(RUNNER_D, "Running", "2")])
    s = statuses(fake)
    assert all(s[n] == "missing" for n in AGENT_SIDE)
    assert not any(c[:3] == ["wsl.exe", "-d", AGENT_D] for c in fake.calls)


def test_prefix_name_is_not_a_match() -> None:
    rows = [(AGENT_D + "-old", "Running", "2"), (RUNNER_D, "Running", "2")]
    s = statuses(Fake(rows=rows))
    assert s["agent_distribution_exists"] == "missing"
    assert s["agent_distribution_wsl2"] == "missing"


def test_prefix_name_version_not_borrowed() -> None:
    rows = [(AGENT_D, "Running", "1"), (AGENT_D + "-2", "Running", "2"), (RUNNER_D, "Running", "2")]
    assert statuses(Fake(rows=rows))["agent_distribution_wsl2"] == "wrong"


def test_localized_header_and_states() -> None:
    fake = Fake(
        header="NOM ZUSTAND VERSION",
        rows=[(AGENT_D, "Wird ausgeführt", "2"), (RUNNER_D, "Beendet", "2")],
    )
    assert all_ok(statuses(fake))


@pytest.mark.parametrize("bom", [True, False])
def test_bom(bom: bool) -> None:
    assert all_ok(statuses(Fake(bom=bom)))


def test_odd_length_utf16_is_not_ok() -> None:
    bad = ok(u16(listing([(AGENT_D, "Running", "2")], "NAME STATE VERSION")) + b"\x00")
    s = statuses(Fake(quiet=bad, verbose=bad))
    assert s["agent_distribution_exists"] != "ok"
    assert s["agent_distribution_wsl2"] != "ok"


def test_invalid_utf16_is_not_ok() -> None:
    bad = ok(b"\xff\xfe\x00\xd8A\x00")  # lone high surrogate
    assert statuses(Fake(quiet=bad, verbose=bad))["agent_distribution_exists"] != "ok"


def test_default_marker_not_part_of_name() -> None:
    fake = Fake(rows=[(RUNNER_D, "Running", "2"), (AGENT_D, "Stopped", "2")])
    assert all_ok(statuses(fake))


@pytest.mark.parametrize(
    "conf",
    [
        b"[automount]\nenabled = false\n[interop]\nenabled=false\t\nappendWindowsPath=false\n",
        b"[automount]\r\nenabled=false\r\n[interop]\r\nenabled=false\r\nappendWindowsPath=false\r\n",
    ],
)
def test_conf_false_lower_case_with_spaces_or_crlf(conf: bytes) -> None:
    s = statuses(Fake(agent_conf=ok(conf)))
    assert s["agent_automount_off"] == s["agent_interop_off"] == "ok"
    assert s["agent_wsl_conf_exact"] == "wrong"


@pytest.mark.parametrize("value", [b"False", b"FALSE", b"fAlse", b"false\x0b", b"\xc2\xa0false"])
def test_conf_false_other_spelling_is_wrong(value: bytes) -> None:
    conf = b"[automount]\nenabled = " + value + b"\n" + GOOD_CONF_TAIL.encode()
    assert statuses(Fake(agent_conf=ok(conf)))["agent_automount_off"] == "wrong"


@pytest.mark.parametrize(
    "conf",
    [
        GOOD_CONF.encode() + b"# caf\xc3\xa9\n",  # non-ASCII in a comment
        GOOD_CONF.encode() + b"# a\x0cb\n",  # form feed
        GOOD_CONF.encode().replace(b"\n", b"\r", 1),  # a CR without LF
        GOOD_CONF.encode() + b"\x00",
    ],
)
def test_conf_bytes_outside_the_allowed_set_are_wrong(conf: bytes) -> None:
    s = statuses(Fake(agent_conf=ok(conf)))
    assert s["agent_automount_off"] == "wrong"
    assert s["agent_interop_off"] == "wrong"


@pytest.mark.parametrize(
    "conf",
    [
        b"[automount]\nenabled = true\n" + GOOD_CONF_TAIL.encode(),
        GOOD_CONF_TAIL.encode(),
        b"[automount]\n" + GOOD_CONF_TAIL.encode(),
        b"[automount]\nenabled = no\n" + GOOD_CONF_TAIL.encode(),
        b"this is not a config file\n\x00\xff garbage",
        b"[automount\nenabled=false\n",
        b"[automount]\nenabled=false\nenabled=true\n" + GOOD_CONF_TAIL.encode(),
    ],
)
def test_conf_automount_not_off(conf: bytes) -> None:
    assert statuses(Fake(agent_conf=ok(conf)))["agent_automount_off"] != "ok"


def test_conf_file_missing() -> None:
    s = statuses(Fake(agent_conf=fail(1)))
    assert s["agent_automount_off"] == "missing"
    assert s["agent_interop_off"] == "missing"


def test_interop_needs_both_keys() -> None:
    conf = b"[automount]\nenabled=false\n[interop]\nenabled=false\nappendWindowsPath=true\n"
    assert statuses(Fake(agent_conf=ok(conf)))["agent_interop_off"] == "wrong"


def test_sudo_failure_code_of_wsl_itself_is_not_ok() -> None:
    assert statuses(Fake(agent_sudo=fail(0xFFFFFFFF)))["agent_user_no_sudo"] != "ok"
    assert statuses(Fake(runner_sudo=fail(127)))["runner_user_no_sudo"] != "ok"


def drives(fake: Fake) -> str:
    return statuses(fake)["agent_drives_not_mounted"]


def test_mnt_drive_populated_and_unclear() -> None:
    assert drives(Fake(agent_drive=ok(b"Users\n"))) == "wrong"
    assert drives(Fake(agent_drive=fail(2))) == "wrong"
    assert drives(Fake(agent_mnt=ok(b""))) == "ok"
    assert drives(Fake(agent_mnt=fail(0xFFFFFFFF))) == "wrong"


def test_mnt_absent_is_wrong() -> None:
    assert drives(Fake(agent_mnt=fail(2))) == "wrong"


def test_every_drive_letter_is_listed() -> None:
    fake = Fake(agent_mnt=ok(b"c\nD\nwsl\nzz\n../x\n"))
    assert drives(fake) == "ok"
    inner = [c[8:] for c in fake.calls if c[8:10] == ["ls", "-A"] and c[2] == AGENT_D]
    assert inner == [["ls", "-A", "/mnt"], ["ls", "-A", "/mnt/c"], ["ls", "-A", "/mnt/D"]]


def test_second_drive_populated() -> None:
    results = {"/mnt/c": ok(), "/mnt/d": ok(b"data\n")}

    class TwoDrives(Fake):
        def _inside(self, dist: str, cmd: list[str]) -> CommandResult:
            if len(cmd) == 3 and cmd[2] in results:
                return results[cmd[2]]
            return super()._inside(dist, cmd)

    assert drives(TwoDrives(agent_mnt=ok(b"c\nd\n"))) == "wrong"


@pytest.mark.parametrize("out", [b"0\n", b"", b"abc\n", b"-1\n", b"01000\n", b"1000 \n"])
def test_uid_not_a_positive_number(out: bytes) -> None:
    s = statuses(Fake(agent_id=ok(out)))
    assert s["agent_user_exists"] == "wrong"
    assert s["agent_user_no_sudo"] == "wrong"


def test_runner_uid_zero() -> None:
    s = statuses(Fake(runner_id=ok(b"0\n")))
    assert s["runner_user_exists"] == "wrong"
    assert s["runner_user_no_sudo"] == "wrong"


@pytest.mark.parametrize(
    "group", ["root", "sudo", "admin", "wheel", "adm", "docker", "podman", "lxd", "incus"]
)
def test_privileged_group_is_wrong(group: str) -> None:
    s = statuses(Fake(agent_groups=ok(f"alice users {group}\n".encode())))
    assert s["agent_user_no_sudo"] == "wrong"
    s = statuses(Fake(runner_groups=ok(f"{group} bob\n".encode())))
    assert s["runner_user_no_sudo"] == "wrong"


@pytest.mark.parametrize("groups", [fail(1), ok(b""), ok(b"\xff\n"), ok(b"alice $(x)\n")])
def test_groups_unclear_is_wrong(groups: CommandResult) -> None:
    assert statuses(Fake(agent_groups=groups))["agent_user_no_sudo"] == "wrong"


def test_unprivileged_groups_still_need_sudo_refused() -> None:
    assert statuses(Fake(agent_sudo=ok()))["agent_user_no_sudo"] == "wrong"
    assert statuses(Fake(agent_groups=ok(b"alice video audio\n")))["agent_user_no_sudo"] == "ok"


@pytest.mark.parametrize(
    "conf",
    [
        b"[automount]\n  enabled = false\n" + GOOD_CONF_TAIL.encode(),
        b"[automount]\nenabled = false\n  more\n" + GOOD_CONF_TAIL.encode(),
        b"[automount]\nenabled : false\n" + GOOD_CONF_TAIL.encode(),
        b"[AutoMount]\nenabled = false\n" + GOOD_CONF_TAIL.encode(),
        b"[automount]\nEnabled = false\n" + GOOD_CONF_TAIL.encode(),
        b"[automount]\nenabled = false\n[automount]\nmountFsTab = false\n"
        + GOOD_CONF_TAIL.encode(),
        b"[automount]\nenabled = false\n[Automount]\nenabled = true\n" + GOOD_CONF_TAIL.encode(),
        b"[automount] x]\nenabled = false\n" + GOOD_CONF_TAIL.encode(),
    ],
)
def test_conf_ambiguous_text_is_wrong(conf: bytes) -> None:
    assert statuses(Fake(agent_conf=ok(conf)))["agent_automount_off"] == "wrong"


def test_conf_interop_case_variant_is_wrong() -> None:
    conf = b"[automount]\nenabled=false\n[interop]\nenabled=false\nappendwindowspath=false\n"
    assert statuses(Fake(agent_conf=ok(conf)))["agent_interop_off"] == "wrong"


def test_conf_comments_and_other_sections_allowed() -> None:
    conf = (
        b"# a comment\n  # indented comment\n\n   \n[boot]\nsystemd = true\n"
        b"; other\n[automount]\nenabled = false\n" + GOOD_CONF_TAIL.encode()
    )
    s = statuses(Fake(agent_conf=ok(conf)))
    assert s["agent_automount_off"] == s["agent_interop_off"] == "ok"
    assert s["agent_wsl_conf_exact"] == "wrong"  # the whole file is compared


@pytest.mark.parametrize(
    "field_name", ["agent_distribution", "runner_distribution", "agent_user", "runner_user"]
)
@pytest.mark.parametrize("bad", ["bad name", "-dx", "a;b", "", "x" * 70, "näme", "ok\n", "$(x)"])
def test_invalid_names_run_no_command(field_name: str, bad: str) -> None:
    host = replace(HOST, **{field_name: bad})
    fake = Fake()
    s = statuses(fake, host)
    assert not all_ok(s)
    assert any(v == "wrong" for v in s.values())
    for call in fake.calls:
        assert bad not in call


def test_user_pattern_differs_from_distribution_pattern() -> None:
    assert statuses(Fake(), replace(HOST, agent_user="Alice"))["agent_user_exists"] == "wrong"
    assert statuses(Fake(), replace(HOST, agent_user="1abc"))["agent_user_exists"] == "wrong"


def test_same_distribution_for_both_is_not_ok() -> None:
    s = statuses(Fake(), replace(HOST, runner_distribution=AGENT_D.upper()))
    assert s["runner_distribution_exists"] == "wrong"
    assert s["runner_user_exists"] != "ok"


def test_agent_user_root_is_not_ok() -> None:
    fake = Fake(agent_sudo=ok())
    assert statuses(fake, replace(HOST, agent_user="root"))["agent_user_no_sudo"] == "wrong"


ALLOWED_INSIDE = [
    ["cat", "/etc/wsl.conf"],
    ["id", "-u", "{user}"],
    ["id", "-nG", "{user}"],
    ["id", "-G", "{user}"],
    ["id", "-g", "{user}"],
    ["cat", "/proc/mounts"],
    ["sh", "-c", MOUNT_TABLES_SCRIPT],
    ["sh", "-c", SUDO_PROBE],
    ["sudo", "-n", "true"],
    ["ls", "-A", "/mnt"],
    ["ls", "-A", "/mnt/c"],
    ["find", "/etc/wsl.conf", "-maxdepth", "0", "-type", "f", "-user", "root", "-group", "root",
     "-perm", "0644", "-print"],
    ["find", "/etc/agent-airlock-instance", "-maxdepth", "0", "-type", "f", "-user", "root",
     "-group", "root", "-perm", "0644", "-print"],
    ["find", "/etc/agent-airlock-probe", "-maxdepth", "0", "-type", "f", "-user", "root",
     "-group", "root", "-perm", "0644", "-print"],
    ["cat", agent_room.BOOT_PATH],
    ["cat", agent_room.NFT_PATH],
    ["find", agent_room.BOOT_PATH, "-maxdepth", "0", "-type", "f", "-user", "root", "-group",
     "root", "-perm", "0755", "-print"],
    ["find", agent_room.NFT_PATH, "-maxdepth", "0", "-type", "f", "-user", "root", "-group",
     "root", "-perm", "0644", "-print"],
    ["nft", "list", "table", "inet", "airlock_agent"],
    ["getent", "passwd", str(AGENT_UID)],
    ["getent", "shadow", "root", "{user}"],
    PRIVILEGED_LIST,
    RUNNER_PRIVILEGED_LIST,
    ["ss", "-H", "-l", "-n", "-p", "-t", "-u", "-x"],
    ["cat", "/etc/subuid"],
    ["cat", "/etc/subgid"],
    ["test", "-e", "/etc/subuid"],
    ["test", "-e", agent_room.READY_PATH],
    ["getent", "passwd", "{user}"],
    ["cat", agent_room.SHELL_PATH],
    ["find", agent_room.SHELL_PATH, "-maxdepth", "0", "-type", "f", "-user", "root", "-group",
     "root", "-perm", "0755", "-print"],
    ["test", "-e", "/etc/subgid"],
    VAULT_PROBE,
    [*DATA_PROBE[:7], "{user}", "-group", "{user}", *DATA_PROBE[10:]],
    BENEATH,
    FINDMNT,
    PROPAGATION,
]  # fmt: skip
ALLOWED_OUTSIDE = [
    ["wsl.exe", "--version"],
    ["wsl.exe", "--list", "--quiet"],
    ["wsl.exe", "--list", "--verbose"],
    ["wsl.exe", "-d", AGENT_D, "--exec", "/usr/bin/id", "-u"],
    ["wsl.exe", "-d", RUNNER_D, "--exec", "/usr/bin/id", "-u"],
]


def test_only_read_only_commands_are_issued() -> None:
    fakes = [f for _, f, _ in SINGLE_FAULTS] + [Fake()]
    for fake in fakes:
        statuses(fake)
        for call in fake.calls:
            if call in ALLOWED_OUTSIDE:
                continue
            assert call[:2] == ["wsl.exe", "-d"], call
            assert call[2] in {AGENT_D, RUNNER_D}
            assert call[3] == "-u"
            assert call[5] == "--exec" and call[6:8] == [
                "/usr/bin/env",
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            ]
            cmd = call[8:]
            if cmd[:3] == ["find", "/", "("]:  # it only prints: no -delete, -exec or -fprint
                assert not [w for w in cmd if w.startswith(("-exec", "-ok", "-delete", "-fp"))]
                assert call[4] == "root"
                continue
            assert any(
                cmd == [p.format(user=u) for p in allowed]
                for allowed in ALLOWED_INSIDE
                for u in (AGENT_U, RUNNER_U)
            ), call
            if cmd == ["sudo", "-n", "true"]:
                assert call[4] in {AGENT_U, RUNNER_U}
            elif cmd == ["sh", "-c", SUDO_PROBE]:
                assert call[4] in {AGENT_U, RUNNER_U, "root"}
            else:
                assert call[4] == "root"


def test_the_folders_of_the_agent_instance_are_part_of_its_files_owned() -> None:
    """Every folder the kit writes into there, and every parent up to "/"; a loose one is named."""
    found = Fake(agent_folders=ok(b"/usr/local/sbin\n"))
    checks = {c.name: c for c in doctor(HOST, found)}
    assert checks["agent_wsl_files_owned"].status == WRONG
    assert checks["agent_wsl_files_owned"].found[0].startswith(f"/usr/local/sbin in {AGENT_D} is")
    assert set(AGENT_FOLDERS) == {
        "/", "/etc", "/usr", "/usr/local", "/usr/local/sbin",
        "/srv", "/var", "/var/lib", "/var/lib/airlock-agent",
    }  # fmt: skip
    unread = Fake(agent_folders=fail(1))
    assert statuses(unread)["agent_wsl_files_owned"] == WRONG


def test_the_folder_probe_is_this_expression() -> None:
    assert folder_probe(("/", "/etc")) == (
        "find", "/", "(", "-path", "/", "-o", "-path", "/etc", ")",
        "(", "(", "!", "-type", "d", "-o", "!", "-user", "root", "-o", "-perm", "/022", ")",
        "-print", "-o", "-true", ")", "-o", "-prune",
    )  # fmt: skip


@pytest.mark.skipif(sys.platform != "linux", reason="needs GNU find")
def test_the_folder_probe_finds_the_loose_folders_of_a_real_tree(tmp_path: Path) -> None:
    """The real find, with this user in root's place: the tree is this user's."""
    for name, mode in (("open", 0o777), ("closed", 0o755)):
        (tmp_path / name).mkdir()
        (tmp_path / name).chmod(mode)
    (tmp_path / "link").symlink_to(tmp_path / "closed")
    names = ("open", "closed", "missing", "link")
    probe = list(folder_probe(folders_to([f"{tmp_path / name}/file" for name in names])))
    probe[probe.index("root")] = str(os.getuid())
    done = subprocess.run(probe, capture_output=True, check=False)
    assert done.returncode == 0, done.stderr
    # The folders above tmp_path are root's and /tmp is open: they are not looked at here.
    inside = [p for p in done.stdout.decode().splitlines() if p.startswith(f"{tmp_path}/")]
    assert sorted(inside) == [f"{tmp_path}/link", f"{tmp_path}/open"]


def test_the_refusal_names_the_first_folder_by_path() -> None:
    said = folder_refusal(0, b"/usr/local/bin\n/opt\n")
    assert said is not None and said.startswith("/opt is not")


def test_the_set_uid_listing_alone_has_a_longer_limit() -> None:
    listing_ = ["python3", "-I", "-c", agent_room.PRIVILEGED_SCRIPT, "list", "system"]
    assert command_timeout(["wsl.exe", "-d", "x", "--exec", *listing_]) == LISTING_TIMEOUT
    assert command_timeout(["wsl.exe", "--version"]) == COMMAND_TIMEOUT
    assert LISTING_TIMEOUT >= 5 * COMMAND_TIMEOUT


def test_real_runner_exists() -> None:
    assert callable(real_runner)


def test_conf_default_section_is_not_ok() -> None:
    # configparser hands the keys of [DEFAULT] to every section; WSL does not.
    from agent_airlock.hosts import windows as w

    for name in ("DEFAULT", "default", "Default"):
        text = f"[{name}]\nenabled=false\nappendWindowsPath=false\n[automount]\n[interop]\n"
        assert w._conf_text_strict(text) is False
    assert w._conf_text_strict("[automount]\nenabled=false\n") is True


@pytest.mark.parametrize(
    "result",
    [ok(b"1000 0\n"), ok(b"0\n"), ok(b"x\n"), ok(b""), ok(b"01\n"), fail(1)],
)
def test_numeric_group_ids(result: CommandResult) -> None:
    assert statuses(Fake(agent_gids=result))["agent_user_no_sudo"] == "wrong"
    assert statuses(Fake(agent_gid=result))["agent_user_no_sudo"] == "wrong"
    assert statuses(Fake(runner_gids=result))["runner_user_no_sudo"] == "wrong"


@pytest.mark.parametrize(
    "line",
    [
        "C: /mnt/c drvfs rw,noatime 0 0",
        "C: /srv/hidden drvfs rw 0 0",
        "C:\\ /data 9p rw,dirsync,aname=drvfs;path=C:\\;uid=1000,mmap 0 0",
        "drvfs /x 9p rw,aname=drvfs,trans=fd 0 0",
    ],
)
def test_drive_mount_anywhere_is_wrong(line: str) -> None:
    assert drives(Fake(agent_mounts=ok((MOUNTS + line + "\n").encode()))) == "wrong"


@pytest.mark.parametrize("result", [fail(1), ok(b""), ok(b"short line\n"), ok(b"\xff\n")])
def test_mounts_unclear_is_wrong(result: CommandResult) -> None:
    assert drives(Fake(agent_mounts=result)) == "wrong"


def test_other_9p_mounts_are_not_drives() -> None:
    line = "x /y 9p rw,aname=drvfsx;path=x 0 0\n"
    assert drives(Fake(agent_mounts=ok((MOUNTS + line).encode()))) == "ok"


def test_no_sudo_binary_counts_as_no_sudo() -> None:
    s = statuses(Fake(agent_probe=ok(b"absent\n"), runner_probe=ok(b"absent\n")))
    assert s["agent_user_no_sudo"] == "ok" and s["runner_user_no_sudo"] == "ok"


@pytest.mark.parametrize(
    "probe", [fail(127), fail(1), ok(b""), ok(b"absent"), ok(b"maybe\n"), ok(b"absent\nx\n")]
)
def test_sudo_probe_that_did_not_answer_is_not_ok(probe: CommandResult) -> None:
    s = statuses(Fake(agent_probe=probe, agent_sudo=fail(1)))
    assert s["agent_user_no_sudo"] == "wrong"


def test_privileged_group_is_wrong_even_without_sudo() -> None:
    s = statuses(Fake(agent_probe=ok(b"absent\n"), agent_groups=ok(b"alice sudo\n")))
    assert s["agent_user_no_sudo"] == "wrong"


def test_the_runner_checks_are_the_linux_doctor_checks() -> None:
    from agent_airlock.hosts import linux, windows

    assert tuple(n for n in linux.CHECK_NAMES if n != "user_exists") == windows.LINUX_CHECK_NAMES


@pytest.mark.parametrize(
    "listing",
    [
        b"privileged 0o4755 /usr/bin/sudo\nscanned 48211\n",  # sudo is refused outright
        b"privileged 0o4755 /usr/lib/openssh/ssh-keysign\nscanned 48211\n",  # none allowed
        b"privileged 0o755 /usr/bin/ping\nscanned 48211\n",  # a file capability
        b"",  # a scan that printed nothing is not a clean system
        b"scanned 12\n",  # too few files: not the whole system
        b"privileged 0o4755 /usr/bin/su\n",  # cut short: no count
        b"scanned many\n",
    ],
)
def test_route_to_root_by_privileged_files(listing: bytes) -> None:
    assert statuses(Fake(setid=ok(listing)))["agent_no_route_to_root"] == "wrong"


def test_route_to_root_with_locked_passwords_and_no_privileged_file_is_ok() -> None:
    assert statuses(Fake())["agent_no_route_to_root"] == "ok"
    assert agent_room.PRIVILEGED_ALLOWED == {}


@pytest.mark.parametrize(
    "fake",
    [
        Fake(shadow=ok(b"root:$6$salt$hash:1::::::\nalice:!:1::::::\n")),  # su with a password
        Fake(setid=fail(1)),  # the scan did not run
    ],
)
def test_route_to_root_other_faults(fake: Fake) -> None:
    assert statuses(fake)["agent_no_route_to_root"] == "wrong"


@pytest.mark.parametrize(
    "extra",
    [
        b"privileged 0o4755 /usr/bin/sudo\n",
        b"privileged 0o755 /usr/bin/ping\n",  # a file capability
        b"privileged 0o4777 /usr/bin/newuidmap\n",  # allowed by name, but anyone may change it
        b"privileged 0o6755 /usr/bin/newgidmap\n",
        b"privileged 0o4755 /opt/newuidmap\n",  # the name elsewhere
    ],
)
def test_the_runner_keeps_only_the_two_programs_podman_needs(extra: bytes) -> None:
    s = statuses(Fake(runner_setid=ok(extra + SETID)))
    assert s["runner_no_route_to_root"] == "wrong" and s["agent_no_route_to_root"] == "ok"


def test_the_agent_instance_is_not_allowed_what_the_runner_keeps() -> None:
    assert statuses(Fake(setid=ok(RUNNER_SETID)))["agent_no_route_to_root"] == "wrong"
    assert statuses(Fake())["runner_no_route_to_root"] == "ok"


def test_a_runner_not_yet_stripped_may_be_installed_again() -> None:
    """The Linux half strips it, on every run: a run stopped before that can be repeated."""
    from agent_airlock.hosts import windows

    assert "runner_no_route_to_root" in CHECK_NAMES
    assert "runner_no_route_to_root" not in windows.WINDOWS_RUNNER_CHECKS


def test_agent_uid_must_be_the_fixed_one() -> None:
    s = statuses(Fake(agent_id=ok(b"1000\n"), agent_default=ok(b"1000\n")))
    assert s["agent_uid_unique"] == "wrong"


@pytest.mark.parametrize(
    ("listing", "found"),
    [
        (b'u_str LISTEN 0 5 @/tmp/.X11-unix/X0 1 * 0 users:(("x",pid=2,fd=3))\n', True),
        (b"u_str LISTEN 0 5 @/tmp/.X11-unix/X0 1 * 0\n", False),  # another instance's
        (b'udp UNCONN 0 0 0.0.0.0:5353 0.0.0.0:* users:(("avahi",pid=2,fd=3))\n', True),
        (b'udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(("dnsmasq",pid=2,fd=3))\n', True),
        (b"garbage\n", None),
    ],
)
def test_runner_listeners(listing: bytes, found: bool | None) -> None:
    from agent_airlock.hosts.windows import unexpected_listeners

    result = unexpected_listeners(listing.decode())
    if found is None:
        assert result is None
    else:
        assert bool(result) is found


def test_agent_conf_has_the_one_boot_command() -> None:
    assert f"[boot]\ncommand = {agent_room.BOOT_PATH}\n" in GOOD_CONF
    with pytest.raises(ValueError):
        wsl_conf(AGENT_U, boot_command="mount -a")


@pytest.mark.parametrize(
    "table",
    [
        ok(b"alice:165536:65536\n"),  # the agent user's subordinate ids: other kernel uids
        ok(b"47000:165536:65536\n"),
        fail(2),  # unreadable, and not simply absent
    ],
)
def test_agent_subordinate_ids_are_found(table: CommandResult) -> None:
    fake = Fake(subuid=table)
    if table.returncode != 0:
        fake = Fake(subuid=table)
        original = fake._inside

        def present(dist: str, cmd: list[str]) -> CommandResult:
            return ok() if cmd[:2] == ["test", "-e"] else original(dist, cmd)

        fake._inside = present  # type: ignore[method-assign]
    assert statuses(fake)["agent_uid_unique"] == "wrong"


def test_absent_subordinate_id_tables_are_fine() -> None:
    assert statuses(Fake(subuid=fail(1)))["agent_uid_unique"] == "ok"


def test_rules_evaluate_the_agents_sockets_only_and_dns_only_to_the_resolvers() -> None:
    rules = agent_room.NFT_RULES.decode()
    output = rules[rules.index("chain output {") : rules.index("chain agent {")]
    # A positive match: a packet without a socket matches no uid and is never evaluated.
    assert f"meta skuid {AGENT_UID} jump agent" in output and "!=" not in rules
    assert "reject" not in output
    agent = rules[rules.index("chain agent {") :]
    lo_reject = agent.index('oifname "lo" reject')
    assert agent.index("ip daddr @dns4 udp dport 53 accept") < lo_reject
    assert lo_reject < agent.index("meta nfproto ipv6 reject") < agent.index("@blocked4 reject")
    assert agent.index("@blocked4 reject") < agent.index("udp dport 53 reject")
    assert "udp dport 53 accept" not in agent.replace("ip daddr @dns4 udp dport 53 accept", "")
    boot = agent_room.BOOT_SCRIPT.decode()
    # The marker comes last, only after the rules and the unmounts are verified.
    assert boot.index("nft list table inet airlock_agent") < boot.index(agent_room.READY_PATH)
    assert boot.rstrip().endswith(f": > {agent_room.READY_PATH}\nexit 0")
    assert agent_room.READY_PATH in agent_room.SHELL_SCRIPT.decode()


def test_a_boot_script_that_never_finished_fails_the_rules_check() -> None:
    fake = Fake(ready=fail(1))
    s = statuses(fake)
    assert s["agent_net_rules_loaded"] == "wrong"
    waits = [c for c in fake.calls if c[-3:] == ["test", "-e", agent_room.READY_PATH]]
    assert len(waits) == 40  # it waited, then gave up


def test_the_agent_users_shell_must_be_the_waiting_one() -> None:
    passwd = ok(f"alice:x:{AGENT_UID}:{AGENT_UID}::/var/lib/alice:/bin/sh\n".encode())
    assert statuses(Fake(passwd=passwd))["agent_boot_files_exact"] == "wrong"


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "mkfifo"), reason="POSIX")
@pytest.mark.parametrize("kind", ["file", "link", "fifo"])
def test_the_resolver_filter_reads_only_a_regular_file(tmp_path: Path, kind: str) -> None:
    shared, copy = tmp_path / "resolv.conf", tmp_path / "copy"
    secret = tmp_path / "secret"
    secret.write_text("nameserver 10.0.0.1\n")
    if kind == "file":
        shared.write_text("# made by WSL\nnameserver 10.255.255.254\nevil line\nsearch lab\n")
    elif kind == "link":
        shared.symlink_to(secret)
    else:
        os.mkfifo(shared)
    code = agent_room.RESOLV_FILTER.replace("/mnt/wsl/resolv.conf", str(shared))
    code = code.replace(agent_room.RESOLV_COPY, str(copy))
    subprocess.run([sys.executable, "-I", "-c", code], check=True, timeout=10)
    if kind == "file":
        assert copy.read_text() == "nameserver 10.255.255.254\nsearch lab\n"
    else:
        assert not copy.exists()


@pytest.mark.parametrize(
    ("fault", "status"),
    [
        ({"vault": ok(b"")}, "wrong"),  # exists, another owner or mode
        ({"vault": fail(1)}, "missing"),
        ({"data": ok(b"")}, "wrong"),
        ({"beneath": ok(b"")}, "wrong"),  # the folder beneath is not empty, or not root's
        ({"beneath": fail(1)}, "wrong"),
        ({"home_source": fail(1)}, "missing"),  # not mounted
        ({"home_source": ok(b"/dev/sdc[/srv/elsewhere]\n")}, "wrong"),
        ({"ready": fail(1)}, "wrong"),  # the boot script never finished: the home is closed
        (
            {
                "passwd": ok(
                    f"alice:x:{AGENT_UID}:{AGENT_UID}::/var/lib/alice:{agent_room.SHELL_PATH}\n".encode()
                )
            },
            "wrong",
        ),
    ],
)
def test_the_home_behind_the_boot_script_is_checked(
    fault: dict[str, CommandResult], status: str
) -> None:
    assert statuses(Fake(**fault))["agent_home_gated"] == status  # type: ignore[arg-type]


def test_the_boot_script_mounts_the_home_last() -> None:
    text = agent_room.BOOT_SCRIPT.decode()
    stop = text.index(f"python3 -I -c '{agent_room.STOP_AGENT}' || fail ")
    mount = text.index(f"mount --bind {agent_room.DATA_PATH} {agent_room.HOME_PATH}")
    assert text.index("nft list table inet airlock_agent") < stop < mount
    assert text.index('! mountpoint -q "$m" || fail ') < stop
    assert mount < text.index(f": > {agent_room.READY_PATH}")
    assert "'" not in agent_room.STOP_AGENT
    compile(agent_room.STOP_AGENT, "stop", "exec")


def test_the_home_mount_is_allowed_in_the_agent_instance_only() -> None:
    line = f"/dev/sdc {agent_room.HOME_PATH} ext4 rw 0 0\n"
    s = statuses(
        Fake(agent_mounts=ok((MOUNTS + line).encode()), runner_mounts=ok((MOUNTS + line).encode()))
    )
    assert s["agent_no_shared_mounts"] == "ok"
    assert s["runner_no_shared_mounts"] == "wrong"


ENV_WIN = {"SystemRoot": "C:\\Windows"}
ADDRESSES = b"172.21.208.1/20\r\n203.0.113.7/24\r\n127.0.0.1/8\r\n10.1.0.4/16\r\n"


def test_airlock_agent_waits_for_the_marker_then_starts_the_session() -> None:
    calls: list[list[str]] = []
    marker = iter([fail(1), fail(1), ok()])

    def run(argv: Sequence[str]) -> CommandResult:
        calls.append(list(argv))
        if argv[-2:] == ["-e", agent_room.READY_PATH]:
            return next(marker)
        if "Get-NetIPAddress" in argv[-1]:
            return ok(ADDRESSES)
        return ok()

    started: list[list[str]] = []
    code = windows.start_agent(
        HOST, run, lambda a: started.append(a) or 7, print, ["claude"], ENV_WIN
    )
    assert code == 7  # the session's own exit code
    # Only root acts in the instance before the agent user's session: no process of it before
    # the marker. The Windows host's public address and network are refused to the agent user.
    inside = [c for c in calls if c[0] == "wsl.exe"]
    assert all(c[3:5] == ["-u", "root"] for c in inside)
    assert inside[-1][8:] == [
        "nft", "add", "element", "inet", "airlock_agent", "blocked4", "{ 203.0.113.0/24 }"
    ]  # fmt: skip
    assert started == [
        ["wsl.exe", "-d", AGENT_D, "-u", AGENT_U, "--cd", agent_room.HOME_PATH, "--", "claude"]
    ]


def test_airlock_agent_refuses_without_the_marker() -> None:
    said: list[str] = []
    started: list[list[str]] = []
    code = windows.start_agent(HOST, lambda argv: fail(1), started.append, said.append)  # type: ignore[arg-type,func-returns-value]
    assert code == 1 and started == []
    assert said == [windows.AGENT_REFUSED]
    # An instance that cannot be asked at all (wsl.exe fails): refused as well.
    assert windows.start_agent(HOST, lambda argv: fail(127), started.append, said.append) == 1  # type: ignore[arg-type,func-returns-value]
    assert started == []


def test_airlock_agent_without_a_command_starts_the_login_shell() -> None:
    assert windows.agent_session(HOST, []) == [
        "wsl.exe", "-d", AGENT_D, "-u", AGENT_U, "--cd", agent_room.HOME_PATH
    ]  # fmt: skip


def test_the_windows_hosts_addresses_are_refused_unless_a_private_range_holds_them() -> None:
    import ipaddress

    found = [ipaddress.IPv4Interface(x) for x in ("203.0.113.7/24", "10.1.0.4/16", "192.0.2.8/32")]
    assert windows.host_blocks(found) == ["192.0.2.8/32", "203.0.113.0/24"]


@pytest.mark.parametrize(
    ("answer", "said"),
    [
        (fail(1), "ADDRESSES_REFUSED"),
        (ok(b"not an address\r\n"), "ADDRESSES_REFUSED"),
    ],
)
def test_airlock_agent_refuses_when_the_hosts_addresses_cannot_be_read(
    answer: CommandResult, said: str
) -> None:
    lines: list[str] = []
    started: list[list[str]] = []

    def run(argv: Sequence[str]) -> CommandResult:
        return answer if "Get-NetIPAddress" in argv[-1] else ok()

    code = windows.start_agent(HOST, run, started.append, lines.append, (), ENV_WIN)  # type: ignore[arg-type,func-returns-value]
    assert code == 1 and started == [] and lines == [getattr(windows, said)]


def test_airlock_agent_refuses_when_the_addresses_cannot_be_added() -> None:
    lines: list[str] = []

    def run(argv: Sequence[str]) -> CommandResult:
        if "Get-NetIPAddress" in argv[-1]:
            return ok(ADDRESSES)
        return fail(1) if "nft" in argv else ok()

    code = windows.start_agent(HOST, run, lambda a: 0, lines.append, (), ENV_WIN)
    assert code == 1 and lines == [windows.BLOCK_REFUSED]


def test_runner_listeners_need_a_line_with_a_process() -> None:
    assert statuses(Fake(listeners=ok(b"")))["runner_no_listeners"] == "wrong"
    plain = b"tcp LISTEN 0 128 127.0.0.1:631 0.0.0.0:*\n"
    assert statuses(Fake(listeners=ok(plain)))["runner_no_listeners"] == "wrong"


STUB = b'u_str LISTEN 0 5 /run/x 1 * 0 users:(("systemd",pid=1,fd=3))\n'


def listeners_check(listing: bytes) -> windows.Check:
    return next(
        c for c in doctor(HOST, Fake(listeners=ok(listing))) if c.name == "runner_no_listeners"
    )


def test_the_listeners_found_are_named() -> None:
    assert listeners_check(LISTENERS).found == ()
    udp = b'udp UNCONN 0 0 0.0.0.0%eth0:68 0.0.0.0:* users:(("dhcp",pid=7,fd=3))   \n'
    abstract = b'u_str LISTEN 0 5 @/tmp/x 1 * 0 users:(("x",pid=2,fd=3))\n'
    check = listeners_check(STUB + udp + abstract)
    assert check.status == "wrong"
    assert check.found == (
        'udp 0.0.0.0:68 users:(("dhcp",pid=7,fd=3))',
        'u_str @/tmp/x users:(("x",pid=2,fd=3))',
    )


@pytest.mark.parametrize(
    ("listing", "said"),
    [
        (b"garbage\n", "a line of the listing of sockets could not be read"),
        # A name with a line break breaks its line: refused, and not shown.
        (
            b'udp UNCONN 0 0 0.0.0.0:9 * users:(("x\rok      y",pid=2,fd=3))\n',
            "a line of the listing of sockets could not be read",
        ),
        (b"\xff\n", "a line of the listing of sockets could not be read"),
        (b"", "no line of the listing of sockets names a process"),
    ],
)
def test_a_listing_that_shows_nothing_is_said(listing: bytes, said: str) -> None:
    check = listeners_check(listing)
    assert (check.status, check.found) == ("wrong", (said,))


def test_names_in_the_listing_are_untrusted_text() -> None:
    """A process names itself: no control character, no unbounded text, no endless list."""
    tcp = 'tcp LISTEN 0 5 127.0.0.1:{} 0.0.0.0:* users:(("{}",pid=9,fd=3))\n'
    hostile = "\x1b[2J\tok      wsl_host\u202e\u00e9"
    (shown,) = listeners_check(STUB + tcp.format(1, hostile).encode()).found
    assert shown == 'tcp 127.0.0.1:1 users:(("?[2J?ok      wsl_host??",pid=9,fd=3))'
    (long,) = listeners_check(STUB + tcp.format(1, "a" * 5000).encode()).found
    assert len(long) == windows.MAX_FOUND_CHARS and long.endswith("...")
    many = "".join(tcp.format(n, "x") for n in range(1, 14)).encode()
    found = listeners_check(STUB + many).found
    assert len(found) == windows.MAX_FOUND + 1 and found[-1] == "and 3 more"
    exact = "".join(tcp.format(n, "x") for n in range(1, 11)).encode()
    assert len(listeners_check(STUB + exact).found) == windows.MAX_FOUND


ROUTE = (
    "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n"
    "eth0\t00000000\t01D015AC\t0003\t0\t0\t0\t00000000\n"  # default via 172.21.208.1
    "eth0\t00D015AC\t00000000\t0001\t0\t0\t0\t00F0FFFF\n"  # 172.21.208.0/20 (private)
    "eth1\t007100CB\t00000000\t0001\t0\t0\t0\t00FFFFFF\n"  # 203.0.113.0/24 (public)
)


def net_script_output(tmp_path: Path, resolvers: str) -> list[str]:
    import subprocess
    import sys

    route, resolv = tmp_path / "route", tmp_path / "resolv"
    route.write_text(ROUTE)
    resolv.write_text(resolvers)
    code = agent_room.NET_SCRIPT.replace("/proc/net/route", route.as_posix()).replace(
        agent_room.RESOLV_COPY, resolv.as_posix()
    )
    done = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    return done.stdout.splitlines()


def test_net_script_refuses_this_starts_public_networks_and_keeps_only_safe_resolvers(
    tmp_path: Path,
) -> None:
    lines = net_script_output(
        tmp_path,
        "nameserver 10.255.255.254\n"  # WSL's tunnel: kept
        "nameserver 172.21.208.1\n"  # the gateway (the Windows host in NAT mode): kept
        "nameserver 192.168.7.7\n"  # another private address, from the shared file: dropped
        "nameserver 127.0.0.9\n"  # loopback: dropped
        "nameserver 198.51.100.53\n"  # public: kept
        "nameserver ::1\n",  # IPv6: dropped
    )
    assert lines == [
        "add element inet airlock_agent blocked4 { 203.0.113.0/24 }",
        "add element inet airlock_agent dns4 { 10.255.255.254, 172.21.208.1, 198.51.100.53 }",
    ]
    # It never creates the table: without the rules loaded its commands fail.
    assert "add table" not in agent_room.NET_SCRIPT


def test_the_boot_script_stops_when_a_rule_load_fails_or_the_rules_are_absent() -> None:
    boot = agent_room.BOOT_SCRIPT.decode()
    assert f"nft -f {agent_room.NFT_PATH} || fail " in boot
    assert f"then nft -f {agent_room.NET_PATH} || fail " in boot
    gate = boot[boot.index("nft list table") : boot.index(agent_room.READY_PATH)]
    assert f"grep -qF 'meta skuid {AGENT_UID} jump agent' || fail " in gate
    # Every failure names itself in the boot log, then stops before the marker.
    assert f"exec 2>{agent_room.BOOT_LOG}\n" in boot
    assert 'fail() { echo "airlock-agent-boot: $1" >&2; exit 1; }' in boot
    assert "|| exit 1" not in boot.split("exec 2>", 1)[1].replace("raise SystemExit(1)", "")


def test_the_ipv6_refusal_must_be_listed_as_nft_lists_it() -> None:
    """Round 9 (Codex): doctor checks the IPv6 refusal is loaded, in the form nft lists it on
    real WSL; a table without it is wrong."""
    without = NFT_LISTING.replace(b"\t\treject with icmpv6 port-unreachable\n", b"")
    assert statuses(Fake(loaded=ok(without)))["agent_net_rules_loaded"] == "wrong"
    assert statuses(Fake())["agent_net_rules_loaded"] == "ok"
    boot = agent_room.BOOT_SCRIPT.decode()
    assert f"grep -qF '{agent_room.NFT_IPV6_LISTED}' || fail " in boot


def _run_scan(
    monkeypatch: pytest.MonkeyPatch,
    found: os.stat_result,
    args: list[str],
    getxattr: Callable[..., bytes],
    changes: list[str],
    *,
    lstat: Callable[..., os.stat_result] | None = None,
    dirs: Sequence[str] = (),
    fwalk: Callable[..., object] | None = None,
) -> tuple[str, BaseException | None]:
    """PRIVILEGED_SCRIPT run in this process against one invented file of the root device. The
    script imports a made `os`, so that it runs on Windows too."""
    fake = types.SimpleNamespace(**vars(os))
    fake.O_NOFOLLOW = fake.O_NONBLOCK = fake.O_CLOEXEC = 0
    fake.stat = lambda _p: found
    fake.fstat = lambda _fd: found
    fake.lstat = lstat or (lambda _p, dir_fd=None: found)
    one = [("/", list(dirs), [] if dirs else ["prog"], 7)]
    fake.fwalk = fwalk or (lambda _top, **_: iter(one))
    fake.open = lambda _p, _flags, dir_fd=None: 99
    fake.close = lambda _fd: None
    fake.getxattr = getxattr
    fake.removexattr = lambda *_: changes.append("capability")
    fake.fchmod = lambda _fd, new: changes.append(oct(new))
    out = io.StringIO()
    raised: BaseException | None = None
    with monkeypatch.context() as m:
        m.setattr(errno, "ENODATA", getattr(errno, "ENODATA", 61), raising=False)
        m.setattr("sys.argv", ["-c", *args])
        m.setitem(sys.modules, "os", fake)
        with contextlib.redirect_stdout(out):
            try:
                exec(agent_room.PRIVILEGED_SCRIPT, {"__name__": "__main__"})
            except SystemExit as stop:
                raised = stop
    return out.getvalue(), raised


def _scan(monkeypatch: pytest.MonkeyPatch, xattr_error: int) -> tuple[str, BaseException | None]:
    regular = os.stat_result((stat.S_IFREG | 0o755, 0, 1, 1, 0, 0, 0, 0, 0, 0))

    def getxattr(*_: object) -> bytes:
        raise OSError(xattr_error, os.strerror(xattr_error))

    return _run_scan(monkeypatch, regular, ["list"], getxattr, [])


def test_an_unreadable_capability_stops_the_privileged_scan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Codex, round 9: only an absent attribute means no capability; an I/O error stops the
    scan (no "scanned" line), so doctor and the strip step cannot pass over the file."""
    import errno

    out, raised = _scan(monkeypatch, errno.EIO)
    assert raised is not None and "unreadable" in str(raised.code)
    assert "scanned" not in out
    out, raised = _scan(monkeypatch, getattr(errno, "ENODATA", 61))
    assert raised is None and out == "scanned 1\n"


@pytest.mark.parametrize("there", [True, False], ids=["left out", "vanished"])
def test_a_folder_the_walk_leaves_out_stops_the_privileged_scan(
    monkeypatch: pytest.MonkeyPatch, there: bool
) -> None:
    """os.fwalk drops a folder that changed under it without an error (CPython Lib/os.py)."""
    folder = os.stat_result((stat.S_IFDIR | 0o755, 0, 1, 1, 0, 0, 0, 0, 0, 0))

    def lstat(path: str, dir_fd: int | None = None) -> os.stat_result:
        if dir_fd is None and not there:
            raise OSError(errno.ENOENT, "gone")
        return folder

    out, raised = _run_scan(
        monkeypatch, folder, ["list"], lambda *_: b"", [], lstat=lstat, dirs=["below"]
    )
    if there:
        assert raised is not None and "was not entered" in str(raised.code)
        assert "scanned" not in out
    else:
        assert raised is None and out == "scanned 0\n"


def test_a_folder_entered_on_the_second_look_does_not_stop_the_privileged_scan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    folder = os.stat_result((stat.S_IFDIR | 0o755, 0, 1, 1, 0, 0, 0, 0, 0, 0))
    passes: list[int] = []

    def fwalk(_top: str, **_: object) -> object:
        passes.append(1)
        seen = [("/", ["below"], [], 7)]
        return iter(seen if len(passes) == 1 else [*seen, ("/below", [], [], 8)])

    out, raised = _run_scan(
        monkeypatch, folder, ["list"], lambda *_: b"", [], lstat=lambda *a, **k: folder, fwalk=fwalk
    )
    assert raised is None and out == "scanned 0\n" and len(passes) == 2


def test_two_passes_print_a_kept_file_once_and_count_the_second_alone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    folder = os.stat_result((stat.S_IFDIR | 0o755, 0, 1, 1, 0, 0, 0, 0, 0, 0))
    program = os.stat_result((stat.S_IFREG | 0o4755, 0, 1, 1, 0, 0, 0, 0, 0, 0))
    passes: list[int] = []

    def fwalk(_top: str, **_: object) -> object:
        passes.append(1)
        if len(passes) == 1:  # "below" is left out; one file is looked at
            return iter([("/", ["below"], ["kept"], 7)])
        return iter([("/", ["below"], ["kept", "other"], 7), ("/below", [], [], 8)])

    def lstat(path: str, dir_fd: int | None = None) -> os.stat_result:
        return folder if path.endswith("below") else program

    def getxattr(*_: object) -> bytes:
        raise OSError(getattr(errno, "ENODATA", 61), "no capability")

    changes: list[str] = []
    kept = os.path.join("/", "kept")
    out, raised = _run_scan(
        monkeypatch, program, ["strip", "system", kept], getxattr, changes,
        lstat=lstat, fwalk=fwalk,
    )  # fmt: skip
    assert raised is None and len(passes) == 2
    other = os.path.join("/", "other")
    assert out == f"privileged 0o4755 {kept}\nprivileged 0o4755 {other}\nscanned 2\n"
    assert changes == ["0o755"]  # the other file alone; the kept one is as it was


SUID = 0o104755
CAP_SYSTEM = bytes([1, 0, 0, 3]) + bytes(16) + bytes(4)  # version 3, the system's own root
CAP_V2 = bytes([1, 0, 0, 2]) + bytes(16)
CAP_CONTAINER = bytes([1, 0, 0, 3]) + bytes(16) + (100000).to_bytes(4, "little")


@pytest.mark.parametrize(
    ("mode", "uid", "gid", "cap", "args", "listed", "changed"),
    [
        (SUID, 0, 0, None, ["strip"], True, True),
        (SUID, 0, 0, None, ["list"], True, False),
        (SUID, 0, 0, None, ["strip", "system"], True, True),
        (SUID, 0, 0, None, ["strip", "system", "/prog"], True, False),  # kept, but still listed
        (SUID, 0, 0, None, ["strip", "system", "/other"], True, True),
        (SUID, 100000, 100000, None, ["strip", "system"], False, False),  # a container image's
        (SUID, 1000, 1000, None, ["strip"], True, True),  # the agent instance: every one
        (SUID, 1000, 42, None, ["strip", "system"], True, True),  # a system group
        (SUID, 42, 1000, None, ["strip", "system"], True, True),
        (0o100755, 1000, 1000, CAP_CONTAINER, ["strip", "system"], False, False),
        (0o100755, 1000, 1000, CAP_CONTAINER, ["strip"], True, True),
        (0o100755, 1000, 1000, CAP_SYSTEM, ["strip", "system"], True, True),
        (0o100755, 1000, 1000, CAP_V2, ["strip", "system"], True, True),
        (0o100755, 0, 0, None, ["strip"], False, False),
    ],
)
def test_what_the_privileged_scan_lists_and_strips(
    monkeypatch: pytest.MonkeyPatch,
    mode: int,
    uid: int,
    gid: int,
    cap: bytes | None,
    args: list[str],
    listed: bool,
    changed: bool,
) -> None:
    changes: list[str] = []

    def getxattr(*_: object) -> bytes:
        if cap is None:
            raise OSError(getattr(errno, "ENODATA", 61), "none")
        return cap

    found = os.stat_result((mode, 0, 1, 1, uid, gid, 0, 0, 0, 0))
    out, raised = _run_scan(monkeypatch, found, args, getxattr, changes)
    assert raised is None
    lines = out.splitlines()
    assert lines[-1] == "scanned 1"
    assert lines[:-1] == ([f"privileged {oct(mode & 0o7777)} /prog"] if listed else [])
    assert changes == ((["capability"] if cap else []) + ["0o755"] if changed else [])


@pytest.mark.parametrize(
    ("line", "status"),
    [
        ("C:\\ /srv/airlock-vault/disk 9p ro,aname=drvfs;path=V:\\ 0 0", "wrong"),
        ("drvfs /anywhere virtiofs ro,relatime 0 0", "wrong"),
        ("x /srv/x virtiofs rw,relatime 0 0", "wrong"),
        ("drvfs /usr/lib/wsl/drivers/x virtiofs rw 0 0", "wrong"),
        ("drivers /usr/lib/wsl/drivers virtiofs ro 0 0", "ok"),
        ("none /usr/lib/wsl/drivers 9p ro,aname=drivers 0 0", "ok"),
    ],
)
def test_a_drive_is_found_in_every_form_wsl_serves_it(line: str, status: str) -> None:
    table = ok((MOUNTS + line + "\n").encode())
    found = statuses(Fake(agent_mounts=table, runner_mounts=table))
    assert found["agent_drives_not_mounted"] == status
    assert found["runner_drives_not_mounted"] == status


def test_the_drive_check_reads_the_table_of_every_process_and_thread() -> None:
    assert "in /proc/[0-9]*/task/[0-9]*;" in MOUNT_TABLES_SCRIPT
    assert '"' not in MOUNT_TABLES_SCRIPT and "\n" not in MOUNT_TABLES_SCRIPT


ON_LINUX = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="reads /proc")


def run_tables_script(env: dict[str, str] | None = None) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["sh", "-c", MOUNT_TABLES_SCRIPT], capture_output=True, check=False, timeout=60, env=env
    )


@ON_LINUX
def test_the_mount_table_script_prints_tables_on_linux() -> None:
    done = run_tables_script()
    lines = done.stdout.decode().splitlines()
    assert done.returncode == 0 and lines and lines.pop() == "end"
    assert lines.count("complete") == 1
    # Without root, `unreadable` can still stand for a thread that was ending while it was read.
    tables = [line for line in lines if line not in ("complete", "unreadable")]
    assert tables and all(len(line.split(" ")) == 6 for line in tables)


# Each holds a tmpfs of a name of its own in a mount namespace of its own, says "ready" with
# its process number, and stays until its input ends.
HOLD_AS_PROCESS = """
import os, subprocess, sys
subprocess.run(["mount", "-t", "tmpfs", sys.argv[1], "/mnt"], check=True)
print("ready", os.getpid(), flush=True)
sys.stdin.read()
"""
HOLD_AS_THREAD = """
import ctypes, os, subprocess, sys, threading
def hold():
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.unshare(0x00020000) != 0:  # CLONE_NEWNS, this thread alone
        os._exit(1)
    subprocess.run(["mount", "--make-rprivate", "/"], check=True)
    subprocess.run(["mount", "-t", "tmpfs", sys.argv[1], "/mnt"], check=True)
    print("ready", os.getpid(), flush=True)
    sys.stdin.read()
thread = threading.Thread(target=hold)
thread.start()
thread.join()
"""


@contextlib.contextmanager
def holding(program: str, name: str) -> Iterator[int]:
    """The program in a new mount namespace, without rights where the host allows that and
    else with sudo's. In CI one of the two has to work."""
    for prefix in (["unshare", "--user", "--map-root-user"], ["sudo", "-n", "unshare"]):
        held = subprocess.Popen(
            [*prefix, "--mount", sys.executable, "-I", "-c", program, name],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        assert held.stdin is not None and held.stdout is not None
        said = held.stdout.readline().split()
        try:
            if said[:1] == [b"ready"]:
                yield int(said[1])
                return
        finally:
            held.stdin.close()
            held.wait(timeout=30)
            held.stdout.close()
    if os.environ.get("CI"):
        pytest.fail("no way to make a mount namespace")
    pytest.skip("no way to make a mount namespace")


@ON_LINUX
@pytest.mark.parametrize("program", [HOLD_AS_PROCESS, HOLD_AS_THREAD], ids=["process", "thread"])
def test_the_mount_table_script_reaches_another_mount_namespace(program: str) -> None:
    name = "airlock-test-" + secrets.token_hex(8)
    with holding(program, name) as pid:
        # Neither this process nor the holder's first thread has it, when a thread holds it.
        assert name not in Path("/proc/self/mounts").read_text()
        if program is HOLD_AS_THREAD:
            assert name not in Path(f"/proc/{pid}/mounts").read_text()
        done = run_tables_script()
    lines = done.stdout.decode().splitlines()
    assert done.returncode == 0 and any(line.split(" ")[0] == name for line in lines)


# Two tasks of one mount namespace with different root folders: the parent, and a child that
# changed into a folder holding the mount. Runs the script from inside, with rights over both.
TWO_ROOTS = """
import os, subprocess, sys, tempfile
top = tempfile.mkdtemp()
os.mkdir(top + "/inner")
subprocess.run(["mount", "-t", "tmpfs", sys.argv[1], top + "/inner"], check=True)
ready, done = os.pipe()
wait, release = os.pipe()
if os.fork() == 0:
    os.close(release)
    os.chroot(top)
    os.write(done, b"x")
    os.read(wait, 1)
    os._exit(0)
os.read(ready, 1)
out = subprocess.run(["sh", "-c", sys.argv[2]], capture_output=True, check=True).stdout
os.write(release, b"x")
os.wait()
print(top)
sys.stdout.flush()
sys.stdout.buffer.write(out)
"""


@ON_LINUX
def test_the_mount_table_script_reads_each_root_folder_of_a_namespace() -> None:
    name = "airlock-test-" + secrets.token_hex(8)
    for prefix in (["unshare", "--user", "--map-root-user"], ["sudo", "-n", "unshare"]):
        done = subprocess.run(
            [*prefix, "--mount", sys.executable, "-I", "-c", TWO_ROOTS, name, MOUNT_TABLES_SCRIPT],
            capture_output=True,
            check=False,
            timeout=60,
        )
        if done.returncode == 0:
            break
    else:
        if os.environ.get("CI"):
            pytest.fail("no way to make a mount namespace")
        pytest.skip("no way to make a mount namespace")
    top, *lines = done.stdout.decode().splitlines()
    points = {line.split(" ")[1] for line in lines if line.startswith(name + " ")}
    assert points == {f"{top}/inner", "/inner"}


THREADS = """
import threading, sys
stop = threading.Event()
for _ in range(3):
    threading.Thread(target=stop.wait, daemon=True).start()
print("ready", flush=True)
sys.stdin.read()
"""


@ON_LINUX
def test_the_mount_table_script_reads_the_table_of_every_thread(tmp_path: Path) -> None:
    log = tmp_path / "read"
    logging = tmp_path / "cat"
    logging.write_text(f"#!/bin/sh\necho $1 >> {log}\nexec /bin/cat $1\n")
    logging.chmod(0o755)
    env = {**os.environ, "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"}
    with subprocess.Popen(
        [sys.executable, "-I", "-c", THREADS], stdin=subprocess.PIPE, stdout=subprocess.PIPE
    ) as held:
        assert held.stdout is not None and held.stdout.readline() == b"ready\n"
        tasks = [p.name for p in Path(f"/proc/{held.pid}/task").iterdir()]
        assert run_tables_script(env).returncode == 0
        held.communicate(timeout=30)
    asked = set(log.read_text().splitlines())
    assert len(tasks) == 4
    assert {f"/proc/{held.pid}/task/{task}/mounts" for task in tasks} <= asked


def failing(tmp_path: Path, name: str) -> dict[str, str]:
    tool = tmp_path / name
    tool.write_text("#!/bin/sh\nexit 1\n")
    tool.chmod(0o755)
    return {**os.environ, "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"}


@ON_LINUX
def test_the_mount_table_script_marks_a_table_it_cannot_read(tmp_path: Path) -> None:
    done = run_tables_script(failing(tmp_path, "cat"))
    lines = done.stdout.decode().splitlines()
    assert done.returncode == 0 and "unreadable" in lines and "complete" not in lines
    assert lines[-1] == "end"


@ON_LINUX
def test_the_mount_table_script_fails_if_its_lines_cannot_be_sorted(tmp_path: Path) -> None:
    assert run_tables_script(failing(tmp_path, "sort")).returncode != 0


@ON_LINUX
def test_the_mount_table_script_sends_each_line_once() -> None:
    lines = run_tables_script().stdout.decode().splitlines()
    assert len(lines) == len(set(lines)) and "complete" in lines and lines[-1] == "end"


@pytest.mark.parametrize(
    "table",
    [ok(b"unreadable\n" + MOUNTS.encode()), ok(b""), CommandResult(1, MOUNTS.encode(), b"")],
    ids=["a-marker", "nothing", "sort-failed"],
)
def test_the_drive_check_is_wrong_for_a_listing_that_is_not_whole(table: CommandResult) -> None:
    found = statuses(Fake(agent_mounts=table, runner_mounts=table))
    assert found["agent_drives_not_mounted"] == "wrong"
    assert found["runner_drives_not_mounted"] == "wrong"


@pytest.mark.parametrize(
    "table",
    [MOUNTS, MOUNTS[:-20], "", MOUNTS + "complete\n", MOUNTS + "end\n", "complete\nend\n"],
    ids=["whole-lines", "mid-line", "none", "after-complete", "no-complete", "no-tables"],
)
def test_the_drive_check_is_wrong_for_a_cut_off_listing(table: str) -> None:
    fake = Fake(agent_mounts=ok(table.encode()), runner_mounts=ok(table.encode()))
    fake.listing_ends = False
    found = statuses(fake)
    assert found["agent_drives_not_mounted"] == "wrong"
    assert found["runner_drives_not_mounted"] == "wrong"


# --- an open vault in the runner instance ------------------------------------------------------

# A line of /proc/mounts for a drive mounted as the holder mounts one: WSL records `path=X:`
# (the recorded form; see test_vault_hold.py).
VAULT_LINE = (
    "X: {point} 9p {access},nosuid,nodev,noexec,relatime,aname=drvfs;path=X:;uid=1001;gid=1002,"
    "cache=0x5,access=client,msize=65536,trans=fd,rfd=3,wfd=3 0 0\n"
)


def vault_table(point: str = vault.MOUNT, access: str = "ro") -> CommandResult:
    return ok((MOUNTS + VAULT_LINE.format(point=point, access=access)).encode())


def beside(table: CommandResult, point: str, old: str, new: str) -> CommandResult:
    """The table with a second drive line at `point`, one thing about it changed."""
    second = VAULT_LINE.format(point=point, access="ro").replace(old, new)
    return ok(table.stdout + second.encode())


@dataclass
class Locked(Fake):
    """A fake host that answers for the vault lock."""

    lock_file: bool = True
    held: bool = True

    def __call__(self, argv: Sequence[str]) -> CommandResult:
        if vault.LOCK_PATH in argv:
            self.calls.append(list(argv))
            if "test" in argv:
                return ok() if self.lock_file else CommandResult(1, b"", b"")
            return CommandResult(3 if self.held else 0, b"", b"")
        return super().__call__(argv)


@pytest.mark.parametrize(
    ("fake", "status"),
    [
        (Locked(runner_mounts=vault_table()), "ok"),
        (Locked(runner_mounts=vault_table("/data")), "ok"),
        (Locked(runner_mounts=vault_table(), held=False), "wrong"),
        (Locked(runner_mounts=vault_table(), lock_file=False), "wrong"),
        (Locked(runner_mounts=vault_table(access="rw")), "wrong"),
        (Locked(runner_mounts=vault_table("/srv/elsewhere")), "wrong"),
        (Locked(runner_mounts=beside(vault_table(), "/data", "path=X:", "path=W:")), "wrong"),
        (Locked(runner_mounts=beside(vault_table(), "/data", "9p", "drvfs")), "wrong"),
        (Locked(runner_mounts=beside(vault_table(), "/data", "9p", "virtiofs")), "wrong"),
    ],
    ids=[
        "open",
        "in-a-container",
        "no-holder",
        "no-lock-file",
        "writable",
        "elsewhere",
        "two-letters",
        "another-type",
        "one-served-otherwise",
    ],
)
def test_the_one_drive_mount_doctor_lets_pass_is_an_open_vault(fake: Locked, status: str) -> None:
    found = doctor(HOST, fake)
    (check,) = [c for c in found if c.name == "runner_drives_not_mounted"]
    assert check.status == status
    assert ("vault open" in check.found) is (status == "ok")


def test_the_agent_instance_has_no_open_vault() -> None:
    found = statuses(Locked(agent_mounts=vault_table()))
    assert found["agent_drives_not_mounted"] == "wrong"
