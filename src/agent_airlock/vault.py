"""Vaults on a Windows host (docs/formats.md, section 13): what the parts of the kit agree on.
Pure functions and fixed texts; nothing here runs a command."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

from agent_airlock.hosts.windows import is_drive_mount

MARKER_NAME = "airlock-vault.txt"

# The place in the runner instance. PARENT is bound onto itself and shared before the user's
# manager starts, so that a mount made later reaches Podman (section 13.5).
PARENT = "/srv/airlock-vault"
MOUNT = PARENT + "/disk"
UNIT = "airlock-vault.service"
UNIT_PATH = "/etc/systemd/system/" + UNIT
# The vault lock: one user of the place at a time.
LOCK_DIR = "/run/agent-airlock"
LOCK_PATH = LOCK_DIR + "/vault.lock"

# Every code a part of the kit sends to another, or ends with. A part accepts no other text.
REFUSALS = frozenset(
    {
        "not_runner_host",
        "settings",
        "unknown_vault",
        "vault_in_use",
        "swap_on",
        "parent_not_shared",
        "run_present",
        "run_open",
        "ledger_unreadable",
        "podman_unavailable",
        "place_busy",
        "drive_mounted",
        "tables_unreadable",
        "simulated_differs",
        "output_unreleased",
        "output_unreadable",
        "mount_failed",
        "drive_served_otherwise",
        "mount_writable",
        "marker_missing",
        "marker_differs",
        "folder_missing",
        "container_left",
        "unmount_failed",
        "still_mounted",
        "bad_command",
        "no_command",
    }
)


def marker(label: str, vault_id: str, simulated: bool) -> bytes:
    """What lies in MARKER_NAME at the top of a vault, byte for byte. It says which vault this
    is, and whether its data are invented; it is no secret and no signature."""
    mark = "yes" if simulated else "no"
    return f"airlock-vault 1\nlabel {label}\nid {vault_id}\nsimulated {mark}\n".encode("ascii")


def unit(uid: int | str) -> bytes:
    """The unit that makes the shared parent of the vault mount. `uid` is the runner user's."""
    return (
        "# Written by agent-airlock install. The place a vault is mounted at: shared, so that a\n"
        "# mount made while Podman runs reaches it.\n"
        "[Unit]\n"
        "Description=agent-airlock vault mount point\n"
        f"Before=user@{uid}.service\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        "RemainAfterExit=yes\n"
        f"ExecStartPre=/usr/bin/mkdir -p {MOUNT}\n"
        f"ExecStart=/usr/bin/mount --bind {PARENT} {PARENT}\n"
        f"ExecStart=/usr/bin/mount --make-shared {PARENT}\n"
        "\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    ).encode("ascii")


@dataclass(frozen=True)
class Mount:
    """One line of a mount table (`/proc/<pid>/mountinfo`)."""

    device: str  # major:minor
    point: str
    options: frozenset[str]  # of this mount
    shared: bool
    kind: str
    super_options: str  # of the file system; a 9p drive names its path here

    @property
    def drive(self) -> bool:
        return is_drive_mount(self.point, self.kind, self.super_options)


_ESCAPED = re.compile(r"\\([0-7]{3})")


def _plain(text: str) -> str:
    return _ESCAPED.sub(lambda found: chr(int(found.group(1), 8)), text)


def parse_table(text: str) -> list[Mount] | None:
    """The mounts of one mount table, or None if a line is not in the kernel's form."""
    found: list[Mount] = []
    # At line feeds alone: the kernel escapes those in a path, and no other separator.
    for line in text.removesuffix("\n").split("\n"):
        head, separator, tail = line.partition(" - ")
        fields, rest = head.split(" "), tail.split(" ")
        if not separator or len(fields) < 6 or len(rest) < 3:
            return None
        found.append(
            Mount(
                device=fields[2],
                point=_plain(fields[4]),
                options=frozenset(fields[5].split(",")),
                shared=any(part.startswith("shared:") for part in fields[6:]),
                kind=rest[0],
                super_options=_plain(rest[2]),
            )
        )
    return found or None


def served_as_expected(mount: Mount, letter: str) -> bool:
    """Whether the drive is served the one way the kit accepts: 9p with `aname=drvfs` and the
    path of this letter."""
    path = re.escape(letter.upper() + ":\\")
    return mount.kind == "9p" and (
        re.search(rf"(?:^|[,;])aname=drvfs;path={path}(?:[,;]|$)", mount.super_options, re.I)
        is not None
    )


def mount_problem(tables: Sequence[Sequence[Mount]], letter: str) -> str | None:
    """What is wrong with the vault's mount, judged over every process's table, or None: exactly
    one mount at the place in every table that shows it, the drive of this letter served as
    expected, and read-only everywhere the drive appears."""
    at_place = [[m for m in table if m.point == MOUNT] for table in tables]
    if not any(at_place):
        return "mount_failed"
    if any(len(found) > 1 for found in at_place):
        return "place_busy"
    for table in tables:
        for mount in table:
            if not mount.drive:
                continue
            if not served_as_expected(mount, letter):
                return "drive_served_otherwise"
            if "ro" not in mount.options:
                return "mount_writable"
    if not all(served_as_expected(m, letter) for found in at_place for m in found):
        return "drive_served_otherwise"
    return None


def any_drive(tables: Sequence[Sequence[Mount]]) -> bool:
    return any(mount.drive for table in tables for mount in table)


def place_taken(tables: Sequence[Sequence[Mount]]) -> bool:
    return any(mount.point == MOUNT for table in tables for mount in table)


def parent_shared(own: Sequence[Mount]) -> bool:
    return any(mount.point == PARENT and mount.shared for mount in own)


def swap_off(proc_swaps: str) -> bool:
    """/proc/swaps names none: its heading line alone."""
    lines = proc_swaps.splitlines()
    return len(lines) == 1 and lines[0].startswith("Filename")
