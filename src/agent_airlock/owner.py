"""The owner's settings file, `owner.toml` (docs/formats.md, section 1.2): where it lies, whether
it is trusted, and what a change of it changes.

It lies beside the pins file and is held to the same rules (agent_airlock/pins.py): one fixed
place per host, read only if no account but the administrator's could have written it. It is a
file of its own because the two live differently: the pins file is never overwritten by the kit,
while these settings are meant to be changed on an installed host (`airlock settings`).

There is no fallback. A file that is missing, not trusted or not valid gives no settings at all.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path

from agent_airlock import pins
from agent_airlock.config import (
    NO_LINUX,
    NO_WINDOWS,
    ConfigError,
    OwnerSettings,
    decode,
    parse_owner,
)

FILE_NAME = pins.OWNER_FILE_NAME
LINUX_PATH = pins.LINUX_DIR + "/" + FILE_NAME
OK, MISSING, WRONG = "ok", "missing", "wrong"


@dataclass(frozen=True)
class OwnerState:
    """What the owner's settings file is on this host."""

    status: str  # ok; missing: there is none; wrong: it is not trusted or not valid
    code: str = ""  # why it is not ok: a code of agent_airlock/pins.py
    path: str = ""  # where it lies; "" if the place cannot be named
    detail: str = ""  # for not_valid: the fixed text of agent_airlock/config.py
    settings: OwnerSettings | None = None
    data: bytes | None = None

    def note(self) -> str:
        """One line for the person reading. Fixed text and the path the kit itself computed."""
        where = f" ({self.path})" if self.path else ""
        detail = f": {self.detail}" if self.detail else ""
        reason = pins.reason(self.code, FILE_NAME)
        return f"owner settings: {self.code}: {reason}{detail}{where}"


def parse(data: bytes) -> OwnerSettings:
    """The settings in the bytes of an owner settings file. Raises ConfigError."""
    return parse_owner(decode(data, "owner settings"))


def in_wsl() -> bool:
    """Running under WSL 2's kernel (inside a Windows host's instance), not on a Linux machine
    where a login of the same name may exist (GitHub's Ubuntu runner logs in as `runner`)."""
    try:
        release = Path("/proc/sys/kernel/osrelease").read_text(encoding="ascii", errors="replace")
    except OSError:
        return False
    return "microsoft" in release.lower()


def host_problem(settings: OwnerSettings) -> str | None:
    """Why the file does not name what this host needs, or None. Inside a Windows host's runner
    instance the table is that of Windows: the file there is a copy of the Windows one."""
    if sys.platform == "win32":
        return NO_WINDOWS if settings.windows is None else None
    if settings.linux is None and not (settings.windows is not None and in_wsl()):
        return NO_LINUX
    return None


def state() -> OwnerState:
    """Read the owner's settings from their one place, only if they are trusted. Never raises."""
    try:
        path = pins.trusted_path(FILE_NAME)
    except pins.PinsError as err:
        return OwnerState(WRONG, str(err))
    try:
        data = pins.read_trusted(FILE_NAME)
    except pins.PinsError as err:
        code = str(err)
        return OwnerState(MISSING if code == "missing" else WRONG, code, path)
    try:
        settings = parse(data)
    except ConfigError as err:
        return OwnerState(WRONG, "not_valid", path, str(err), None, data)
    problem = host_problem(settings)
    if problem is not None:
        return OwnerState(WRONG, "not_valid", path, problem, None, data)
    return OwnerState(OK, "", path, "", settings, data)


def values(settings: OwnerSettings) -> list[tuple[str, str]]:
    """Every value of the file by its name there, in the order of the template."""
    top, win = settings.maximum, settings.windows
    names = ("agent_distribution", "runner_distribution", "agent_user", "runner_user", "image")
    return [
        ("export.count_mask_below", str(settings.count_mask_below)),
        ("export.n_base", str(settings.n_base)),
        ("export.count_base", str(settings.count_base)),
        ("export.estimate_digits", str(settings.estimate_digits)),
        ("limits.runs_per_day", str(settings.runs_per_day)),
        ("run.output_size", settings.output_size),
        ("run.output_entries", str(settings.output_entries)),
        ("maximum.max_lines", str(top.max_lines)),
        ("maximum.memory", top.memory),
        ("maximum.pids", str(top.pids)),
        ("maximum.cpus", top.cpus),
        ("maximum.time_limit", str(top.time_limit)),
        ("maximum.log_size", top.log_size),
        ("image.digests", " ".join(sorted(settings.image_digests)) or "none"),
        ("hosts.kit", settings.kit or "none"),
        ("hosts.linux.user", settings.linux.user if settings.linux is not None else "none"),
        # getattr of None is None as well: a table that is not there has no value.
        *((f"hosts.windows.{name}", getattr(win, name, None) or "none") for name in names),
        *([("agents.programs", ", ".join(settings.agents))] if settings.agents else []),
        *(
            (f"vault.{vault.label}.{key}", text)
            for vault in settings.vaults
            for key, text in (
                ("file", vault.file),
                ("id", vault.id),
                ("folder", vault.folder or "(the whole disk)"),
                ("simulated", "true" if vault.simulated else "false"),
            )
        ),
    ]


def changed(old: OwnerSettings, new: OwnerSettings) -> list[tuple[str, str, str]]:
    """The values that differ: name, old, new. A vault only one side has reads `none` on the
    other."""
    before, after = dict(values(old)), dict(values(new))
    names = [*before, *(name for name in after if name not in before)]
    return [
        (name, before.get(name, "none"), after.get(name, "none"))
        for name in names
        if before.get(name) != after.get(name)
    ]


def tied(name: str) -> bool:
    """The installation was made from this value: the instances and their users, the kit in the
    runner host, the size of the mounted output area. Changing the file would not change them."""
    return name.startswith("hosts.") or name in ("run.output_size", "run.output_entries")
