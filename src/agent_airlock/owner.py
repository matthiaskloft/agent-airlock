"""The owner's settings file, `owner.toml` (docs/formats.md, section 1.2): where it lies, whether
it is trusted, and what a change of it changes.

It lies beside the pins file and is held to the same rules (agent_airlock/pins.py): one fixed
place per host, read only if no account but the administrator's could have written it. It is a
file of its own because the two live differently: the pins file is never overwritten by the kit,
while these settings are meant to be changed on an installed host (`airlock settings`).

There is no fallback. A file that is missing, not trusted or not valid gives no settings at all.
"""

from __future__ import annotations

from dataclasses import dataclass

from agent_airlock import pins
from agent_airlock.config import ConfigError, OwnerSettings, decode, parse_owner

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
        return OwnerState(OK, "", path, "", parse(data), data)
    except ConfigError as err:
        return OwnerState(WRONG, "not_valid", path, str(err), None, data)


def values(settings: OwnerSettings) -> list[tuple[str, str]]:
    """Every value of the file by its name there, in the order of the template."""
    top, win = settings.maximum, settings.windows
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
        ("hosts.linux.user", settings.linux.user),
        ("hosts.windows.agent_distribution", win.agent_distribution),
        ("hosts.windows.runner_distribution", win.runner_distribution),
        ("hosts.windows.agent_user", win.agent_user),
        ("hosts.windows.runner_user", win.runner_user),
        ("hosts.windows.image", win.image or "none"),
    ]


def changed(old: OwnerSettings, new: OwnerSettings) -> list[tuple[str, str, str]]:
    """The values that differ: name, old, new."""
    return [
        (name, before, after)
        for (name, before), (_, after) in zip(values(old), values(new), strict=True)
        if before != after
    ]


def tied(name: str) -> bool:
    """The installation was made from this value: the instances and their users, the kit in the
    runner host, the size of the mounted output area. Changing the file would not change them."""
    return name.startswith("hosts.") or name in ("run.output_size", "run.output_entries")
