"""The two settings files and what they give together (docs/formats.md, section 1).

- The owner settings, `owner.toml` (section 1.2): fixed values and maximums only the owner sets.
  They lie outside every project, where only an administrator may write (agent_airlock/owner.py).
- The project settings, `airlock.toml` (section 1): an agent may edit them. They name what runs
  and may stay at or below the owner's maximums; a key of the owner's is refused there.

`parse_config` puts both together: a `Config` holds the effective settings, which the gate and
the runner apply and an approval binds.
"""

from __future__ import annotations

import hashlib
import json
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agent_airlock.code import REASONS as _CODE_REASONS
from agent_airlock.code import listed_problem
from agent_airlock.files import ReadError, read_limited
from agent_airlock.ledger import VAULT_PATTERN
from agent_airlock.pins import NAME_PATTERN as _PIN_NAME


class ConfigError(Exception):
    """The configuration file is missing, malformed or holds a value that is not allowed."""


@dataclass(frozen=True)
class ExportRules:
    """The disclosure settings in force. No defaults: all are the owner's, but for max_lines,
    which the project sets up to the owner's maximum."""

    max_lines: int
    estimate_digits: int
    n_base: int
    count_base: int
    count_mask_below: int


@dataclass(frozen=True)
class RunSettings:
    """What runs, and the limits of a run. No defaults. `entry`, `steps` and `code` are the
    project's,
    `output_size` and `output_entries` the owner's, and the project sets the other limits up to
    the owner's maximums."""

    entry: tuple[str, ...]
    steps: tuple[str, ...]
    # The files and folders of the repository a run sees (agent_airlock/code.py).
    code: tuple[str, ...]
    memory: str
    pids: int
    cpus: str
    time_limit: int
    output_size: str
    output_entries: int
    log_size: str


NO_WINDOWS = "missing table [hosts.windows]"
NO_LINUX = "missing table [hosts.linux]"


@dataclass(frozen=True)
class WindowsHost:
    agent_distribution: str = "airlock-agents-nodata"
    runner_distribution: str = "airlock-runner-offline"
    agent_user: str = "agent"
    runner_user: str = "runner"
    # The entry of the owner's pins file (agent_airlock/pins.py) naming the distribution image
    # `install` creates both instances from. None: none named; `install` then refuses to create.
    image: str | None = None


@dataclass(frozen=True)
class LinuxHost:
    """The runner host on plain Linux (`airlock provision`); on Windows the runner user is
    hosts.windows.runner_user."""

    user: str = "runner"


@dataclass(frozen=True)
class Vault:
    """One `[vault.<label>]` table of the owner's file (docs/formats.md, section 13.2)."""

    label: str
    file: str  # the disk file, on a local drive of the Windows host
    id: str  # 32 hex digits, which the marker on the disk repeats
    folder: str  # what becomes /data; "" for the whole disk
    simulated: bool  # invented data: no check for agent programs


@dataclass(frozen=True)
class Maximum:
    """The highest value a project may set for each of these. No defaults."""

    max_lines: int
    memory: str
    pids: int
    cpus: str
    time_limit: int
    log_size: str


@dataclass(frozen=True)
class OwnerSettings:
    """What the owner's settings file holds. Nothing here has a default."""

    count_mask_below: int
    n_base: int
    count_base: int
    estimate_digits: int
    runs_per_day: int
    output_size: str
    output_entries: int
    maximum: Maximum
    image_digests: tuple[str, ...]
    # None: the file has no such table. At least one is there; which one a host needs is asked
    # where the file is read for that host (agent_airlock/owner.py).
    windows: WindowsHost | None
    linux: LinuxHost | None
    kit: str | None
    vaults: tuple[Vault, ...] = ()  # in the order of their labels
    # Agent programs the owner names beyond the kit's own (section 13.8). Never fewer.
    agents: tuple[str, ...] = ()

    def vault(self, label: str) -> Vault | None:
        return next((v for v in self.vaults if v.label == label), None)


@dataclass(frozen=True)
class Config:
    """The effective settings: the owner's and the project's together."""

    name: str
    export: ExportRules
    runs_per_day: int
    run: RunSettings
    image_digests: tuple[str, ...]
    windows: WindowsHost | None
    linux: LinuxHost | None = None
    # The entry of the owner's pins file naming the wheel of this kit that provisioning installs
    # in the runner host. None: none named; provisioning then refuses to install the kit.
    kit: str | None = None

    def windows_host(self) -> WindowsHost:
        """The names on a Windows host. Raises ConfigError: no name is ever made up."""
        if self.windows is None:
            raise ConfigError(NO_WINDOWS)
        return self.windows

    def linux_host(self) -> LinuxHost:
        if self.linux is None:
            raise ConfigError(NO_LINUX)
        return self.linux


# Ranges of the [export] settings. They are not policy: every value inside them is the owner's
# decision. They only make sure that no protection can be switched off (no masking, no rounding,
# unbounded digits or lines). Policy advice lives in docs/disclosure-settings.md.
MIN_COUNT_MASK_BELOW = 2
MIN_N_BASE = 1
MIN_COUNT_BASE = 1
MIN_ESTIMATE_DIGITS = 1
MAX_ESTIMATE_DIGITS = 8
MIN_LINES = 1
MAX_LINES = 100000
MAX_BASE = 1000000
# The configuration file is refused above this size, before it is parsed.
MAX_CONFIG_BYTES = 64 * 1024

_NAME = "[a-z0-9][a-z0-9_-]{0,39}"
_STEP = "[a-z0-9][a-z0-9_-]{0,39}"
# Also used by agent_airlock.runner: one pattern in the configuration and in the command.
MEMORY_PATTERN = "[1-9][0-9]{0,5}[mg]"
# CPUs as a decimal with at most two places; the range is checked separately.
CPUS_PATTERN = "(?:0|[1-9][0-9]{0,2})(?:\\.[0-9]{1,2})?"
# A size in KiB, MiB or GiB.
SIZE_PATTERN = "[1-9][0-9]{0,5}[kmg]"
# Ranges of the [run] limits. Not policy: inside them the owner decides, and the project below the
# owner's maximums. They only make sure that no limit is set so high that it is switched off in
# effect. The runner also refuses memory or CPUs above three quarters of what the host has.
MIB = 1024 * 1024
MIN_MEMORY_BYTES = 16 * MIB
MAX_MEMORY_BYTES = 256 * 1024 * MIB
MIN_PIDS = 16
MAX_PIDS = 4096
MIN_CPU_HUNDREDTHS = 1  # 0.01 CPUs
MAX_CPU_HUNDREDTHS = 64 * 100  # 64 CPUs
# At least 10 s: the runner counts a non-zero end within 2 s of the limit as timed out
# (runner.EARLY_SECONDS), which must leave room for a run that simply failed.
MIN_TIME_LIMIT = 10
MAX_TIME_LIMIT = 24 * 3600
MIN_OUTPUT_BYTES = 1024
MAX_OUTPUT_BYTES = 1024 * MIB
# Files and folders in /out (the inodes of its file system): bounds the kit's walks of it.
MIN_OUTPUT_ENTRIES = 16
MAX_OUTPUT_ENTRIES = 100000
# The kit keeps the run's stdout and stderr in memory, each up to log_size. They are raw output
# of the container: for the data zone's own record, never for the agent.
MIN_LOG_BYTES = 1024
MAX_LOG_BYTES = MIB
_DIGEST = "sha256:[0-9a-f]{64}"
MAX_VAULTS = 32
MAX_PROGRAMS = 64
_PROGRAM = "[A-Za-z0-9][A-Za-z0-9._ +-]{0,63}"
MAX_VAULT_FILE = 240
_VAULT_ID = "[0-9a-f]{32}"
# A drive letter, a colon, a backslash and names separated by backslashes, ending in .vhdx. No
# control character and none of the characters Windows does not allow in a name.
_VAULT_PART = '[^\\x00-\\x1f\\x7f-\\x9f<>:"/|?*\\\\]+'
_VAULT_FILE = re.compile(rf"[A-Za-z]:\\(?:{_VAULT_PART}\\)*{_VAULT_PART}\.[vV][hH][dD][xX]")
_DISTRIBUTION = "[A-Za-z0-9][A-Za-z0-9._-]{0,63}"
_USER = "[a-z_][a-z0-9_-]{0,31}"
_ENTRY_ARG = "[\\x20-\\x7e]{1,4096}"
# A hash or a download address in the settings is refused with this: they only name an entry of
# the owner's pins file (agent_airlock/pins.py).
CODE_MISSING = (
    "missing key in [run]: code (the files and folders of the repository a run may see;"
    " docs/formats.md, section 1)"
)
PINS_MOVED = (
    " holds a pin; pins live in the owner's pins file now and this file only names an entry"
    " of it (docs/formats.md, section 1.1, has the migration)"
)


def _pin_name(table: dict[str, Any], where: str, key: str) -> str | None:
    """The name of a pins entry, or None if the key is absent."""
    if key not in table:
        return None
    if isinstance(table[key], dict):
        raise ConfigError(f"{where}.{key}" + PINS_MOVED)
    return _str(table, where, key, _PIN_NAME)


def _table(data: dict[str, Any], key: str, *, required: bool) -> dict[str, Any] | None:
    if key not in data:
        if required:
            raise ConfigError(f"missing table [{key}]")
        return None
    value = data[key]
    if not isinstance(value, dict):
        raise ConfigError(f"[{key}] is not a table")
    return value


def _keys(table: dict[str, Any], where: str, allowed: set[str]) -> None:
    unknown = set(table) - allowed
    if unknown:
        raise ConfigError(f"unknown key in [{where}]")
    missing = allowed - set(table)
    if missing:
        # Keys are fixed names from this module, never file content.
        raise ConfigError(f"missing key in [{where}]: {sorted(missing)[0]}")


def _int(table: dict[str, Any], where: str, key: str, low: int, high: int | None) -> int:
    value = table[key]
    # bool is a subclass of int: refuse it explicitly.
    if type(value) is not int:
        raise ConfigError(f"{where}.{key} is not an integer")
    if value < low or (high is not None and value > high):
        raise ConfigError(f"{where}.{key} is out of range")
    return value


def _str(table: dict[str, Any], where: str, key: str, pattern: str) -> str:
    value = table[key]
    if type(value) is not str or re.fullmatch(pattern, value, re.ASCII) is None:
        raise ConfigError(f"{where}.{key} is not allowed")
    return value


def _str_list(
    table: dict[str, Any], where: str, key: str, pattern: str, *, non_empty: bool, unique: bool
) -> tuple[str, ...]:
    value = table[key]
    if type(value) is not list:
        raise ConfigError(f"{where}.{key} is not a list")
    if non_empty and not value:
        raise ConfigError(f"{where}.{key} is empty")
    for item in value:
        if type(item) is not str or re.fullmatch(pattern, item, re.ASCII) is None:
            raise ConfigError(f"{where}.{key} holds a value that is not allowed")
    if unique and len(set(value)) != len(value):
        raise ConfigError(f"{where}.{key} holds a duplicate")
    return tuple(value)


def size_bytes(text: str) -> int:
    """The number of bytes of a size matching SIZE_PATTERN (k, m, g are powers of 1024)."""
    if type(text) is not str or re.fullmatch(SIZE_PATTERN, text, re.ASCII) is None:
        raise ValueError("not a size")
    unit: int = 1024 ** ("kmg".index(text[-1]) + 1)
    return int(text[:-1]) * unit


def cpu_hundredths(text: object) -> int | None:
    """Hundredths of a CPU of a value matching CPUS_PATTERN ("0.5" -> 50), or None."""
    if type(text) is not str or re.fullmatch(CPUS_PATTERN, text, re.ASCII) is None:
        return None
    whole, _, fraction = text.partition(".")
    return int(whole) * 100 + int((fraction + "00")[:2])


def _size_in(value: object, pattern: str, low: int, high: int) -> bool:
    if type(value) is not str or re.fullmatch(pattern, value, re.ASCII) is None:
        return False
    return low <= size_bytes(value) <= high


def limit_problem(run: RunSettings) -> str | None:
    """The first limit of `run` that is not allowed, or None. Used by the configuration and by
    the runner, so that both refuse the same values."""
    if not _size_in(run.memory, MEMORY_PATTERN, MIN_MEMORY_BYTES, MAX_MEMORY_BYTES):
        return "memory"
    if type(run.pids) is not int or not MIN_PIDS <= run.pids <= MAX_PIDS:
        return "pids"
    cpus = cpu_hundredths(run.cpus)
    if cpus is None or not MIN_CPU_HUNDREDTHS <= cpus <= MAX_CPU_HUNDREDTHS:
        return "cpus"
    if type(run.time_limit) is not int or not MIN_TIME_LIMIT <= run.time_limit <= MAX_TIME_LIMIT:
        return "time_limit"
    if not _size_in(run.output_size, SIZE_PATTERN, MIN_OUTPUT_BYTES, MAX_OUTPUT_BYTES):
        return "output_size"
    if (
        type(run.output_entries) is not int
        or not MIN_OUTPUT_ENTRIES <= run.output_entries <= MAX_OUTPUT_ENTRIES
    ):
        return "output_entries"
    if not _size_in(run.log_size, SIZE_PATTERN, MIN_LOG_BYTES, MAX_LOG_BYTES):
        return "log_size"
    return None


def _parse(text: str, what: str) -> dict[str, Any]:
    if type(text) is not str:
        raise ConfigError(f"{what} is not text")
    if len(text) > MAX_CONFIG_BYTES:
        raise ConfigError(f"{what} file is too large")
    try:
        return tomllib.loads(text)
    except (ValueError, RecursionError):
        # TOMLDecodeError is a ValueError; a huge integer literal raises ValueError and deep
        # nesting RecursionError. Each is a malformed file, never a crash.
        raise ConfigError(f"{what} is not valid TOML") from None


def _required(data: dict[str, Any], key: str, keys: set[str]) -> dict[str, Any]:
    table = _table(data, key, required=True)
    assert table is not None
    _keys(table, key, keys)
    return table


# The settings a project may lower: each is a maximum in the owner's file and a value in the
# project's, there in this table.
_LOWERED = {
    "max_lines": "export",
    "memory": "run",
    "pids": "run",
    "cpus": "run",
    "time_limit": "run",
    "log_size": "run",
}
_OWNER_EXPORT = ("count_mask_below", "n_base", "count_base", "estimate_digits")
_OWNER_RUN = ("output_size", "output_entries")
# Tables of the owner's file that a project's file never has. Tables added to the owner's file
# later (for the review layer, say) belong here too.
_OWNER_TABLES = ("limits", "maximum", "image", "hosts", "vault", "agents")
OWNER_ONLY = (
    ": set by the owner, not by the project. It belongs in the owner's settings file, owner.toml;"
    " remove it here (docs/formats.md, section 1.3, has the migration)"
)


def _lowered(tables: dict[str, dict[str, Any]], where: str = "") -> Maximum:
    """The six values a project may lower, read from the table each lies in, within the ranges
    of this module. `where` names one table for all of them (the owner's [maximum])."""

    def at(key: str) -> tuple[dict[str, Any], str, str]:
        name = where or _LOWERED[key]
        return tables[name], name, key

    found = Maximum(
        max_lines=_int(*at("max_lines"), MIN_LINES, MAX_LINES),
        memory=_str(*at("memory"), MEMORY_PATTERN),
        pids=_int(*at("pids"), MIN_PIDS, MAX_PIDS),
        cpus=_str(*at("cpus"), CPUS_PATTERN),
        time_limit=_int(*at("time_limit"), MIN_TIME_LIMIT, MAX_TIME_LIMIT),
        log_size=_str(*at("log_size"), SIZE_PATTERN),
    )
    for key in ("memory", "cpus", "log_size"):
        low, high = _AMOUNT_RANGES[key]
        if not low <= amount(key, getattr(found, key)) <= high:
            # A fixed key name from this module, never file content.
            raise ConfigError(f"{where or _LOWERED[key]}.{key} is out of range")
    return found


_AMOUNT_RANGES = {
    "memory": (MIN_MEMORY_BYTES, MAX_MEMORY_BYTES),
    "cpus": (MIN_CPU_HUNDREDTHS, MAX_CPU_HUNDREDTHS),
    "log_size": (MIN_LOG_BYTES, MAX_LOG_BYTES),
}


def amount(key: str, value: int | str) -> int:
    """A value a project may lower as a number to compare: bytes, hundredths of a CPU, or the
    integer itself. So "2048m" is not above "2g", nor "2.0" above "2"."""
    if type(value) is int:
        return value
    if key == "cpus":
        found = cpu_hundredths(value)
        if found is None:
            raise ConfigError("run.cpus is not allowed")
        return found
    return size_bytes(str(value))


def parse_owner(text: str) -> OwnerSettings:
    """Parse and validate the text of an owner settings file. Raises ConfigError. Every value is
    required: nothing is filled in for the owner. What may be left out is refused where it is
    needed: the two names of pins entries, and the host table of a platform not in use (one of the
    two must be there, and both are validated if they are)."""
    data = _parse(text, "owner settings")
    if set(data) - {"export", "limits", "run", "maximum", "image", "hosts", "vault", "agents"}:
        raise ConfigError("unknown table")
    export = _required(data, "export", set(_OWNER_EXPORT))
    mask = _int(export, "export", "count_mask_below", MIN_COUNT_MASK_BELOW, MAX_BASE)
    n_base = _int(export, "export", "n_base", MIN_N_BASE, MAX_BASE)
    count_base = _int(export, "export", "count_base", MIN_COUNT_BASE, MAX_BASE)
    digits = _int(export, "export", "estimate_digits", MIN_ESTIMATE_DIGITS, MAX_ESTIMATE_DIGITS)
    # A count at or above count_mask_below must not round to a number below it.
    if mask % count_base != 0:
        raise ConfigError("export.count_mask_below is not a multiple of export.count_base")
    if mask % n_base != 0:
        raise ConfigError("export.count_mask_below is not a multiple of export.n_base")
    limits = _required(data, "limits", {"runs_per_day"})
    run = _required(data, "run", set(_OWNER_RUN))
    output_size = _str(run, "run", "output_size", SIZE_PATTERN)
    if not MIN_OUTPUT_BYTES <= size_bytes(output_size) <= MAX_OUTPUT_BYTES:
        raise ConfigError("run.output_size is out of range")
    maximum = _required(data, "maximum", set(_LOWERED))
    image = _required(data, "image", {"digests"})
    hosts = _table(data, "hosts", required=True)
    assert hosts is not None
    if set(hosts) - {"windows", "linux", "kit"}:
        raise ConfigError("unknown table in [hosts]")
    if not {"windows", "linux"} & set(hosts):
        raise ConfigError("missing table [hosts.windows] or [hosts.linux]")
    return OwnerSettings(
        count_mask_below=mask,
        n_base=n_base,
        count_base=count_base,
        estimate_digits=digits,
        runs_per_day=_int(limits, "limits", "runs_per_day", 0, None),
        output_size=output_size,
        output_entries=_int(run, "run", "output_entries", MIN_OUTPUT_ENTRIES, MAX_OUTPUT_ENTRIES),
        maximum=_lowered({"maximum": maximum}, "maximum"),
        image_digests=_str_list(image, "image", "digests", _DIGEST, non_empty=False, unique=True),
        windows=_windows_host(hosts),
        linux=_linux_host(hosts),
        kit=_pin_name(hosts, "hosts", "kit"),
        vaults=_vaults(data),
        agents=_agents(data),
    )


def vault_file_allowed(path: str) -> bool:
    """Whether a text is an allowed disk file path. It is only ever handed on as data."""
    if len(path) > MAX_VAULT_FILE or _VAULT_FILE.fullmatch(path) is None:
        return False
    return all(part not in (".", "..") for part in path.split("\\"))


def _vaults(data: dict[str, Any]) -> tuple[Vault, ...]:
    """The vault tables. A message names the table by its label, a name of the kit's own form,
    and never a value."""
    tables = _table(data, "vault", required=False)
    if tables is None:
        return ()
    if len(tables) > MAX_VAULTS:
        raise ConfigError("too many vaults")
    found: list[Vault] = []
    for label in sorted(tables):
        if VAULT_PATTERN.fullmatch(label) is None:
            raise ConfigError("a vault's label is not of the form [a-z][a-z0-9-]{0,31}")
        where = f"vault.{label}"
        table = tables[label]
        if not isinstance(table, dict):
            raise ConfigError(f"[{where}] is not a table")
        _keys(table, where, {"file", "id", "folder", "simulated"})
        file, folder, simulated = table["file"], table["folder"], table["simulated"]
        if type(file) is not str or not vault_file_allowed(file):
            raise ConfigError(f"{where}.file is not allowed")
        if type(folder) is not str or (folder != "" and listed_problem([folder]) is not None):
            raise ConfigError(f"{where}.folder is not allowed")
        if type(simulated) is not bool:
            raise ConfigError(f"{where}.simulated is not true or false")
        vault_id = _str(table, where, "id", _VAULT_ID)
        found.append(Vault(label, file, vault_id, folder, simulated))
    if len({v.id for v in found}) != len(found):
        raise ConfigError("two vaults have the same id")
    if len({v.file.casefold() for v in found}) != len(found):
        raise ConfigError("two vaults name the same file")
    return tuple(found)


def _agents(data: dict[str, Any]) -> tuple[str, ...]:
    """The owner's further agent programs, by the file name of a process."""
    if "agents" not in data:
        return ()
    table = _required(data, "agents", {"programs"})
    names = _str_list(table, "agents", "programs", _PROGRAM, non_empty=False, unique=True)
    if len(names) > MAX_PROGRAMS:
        raise ConfigError("agents.programs holds too many names")
    return names


def _owner_only(data: dict[str, Any]) -> list[str]:
    """The owner's keys and tables found in a project's file: fixed names, never content."""
    found = [f"[{name}]" for name in _OWNER_TABLES if name in data]
    for table, keys in (("export", _OWNER_EXPORT), ("run", _OWNER_RUN)):
        part = data.get(table)
        if isinstance(part, dict):
            found += [f"{table}.{key}" for key in keys if key in part]
    return found


def _effective(
    owner: OwnerSettings,
    name: str,
    entry: tuple[str, ...],
    steps: tuple[str, ...],
    code: tuple[str, ...],
    own: Maximum,
) -> Config:
    return Config(
        name=name,
        export=ExportRules(
            max_lines=own.max_lines,
            estimate_digits=owner.estimate_digits,
            n_base=owner.n_base,
            count_base=owner.count_base,
            count_mask_below=owner.count_mask_below,
        ),
        runs_per_day=owner.runs_per_day,
        run=RunSettings(
            entry=entry,
            steps=steps,
            code=code,
            memory=own.memory,
            pids=own.pids,
            cpus=own.cpus,
            time_limit=own.time_limit,
            output_size=owner.output_size,
            output_entries=owner.output_entries,
            log_size=own.log_size,
        ),
        image_digests=owner.image_digests,
        windows=owner.windows,
        linux=owner.linux,
        kit=owner.kit,
    )


def _listed(run: dict[str, Any]) -> tuple[str, ...]:
    listed = _str_list(run, "run", "code", _ENTRY_ARG, non_empty=True, unique=True)
    problem = listed_problem(listed)
    if problem is not None:
        raise ConfigError(f"run.code: {_CODE_REASONS[problem]}")
    return listed


def parse_config(text: str, owner: OwnerSettings) -> Config:
    """Parse and validate the text of an `airlock.toml` under the owner's settings; return the
    effective settings. Raises ConfigError: also for a key of the owner's and for a value above
    the owner's maximum, which is never lowered silently."""
    data = _parse(text, "configuration")
    misplaced = _owner_only(data)
    if misplaced:
        raise ConfigError(", ".join(misplaced) + OWNER_ONLY)
    if set(data) - {"project", "export", "run"}:
        raise ConfigError("unknown table")
    project = _required(data, "project", {"name"})
    name = _str(project, "project", "name", _NAME)
    run = _table(data, "run", required=True)
    if run is not None and "code" not in run:
        raise ConfigError(CODE_MISSING)
    tables = {
        "export": _required(data, "export", {"max_lines"}),
        "run": _required(
            data,
            "run",
            {"entry", "steps", "code", *(k for k, t in _LOWERED.items() if t == "run")},
        ),
    }
    own = _lowered(tables)
    for key, table in _LOWERED.items():
        if amount(key, getattr(own, key)) > amount(key, getattr(owner.maximum, key)):
            raise ConfigError(f"{table}.{key} is above the owner's maximum")
    config = _effective(
        owner,
        name,
        _str_list(tables["run"], "run", "entry", _ENTRY_ARG, non_empty=True, unique=False),
        _str_list(tables["run"], "run", "steps", _STEP, non_empty=True, unique=True),
        _listed(tables["run"]),
        own,
    )
    problem = limit_problem(config.run)
    if problem is not None:
        raise ConfigError(f"run.{problem} is out of range")
    return config


def owner_config(owner: OwnerSettings) -> Config:
    """Settings for the commands that are not about a project (install, doctor, the self-test):
    the owner's file alone, each limit at its maximum. No project's file is read for them."""
    return _effective(owner, "owner", ("true",), ("none",), ("none",), owner.maximum)


def project_text(config: Config) -> str:
    """The text of an `airlock.toml` with the project's values of `config`: the self-test's own
    project, for the commands that need one."""
    run = config.run

    def text(value: str | int | tuple[str, ...]) -> str:
        # A string, an integer and a list of strings are written the same in JSON and in TOML.
        return json.dumps(value)

    return (
        f"[project]\nname = {text(config.name)}\n"
        f"[export]\nmax_lines = {config.export.max_lines}\n"
        f"[run]\nentry = {text(run.entry)}\nsteps = {text(run.steps)}\n"
        f"code = {text(run.code)}\n"
        + "".join(
            f"{key} = {text(getattr(run, key))}\n"
            for key, table in _LOWERED.items()
            if table == "run"
        )
    )


def _linux_host(hosts: dict[str, Any]) -> LinuxHost | None:
    linux = _table(hosts, "linux", required=False)
    if linux is None:
        return None
    _keys(linux, "hosts.linux", {"user"})
    user = _str(linux, "hosts.linux", "user", _USER)
    if user == "root":
        raise ConfigError("hosts.linux: the user must not be root")
    return LinuxHost(user=user)


def _windows_host(hosts: dict[str, Any]) -> WindowsHost | None:
    win = _table(hosts, "windows", required=False)
    if win is None:
        return None
    where = "hosts.windows"
    names = {k: v for k, v in win.items() if k != "image"}
    _keys(
        names,
        where,
        {"agent_distribution", "runner_distribution", "agent_user", "runner_user"},
    )
    pinned = _pin_name(win, where, "image")
    windows = WindowsHost(
        agent_distribution=_str(names, where, "agent_distribution", _DISTRIBUTION),
        runner_distribution=_str(names, where, "runner_distribution", _DISTRIBUTION),
        agent_user=_str(names, where, "agent_user", _USER),
        runner_user=_str(names, where, "runner_user", _USER),
        image=pinned,
    )
    # WSL compares distribution names without regard to case.
    if windows.agent_distribution.lower() == windows.runner_distribution.lower():
        raise ConfigError("hosts.windows: the two distributions must differ")
    if "root" in (windows.agent_user, windows.runner_user):
        raise ConfigError("hosts.windows: a user must not be root")
    return windows


def settings_text(rules: ExportRules) -> str:
    """The one line of disclosure settings shown where a person approves."""
    return (
        f"settings: count_mask_below={rules.count_mask_below} count_base={rules.count_base}"
        f" n_base={rules.n_base} estimate_digits={rules.estimate_digits}"
        f" max_lines={rules.max_lines}"
    )


def settings_hash(rules: ExportRules) -> str:
    """SHA-256, lower-case hex, of the settings line followed by a line feed."""
    return hashlib.sha256((settings_text(rules) + "\n").encode("ascii")).hexdigest()


def decode(raw: bytes, what: str = "configuration") -> str:
    try:
        return raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise ConfigError(f"{what} file is not UTF-8") from None


def read_project(path: Path) -> bytes:
    """The bytes of an `airlock.toml`. Raises ConfigError."""
    try:
        return read_limited(path, MAX_CONFIG_BYTES)
    except ReadError as err:
        if str(err) == "too_large":
            raise ConfigError("configuration file is too large") from None
        if str(err) == "not_regular":
            raise ConfigError("configuration file is not a regular file") from None
        raise ConfigError("configuration file cannot be read") from None


def load_config(path: Path, owner: OwnerSettings) -> Config:
    """Read an `airlock.toml` and validate it under the owner's settings. Raises ConfigError."""
    return parse_config(decode(read_project(path)), owner)
