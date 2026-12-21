"""The project's configuration file, `airlock.toml` (docs/formats.md, section 1)."""

from __future__ import annotations

import hashlib
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agent_airlock.files import ReadError, read_limited


class ConfigError(Exception):
    """The configuration file is missing, malformed or holds a value that is not allowed."""


@dataclass(frozen=True)
class ExportRules:
    """The disclosure settings of a project. No defaults: every value is the project's decision."""

    max_lines: int
    estimate_digits: int
    n_base: int
    count_base: int
    count_mask_below: int


@dataclass(frozen=True)
class RunSettings:
    """The limits of a run. No defaults: every limit is the project's decision."""

    entry: tuple[str, ...]
    steps: tuple[str, ...]
    memory: str
    pids: int
    cpus: str
    time_limit: int
    output_size: str
    output_entries: int
    log_size: str


@dataclass(frozen=True)
class WindowsImage:
    """The distribution image `install` creates both instances from, pinned by the project."""

    name: str
    url: str
    sha256: str


@dataclass(frozen=True)
class WindowsHost:
    agent_distribution: str = "airlock-agents-nodata"
    runner_distribution: str = "airlock-runner-offline"
    agent_user: str = "agent"
    runner_user: str = "runner"
    image: WindowsImage | None = None  # None: not pinned; `install` then refuses to create


@dataclass(frozen=True)
class LinuxHost:
    """The runner host on plain Linux (`airlock provision`); on Windows the runner user is
    hosts.windows.runner_user."""

    user: str = "runner"


@dataclass(frozen=True)
class KitPin:
    """The wheel of this kit that provisioning installs in the runner host, pinned by hash."""

    wheel: str
    sha256: str


@dataclass(frozen=True)
class Config:
    name: str
    export: ExportRules
    runs_per_day: int
    run: RunSettings
    image_digests: tuple[str, ...]
    windows: WindowsHost
    linux: LinuxHost = LinuxHost()
    kit: KitPin | None = None  # None: not pinned; provisioning then refuses to install the kit


# Ranges of the [export] settings. They are not policy: every value inside them is the project's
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
# Ranges of the [run] limits. Not policy: inside them every value is the project's decision. They
# only make sure that no limit is set so high that it is switched off in effect. The runner also
# refuses memory or CPUs above three quarters of what the host has.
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
_DISTRIBUTION = "[A-Za-z0-9][A-Za-z0-9._-]{0,63}"
_USER = "[a-z_][a-z0-9_-]{0,31}"
_ENTRY_ARG = "[\\x20-\\x7e]{1,4096}"
_IMAGE_NAME = "[a-z0-9][a-z0-9._-]{0,63}"
# https only, a plain lower-case host name, no user part, no query, no fragment and no %
# (a printed download line must mean the same in cmd.exe and PowerShell).
_IMAGE_URL = (
    "https://[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?(?::[1-9][0-9]{0,4})?/[A-Za-z0-9._~/+-]{1,1000}"
)
_HEX64 = "[0-9a-f]{64}"
# A pure-Python wheel of this kit, as built by `uv build`; no path part.
_WHEEL = "agent_airlock-[0-9][0-9A-Za-z.+]{0,40}-py3-none-any[.]whl"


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


def parse_config(text: str) -> Config:
    """Parse and validate the text of an `airlock.toml`. Raises ConfigError."""
    if type(text) is not str:
        raise ConfigError("configuration is not text")
    if len(text) > MAX_CONFIG_BYTES:
        raise ConfigError("configuration file is too large")
    try:
        data = tomllib.loads(text)
    except (ValueError, RecursionError):
        # TOMLDecodeError is a ValueError; a huge integer literal raises ValueError and deep
        # nesting RecursionError. Each is a malformed file, never a crash.
        raise ConfigError("configuration is not valid TOML") from None
    if set(data) - {"project", "export", "limits", "run", "image", "hosts"}:
        raise ConfigError("unknown table")

    project = _table(data, "project", required=True)
    assert project is not None
    _keys(project, "project", {"name"})
    name = _str(project, "project", "name", _NAME)

    export = _table(data, "export", required=True)
    assert export is not None
    _keys(
        export,
        "export",
        {"max_lines", "estimate_digits", "n_base", "count_base", "count_mask_below"},
    )
    rules = ExportRules(
        max_lines=_int(export, "export", "max_lines", MIN_LINES, MAX_LINES),
        estimate_digits=_int(
            export, "export", "estimate_digits", MIN_ESTIMATE_DIGITS, MAX_ESTIMATE_DIGITS
        ),
        n_base=_int(export, "export", "n_base", MIN_N_BASE, MAX_BASE),
        count_base=_int(export, "export", "count_base", MIN_COUNT_BASE, MAX_BASE),
        count_mask_below=_int(export, "export", "count_mask_below", MIN_COUNT_MASK_BELOW, MAX_BASE),
    )
    # A count at or above count_mask_below must not round to a number below it.
    if rules.count_mask_below % rules.count_base != 0:
        raise ConfigError("export.count_mask_below is not a multiple of export.count_base")
    if rules.count_mask_below % rules.n_base != 0:
        raise ConfigError("export.count_mask_below is not a multiple of export.n_base")

    # Required, no default: it is bound by an approval and is the project's decision.
    limits = _table(data, "limits", required=True)
    assert limits is not None
    _keys(limits, "limits", {"runs_per_day"})
    runs_per_day = _int(limits, "limits", "runs_per_day", 0, None)

    run = _table(data, "run", required=True)
    assert run is not None
    _keys(
        run,
        "run",
        {
            "entry",
            "steps",
            "memory",
            "pids",
            "cpus",
            "time_limit",
            "output_size",
            "output_entries",
            "log_size",
        },
    )
    settings = RunSettings(
        entry=_str_list(run, "run", "entry", _ENTRY_ARG, non_empty=True, unique=False),
        steps=_str_list(run, "run", "steps", _STEP, non_empty=True, unique=True),
        memory=_str(run, "run", "memory", MEMORY_PATTERN),
        pids=_int(run, "run", "pids", MIN_PIDS, MAX_PIDS),
        cpus=_str(run, "run", "cpus", CPUS_PATTERN),
        time_limit=_int(run, "run", "time_limit", MIN_TIME_LIMIT, MAX_TIME_LIMIT),
        output_size=_str(run, "run", "output_size", SIZE_PATTERN),
        output_entries=_int(run, "run", "output_entries", MIN_OUTPUT_ENTRIES, MAX_OUTPUT_ENTRIES),
        log_size=_str(run, "run", "log_size", SIZE_PATTERN),
    )
    problem = limit_problem(settings)
    if problem is not None:
        # A fixed key name from this module, never file content.
        raise ConfigError(f"run.{problem} is out of range")

    digests: tuple[str, ...] = ()
    image = _table(data, "image", required=False)
    if image is not None:
        _keys(image, "image", {"digests"})
        digests = _str_list(image, "image", "digests", _DIGEST, non_empty=False, unique=True)

    windows = WindowsHost()
    linux = LinuxHost()
    kit: KitPin | None = None
    hosts = _table(data, "hosts", required=False)
    if hosts is not None:
        if set(hosts) - {"windows", "linux", "kit"}:
            raise ConfigError("unknown table in [hosts]")
        windows = _windows_host(hosts)
        linux_table = _table(hosts, "linux", required=False)
        if linux_table is not None:
            _keys(linux_table, "hosts.linux", {"user"})
            linux = LinuxHost(user=_str(linux_table, "hosts.linux", "user", _USER))
            if linux.user == "root":
                raise ConfigError("hosts.linux: the user must not be root")
        kit_table = _table(hosts, "kit", required=False)
        if kit_table is not None:
            _keys(kit_table, "hosts.kit", {"wheel", "sha256"})
            kit = KitPin(
                wheel=_str(kit_table, "hosts.kit", "wheel", _WHEEL),
                sha256=_str(kit_table, "hosts.kit", "sha256", _HEX64),
            )

    return Config(
        name=name,
        export=rules,
        runs_per_day=runs_per_day,
        run=settings,
        image_digests=digests,
        windows=windows,
        linux=linux,
        kit=kit,
    )


def _windows_host(hosts: dict[str, Any]) -> WindowsHost:
    win = _table(hosts, "windows", required=False)
    if win is None:
        return WindowsHost()
    where = "hosts.windows"
    names = {k: v for k, v in win.items() if k != "image"}
    _keys(
        names,
        where,
        {"agent_distribution", "runner_distribution", "agent_user", "runner_user"},
    )
    pinned: WindowsImage | None = None
    image_table = _table(win, "image", required=False)
    if image_table is not None:
        where_image = "hosts.windows.image"
        _keys(image_table, where_image, {"name", "url", "sha256"})
        pinned = WindowsImage(
            name=_str(image_table, where_image, "name", _IMAGE_NAME),
            url=_str(image_table, where_image, "url", _IMAGE_URL),
            sha256=_str(image_table, where_image, "sha256", _HEX64),
        )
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


def load_config(path: Path) -> Config:
    """Read and validate an `airlock.toml`. Raises ConfigError."""
    try:
        raw = read_limited(path, MAX_CONFIG_BYTES)
    except ReadError as err:
        if str(err) == "too_large":
            raise ConfigError("configuration file is too large") from None
        if str(err) == "not_regular":
            raise ConfigError("configuration file is not a regular file") from None
        raise ConfigError("configuration file cannot be read") from None
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise ConfigError("configuration file is not UTF-8") from None
    return parse_config(text)
