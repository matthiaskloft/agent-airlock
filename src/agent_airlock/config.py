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
    log_size: str


@dataclass(frozen=True)
class WindowsHost:
    agent_distribution: str = "airlock-agents-nodata"
    runner_distribution: str = "airlock-runner-offline"
    agent_user: str = "agent"
    runner_user: str = "runner"


@dataclass(frozen=True)
class Config:
    name: str
    export: ExportRules
    runs_per_day: int
    run: RunSettings
    image_digests: tuple[str, ...]
    windows: WindowsHost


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
# CPUs as a decimal with at most two places, 0.01 to 999.99; zero is refused separately.
CPUS_PATTERN = "(?:0|[1-9][0-9]{0,2})(?:\\.[0-9]{1,2})?"
# A size in KiB, MiB or GiB.
SIZE_PATTERN = "[1-9][0-9]{0,5}[kmg]"
# Ranges of the [run] limits. Not policy: they only make sure no limit can be switched off.
MIN_PIDS = 16
MAX_PIDS = 65536
MIN_TIME_LIMIT = 1
MAX_TIME_LIMIT = 7 * 24 * 3600
# The kit keeps the run's stdout and stderr in memory, each up to log_size.
MAX_LOG_BYTES = 64 * 1024 * 1024
_DIGEST = "sha256:[0-9a-f]{64}"
_DISTRIBUTION = "[A-Za-z0-9][A-Za-z0-9._-]{0,63}"
_USER = "[a-z_][a-z0-9_-]{0,31}"
_ENTRY_ARG = "[\\x20-\\x7e]{1,4096}"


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


def cpus_allowed(text: object) -> bool:
    """Whether `text` is a CPU count the runner accepts: CPUS_PATTERN and above zero."""
    if type(text) is not str or re.fullmatch(CPUS_PATTERN, text, re.ASCII) is None:
        return False
    return any(ch not in "0." for ch in text)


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

    runs_per_day = 0
    limits = _table(data, "limits", required=False)
    if limits is not None:
        _keys(limits, "limits", {"runs_per_day"})
        runs_per_day = _int(limits, "limits", "runs_per_day", 0, None)

    run = _table(data, "run", required=True)
    assert run is not None
    _keys(
        run,
        "run",
        {"entry", "steps", "memory", "pids", "cpus", "time_limit", "output_size", "log_size"},
    )
    settings = RunSettings(
        entry=_str_list(run, "run", "entry", _ENTRY_ARG, non_empty=True, unique=False),
        steps=_str_list(run, "run", "steps", _STEP, non_empty=True, unique=True),
        memory=_str(run, "run", "memory", MEMORY_PATTERN),
        pids=_int(run, "run", "pids", MIN_PIDS, MAX_PIDS),
        cpus=_str(run, "run", "cpus", CPUS_PATTERN),
        time_limit=_int(run, "run", "time_limit", MIN_TIME_LIMIT, MAX_TIME_LIMIT),
        output_size=_str(run, "run", "output_size", SIZE_PATTERN),
        log_size=_str(run, "run", "log_size", SIZE_PATTERN),
    )
    if not cpus_allowed(settings.cpus):
        raise ConfigError("run.cpus is out of range")
    if size_bytes(settings.log_size) > MAX_LOG_BYTES:
        raise ConfigError("run.log_size is out of range")

    digests: tuple[str, ...] = ()
    image = _table(data, "image", required=False)
    if image is not None:
        _keys(image, "image", {"digests"})
        digests = _str_list(image, "image", "digests", _DIGEST, non_empty=False, unique=True)

    windows = WindowsHost()
    hosts = _table(data, "hosts", required=False)
    if hosts is not None:
        if set(hosts) - {"windows"}:
            raise ConfigError("unknown table in [hosts]")
        win = _table(hosts, "windows", required=True)
        assert win is not None
        where = "hosts.windows"
        _keys(
            win,
            where,
            {"agent_distribution", "runner_distribution", "agent_user", "runner_user"},
        )
        windows = WindowsHost(
            agent_distribution=_str(win, where, "agent_distribution", _DISTRIBUTION),
            runner_distribution=_str(win, where, "runner_distribution", _DISTRIBUTION),
            agent_user=_str(win, where, "agent_user", _USER),
            runner_user=_str(win, where, "runner_user", _USER),
        )
        # WSL compares distribution names without regard to case.
        if windows.agent_distribution.lower() == windows.runner_distribution.lower():
            raise ConfigError("hosts.windows: the two distributions must differ")
        if "root" in (windows.agent_user, windows.runner_user):
            raise ConfigError("hosts.windows: a user must not be root")

    return Config(
        name=name,
        export=rules,
        runs_per_day=runs_per_day,
        run=settings,
        image_digests=digests,
        windows=windows,
    )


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
