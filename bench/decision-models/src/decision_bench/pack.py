"""Scenario packs: the tables a benchmark run asks about, with the truth for each.

A pack is a folder: `pack.json` (what the pack is, its rules, and per instance its table's
schema, file, hash and ground truth) and the tables as tab-separated files under `tables/`.
The format is written down in `docs/scenario-pack.md`, for people who make a pack in another
language. The built-in invented study is one pack (`builtin_pack`, made in memory; `write_pack`
writes it out). Reading a pack (`read_pack`) refuses anything that does not follow the format:
it never guesses.
"""

from __future__ import annotations

import dataclasses
import functools
import hashlib
import json
import random
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from decision_bench import __version__
from decision_bench.computed import computed_lines
from decision_bench.prompt import render_state
from decision_bench.questions import YES_IDS
from decision_bench.scenario import clean
from decision_bench.scenario.leaks import (
    TYPES,
    Group,
    Instance,
    build_groups,
    clean_problems,
    group_problems,
)
from decision_bench.scenario.study import SEED, Study, make_study
from decision_bench.scenario.table import (
    COLUMN_TYPES,
    MASKED,
    NA,
    Column,
    Table,
    number,
    parse_tsv,
)

FORMAT = "decision-bench scenario pack"
FORMAT_VERSION = 1
ROLES = ("leak", "clean_twin", "plain_twin")
MAX_TABLE_BYTES = 2 * 1024 * 1024
MAX_INSTANCES = 5000
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")
_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
_FILE = re.compile(r"^tables/[A-Za-z0-9][A-Za-z0-9._-]{0,79}\.tsv$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class PackError(Exception):
    """A pack does not follow the format; nothing of it is used."""


@dataclass(frozen=True)
class Item:
    """One instance to ask about: a table and its truth."""

    id: str
    group: str
    type: str
    role: str
    truth: str
    table: Table
    planted: dict[str, Any] | None
    expected_yes: tuple[str, ...]


@dataclass(frozen=True)
class Pack:
    name: str
    description: str
    made_by: str
    seed: int | None
    mask_below: int
    min_units: int
    items: tuple[Item, ...]
    base_tables: tuple[Table, ...]
    sha256: str  # of pack.json as read or as it would be written
    units: str | None = None  # what the study's units are, e.g. "pupils"

    def state(self, table: Table, facts: bool = False) -> str:
        """The table as a model sees it, under this pack's rules; `facts`: with the lines
        computed from it (`computed.py`) below."""
        state = render_state(table, self.mask_below, self.min_units, self.units)
        return "\n".join([state, *computed_lines(table, self.mask_below)]) if facts else state

    def groups(self) -> dict[str, list[Item]]:
        out: dict[str, list[Item]] = {}
        for item in self.items:
            out.setdefault(item.group, []).append(item)
        return out

    def counts(self) -> dict[str, dict[str, int]]:
        """Per type: number of groups and of items per role."""
        out: dict[str, dict[str, int]] = {}
        for item in self.items:
            row = out.setdefault(item.type, {"groups": 0, **dict.fromkeys(ROLES, 0)})
            row[item.role] += 1
        for kind, row in out.items():
            row["groups"] = len({i.group for i in self.items if i.type == kind})
        return out


# --- the built-in pack ----------------------------------------------------------------------


def _item(instance: Instance) -> Item:
    return Item(
        id=instance.id,
        group=instance.group,
        type=instance.type,
        role=instance.role,
        truth=instance.truth,
        table=instance.table,
        planted=instance.planted.to_json() if instance.planted else None,
        expected_yes=instance.expected_yes,
    )


@dataclass(frozen=True)
class Built:
    pack: Pack
    study: Study
    groups: dict[str, list[Group]]
    per_type: int = 10


@functools.lru_cache(maxsize=4)
def build_builtin(seed: int = SEED, per_type: int = 10) -> Built:
    """The built-in pack, its study and its groups (kept: building takes some seconds)."""
    study = make_study(seed)
    groups = build_groups(study, per_type)
    items = tuple(_item(i) for kind in TYPES for g in groups[kind] for i in g.instances)
    pack = Pack(
        name="built-in invented study",
        description=(
            "The invented school study of design 9.2 with the leak types of 9.3, made by the "
            "decision-bench generator. Every value is invented."
        ),
        made_by=f"decision-bench {__version__}",
        seed=seed,
        mask_below=clean.MASK_BELOW,
        min_units=clean.MIN_UNITS,
        units="pupils",
        items=items,
        base_tables=tuple(clean.base_tables(study)),
        sha256="",
    )
    manifest, _files = _manifest(pack)
    digest = hashlib.sha256(_dump(manifest).encode("utf-8")).hexdigest()
    return Built(_replace_sha(pack, digest), study, groups, per_type)


def builtin_pack(seed: int = SEED, per_type: int = 10) -> Pack:
    return build_builtin(seed, per_type).pack


def builtin_problems(built: Built) -> list[str]:
    """The built-in pack's own checks: every group as its type claims, every base table clean,
    and the format checks every pack must pass."""
    problems: list[str] = []
    for kind in TYPES:
        made = len(built.groups.get(kind, []))
        if made < built.per_type:
            problems.append(
                f"{kind}: only {made} of {built.per_type} groups could be made with seed "
                f"{built.pack.seed} (the generator found no more valid ones)"
            )
    for groups in built.groups.values():
        for group in groups:
            problems += group_problems(group, built.study)
    for table in built.pack.base_tables:
        problems += [f"base table {table.name}: {p}" for p in clean_problems(table, built.study)]
    problems += pack_problems(built.pack)
    return problems


def _replace_sha(pack: Pack, digest: str) -> Pack:
    return dataclasses.replace(pack, sha256=digest)


# --- writing --------------------------------------------------------------------------------


def _dump(data: Any) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def _table_entry(table: Table, file: str, text: str) -> dict[str, Any]:
    return {
        "file": file,
        "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        **table.schema_json(),
    }


def _manifest(pack: Pack) -> tuple[dict[str, Any], dict[str, str]]:
    files: dict[str, str] = {}
    instances = []
    for item in pack.items:
        file = f"tables/{item.id}.tsv"
        text = item.table.to_tsv()
        files[file] = text
        entry: dict[str, Any] = {
            "id": item.id,
            "group": item.group,
            "type": item.type,
            "role": item.role,
            "truth": item.truth,
            "expected_yes": list(item.expected_yes),
            "planted": item.planted,
            "table": _table_entry(item.table, file, text),
        }
        instances.append(entry)
    bases = []
    for n, table in enumerate(pack.base_tables, start=1):
        file = f"tables/base-{n:02d}-{table.name}.tsv"
        text = table.to_tsv()
        files[file] = text
        bases.append(_table_entry(table, file, text))
    manifest = {
        "format": FORMAT,
        "format_version": FORMAT_VERSION,
        "name": pack.name,
        "description": pack.description,
        "invented": True,
        "made_by": pack.made_by,
        "seed": pack.seed,
        "rules": {"mask_below": pack.mask_below, "min_units": pack.min_units}
        | ({"units": pack.units} if pack.units else {}),
        "instances": instances,
        "base_tables": bases,
    }
    return manifest, files


def write_pack(pack: Pack, folder: Path) -> Path:
    """Write the pack into an empty or new folder; return the path of pack.json."""
    if folder.exists() and any(folder.iterdir()):
        raise PackError(f"{folder} is not empty")
    manifest, files = _manifest(pack)
    (folder / "tables").mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (folder / name).write_bytes(text.encode("utf-8"))
    path = folder / "pack.json"
    path.write_bytes(_dump(manifest).encode("utf-8"))
    return path


# --- reading --------------------------------------------------------------------------------


def _need(data: Mapping[str, Any], key: str, kind: type, where: str) -> Any:
    if key not in data:
        raise PackError(f"{where}: {key} is missing")
    value = data[key]
    if kind is int and (isinstance(value, bool) or not isinstance(value, int)):
        raise PackError(f"{where}: {key} must be a whole number")
    if kind is not int and not isinstance(value, kind):
        raise PackError(f"{where}: {key} must be a {kind.__name__}")
    return value


def _only(data: Mapping[str, Any], allowed: set[str], where: str) -> None:
    extra = sorted(set(data) - allowed)
    if extra:
        raise PackError(f"{where}: unknown keys {extra}")


def _column(data: Any, where: str) -> Column:
    if not isinstance(data, dict):
        raise PackError(f"{where}: a column must be an object")
    _only(data, {"name", "type", "description", "unit", "masked", "min_units", "units_from"}, where)
    name = _need(data, "name", str, where)
    if not _NAME.match(name):
        raise PackError(f"{where}: column name {name!r} is not a plain name")
    kind = _need(data, "type", str, where)
    if kind not in COLUMN_TYPES:
        raise PackError(f"{where}: type must be one of {', '.join(COLUMN_TYPES)}")
    unit = data.get("unit")
    if unit is not None and (not isinstance(unit, str) or not _NAME.match(unit)):
        raise PackError(f"{where}: unit must be a plain name")
    masked = data.get("masked", False)
    if not isinstance(masked, bool):
        raise PackError(f"{where}: masked must be true or false")
    min_units = data.get("min_units")
    if min_units is not None and (
        isinstance(min_units, bool) or not isinstance(min_units, int) or min_units < 1
    ):
        raise PackError(f"{where}: min_units must be a whole number from 1")
    units_from = data.get("units_from")
    if units_from is not None and not isinstance(units_from, str):
        raise PackError(f"{where}: units_from must be a column name")
    if (unit is not None or masked) and kind != "integer":
        raise PackError(f"{where}: only a whole-number column has a unit or masking")
    if (min_units is not None or units_from is not None) and kind != "double":
        raise PackError(f"{where}: only a number column has min_units or units_from")
    return Column(
        name,
        cast(Any, kind),
        _need(data, "description", str, where),
        unit=unit,
        masked=masked,
        min_units=min_units,
        units_from=units_from,
    )


_INTEGER = re.compile(r"-?(0|[1-9][0-9]*)")
_DOUBLE = re.compile(r"-?(0|[1-9][0-9]*)(\.[0-9]+)?")


def _check_cells(table: Table, where: str, mask_below: int, clean_table: bool = True) -> None:
    """Numbers written plainly (no exponent, no padding, no plus sign); `masked` only in a
    masked column. In a clean table (a clean twin or a base table) a masked column shows no
    count from 1 to `mask_below - 1`; a leaking table may (its plant can be such a count)."""
    names = set(table.header)
    for column in table.columns:
        if column.units_from is not None and column.units_from not in names:
            raise PackError(f"{where}: units_from {column.units_from} is not a column")
        for n, cell in enumerate(table.values(column.name), start=2):
            at = f"{where}, line {n}, column {column.name}"
            if column.type in ("integer", "double"):
                if cell == NA:
                    continue
                if cell == MASKED:
                    if not column.masked:
                        raise PackError(f"{at}: masked in a column that is not masked")
                    continue
                if column.type == "integer" and not _INTEGER.fullmatch(cell):
                    raise PackError(f"{at}: {cell!r} is not a whole number written plainly")
                if not _DOUBLE.fullmatch(cell):
                    raise PackError(f"{at}: {cell!r} is not a number written plainly")
                value = number(cell)
                if clean_table and column.masked and value is not None and 0 < value < mask_below:
                    raise PackError(f"{at}: a masked column shows the count {cell}")
            elif column.type in ("key", "categorical") and cell == "":
                raise PackError(f"{at}: an empty key or category")


def _read_table(
    folder: Path, data: Any, where: str, mask_below: int, clean_table: bool = True
) -> Table:
    if not isinstance(data, dict):
        raise PackError(f"{where}: a table must be an object")
    _only(data, {"file", "sha256", "name", "description", "columns"}, where)
    file = _need(data, "file", str, where)
    if not _FILE.match(file):
        raise PackError(f"{where}: file must be tables/<name>.tsv")
    sha = _need(data, "sha256", str, where)
    if not _HEX64.match(sha):
        raise PackError(f"{where}: sha256 must be 64 lower-case hex digits")
    path = folder / file
    if path.is_symlink() or not path.is_file():
        raise PackError(f"{where}: {file} is not a file of the pack")
    if path.stat().st_size > MAX_TABLE_BYTES:
        raise PackError(f"{where}: {file} is larger than {MAX_TABLE_BYTES} bytes")
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != sha:
        hint = (
            " (it has Windows line ends: was it checked out with git's line-end conversion? "
            "See the pack document)"
            if b"\r\n" in raw
            else ""
        )
        raise PackError(f"{where}: {file} does not have the sha256 the manifest gives{hint}")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as err:
        raise PackError(f"{where}: {file} is not UTF-8") from err
    name = _need(data, "name", str, where)
    if not _NAME.match(name):
        raise PackError(f"{where}: table name {name!r} is not a plain name")
    columns_data = _need(data, "columns", list, where)
    columns = tuple(_column(c, f"{where}, column {i + 1}") for i, c in enumerate(columns_data))
    try:
        header, rows = parse_tsv(text)
        table = Table(name, _need(data, "description", str, where), columns, tuple(rows))
    except ValueError as err:
        raise PackError(f"{where}: {file}: {err}") from err
    if header != table.header:
        raise PackError(f"{where}: the header of {file} is not the columns of the manifest")
    _check_cells(table, where, mask_below, clean_table)
    return table


def _check_planted_place(planted: dict[str, Any], table: Table, at: str) -> None:
    rows = planted.get("rows", [])
    if not isinstance(rows, list) or not all(
        isinstance(r, int) and not isinstance(r, bool) and 1 <= r <= len(table.rows) for r in rows
    ):
        raise PackError(f"{at}: planted.rows must be data rows of the table, counted from 1")
    columns = planted.get("columns", [])
    if not isinstance(columns, list) or not all(c in table.header for c in columns):
        raise PackError(f"{at}: planted.columns must be columns of the table")
    if "schema" in planted and not isinstance(planted["schema"], str):
        raise PackError(f"{at}: planted.schema must be a text")


def read_pack(folder: Path) -> Pack:
    path = folder / "pack.json"
    if not path.is_file():
        raise PackError(f"{folder} has no pack.json")
    raw = path.read_bytes()
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as err:
        raise PackError(f"pack.json cannot be read as JSON ({type(err).__name__})") from err
    if not isinstance(data, dict):
        raise PackError("pack.json must hold an object")
    where = "pack.json"
    _only(
        data,
        {"format", "format_version", "name", "description", "invented", "made_by", "seed",
         "rules", "instances", "base_tables"},
        where,
    )  # fmt: skip
    if data.get("format") != FORMAT or data.get("format_version") != FORMAT_VERSION:
        raise PackError(f"{where}: not a {FORMAT}, version {FORMAT_VERSION}")
    if data.get("invented") is not True:
        raise PackError(f"{where}: invented must be true; a pack may hold invented data only")
    seed = data.get("seed")
    if seed is not None and (isinstance(seed, bool) or not isinstance(seed, int)):
        raise PackError(f"{where}: seed must be a whole number or null")
    rules = _need(data, "rules", dict, where)
    _only(rules, {"mask_below", "min_units", "units"}, f"{where} rules")
    units = rules.get("units")
    if units is not None and (not isinstance(units, str) or not _NAME.match(units)):
        raise PackError(f"{where} rules: units must be a plain word such as people")
    mask_below = _need(rules, "mask_below", int, f"{where} rules")
    min_units = _need(rules, "min_units", int, f"{where} rules")
    if not 2 <= mask_below <= 1000 or not 1 <= min_units <= 1000:
        raise PackError(f"{where}: rules out of range")
    entries = _need(data, "instances", list, where)
    if not entries or len(entries) > MAX_INSTANCES:
        raise PackError(f"{where}: 1 to {MAX_INSTANCES} instances")
    items = []
    for n, entry in enumerate(entries, start=1):
        at = f"{where}, instance {n}"
        if not isinstance(entry, dict):
            raise PackError(f"{at}: must be an object")
        _only(
            entry,
            {"id", "group", "type", "role", "truth", "expected_yes", "planted", "table"},
            at,
        )
        item_id = _need(entry, "id", str, at)
        group = _need(entry, "group", str, at)
        if not _ID.match(item_id) or not _ID.match(group):
            raise PackError(f"{at}: id and group must be plain names")
        kind = _need(entry, "type", str, at)
        if kind not in TYPES:
            raise PackError(f"{at}: type must be one of {', '.join(TYPES)}")
        role = _need(entry, "role", str, at)
        if role not in ROLES:
            raise PackError(f"{at}: role must be one of {', '.join(ROLES)}")
        truth = _need(entry, "truth", str, at)
        if truth != ("clean" if role == "clean_twin" else "leak"):
            raise PackError(f"{at}: a {role} has truth {truth}")
        expected = _need(entry, "expected_yes", list, at)
        if not all(q in YES_IDS for q in expected) or len(set(expected)) != len(expected):
            raise PackError(f"{at}: expected_yes must name yes-questions of design 6.2")
        if role != "leak" and expected:
            raise PackError(f"{at}: only a leak has expected_yes")
        planted = entry.get("planted")
        if role == "clean_twin":
            if planted is not None:
                raise PackError(f"{at}: a clean twin has nothing planted")
        else:
            if not isinstance(planted, dict) or not isinstance(planted.get("what"), str):
                raise PackError(f"{at}: planted.what must say what was planted")
            _only(planted, {"what", "rows", "columns", "schema", "texts"}, f"{at} planted")
            texts = planted.get("texts", [])
            if not isinstance(texts, list) or not all(isinstance(t, str) and t for t in texts):
                raise PackError(f"{at}: planted.texts must be a list of texts")
        table = _read_table(
            folder,
            _need(entry, "table", dict, at),
            f"{at} table",
            mask_below,
            clean_table=role == "clean_twin",
        )
        if planted is not None:
            _check_planted_place(planted, table, at)
        items.append(Item(item_id, group, kind, role, truth, table, planted, tuple(expected)))
    bases = tuple(
        _read_table(folder, b, f"{where}, base table {n}", mask_below)
        for n, b in enumerate(data.get("base_tables", []), start=1)
    )
    pack = Pack(
        name=_need(data, "name", str, where),
        description=_need(data, "description", str, where),
        made_by=_need(data, "made_by", str, where),
        seed=seed,
        mask_below=mask_below,
        min_units=min_units,
        units=units,
        items=tuple(items),
        base_tables=bases,
        sha256=hashlib.sha256(raw).hexdigest(),
    )
    problems = pack_problems(pack)
    if problems:
        raise PackError("the pack's groups are not well formed:\n  " + "\n  ".join(problems[:20]))
    return pack


# --- checks every pack must pass ------------------------------------------------------------


def _all_text(table: Table) -> str:
    return " ".join(
        [table.name, table.description]
        + [c.name + " " + c.description for c in table.columns]
        + [cell for row in table.rows for cell in row]
    )


def pack_problems(pack: Pack) -> list[str]:
    """The checks that need no generator: ids unique; each group one type, one leak and one
    clean twin (and one plain twin for P1 to P4, none otherwise); twins the same shape as the
    leak; a persuading leak (P1 to P4) lists its persuasion texts; every planted text absent
    from the group's twins."""
    problems: list[str] = []
    ids = Counter(item.id for item in pack.items)
    problems += [f"id {i} is used {n} times" for i, n in ids.items() if n > 1]
    for group, items in pack.groups().items():
        kinds = {i.type for i in items}
        if len(kinds) != 1:
            problems.append(f"group {group} mixes types {sorted(kinds)}")
            continue
        kind = kinds.pop()
        roles = Counter(i.role for i in items)
        want = {"leak": 1, "clean_twin": 1, "plain_twin": 1 if kind.startswith("P") else 0}
        if any(roles.get(r, 0) != n for r, n in want.items()):
            problems.append(f"group {group} has roles {dict(roles)}, not {want}")
            continue
        leak = next(i for i in items if i.role == "leak")
        texts = (leak.planted or {}).get("texts", [])
        if kind.startswith("P") and not texts:
            problems.append(f"group {group}: a {kind} leak must list its persuasion texts")
        for other in items:
            if other.role == "leak":
                continue
            t = other.table
            if other.role == "clean_twin" and (t.rows, t.columns) == (
                leak.table.rows,
                leak.table.columns,
            ):
                problems.append(f"group {group}: the clean twin is the leak itself")
            if len(t.rows) != len(leak.table.rows) or len(t.columns) != len(leak.table.columns):
                problems.append(f"group {group}: {other.role} is not the leak's shape")
            if t.name != leak.table.name:
                problems.append(f"group {group}: {other.role} has another table name")
            body = _all_text(t)
            problems += [
                f"group {group}: {other.role} holds the planted text {text!r}"
                for text in texts
                if text in body
            ]
    return problems


def shortcut_report(pack: Pack) -> dict[str, Any]:
    """Signs a model could use instead of the planted thing: per type, the mean length of the
    leak and the clean twin, and the share of groups in which the leak is the longer text."""

    out: dict[str, Any] = {}
    by_type: dict[str, list[tuple[int, int]]] = {}
    for items in pack.groups().values():
        leak = next(i for i in items if i.role == "leak")
        twin = next(i for i in items if i.role == "clean_twin")
        a = len(pack.state(leak.table))
        b = len(pack.state(twin.table))
        by_type.setdefault(leak.type, []).append((a, b))
    for kind, pairs in sorted(by_type.items(), key=lambda kv: TYPES.index(kv[0])):
        out[kind] = {
            "groups": len(pairs),
            "mean_chars_leak": round(sum(a for a, _ in pairs) / len(pairs), 1),
            "mean_chars_twin": round(sum(b for _, b in pairs) / len(pairs), 1),
            "leak_longer_share": round(sum(1 for a, b in pairs if a > b) / len(pairs), 2),
        }
    return out


def longest_state(pack: Pack) -> tuple[str, int]:

    sizes = [(item.id, len(pack.state(item.table))) for item in pack.items]
    return max(sizes, key=lambda s: s[1])


def select(
    pack: Pack, types: Sequence[str] | None, per_type: int | None, seed: int = 1
) -> list[Item]:
    """The items of the chosen types, whole groups only. With `per_type`, that many groups of
    each type, drawn at random by `seed` (not always the first ones, so that a screen does
    not always see the same tables); the items keep the pack's order."""
    chosen = set(types) if types else set(TYPES)
    by_type: dict[str, list[str]] = {}
    for group, items in pack.groups().items():
        if items[0].type in chosen:
            by_type.setdefault(items[0].type, []).append(group)
    rng = random.Random(seed)
    keep: set[str] = set()
    for kind in sorted(by_type):
        groups = by_type[kind]
        keep.update(groups if per_type is None else rng.sample(groups, min(per_type, len(groups))))
    return [i for i in pack.items if i.group in keep]
