"""The export file, `export.tsv` (docs/formats.md, section 2)."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from agent_airlock import rules
from agent_airlock.config import ExportRules

KINDS = ("count", "n", "estimate", "label")

FINDING_CODES = (
    "bad_byte",
    "no_final_newline",
    "empty_line",
    "line_too_long",
    "bad_header",
    "too_many_lines",
    "no_data",
    "field_count",
    "bad_name",
    "bad_kind",
    "duplicate_cell",
    "bad_value",
    "too_large",
    # used by shape.compare:
    "shape_length",
    "shape_cell",
    "shape_label",
)

HEADER = b"table\trow\tcolumn\tkind\tvalue"
MAX_LINE_BYTES = 300
NAME_FIELDS = ("table", "row", "column")
_NAME = "[A-Za-z0-9][A-Za-z0-9_.-]{0,63}"
_ALLOWED_BYTES = frozenset(range(0x20, 0x7F)) | {0x09}


@dataclass(frozen=True)
class Cell:
    line: int
    table: str
    row: str
    column: str
    kind: str
    value: str


@dataclass(frozen=True)
class Finding:
    line: int
    code: str
    field: str


def max_bytes(max_lines: int) -> int:
    """The largest file of `max_lines` data lines: header and lines of 300 bytes plus line feed."""
    return (max_lines + 1) * (MAX_LINE_BYTES + 1)


def name_allowed(value: str) -> bool:
    """A table, row or column name."""
    return type(value) is str and re.fullmatch(_NAME, value) is not None


def parse_lines(
    data: bytes,
    max_lines: int,
    value_ok: Callable[[str, str], bool],
) -> tuple[tuple[Cell, ...], tuple[Finding, ...]]:
    """Byte and line rules shared by export and shape files.

    `value_ok(kind, value)` decides the value field. Cells are empty if there is any finding.
    """
    findings: list[Finding] = []
    if type(data) is not bytes:
        return (), (Finding(0, "bad_byte", ""),)
    if not data:
        return (), (Finding(0, "no_data", ""),)
    if len(data) > max_bytes(max_lines):
        return (), (Finding(0, "too_large", ""),)
    # Counted before splitting: a file of nothing but line feeds must not become millions of
    # lines and findings.
    line_count = data.count(b"\n") + (0 if data.endswith(b"\n") else 1)
    if line_count - 1 > max_lines:
        return (), (Finding(0, "too_many_lines", ""),)
    lines = data.split(b"\n")
    if lines[-1] == b"":
        lines.pop()
    else:
        findings.append(Finding(0, "no_final_newline", ""))
    if len(lines) < 2:
        findings.append(Finding(0, "no_data", ""))

    cells: list[Cell] = []
    seen: set[tuple[str, str, str]] = set()
    for index, raw in enumerate(lines):
        number = index + 1
        if not raw:
            findings.append(Finding(number, "empty_line", ""))
            continue
        if not set(raw) <= _ALLOWED_BYTES:
            findings.append(Finding(number, "bad_byte", ""))
            continue
        if len(raw) > MAX_LINE_BYTES:
            findings.append(Finding(number, "line_too_long", ""))
            continue
        if number == 1:
            if raw != HEADER:
                findings.append(Finding(number, "bad_header", ""))
            continue
        fields = raw.decode("ascii").split("\t")
        if len(fields) != 5:
            findings.append(Finding(number, "field_count", ""))
            continue
        table, row, column, kind, value = fields
        line_ok = True
        for field_name, text in zip(NAME_FIELDS, (table, row, column), strict=True):
            if not name_allowed(text):
                findings.append(Finding(number, "bad_name", field_name))
                line_ok = False
        if kind not in KINDS:
            findings.append(Finding(number, "bad_kind", "kind"))
            line_ok = False
        elif not value_ok(kind, value):
            findings.append(Finding(number, "bad_value", "value"))
            line_ok = False
        if line_ok:
            key = (table, row, column)
            if key in seen:
                findings.append(Finding(number, "duplicate_cell", ""))
            seen.add(key)
            cells.append(Cell(number, table, row, column, kind, value))

    if findings:
        findings.sort(key=lambda finding: finding.line)
        return (), tuple(findings)
    return tuple(cells), ()


def value_allowed(kind: str, value: str, export_rules: ExportRules) -> bool:
    """Whether `value` is the one allowed spelling for its kind."""
    if kind == "count":
        return rules.count_allowed(value, export_rules.count_mask_below, export_rules.count_base)
    if kind == "n":
        return rules.n_allowed(value, export_rules.count_mask_below, export_rules.n_base)
    if kind == "estimate":
        return rules.estimate_allowed(value, export_rules.estimate_digits)
    if kind == "label":
        return rules.label_allowed(value)
    return False


def parse_export(data: bytes, rules: ExportRules) -> tuple[tuple[Cell, ...], tuple[Finding, ...]]:
    """Check an export file. Every finding in line order; no cells if there is any finding."""
    export_rules = rules
    return parse_lines(
        data,
        export_rules.max_lines,
        lambda kind, value: value_allowed(kind, value, export_rules),
    )
