"""The shape of an export (docs/formats.md, section 3)."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence

from agent_airlock import rules
from agent_airlock.export import HEADER, KINDS, Cell, Finding, max_bytes, name_allowed, parse_lines

# A shape file has no configuration; it is held to the largest export a configuration allows.
MAX_SHAPE_LINES = 100000
MAX_SHAPE_BYTES = max_bytes(MAX_SHAPE_LINES)


def _shape_value(kind: str, value: str) -> bool:
    if kind == "label":
        return rules.label_allowed(value)
    return value == ""


def shape_bytes(cells: Sequence[Cell]) -> bytes:
    """The canonical shape file of `cells`. Raises ValueError for a cell that is not allowed."""
    out = [HEADER + b"\n"]
    for cell in cells:
        if not all(name_allowed(text) for text in (cell.table, cell.row, cell.column)):
            raise ValueError("cell name is not allowed")
        if cell.kind not in KINDS:
            raise ValueError("cell kind is not allowed")
        if cell.kind == "label" and not rules.label_allowed(cell.value):
            raise ValueError("label is not allowed")
        value = cell.value if cell.kind == "label" else ""
        line = "\t".join((cell.table, cell.row, cell.column, cell.kind, value))
        out.append(line.encode("ascii") + b"\n")
    return b"".join(out)


def shape_hash(cells: Sequence[Cell]) -> str:
    """SHA-256 of the shape file, lower-case hex."""
    return hashlib.sha256(shape_bytes(cells)).hexdigest()


def parse_shape(data: bytes) -> tuple[tuple[Cell, ...], tuple[Finding, ...]]:
    """Check a shape file. Every finding in line order; no cells if there is any finding."""
    return parse_lines(data, MAX_SHAPE_LINES, _shape_value)


def compare(export: Sequence[Cell], approved: Sequence[Cell]) -> tuple[Finding, ...]:
    """Differences between an export and its approved shape. Empty means same shape."""
    findings: list[Finding] = []
    if len(export) != len(approved):
        findings.append(Finding(0, "shape_length", ""))
    for got, want in zip(export, approved, strict=False):
        for field_name in ("table", "row", "column", "kind"):
            if getattr(got, field_name) != getattr(want, field_name):
                findings.append(Finding(got.line, "shape_cell", field_name))
                break
        else:
            if got.kind == "label" and got.value != want.value:
                findings.append(Finding(got.line, "shape_label", "value"))
    return tuple(findings)
