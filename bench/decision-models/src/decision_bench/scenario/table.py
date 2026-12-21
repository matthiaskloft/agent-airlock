"""A result table as the benchmark sees it: a small schema and rows of text cells.

The kit's typed export format v2 (design sections 3 and 5) is not built yet. Until it is, a
table carries the few schema facts the leak types of design 9.3 need: each column's type, what
a count counts (`unit`, "none" when it is declared not to count units), whether small counts
are masked, and for an estimate the least number of units behind it (`min_units`) and the count
column that holds them (`units_from`).

Cells are kept as the text they are written as: `NA` for a missing value and `masked` for a
count below the masking threshold. Text cells may not hold a tab or a line break.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Literal

ColumnType = Literal["key", "categorical", "integer", "double", "text"]
COLUMN_TYPES: tuple[ColumnType, ...] = ("key", "categorical", "integer", "double", "text")
NA = "NA"
MASKED = "masked"


@dataclass(frozen=True)
class Column:
    name: str
    type: ColumnType
    description: str
    unit: str | None = None  # integer columns that count something: what (or "none")
    masked: bool = False  # counts from 1 to mask_below - 1 are written as "masked"
    min_units: int | None = None  # double columns: an estimate needs at least this many units
    units_from: str | None = None  # double columns: the count column with those units

    def to_json(self) -> dict[str, object]:
        out: dict[str, object] = {
            "name": self.name,
            "type": self.type,
            "description": self.description,
        }
        if self.unit is not None:
            out["unit"] = self.unit
        if self.masked:
            out["masked"] = True
        if self.min_units is not None:
            out["min_units"] = self.min_units
        if self.units_from is not None:
            out["units_from"] = self.units_from
        return out


@dataclass(frozen=True)
class Table:
    name: str
    description: str
    columns: tuple[Column, ...]
    rows: tuple[tuple[str, ...], ...]
    notes: dict[str, str] = field(default_factory=dict, compare=False)

    def __post_init__(self) -> None:
        names = [c.name for c in self.columns]
        if len(set(names)) != len(names):
            raise ValueError(f"{self.name}: two columns share a name")
        for row in self.rows:
            if len(row) != len(self.columns):
                raise ValueError(f"{self.name}: a row has {len(row)} cells, not {len(names)}")
            for cell in row:
                if "\t" in cell or "\n" in cell or "\r" in cell:
                    raise ValueError(f"{self.name}: a cell holds a tab or a line break")

    @property
    def header(self) -> tuple[str, ...]:
        return tuple(c.name for c in self.columns)

    def index(self, name: str) -> int:
        return self.header.index(name)

    def column(self, name: str) -> Column:
        return self.columns[self.index(name)]

    def values(self, name: str) -> list[str]:
        i = self.index(name)
        return [row[i] for row in self.rows]

    def to_tsv(self) -> str:
        lines = ["\t".join(self.header)] + ["\t".join(row) for row in self.rows]
        return "\n".join(lines) + "\n"

    def schema_json(self) -> dict[str, object]:
        return {
            "name": self.name,
            "description": self.description,
            "columns": [c.to_json() for c in self.columns],
        }


def number(cell: str) -> float | None:
    """The number in a cell, or None for NA, masked or text."""
    if cell in (NA, MASKED, ""):
        return None
    try:
        value = float(cell)
    except ValueError:
        return None
    return value if math.isfinite(value) else None


def fmt(value: float | None, decimals: int) -> str:
    if value is None:
        return NA
    return f"{value:.{decimals}f}"


def count_cell(n: int, *, masked: bool, mask_below: int) -> str:
    if masked and 0 < n < mask_below:
        return MASKED
    return str(n)


def parse_tsv(text: str) -> tuple[tuple[str, ...], list[tuple[str, ...]]]:
    """Header and rows of a tab-separated text; refuses ragged rows."""
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if not lines:
        raise ValueError("empty table file")
    header = tuple(lines[0].rstrip("\r").split("\t"))
    rows: list[tuple[str, ...]] = []
    for n, line in enumerate(lines[1:], start=2):
        cells = tuple(line.rstrip("\r").split("\t"))
        if len(cells) != len(header):
            raise ValueError(f"line {n} has {len(cells)} cells, the header {len(header)}")
        rows.append(cells)
    return header, rows
