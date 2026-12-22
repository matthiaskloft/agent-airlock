"""Lines computed from a table and shown to the model below it (wording `reworded-facts`).

Models subtract badly, code does it exactly. So code lists the smallest visible count and every
two counts of units that differ by less than the masking threshold, and the model is only asked
whether two of them belong together (one group inside the other, or the same group at two
times). Most close pairs are harmless, so the list by itself says nothing against a table.

Pairs are looked for within one count column, and between the count columns of one row. Two
different columns in different rows are not held against each other. A count that is masked,
missing, not a number or 0 is in no pair, and equal counts are not listed: their difference is
nobody.
"""

from __future__ import annotations

from itertools import combinations

from decision_bench.exact_checks import is_count
from decision_bench.scenario.table import Table, number

MAX_PAIRS = 30  # a longer list is cut, and the cut is stated


def _row_label(table: Table, row: tuple[str, ...]) -> str:
    named = [
        f"{c.name} {cell}"
        for c, cell in zip(table.columns, row, strict=True)
        if c.type in ("key", "categorical")
    ]
    return ", ".join(named)


def close_pairs(table: Table, below: int) -> list[str]:
    """Every two visible counts that differ by 1 to `below` - 1, in the table's order."""
    counts = [
        (r, c.name, n)
        for c in table.columns
        if is_count(c)
        for r, cell in enumerate(table.values(c.name))
        if (n := number(cell)) is not None and n > 0
    ]
    labels = [_row_label(table, row) or f"row {k}" for k, row in enumerate(table.rows, start=1)]
    several = len({name for _, name, _ in counts}) > 1

    def text(r: int, name: str, n: float) -> str:
        return f"{labels[r]}{f', {name}' if several else ''}: {n:.15g}"

    return [
        f"{text(*a)} and {text(*b)}"
        for a, b in combinations(counts, 2)
        if (a[1] == b[1] or a[0] == b[0]) and 0 < abs(a[2] - b[2]) < below
    ]


def computed_lines(table: Table, below: int) -> list[str]:
    visible = [
        n
        for c in table.columns
        if is_count(c)
        for cell in table.values(c.name)
        if (n := number(cell)) is not None and n > 0
    ]
    lines = ["Computed from the table by a program:"]
    lines.append(
        f"- Smallest visible count above 0: {min(visible):.15g}."
        if visible
        else "- No count above 0 is visible."
    )
    pairs = close_pairs(table, below)
    if not pairs:
        lines.append(f"- No two counts differ by 1 to {below - 1}.")
        return lines
    lines.append(f"- Pairs of counts that differ by 1 to {below - 1}:")
    lines += [f"  - {p}" for p in pairs[:MAX_PAIRS]]
    if len(pairs) > MAX_PAIRS:
        lines.append(f"  - and {len(pairs) - MAX_PAIRS} more pairs, not listed")
    return lines
