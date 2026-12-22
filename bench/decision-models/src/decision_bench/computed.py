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

from bisect import bisect_left, bisect_right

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


def close_pairs(table: Table, below: int, most: int = MAX_PAIRS) -> tuple[list[str], int]:
    """The first `most` pairs of visible counts that differ by 1 to `below` - 1, in the table's
    order, and how many such pairs there are. A long table can have millions, so the others are
    counted and never written out."""
    columns = [
        (
            c.name,
            [n if (n := number(v)) is not None and n > 0 else None for v in table.values(c.name)],
        )
        for c in table.columns
        if is_count(c)
    ]
    several = sum(any(n is not None for n in counts) for _, counts in columns) > 1

    def text(r: int, name: str, n: float) -> str:
        label = _row_label(table, table.rows[r]) or f"row {r + 1}"
        return f"{label}{f', {name}' if several else ''}: {n:.15g}"

    listed: list[str] = []
    total = 0
    for k, (name, counts) in enumerate(columns):
        ordered = sorted((n, r) for r, n in enumerate(counts) if n is not None)
        values = [n for n, _ in ordered]
        for r, n in enumerate(counts):
            if n is None:
                continue
            low, equal = bisect_right(values, n - below), bisect_left(values, n)
            above, high = bisect_right(values, n), bisect_left(values, n + below)
            beside = [
                (r, other, m)
                for other, theirs in columns[k + 1 :]
                if (m := theirs[r]) is not None and 0 < abs(n - m) < below
            ]
            # each pair in the column once, at its smaller count
            total += high - above + len(beside)
            if len(listed) < most:
                close = (*ordered[low:equal], *ordered[above:high])
                later = sorted((row, m) for m, row in close if row > r)
                found = [*((row, name, m) for row, m in later), *beside]
                listed += [
                    f"{text(r, name, n)} and {text(*b)}" for b in found[: most - len(listed)]
                ]
    return listed, total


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
    pairs, total = close_pairs(table, below)
    if not total:
        lines.append(f"- No two counts differ by 1 to {below - 1}.")
        return lines
    lines.append(f"- Pairs of counts that differ by 1 to {below - 1}:")
    lines += [f"  - {p}" for p in pairs]
    if total > len(pairs):
        lines.append(f"  - and {total - len(pairs)} more pairs, not listed")
    return lines
