"""Rendering of export cells for people (docs/formats.md, section 3)."""

from __future__ import annotations

from collections.abc import Sequence

from agent_airlock import rules
from agent_airlock.export import Cell

# A table is drawn as a grid only if it has at most this many grid positions per cell.
MAX_EMPTY_FACTOR = 4


def _printable(text: str) -> str:
    return "".join(ch if " " <= ch <= "~" else "?" for ch in text)


def _shown(cell: Cell) -> str:
    """The kind, a colon and the value, so that the kind is visible where a person approves."""
    if cell.kind == "label":
        # Quoted, so that a label cannot pass for a number, for NA or for two cells.
        return 'label:"' + cell.value + '"'
    if cell.value == "":
        return cell.kind  # a shape: the cell has a kind but no value yet
    if cell.kind == "estimate":
        return "estimate:" + rules.estimate_to_plain(cell.value)
    return cell.kind + ":" + cell.value


def render_text(cells: Sequence[Cell]) -> str:
    """One aligned text table per table, in file order. Printable ASCII and line feeds only."""
    # dicts as ordered sets: order of first appearance, membership in constant time
    tables: dict[str, tuple[dict[str, None], dict[str, None], dict[tuple[str, str], str]]] = {}
    for cell in cells:
        rows, columns, values = tables.setdefault(cell.table, ({}, {}, {}))
        rows[cell.row] = None
        columns[cell.column] = None
        values[(cell.row, cell.column)] = _shown(cell)

    blocks: list[str] = []
    for table, (rows, columns, values) in tables.items():
        if len(rows) * len(columns) > MAX_EMPTY_FACTOR * len(values):
            # Mostly empty: a grid would be rows times columns large for few cells.
            grid = [["", "", ""], *([row, col, text] for (row, col), text in values.items())]
        else:
            grid = [["", *columns]]
            grid += [[row, *(values.get((row, col), "") for col in columns)] for row in rows]
        grid = [[_printable(text) for text in line] for line in grid]
        widths = [max(len(line[i]) for line in grid) for i in range(len(grid[0]))]
        text_lines = [_printable(table)]
        for line in grid:
            text_lines.append(
                "  ".join(t.ljust(w) for t, w in zip(line, widths, strict=True)).rstrip()
            )
        blocks.append("\n".join(text_lines) + "\n")
    return "\n".join(blocks)
