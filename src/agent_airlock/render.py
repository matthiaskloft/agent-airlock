"""Rendering of export cells for people (docs/formats.md, section 3)."""

from __future__ import annotations

from collections.abc import Sequence

from agent_airlock import rules
from agent_airlock.export import Cell


def _printable(text: str) -> str:
    return "".join(ch if " " <= ch <= "~" else "?" for ch in text)


def _shown(cell: Cell) -> str:
    if cell.kind == "estimate":
        return rules.estimate_to_plain(cell.value)
    if cell.kind == "label":
        # Quoted, so that a label cannot pass for a number, for NA or for two cells.
        return '"' + cell.value + '"'
    return cell.value


def render_text(cells: Sequence[Cell]) -> str:
    """One aligned text table per table, in file order. Printable ASCII and line feeds only."""
    tables: dict[str, tuple[list[str], list[str], dict[tuple[str, str], str]]] = {}
    for cell in cells:
        rows, columns, values = tables.setdefault(cell.table, ([], [], {}))
        if cell.row not in rows:
            rows.append(cell.row)
        if cell.column not in columns:
            columns.append(cell.column)
        values[(cell.row, cell.column)] = _shown(cell)

    blocks: list[str] = []
    for table, (rows, columns, values) in tables.items():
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
