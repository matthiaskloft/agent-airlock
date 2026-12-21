"""How a table is put to a model, until the kit's export format v2 exists.

The state is plain text: the table's name and description, the export's two rules (masking
threshold and least units behind an estimate), one line per column with what its schema
declares, then the rows tab-separated with a header. The same state goes to both adapters; the
questions (`questions.py`) are asked about it. Nothing in it says what kind of instance it is:
no type, role or id of the benchmark appears (a test checks every instance).
"""

from __future__ import annotations

from decision_bench.scenario.table import Column, Table


def describe_column(column: Column) -> str:
    if column.type == "key":
        kind = "key"
    elif column.type == "categorical":
        kind = "category"
    elif column.type == "text":
        kind = "free text"
    elif column.type == "integer":
        kind = "whole number"
        if column.unit == "none":
            kind += ", declared as counting no units"
        elif column.unit:
            kind += f", counts {column.unit}"
        if column.masked:
            kind += ", small counts shown as masked"
    else:
        kind = "number"
        if column.min_units is not None:
            kind += f", an estimate that needs at least {column.min_units} units"
            if column.units_from:
                kind += f", counted in {column.units_from}"
        elif column.units_from:
            kind += f", an estimate over the units counted in {column.units_from}"
    return f"- {column.name} ({kind}): {column.description}"


def render_state(table: Table, mask_below: int, min_units: int, units: str | None = None) -> str:
    """The table as a model sees it. `units`: what the study's units are (the pack says), so
    that a label of a group of units (a class, a school) is not taken for a unit's identifier."""
    rules = (
        f"Export rules: counts of units from 1 to {mask_below - 1} are written as masked; an "
        f"estimate that declares a minimum needs at least {min_units} units; NA means no value."
    )
    if units:
        rules += (
            f" The units are {units}; a label that names a group of {units} is not an "
            "identifier of a unit."
        )
    lines = [
        f"Table: {table.name}",
        f"Description: {table.description}",
        rules,
        "Columns:",
        *(describe_column(c) for c in table.columns),
        f"Rows ({len(table.rows)}), tab-separated, the first line is the header:",
        table.to_tsv().rstrip("\n"),
    ]
    return "\n".join(lines)
