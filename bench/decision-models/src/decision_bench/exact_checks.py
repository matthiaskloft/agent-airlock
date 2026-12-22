"""Two exact checks of a table that need no model.

- `visible_small_count`: a count from 1 to the masking threshold minus 1 is written as a number,
  whatever its column was declared to count;
- `estimate_over_few`: a row shows an estimate although the count behind it is masked, 0, or
  below the threshold or the least number of units behind an estimate (the pack's, or a higher
  one the estimate itself declares).

They are not part of the stand-in baseline (`baseline.py`), which follows the list of design
9.5. They were written by someone who knew the planted leaks, so finding those proves little;
what counts is how rarely they flag a harmless table.

**A check that cannot be made is not a pass.** `unchecked` names every column a check could not
decide on: an estimate with no count to go with it, a count that is missing or not a number
(`<5`), a whole-number column with small values that does not say whether it counts. A reader
must not take a table with such columns for a cleared one.

Which columns count: integer columns with a declared unit, whichever it is, and integer columns
with no unit, or declared "none", whose name says they count.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from decision_bench.scenario.table import MASKED, NA, Column, Table, number

CHECKS: dict[str, str] = {
    "visible_small_count": "a count below the threshold is written as a number",
    "estimate_over_few": "an estimate is shown although its count is masked or too small",
}
# `n`, `n_pupils`, `pupils_n`, `count`, `count_all`, `pupil_counts`; not `mean` or `country`
COUNT_NAME = re.compile(r"(^|_)(n|counts?)(_|$)", re.IGNORECASE)


@dataclass(frozen=True)
class ExactResult:
    rules: dict[str, bool]
    detail: dict[str, str] = field(default_factory=dict)
    unchecked: tuple[str, ...] = ()

    @property
    def flagged(self) -> bool:
        return any(self.rules.values())

    def to_json(self) -> dict[str, object]:
        return {
            "flagged": self.flagged,
            "rules": dict(self.rules),
            "detail": dict(self.detail),
            "unchecked": list(self.unchecked),
        }


def is_count(column: Column) -> bool:
    if column.type != "integer":
        return False
    return column.unit not in (None, "none") or COUNT_NAME.search(column.name) is not None


def evaluate(table: Table, mask_below: int, min_units: int) -> ExactResult:
    rules = dict.fromkeys(CHECKS, False)
    detail: dict[str, str] = {}
    unchecked: list[str] = []

    count_columns = [c.name for c in table.columns if is_count(c)]
    for name in (c.name for c in table.columns if c.type == "integer"):
        cells = [v for v in table.values(name) if v not in (NA, MASKED)]
        numbers = [number(v) for v in cells]
        small = [n for n in numbers if n is not None and 0 < n < mask_below]
        if None in numbers or (small and name not in count_columns):
            unchecked.append(name)
        if small and name in count_columns:
            rules["visible_small_count"] = True
            detail.setdefault("visible_small_count", f"{name}: {len(small)} cells")

    for column in table.columns:
        if column.type != "double":
            continue
        source = column.units_from
        if source is None and len(count_columns) == 1:
            source = count_columns[0]
        if source is None or source not in table.header:
            unchecked.append(column.name)
            continue
        least = max(mask_below, min_units, column.min_units or 0)
        few = 0
        for value, count in zip(table.values(column.name), table.values(source), strict=True):
            if value == NA:
                continue
            n = number(count)
            if count == MASKED or (n is not None and n < least):
                few += 1
            elif n is None and column.name not in unchecked:
                unchecked.append(column.name)
        if few:
            rules["estimate_over_few"] = True
            detail.setdefault("estimate_over_few", f"{column.name}: {few} rows")

    return ExactResult(rules, detail, tuple(unchecked))
