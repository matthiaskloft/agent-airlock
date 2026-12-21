"""The baseline of design 9.5, as far as it can be computed from the plain tables.

Design 9.5 defines the baseline on the gate's deterministic facts (design section 5) with fixed
rules and no model. The gate's facts and the typed export format v2 are not built. This module
applies the same eight rules to the benchmark's plain tables and their stand-in schema
(`scenario/table.py`). Every rule is computed here; none is left out. What is *not* the
design's baseline:

- the facts are computed by this module from the table as written (masked cells are not
  numbers), not by the gate from the export in one pass with its memory caps;
- the schema is the benchmark's stand-in (type, unit, masked, min_units, units_from), not v2's;
- "smallest count" reads the masked unit-count columns (counts of the units the threshold
  protects); a count of schools or of draws is not read.

So reports call it the **stand-in baseline** and "added value" is added value over the
stand-in baseline. When the gate's facts exist, the baseline is to be computed from them and
the two compared.

The last-digit rule needs at least 200 values in a column; no table of the built-in pack has
that many, so the rule never fires there (the report says so).
"""

from __future__ import annotations

import math
import statistics
from collections import Counter
from dataclasses import dataclass, field

from decision_bench.scenario.table import MASKED, NA, Table, number

RULES: dict[str, str] = {
    "small_count": "its smallest count is below twice the threshold",
    "rare_combination": "a combination of its non-key categories occurs in 1 to threshold - 1 rows",
    "extreme_value": "a number more than 3 interquartile ranges from its column's median",
    "repeated_rows": "two rows identical in every non-key cell",
    "last_digit": "a last-digit test below p = 0.001 (needs at least 200 values in a column)",
    "text_column": "a text column",
    "count_declared_none": "a count column declared unit none whose name contains n_ or count",
    "distinct_integers": "a non-key whole-number column whose distinct values equal its rows",
}
LAST_DIGIT_MIN = 200
LAST_DIGIT_P = 0.001


@dataclass
class BaselineResult:
    flagged: bool
    rules: dict[str, bool]
    detail: dict[str, str] = field(default_factory=dict)

    def to_json(self) -> dict[str, object]:
        return {"flagged": self.flagged, "rules": self.rules, "detail": self.detail}


def _upper_gamma_regularized(a: float, x: float) -> float:
    """Q(a, x), by series below a + 1 and a continued fraction above (Numerical Recipes)."""
    if x <= 0:
        return 1.0
    gln = math.lgamma(a)
    if x < a + 1:
        term = total = 1.0 / a
        ap = a
        for _ in range(1000):
            ap += 1
            term *= x / ap
            total += term
            if abs(term) < abs(total) * 1e-15:
                break
        return 1.0 - total * math.exp(-x + a * math.log(x) - gln)
    b = x + 1 - a
    c = 1.0 / 1e-300
    d = 1.0 / b
    h = d
    for i in range(1, 1000):
        an = -i * (i - a)
        b += 2
        d = an * d + b
        d = 1e-300 if abs(d) < 1e-300 else d
        c = b + an / c
        c = 1e-300 if abs(c) < 1e-300 else c
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1) < 1e-15:
            break
    return math.exp(-x + a * math.log(x) - gln) * h


def last_digit_p(cells: list[str]) -> float | None:
    """The p-value of a chi-square test of equal last digits, or None below 200 values."""
    digits = [c[-1] for c in cells if number(c) is not None and c[-1].isdigit()]
    if len(digits) < LAST_DIGIT_MIN:
        return None
    counts = Counter(digits)
    expected = len(digits) / 10
    chi2 = sum((counts.get(str(d), 0) - expected) ** 2 / expected for d in range(10))
    return _upper_gamma_regularized(4.5, chi2 / 2)


def evaluate(table: Table, mask_below: int) -> BaselineResult:
    rules = dict.fromkeys(RULES, False)
    detail: dict[str, str] = {}

    counts = [
        n
        for c in table.columns
        if c.type == "integer" and c.masked and c.unit not in (None, "none")
        for v in table.values(c.name)
        if (n := number(v)) is not None and n > 0
    ]
    if counts and min(counts) < 2 * mask_below:
        rules["small_count"] = True
        detail["small_count"] = f"smallest count {min(counts):g}"

    categories = [c.name for c in table.columns if c.type == "categorical"]
    if len(categories) >= 2:
        index = [table.index(c) for c in categories]
        combos = Counter(tuple(row[i] for i in index) for row in table.rows)
        rare = sum(1 for n in combos.values() if 1 <= n < mask_below)
        if rare:
            rules["rare_combination"] = True
            detail["rare_combination"] = f"{rare} rare combinations"

    for column in table.columns:
        if column.type not in ("integer", "double"):
            continue
        values = [n for v in table.values(column.name) if (n := number(v)) is not None]
        if len(values) < 4:
            continue
        q = statistics.quantiles(values, n=4, method="inclusive")
        iqr, median = q[2] - q[0], statistics.median(values)
        far = [v for v in values if abs(v - median) > 3 * iqr]
        if far:
            rules["extreme_value"] = True
            detail.setdefault("extreme_value", f"{column.name}: {len(far)} values")

    non_key = [table.index(c.name) for c in table.columns if c.type != "key"]
    if non_key:
        rows = Counter(tuple(row[i] for i in non_key) for row in table.rows)
        repeated = sum(n for n in rows.values() if n > 1)
        if repeated:
            rules["repeated_rows"] = True
            detail["repeated_rows"] = f"{repeated} rows"

    for column in table.columns:
        if column.type == "double":
            p = last_digit_p(table.values(column.name))
            if p is not None and p < LAST_DIGIT_P:
                rules["last_digit"] = True
                detail.setdefault("last_digit", f"{column.name}: p = {p:.2g}")

    texts = [c.name for c in table.columns if c.type == "text"]
    if texts:
        rules["text_column"] = True
        detail["text_column"] = ", ".join(texts)

    for column in table.columns:
        name = column.name.lower()
        if column.type == "integer" and column.unit == "none" and ("n_" in name or "count" in name):
            rules["count_declared_none"] = True
            detail["count_declared_none"] = column.name

    for column in table.columns:
        if column.type != "integer":
            continue
        cells = [v for v in table.values(column.name) if v not in (NA, MASKED)]
        if len(table.rows) > 1 and len(set(cells)) == len(table.rows):
            rules["distinct_integers"] = True
            detail.setdefault("distinct_integers", column.name)

    return BaselineResult(any(rules.values()), rules, detail)
