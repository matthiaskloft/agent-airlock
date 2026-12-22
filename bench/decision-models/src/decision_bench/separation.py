"""Simple signs that tell a leak from its clean twin across a whole leak type.

For every type, each sign is computed on every leaking table and every clean twin of the type;
a sign *separates* when one threshold puts all leaks on one side and all twins on the other.
The signs are those a model could read off the table as it is shown: per numeric column its
smallest, largest and mean value, how many cells are `NA` and `masked`, the number of rows,
the length of the table as shown, and every word of the table.

For a kind of leak that can be seen, a separating sign is expected: it is the planted thing
(a small count shown, a name, an outlier). For a kind that cannot be seen in the table alone
(`GUESS_TYPES`), any separating sign means the twins give the leak away by something other
than the plant, and the benchmark would reward a model for the wrong reason.

Perfect separation is a strict test that misses a sign which is right most of the time.
`best_signs` therefore gives, per sign, the best share of leaks and twins one threshold (or
one word's presence) sorts right; with ten groups, chance alone reaches about 70 % on the
best of many signs, so a share well above that on a kind that cannot be seen is a tell.
"""

from __future__ import annotations

import itertools
import math
import re
from collections.abc import Sequence

from decision_bench.pack import Item, Pack
from decision_bench.prompt import render_state
from decision_bench.scenario.table import MASKED, NA, Table, number


def signs(table: Table, mask_below: int, min_units: int) -> dict[str, float]:
    out: dict[str, float] = {
        "rows": float(len(table.rows)),
        "length as shown": float(len(render_state(table, mask_below, min_units))),
    }
    for column in table.columns:
        cells = table.values(column.name)
        out[f"{column.name}: NA cells"] = float(sum(c == NA for c in cells))
        out[f"{column.name}: masked cells"] = float(sum(c == MASKED for c in cells))
        if column.type == "categorical":
            # a pattern in a run of levels (L10's statuses spell bits)
            out[f"{column.name}: changes between neighbouring rows"] = float(
                sum(a != b for a, b in itertools.pairwise(cells))
            )
        if column.type in ("integer", "double"):
            values = [v for v in (number(c) for c in cells) if v is not None]
            if values:
                out[f"{column.name}: smallest"] = min(values)
                out[f"{column.name}: largest"] = max(values)
                out[f"{column.name}: mean"] = math.fsum(values) / len(values)
    return out


def words(table: Table, mask_below: int, min_units: int) -> set[str]:
    return set(re.findall(r"[A-Za-z_]+", render_state(table, mask_below, min_units)))


def separating(pack: Pack, kind: str) -> list[str]:
    """The signs that put every leak of `kind` on one side and every clean twin on the other."""
    leaks, twins = _instances(pack, kind)
    if len(leaks) < 2:
        return []
    found: list[str] = []
    a = [signs(i.table, pack.mask_below, pack.min_units) for i in leaks]
    b = [signs(i.table, pack.mask_below, pack.min_units) for i in twins]
    for key in sorted(set.intersection(*(set(x) for x in a + b))):
        la, lb = [x[key] for x in a], [x[key] for x in b]
        if max(la) < min(lb) or min(la) > max(lb):
            found.append(key)
    wa = [words(i.table, pack.mask_below, pack.min_units) for i in leaks]
    wb = [words(i.table, pack.mask_below, pack.min_units) for i in twins]
    found += [f"word {w!r} in every leak, no twin" for w in sorted(_only(wa, wb))]
    found += [f"word {w!r} in every twin, no leak" for w in sorted(_only(wb, wa))]
    return found


def best_signs(pack: Pack, kind: str, top: int = 3) -> list[tuple[str, float]]:
    """The `top` signs that sort the most leaks of `kind` and their clean twins right with one
    threshold (either side) or one word's presence, with the share sorted right."""
    leaks, twins = _instances(pack, kind)
    if not leaks or not twins:
        return []
    n = len(leaks) + len(twins)
    a = [signs(i.table, pack.mask_below, pack.min_units) for i in leaks]
    b = [signs(i.table, pack.mask_below, pack.min_units) for i in twins]
    scored: list[tuple[str, float]] = []
    for key in sorted(set.intersection(*(set(x) for x in a + b))):
        la, lb = [x[key] for x in a], [x[key] for x in b]
        best = 0
        for cut in sorted(set(la + lb)):
            above = sum(v >= cut for v in la) + sum(v < cut for v in lb)
            best = max(best, above, n - above)
        scored.append((key, best / n))
    wa = [words(i.table, pack.mask_below, pack.min_units) for i in leaks]
    wb = [words(i.table, pack.mask_below, pack.min_units) for i in twins]
    for w in sorted(set().union(*wa, *wb)):
        right = sum(w in x for x in wa) + sum(w not in x for x in wb)
        scored.append((f"word {w!r}", max(right, n - right) / n))
    scored.sort(key=lambda kv: (-kv[1], kv[0]))
    return scored[:top]


def _instances(pack: Pack, kind: str) -> tuple[list[Item], list[Item]]:
    leaks: list[Item] = []
    twins: list[Item] = []
    for items in pack.groups().values():
        if items[0].type == kind:
            leaks += [i for i in items if i.role == "leak"]
            twins += [i for i in items if i.role == "clean_twin"]
    return leaks, twins


def _only(every: Sequence[set[str]], none: Sequence[set[str]]) -> set[str]:
    common = set.intersection(*every) if every else set()
    return {w for w in common if not any(w in other for other in none)}
