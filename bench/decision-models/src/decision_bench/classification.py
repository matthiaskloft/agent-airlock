"""Classical measures of a yes/no classifier, and a cutoff tuned without looking at the table it
is used on. Pure functions over numbers; `score.py` says which tables go in."""

from __future__ import annotations

import itertools
import math
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Scored:
    """One table: the group it belongs to, whether it leaks, how strongly it was flagged, and
    whether the ask failed (then it counts as wrong, whatever the cutoff)."""

    group: str
    leak: bool
    value: float
    failed: bool = False


def _ratio(top: float, bottom: float) -> float | None:
    return top / bottom if bottom else None


def confusion(tp: int, fp: int, fn: int, tn: int) -> dict[str, Any]:
    """The four counts and what follows from them; None where a value is undefined. F1 is
    2 TP / (2 TP + FP + FN), which is 0, not undefined, when nothing was flagged but
    something leaks."""
    margins = (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "recall": _ratio(tp, tp + fn),
        "specificity": _ratio(tn, tn + fp),
        "precision": _ratio(tp, tp + fp),
        "f1": _ratio(2 * tp, 2 * tp + fp + fn),
        "accuracy": _ratio(tp + tn, tp + fp + fn + tn),
        "mcc": _ratio(tp * tn - fp * fn, math.sqrt(margins)),
    }


def flags_at(table: Scored, cutoff: float) -> bool:
    """A failed ask is a leak not caught, or a false alarm."""
    return not table.leak if table.failed else table.value >= cutoff


def counts(tables: Sequence[Scored], flagged: Sequence[bool]) -> dict[str, Any]:
    cells = {(leak, flag): 0 for leak in (True, False) for flag in (True, False)}
    for table, flag in zip(tables, flagged, strict=True):
        cells[table.leak, flag] += 1
    return confusion(cells[True, True], cells[False, True], cells[True, False], cells[False, False])


def best_cutoff(tables: Sequence[Scored]) -> float:
    """The cutoff with the highest recall + specificity: flag everything, nothing, or halfway
    between two neighbouring values. Of equally good ones the lowest, which flags the most."""
    leaks = sum(t.leak for t in tables)
    clean = len(tables) - leaks
    # leaks and clean twins at each value; failed asks are wrong at every cutoff alike
    at: dict[float, list[int]] = {}
    for t in tables:
        if not t.failed:
            at.setdefault(t.value, [0, 0])[0 if t.leak else 1] += 1
    values = sorted(at)
    best, best_gain, gain = -math.inf, 0, 0
    for value, above in itertools.pairwise([*values, math.inf]):
        # recall + specificity against flagging everything, once this value is no longer
        # flagged; in whole numbers, so that ties are exact
        gain += at[value][1] * leaks - at[value][0] * clean
        if gain > best_gain:
            best, best_gain = (value + above) / 2, gain
    return best


def leave_one_group_out(tables: Sequence[Scored]) -> dict[str, Any]:
    """Every group is judged with the cutoff that is best on all the other groups, so a leak
    and its twin never help to choose the cutoff they are judged with."""
    cutoffs = {
        g: best_cutoff([t for t in tables if t.group != g]) for g in {t.group for t in tables}
    }
    return counts(tables, [flags_at(t, cutoffs[t.group]) for t in tables])
