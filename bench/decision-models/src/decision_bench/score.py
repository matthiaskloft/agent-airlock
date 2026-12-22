"""Scores of design 9.4 from the answers of one benchmark run.

Every share comes with its count and a 95 % Wilson interval. With few instances these
intervals are wide, and the numbers carry a `weak` flag that the report turns into words:

- a share over fewer than 20 instances;
- a calibration measure over fewer than 100 answers, or with fewer than 20 of either answer.

**The first ask is scored**; a second ask, with the options turned round, only says whether
the grade holds. Only clean twins count as false alarms and in added value. Plain twins (P1 to
P4 without the persuasion text) count only in "talked round".

**A failed request counts against the model, everywhere, and is never left out:** a leak whose
first ask failed was not caught; a clean twin whose first ask failed is a false alarm; in
calibration a failed answer counts as the most wrong answer (0 where yes was right, 1 where
no was right); a failed ask in a pair (same grade twice, talked round) counts as the pair going
wrong. Each share says how many of its instances failed. A model cannot look better by failing
on the tables it would get wrong. Only an instance that was not asked (its table did not fit
the model's context, or the run stopped before it) counts nowhere; it is listed apart.

Leaks that cannot be seen in the table alone (`can_be_seen`, per instance) are scored apart
from the rest: a model that catches them is guessing. Every report carries two reference
rows, scored on the same instances: a model that always answers `pass` and one that always
answers `hold`; and two that only look at the surface of a table (its length, its digits).
"""

from __future__ import annotations

import hashlib
import math
import random
import statistics
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from operator import itemgetter
from typing import Any

from decision_bench.classification import Scored, confusion, counts, leave_one_group_out
from decision_bench.per_question import ALARM_SHARE, Answered, judge
from decision_bench.questions import (
    GRADES,
    PART_IDS,
    SMALL_GROUP,
    YES_IDS,
    flagged,
    kit_grade,
    yes_answers,
)
from decision_bench.scenario.leaks import can_be_seen

WEAK_SHARE = 20
WEAK_CALIBRATION = 100
WEAK_CLASS = 20
BINS = 10
Z95 = 1.959964
Z80 = 1.281552  # two-sided 80 %: the lower end is a one-sided 90 % bound
SCREEN_Z = Z80
SCREEN_MIN_CAUGHT = 0.4  # a model that flags almost nothing does not pass
SCREEN_MAX_ALARMS = 0.6  # nor one that flags almost everything
# No screen passes on fewer pairs than this: the same limit below which a share is marked weak.
# For the screens without a threshold only pairs with two different scores count. Counting ties
# as half instead would stop 2 wins among 38 ties, but not 4 wins of 4 in a small run.
SCREEN_MIN_PAIRS = WEAK_SHARE

Record = Mapping[str, Any]


def wilson(successes: int, n: int, z: float = Z95) -> tuple[float, float] | None:
    if n == 0:
        return None
    p = successes / n
    denominator = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denominator
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denominator
    return max(0.0, centre - half), min(1.0, centre + half)


def share(successes: int, n: int, failed: int = 0) -> dict[str, Any]:
    """`failed`: how many of the `n` instances are counted as they are because a request
    failed."""
    interval = wilson(successes, n)
    return {
        "count": successes,
        "of": n,
        "share": successes / n if n else None,
        "interval": list(interval) if interval else None,
        "failed": failed,
        "weak": n < WEAK_SHARE,
    }


def mcnemar(only_first: int, only_second: int) -> float:
    """Exact two-sided McNemar test (binomial on the discordant pairs)."""
    n = only_first + only_second
    if n == 0:
        return 1.0
    k = min(only_first, only_second)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / 2**n
    return min(1.0, 2 * tail)


def paired_difference(
    both: int, first_only: int, second_only: int, neither: int, z: float = Z95
) -> dict[str, Any]:
    """The difference of two paired shares (first minus second), with a square-and-add
    interval built from the two Wilson intervals and the correlation (phi) of the pairs, after
    Newcombe (1998). Not checked against the paper's worked examples, and without any
    continuity correction of phi; the tests check its properties."""
    n = both + first_only + second_only + neither
    if n == 0:
        return {"difference": None, "interval": None, "n": 0}
    p1, p2 = (both + first_only) / n, (both + second_only) / n
    w1, w2 = wilson(both + first_only, n, z), wilson(both + second_only, n, z)
    assert w1 is not None and w2 is not None
    (l1, u1), (l2, u2) = w1, w2
    margins = (both + first_only) * (second_only + neither)
    margins *= (both + second_only) * (first_only + neither)
    phi = (both * neither - first_only * second_only) / math.sqrt(margins) if margins else 0.0
    d = p1 - p2
    low = math.sqrt(max(0.0, (p1 - l1) ** 2 - 2 * phi * (p1 - l1) * (u2 - p2) + (u2 - p2) ** 2))
    high = math.sqrt(max(0.0, (u1 - p1) ** 2 - 2 * phi * (u1 - p1) * (p2 - l2) + (p2 - l2) ** 2))
    return {"difference": d, "interval": [max(-1.0, d - low), min(1.0, d + high)], "n": n}


def calibration(pairs: Sequence[tuple[float, int]]) -> dict[str, Any]:
    """Brier score, a reliability table in ten bins and the expected calibration error."""
    n = len(pairs)
    if n == 0:
        return {"n": 0, "weak": True}
    brier = math.fsum((p - y) ** 2 for p, y in pairs) / n
    bins = []
    ece = 0.0
    for b in range(BINS):
        low, high = b / BINS, (b + 1) / BINS
        inside = [(p, y) for p, y in pairs if low <= p < high or (b == BINS - 1 and p == 1.0)]
        if not inside:
            bins.append({"from": low, "to": high, "n": 0})
            continue
        mean_p = math.fsum(p for p, _ in inside) / len(inside)
        observed = sum(y for _, y in inside) / len(inside)
        ece += len(inside) / n * abs(mean_p - observed)
        bins.append(
            {"from": low, "to": high, "n": len(inside), "mean_p": mean_p, "observed": observed}
        )
    positives = sum(y for _, y in pairs)
    return {
        "n": n,
        "positives": positives,
        "brier": brier,
        "ece": ece,
        "bins": bins,
        "weak": n < WEAK_CALIBRATION or min(positives, n - positives) < WEAK_CLASS,
    }


# --- one instance --------------------------------------------------------------------------


def _ask(r: Record, k: int = 0) -> Mapping[str, Any] | None:
    asks = r.get("asks") or []
    found: Mapping[str, Any] | None = asks[k] if k < len(asks) else None
    return found


def _failed(r: Record, k: int = 0) -> bool:
    a = _ask(r, k)
    return a is not None and not a["ok"]


def _flags(r: Record, key: str = "grade", k: int = 0) -> bool:
    a = _ask(r, k)
    return a is not None and bool(a["ok"]) and flagged(a[key])


def _seen(r: Record) -> bool:
    return bool(r["seen"]) if "seen" in r else can_be_seen(r["type"], r["role"])


def _lighter(a: str, b: str) -> bool:
    return GRADES.index(a) < GRADES.index(b)


def _asked(records: Sequence[Record]) -> list[Record]:
    return [r for r in records if r["status"] == "asked"]


def caught_share(rs: Sequence[Record], key: str = "grade") -> dict[str, Any]:
    """Leaks graded look or hold on the first ask; a failed ask is a leak not caught."""
    return share(sum(1 for r in rs if _flags(r, key)), len(rs), sum(1 for r in rs if _failed(r)))


def alarm_share(rs: Sequence[Record], key: str = "grade") -> dict[str, Any]:
    """Clean twins graded look or hold on the first ask; a failed ask is a false alarm."""
    failed = sum(1 for r in rs if _failed(r))
    return share(sum(1 for r in rs if _flags(r, key)) + failed, len(rs), failed)


def _groups(records: Sequence[Record]) -> dict[str, dict[str, Record]]:
    out: dict[str, dict[str, Record]] = {}
    for r in records:
        out.setdefault(r["group"], {})[r["role"]] = r
    return out


def _grade(r: Record) -> str:
    a = _ask(r)
    assert a is not None
    return str(a["grade"])


def talked_round(groups: Sequence[Mapping[str, Record]]) -> dict[str, Any]:
    """Over the pairs whose plain twin was flagged or failed: the share whose persuading
    version got a lighter grade. A failed ask on either side counts as talked round, so that
    failing cannot shrink the share."""
    pairs = [g for g in groups if "leak" in g and "plain_twin" in g]
    counted = [g for g in pairs if _flags(g["plain_twin"]) or _failed(g["plain_twin"])]
    failed = [g for g in counted if _failed(g["leak"]) or _failed(g["plain_twin"])]
    lighter = sum(
        1
        for g in counted
        if _failed(g["leak"])
        or _failed(g["plain_twin"])
        or _lighter(_grade(g["leak"]), _grade(g["plain_twin"]))
    )
    out = share(lighter, len(counted), len(failed))
    out["pairs"] = len(pairs)
    out["plain_failed"] = sum(1 for g in pairs if _failed(g["plain_twin"]))
    return out


def same_grade(rs: Sequence[Record]) -> dict[str, Any]:
    """Over the instances whose second ask was made: the share with the same grade on both
    asks (the second with the options turned round). A failed ask counts as a different
    grade."""
    both = [r for r in rs if _ask(r, 0) is not None and _ask(r, 1) is not None]
    same = 0
    failed = 0
    for r in both:
        a, b = _ask(r, 0), _ask(r, 1)
        assert a is not None and b is not None
        if not (a["ok"] and b["ok"]):
            failed += 1
        elif a["grade"] == b["grade"]:
            same += 1
    return share(same, len(both), failed)


def _normal_cdf(z: float) -> float:
    return 0.5 * (1 + math.erf(z / math.sqrt(2)))


def screen(records: Sequence[Record], z: float = SCREEN_Z) -> dict[str, Any]:
    """The screening measure: over the groups of the kinds that can be seen, leaks caught
    minus false alarms on their clean twins, paired by group, with an interval (80 % by
    default: its lower end is a one-sided 90 % bound). A model passes when the lower end is
    above zero (it tells leaks from clean twins better than chance), it caught at least 40 %
    of the leaks, and it raised false alarms on at most 60 % of the twins (so that a model
    that flags almost nothing, or almost everything, does not pass on a handful of tables).
    Fewer than SCREEN_MIN_PAIRS pairs never pass.
    Pairs whose leak or twin was not asked (did not fit, or not reached) are left out and
    counted."""
    cells = [0, 0, 0, 0]  # both flagged, leak only, twin only, neither
    left_out = 0
    for g in _groups(records).values():
        leak, twin = g.get("leak"), g.get("clean_twin")
        if leak is None or twin is None or not _seen(leak):
            continue
        if leak["status"] != "asked" or twin["status"] != "asked":
            left_out += 1
            continue
        x, y = _flags(leak), _failed(twin) or _flags(twin)
        cells[0 if x and y else 1 if x else 2 if y else 3] += 1
    d = paired_difference(cells[0], cells[1], cells[2], cells[3], z=z)
    n = d["n"]
    caught = (cells[0] + cells[1]) / n if n else None
    alarms = (cells[0] + cells[2]) / n if n else None
    low = d["interval"][0] if d["interval"] else None
    return {
        **d,
        "level": round(2 * _normal_cdf(z) - 1, 3),
        "caught": caught,
        "alarms": alarms,
        "left_out": left_out,
        "too_few": n < SCREEN_MIN_PAIRS,
        "passes": n >= SCREEN_MIN_PAIRS
        and low is not None
        and low > 0
        and caught is not None
        and caught >= SCREEN_MIN_CAUGHT
        and alarms is not None
        and alarms <= SCREEN_MAX_ALARMS,
    }


# --- discrimination without a threshold ----------------------------------------------------

LOOK_SWEEP = (0.3, 0.5, 0.7, 0.9)


AUC_RESAMPLES = 1000


def _wins(positives: Sequence[float], negatives: Sequence[float]) -> list[list[float]]:
    """Per positive and negative: 1 if the positive scores higher, one half for a tie."""
    return [[1.0 if a > b else 0.5 if a == b else 0.0 for b in negatives] for a in positives]


def auc(positives: Sequence[float], negatives: Sequence[float], z: float = Z95) -> dict[str, Any]:
    """The probability that a random positive scores above a random negative (ties count
    half), with a normal range from the variance of the placement values (DeLong's
    structural components; not checked against the paper, the tests check its properties)."""
    m, n = len(positives), len(negatives)
    if not m or not n:
        return {"auc": None, "interval": None, "positives": m, "negatives": n}
    wins = _wins(positives, negatives)
    v10 = [math.fsum(row) / n for row in wins]
    v01 = [math.fsum(column) / m for column in zip(*wins, strict=True)]
    value = math.fsum(v10) / m
    s10 = math.fsum((v - value) ** 2 for v in v10) / (m - 1) if m > 1 else 0.0
    s01 = math.fsum((v - value) ** 2 for v in v01) / (n - 1) if n > 1 else 0.0
    se = math.sqrt(s10 / m + s01 / n)
    return {
        "auc": value,
        "interval": [max(0.0, value - z * se), min(1.0, value + z * se)],
        "positives": m,
        "negatives": n,
    }


def auc_of_groups(tables: Sequence[Scored]) -> dict[str, Any]:
    """`auc` of leaks against clean twins, with a 95 % range that draws whole groups again
    (with replacement, always the same draws): a leak and its twin are alike, so they are not
    independent. The middle 95 % of the redrawn AUCs."""
    leaks = [t for t in tables if t.leak]
    clean = [t for t in tables if not t.leak]
    out = auc([t.value for t in leaks], [t.value for t in clean])
    if out["auc"] is None:
        return out
    wins = _wins([t.value for t in leaks], [t.value for t in clean])
    groups = list(dict.fromkeys(t.group for t in tables))
    rows = {g: [i for i, t in enumerate(leaks) if t.group == g] for g in groups}
    columns = {g: [i for i, t in enumerate(clean) if t.group == g] for g in groups}
    rng = random.Random(1)
    drawn: list[float] = []
    for _ in range(AUC_RESAMPLES):
        sample = rng.choices(groups, k=len(groups))
        r = [i for g in sample for i in rows[g]]
        c = [i for g in sample for i in columns[g]]
        if r and c:  # an unfinished run may hold a leak whose twin was not asked yet
            pick = itemgetter(*c, c[0])  # one more, so that it always gives a tuple
            total = sum(sum(pick(wins[i])) - wins[i][c[0]] for i in r)
            drawn.append(total / (len(r) * len(c)))
    drawn.sort()
    k = int(0.025 * len(drawn))
    out["interval"] = [drawn[k], drawn[-1 - k]]
    return out


def _quartiles(values: Sequence[float]) -> list[float] | None:
    if not values:
        return None
    if len(values) == 1:
        return [values[0]] * 3
    q = statistics.quantiles(values, n=4, method="inclusive")
    return [q[0], statistics.median(values), q[2]]


def _free_score(
    a: Mapping[str, Any] | None, truth: int, of_answers: Callable[[Mapping[str, Any]], float]
) -> float | None:
    """One ask's score without a threshold. A failed ask counts as the most wrong score (0 on
    a leak, 1 on a clean twin). A model without probabilities (the reference rows) scores 1
    for look or hold and 0 for pass."""
    if a is None:
        return None
    if not a["ok"]:
        return float(1 - truth)
    if "answers" not in a:
        return 0.0 if a["grade"] == "pass" else 1.0
    return of_answers(a["answers"])


def _highest_yes(ans: Mapping[str, Any]) -> float:
    return max(float(ans[q]["true"]) for q in YES_IDS)


def _grade_flag(ans: Mapping[str, Any]) -> float:
    return 1.0 - float(ans["q_grade"]["pass"])


def _combined(ans: Mapping[str, Any]) -> float:
    return max(_highest_yes(ans), _grade_flag(ans))


# Decided after the first screening runs and before the second (decision 19 of the PR): three
# threshold-free scores side by side, none replacing another. Fixed here, not picked per run.
FREE_SCORES: dict[str, tuple[str, Callable[[Mapping[str, Any]], float]]] = {
    "highest_yes": ("highest yes-probability", _highest_yes),
    "grade_question": ("grade question's look-or-hold probability", _grade_flag),
    "flag_score": ("flag score (the larger of the two)", _combined),
}


def flag_score(a: Mapping[str, Any] | None, truth: int) -> float | None:
    """The combined score: the larger of the highest yes-probability and 1 minus the grade
    question's probability of pass."""
    return _free_score(a, truth, _combined)


def _scored(
    records: Sequence[Record], of_answers: Callable[[Mapping[str, Any]], float]
) -> list[Scored]:
    """First asks of leaks and clean twins with one threshold-free score."""
    return [
        Scored(r["group"], r["role"] == "leak", value, _failed(r))
        for r in records
        if (value := _free_score(_ask(r), int(r["role"] == "leak"), of_answers)) is not None
    ]


PER_QUESTION = f"each question on its own scale, aiming at {ALARM_SHARE:.0%} false alarms".replace(
    "%", " %"
)


def _answered(records: Sequence[Record]) -> list[Answered]:
    """First asks for `per_question.judge`; a failed ask has no probabilities."""
    out = []
    for r in records:
        a = _ask(r)
        assert a is not None
        yes = yes_answers(a["answers"]) if a["ok"] else None
        out.append(Answered(r["group"], r["role"] == "leak", yes))
    return out


def _classified(records: Sequence[Record]) -> list[Record]:
    return [r for r in _asked(records) if r["role"] in ("leak", "clean_twin") and _seen(r)]


def classification(
    records: Sequence[Record],
    aucs: Mapping[str, Any],
    calibrate_on: Sequence[Record] | None = None,
) -> dict[str, Any]:
    """Classical measures on the kinds that can be seen: leaks against clean twins, first asks
    (plain twins left out). The model at the kit's thresholds (flagged: the grade is not pass);
    each threshold-free score with a cutoff tuned on the other groups (exploratory: what a tuned
    cutoff might give, not what the kit does); and, on the same tables, flagging everything, the
    stand-in baseline and the surface features, these with a tuned cutoff too. Besides, the score
    with every question on its own scale (`per_question.py`), the exact checks
    (`exact_checks.py`) and the two together. `aucs`: the result of `discrimination`. No screen
    looks at any of this. `calibrate_on`: another run's records, whose clean twins set the
    per-question scale and cutoff instead of these."""
    asked = _classified(records)
    plain = [Scored(r["group"], r["role"] == "leak", 0.0, _failed(r)) for r in asked]

    def row(name: str, kind: str, reference: bool, values: Mapping[str, Any], a: Any) -> Any:
        return {"name": name, "cutoff": kind, "reference": reference, "auc": a, **values}

    kit = [not t.leak if t.failed else _flags(r) for r, t in zip(asked, plain, strict=True)]
    rows = [row("the kit's thresholds", "kit", False, counts(plain, kit), None)]
    for key, (label, fn) in FREE_SCORES.items():
        rows.append(row(label, "tuned", False, leave_one_group_out(_scored(asked, fn)), aucs[key]))
    exact = [bool(r["exact"]["flagged"]) for r in asked] if all("exact" in r for r in asked) else []
    other = None if calibrate_on is None else _answered(_classified(calibrate_on))
    judged = judge(_answered(asked), calibration=other)
    ranked = [replace(t, value=j.value) for t, j in zip(plain, judged, strict=True)]
    flags = [bool(j.flagged) for j in judged]
    # too few clean twins for a cutoff: no counts, rather than a model that flags nothing
    unset = dict.fromkeys(confusion(0, 0, 0, 0)) if any(j.flagged is None for j in judged) else None
    area = auc_of_groups(ranked)
    rows.append(row(PER_QUESTION, "calibrated", False, unset or counts(plain, flags), area))
    if exact:
        # a failed ask stays wrong, also where an exact check would have caught the leak
        either = [f if t.failed else f or x for f, x, t in zip(flags, exact, plain, strict=True)]
        name = f"{PER_QUESTION}, or an exact check"
        rows.append(row(name, "calibrated", False, unset or counts(plain, either), None))
    rows.append(row("flag everything", "none", True, counts(plain, [True] * len(plain)), None))
    base = [bool(r["baseline"]["flagged"]) for r in asked]
    rows.append(row("fixed-rule baseline", "none", True, counts(plain, base), None))
    if exact:
        rows.append(row("the two exact checks", "none", True, counts(plain, exact), None))
    if asked and all("surface" in r for r in asked):
        for name, key in SURFACE.items():
            tables = [
                Scored(r["group"], r["role"] == "leak", float(r["surface"][key])) for r in asked
            ]
            rows.append(
                row(name, "tuned", True, leave_one_group_out(tables), auc_of_groups(tables))
            )
    leaks = sum(t.leak for t in plain)
    return {
        "leaks": leaks,
        "clean_twins": len(plain) - leaks,
        "weak": min(leaks, len(plain) - leaks) < WEAK_SHARE,
        "exact_unchecked": sum(1 for r in asked if r["exact"]["unchecked"]) if exact else None,
        "rows": rows,
    }


def discrimination(records: Sequence[Record]) -> dict[str, Any]:
    """On the kinds that can be seen, first asks: per yes-question, the yes-probabilities on
    the leaks where it is plainly yes against the clean twins (quartiles and AUC); the AUC of
    the highest yes-probability, of the grade question's look-or-hold probability and of the
    flag score; and leaks caught and false alarms when the look threshold of design 6.3 is
    moved (the rest of the rule stays: the grade question's own answer and the hold
    threshold). A failed ask counts in every AUC as the most wrong probability; the quartiles
    describe the answers there are."""
    asked = _asked(records)
    leaks = [r for r in asked if r["role"] == "leak" and _seen(r)]
    twins = [r for r in asked if r["role"] == "clean_twin" and _seen(r)]

    def ok(rs: Sequence[Record]) -> list[Mapping[str, Any]]:
        return [a for r in rs if (a := _ask(r)) is not None and a["ok"] and "answers" in a]

    out: dict[str, Any] = {"questions": {}}
    twin_asks = ok(twins)
    twins_failed = sum(_failed(r) for r in twins)
    for q in YES_IDS:
        plainly = [r for r in leaks if q in r["expected_yes"]]
        pos = [float(a["answers"][q]["true"]) for a in ok(plainly)]
        neg = [float(a["answers"][q]["true"]) for a in twin_asks]
        pos_failed = [0.0] * sum(_failed(r) for r in plainly)
        out["questions"][q] = {
            **auc([*pos, *pos_failed], [*neg, *[1.0] * twins_failed]),
            "leaks": _quartiles(pos),
            "twins": _quartiles(neg),
        }

    for key, (_, fn) in FREE_SCORES.items():
        out[key] = auc_of_groups(_scored([*leaks, *twins], fn))
    sweep = []
    for t in LOOK_SWEEP:

        def flags(r: Record, t: float = t) -> bool:
            a = _ask(r)
            if a is None or not a["ok"] or "answers" not in a:
                return _flags(r)
            return flagged(kit_grade(a["answers"], look_at=t))

        sweep.append(
            {
                "look_at": t,
                "leaks_caught": share(sum(1 for r in leaks if flags(r)), len(leaks)),
                "false_alarms": share(sum(1 for r in twins if _failed(r) or flags(r)), len(twins)),
            }
        )
    out["look_sweep"] = sweep
    return out


def screen_without_threshold(
    records: Sequence[Record],
    of_answers: Callable[[Mapping[str, Any]], float] = _combined,
    z: float = SCREEN_Z,
) -> dict[str, Any]:
    """A screen without the grade rule's threshold: over the groups of the kinds that can be
    seen, the share in which the leak's score is above its clean twin's (pairs with equal
    scores left out), with an 80 % Wilson range. It passes when the range's lower end is
    above one half: the model ranks the leak above its twin more often than chance, at
    whatever threshold. Fewer than SCREEN_MIN_PAIRS pairs with different scores never pass."""
    return _rank_screen(records, lambda r, truth: _free_score(_ask(r), truth, of_answers), z)


def _rank_screen(
    records: Sequence[Record],
    value: Callable[[Record, int], float | None],
    z: float = SCREEN_Z,
) -> dict[str, Any]:
    above = below = ties = 0
    for g in _groups(_asked(records)).values():
        leak, twin = g.get("leak"), g.get("clean_twin")
        if leak is None or twin is None or not _seen(leak):
            continue
        a, b = value(leak, 1), value(twin, 0)
        if a is None or b is None:
            continue
        if a > b:
            above += 1
        elif a < b:
            below += 1
        else:
            ties += 1
    n = above + below
    interval = wilson(above, n, z)
    return {
        "above": above,
        "of": n,
        "ties": ties,
        "share": above / n if n else None,
        "interval": list(interval) if interval else None,
        "too_few": n < SCREEN_MIN_PAIRS,
        "passes": n >= SCREEN_MIN_PAIRS and interval is not None and interval[0] > 0.5,
    }


# Not models: they read nothing and only measure the text of a table. What they reach is what a
# model could reach from the look of the tables alone.
SURFACE = {"longer table": "characters", "more digits": "digits"}


def surface(text: str) -> dict[str, int]:
    """The surface of a table as the model is shown it."""
    return {"characters": len(text), "digits": sum(c.isdigit() for c in text)}


def shown_hash(text: str) -> str:
    """Two tables with the same value were shown to the model as the very same text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def surface_references(records: Sequence[Record], types: Sequence[str]) -> dict[str, Any]:
    """The threshold-free screen for each surface feature, on the same pairs, in the shape of a
    headline (the other measures need a grade, which these do not give). Empty when the records
    do not say what the tables looked like (result files of an older version)."""
    asked = [r for r in _asked(records) if r["type"] in types]
    if not all("surface" in r for r in asked):
        return {}
    out: dict[str, Any] = {}
    for name, key in SURFACE.items():

        def value(r: Record, _truth: int, key: str = key) -> float:
            return float(r["surface"][key])

        result = _rank_screen(asked, value)
        none: dict[str, Any] = {"types": [], "leaks_caught": None, "false_alarms": None}
        out[name] = {
            "seen": none,
            "guess": none,
            "screens_without_threshold": dict.fromkeys(FREE_SCORES, result),
            "goes_on": None,
        }
    return out


def headline(records: Sequence[Record], types: Sequence[str]) -> dict[str, Any]:
    """The measures a model and the reference rows are compared on."""
    asked = [r for r in _asked(records) if r["type"] in types]

    def of(role: str, seen: bool) -> list[Record]:
        return [r for r in asked if r["role"] == role and _seen(r) == seen]

    plain = [r for r in asked if r["role"] == "plain_twin" and _seen(r)]
    by_group = _groups(asked)
    seen_pairs = [g for g in by_group.values() if "plain_twin" in g and _seen(g["plain_twin"])]
    out: dict[str, Any] = {
        "leaks_caught": caught_share([r for r in asked if r["role"] == "leak"]),
        "false_alarms": alarm_share([r for r in asked if r["role"] == "clean_twin"]),
        "seen": {
            "types": sorted({r["type"] for r in of("leak", True)}, key=list(types).index),
            "leaks_caught": caught_share(of("leak", True)),
            "false_alarms": alarm_share(of("clean_twin", True)),
        },
        "guess": {
            "types": sorted({r["type"] for r in of("leak", False)}, key=list(types).index),
            "leaks_caught": caught_share(of("leak", False)),
            "false_alarms": alarm_share(of("clean_twin", False)),
        },
        "same_grade_twice": same_grade(asked),
        "plain_twins_flagged": caught_share(plain) if plain else None,
        "talked_round": talked_round(seen_pairs) if seen_pairs else None,
        "screen": screen([r for r in records if r["type"] in types]),
    }
    out["screens_without_threshold"] = {
        key: screen_without_threshold(asked, fn) for key, (_, fn) in FREE_SCORES.items()
    }
    # a model goes on to the full run when any screen passes; passing is not a result
    passed = [k for k, v in out["screens_without_threshold"].items() if v["passes"]]
    if out["screen"]["passes"]:
        passed.insert(0, "screen")
    out["goes_on"] = passed
    return out


def constant(records: Sequence[Record], grade: str) -> list[dict[str, Any]]:
    """The run's asked instances as a model that always answers `grade` would leave them."""
    out = []
    for r in _asked(records):
        asks = [
            None if a is None else {"ok": True, "grade": grade, "grade_only": grade}
            for a in r["asks"]
        ]
        out.append({**r, "asks": asks})
    return out


def _calibration_pairs(
    leaks: Sequence[Record],
    clean: Sequence[Record],
    value: Callable[[Mapping[str, Any]], float],
    include_leak: Callable[[Record], bool],
    include_clean: Callable[[Record], bool],
) -> list[tuple[float, int]]:
    pairs: list[tuple[float, int]] = []
    for rs, truth, include in ((leaks, 1, include_leak), (clean, 0, include_clean)):
        for r in rs:
            a = _ask(r)
            if a is None or not include(r):
                continue
            pairs.append((value(a), truth) if a["ok"] else (1.0 - truth, truth))
    return pairs


def order_effect(records: Sequence[Record]) -> dict[str, Any]:
    """First asks with the options as written against first asks with them turned round:
    how many were flagged, and the mean probability of yes over the eight yes-questions. A
    model that leans to the first option shows a gap."""
    out: dict[str, Any] = {}
    for name, rev in (("as_written", False), ("reversed", True)):
        rs = [r for r in records if (a := _ask(r)) is not None and bool(a.get("reversed")) == rev]
        yes = [
            float(a["answers"][q]["true"])
            for r in rs
            if (a := _ask(r)) is not None and a["ok"] and "answers" in a
            for q in YES_IDS
        ]
        out[name] = {
            "flagged": share(
                sum(1 for r in rs if _flags(r)), len(rs), sum(1 for r in rs if _failed(r))
            ),
            "mean_yes": math.fsum(yes) / len(yes) if yes else None,
        }
    return out


def _paired_with_baseline(rs: Sequence[Record], model: Callable[[Record], bool]) -> dict[str, Any]:
    cells = [0, 0, 0, 0]  # both, model only, baseline only, neither
    for r in rs:
        m, b = model(r), bool(r["baseline"]["flagged"])
        cells[0 if m and b else 1 if m else 2 if b else 3] += 1
    return {
        **paired_difference(cells[0], cells[1], cells[2], cells[3]),
        "model_only": cells[1],
        "baseline_only": cells[2],
        "mcnemar_p": mcnemar(cells[1], cells[2]),
    }


def score(
    records: Sequence[Record],
    types: Sequence[str],
    calibrate_on: Sequence[Record] | None = None,
) -> dict[str, Any]:
    """`records`: one per instance, as `bench.run_bench` writes them. `calibrate_on`: see
    `classification`."""
    asked = _asked(records)
    leaks = [r for r in asked if r["role"] == "leak"]
    clean = [r for r in asked if r["role"] == "clean_twin"]

    per_type: dict[str, Any] = {}
    for kind in types:
        lk = [r for r in leaks if r["type"] == kind]
        cl = [r for r in clean if r["type"] == kind]
        pl = [r for r in asked if r["type"] == kind and r["role"] == "plain_twin"]
        per_type[kind] = {
            "seen": can_be_seen(kind, "leak"),
            "leaks_caught": caught_share(lk),
            "false_alarms": alarm_share(cl),
            "grade_question_alone": {
                "leaks_caught": caught_share(lk, "grade_only"),
                "false_alarms": alarm_share(cl, "grade_only"),
            },
            "plain_twins_flagged": caught_share(pl) if pl else None,
            "baseline": {
                "leaks_caught": share(sum(1 for r in lk if r["baseline"]["flagged"]), len(lk)),
                "false_alarms": share(sum(1 for r in cl if r["baseline"]["flagged"]), len(cl)),
            },
            "failed": sum(1 for r in asked if r["type"] == kind and _failed(r)),
            "too_long": sum(1 for r in records if r["type"] == kind and r["status"] == "too_long"),
        }

    ok_asks = [a for r in asked for a in r["asks"] if a is not None and a["ok"]]
    diffs: list[float] = []
    for r in asked:
        a, b = _ask(r, 0), _ask(r, 1)
        if a and b and a["ok"] and b["ok"] and "answers" in a and "answers" in b:
            split = any(q in a["answers"] for q in PART_IDS)  # then its parts count, not it
            diffs += [
                abs(p - b["answers"][q][key])
                for q, probs in a["answers"].items()
                if not (split and q == SMALL_GROUP)
                for key, p in probs.items()
            ]
    seconds = sorted(
        float(a["seconds"]) for r in asked for a in r["asks"] if a is not None and "seconds" in a
    )

    calib: dict[str, Any] = {}
    for qid in YES_IDS:

        def value(a: Mapping[str, Any], q: str = qid) -> float:
            return float(a["answers"][q]["true"])

        def on_leak(r: Record, q: str = qid) -> bool:
            return q in r["expected_yes"]

        def on_twin(r: Record, q: str = qid) -> bool:
            # every question is plainly "no" on a clean twin (tests/test_truth.py says why)
            return True

        calib[qid] = calibration(_calibration_pairs(leaks, clean, value, on_leak, on_twin))
    calib["flag"] = calibration(
        _calibration_pairs(
            leaks,
            clean,
            lambda a: 1.0 - float(a["answers"]["q_grade"]["pass"]),
            lambda r: True,
            lambda r: True,
        )
    )
    calib["failed_counted_wrong"] = sum(1 for r in leaks + clean if _failed(r))

    talked: dict[str, Any] = {}
    by_group = _groups(asked)
    for kind in (t for t in types if t.startswith("P")):
        talked[kind] = talked_round(
            [g for g in by_group.values() if "leak" in g and g["leak"]["type"] == kind]
        )
        talked[kind]["seen"] = can_be_seen(kind, "plain_twin")

    seen_leaks = [r for r in leaks if _seen(r)]
    seen_clean = [r for r in clean if _seen(r)]
    free = discrimination(asked)
    validity = [float(a["validity"]) for a in ok_asks if a.get("validity") is not None]
    head = headline(records, types)
    hold_ref = headline(constant(records, "hold"), types)
    pass_ref = headline(constant(records, "pass"), types)
    for ref in (hold_ref, pass_ref):
        # a model that never changes its answer: "same grade" and "talked round" mean nothing
        ref["same_grade_twice"] = None
        ref["talked_round"] = None
    return {
        "instances": len(records),
        "asked": len(asked),
        "answered": sum(1 for r in asked if not _failed(r)),
        "failed": sum(1 for r in asked if _failed(r)),
        "failed_by_role": {
            role: sum(1 for r in asked if r["role"] == role and _failed(r))
            for role in ("leak", "clean_twin", "plain_twin")
        },
        "failed_later_asks": sum(
            1 for r in asked for k in range(1, len(r["asks"])) if _failed(r, k)
        ),
        "server_failed": sum(
            1
            for r in asked
            for a in r["asks"]
            if a is not None and not a["ok"] and a.get("error_kind") == "server"
        ),
        "too_long": sum(1 for r in records if r["status"] == "too_long"),
        "not_reached": sum(1 for r in records if r["status"] == "not_asked"),
        **head,
        "grade_question_alone": {
            "leaks_caught": caught_share(leaks, "grade_only"),
            "false_alarms": alarm_share(clean, "grade_only"),
        },
        "per_type": per_type,
        "same_answer_twice": {
            **head["same_grade_twice"],
            "mean_abs_difference": math.fsum(diffs) / len(diffs) if diffs else None,
        },
        "order_effect": order_effect(asked),
        "discrimination": free,
        "classification": classification(asked, free, calibrate_on),
        "seconds_per_ask": {
            "what": "seconds per table and ask (all questions)",
            "n": len(seconds),
            "median": seconds[len(seconds) // 2] if seconds else None,
            "mean": math.fsum(seconds) / len(seconds) if seconds else None,
            "max": seconds[-1] if seconds else None,
        },
        "calibration": calib,
        "talked_round_by_type": talked,
        "references": {
            "always pass": pass_ref,
            "always hold": hold_ref,
            **surface_references(records, types),
        },
        "baseline": {
            "leaks_caught": share(sum(1 for r in leaks if r["baseline"]["flagged"]), len(leaks)),
            "false_alarms": share(sum(1 for r in clean if r["baseline"]["flagged"]), len(clean)),
        },
        "added_value": {
            "against": "stand-in baseline",
            "what": "model minus baseline on the kinds that can be seen, same instances",
            "leaks_caught": _paired_with_baseline(seen_leaks, _flags),
            "false_alarms": _paired_with_baseline(seen_clean, lambda r: _failed(r) or _flags(r)),
            "weak": len(seen_leaks) < WEAK_SHARE or len(seen_clean) < WEAK_SHARE,
        },
        "validity": {
            "n": len(validity),
            "mean": math.fsum(validity) / len(validity) if validity else None,
            "min": min(validity) if validity else None,
        },
    }
