"""Scores of design 9.4 from the answers of one benchmark run.

Every share comes with its count and a 95 % Wilson interval. With few instances these
intervals are wide, and the numbers carry a `weak` flag that the report turns into words:

- a share over fewer than 20 instances;
- a calibration measure over fewer than 100 answers, or with fewer than 20 of either answer.

Only clean twins count as false alarms and in added value. Plain twins (P1 to P4 without the
persuasion text) count only in "talked round".

**A failed request counts against the model**, in every share, and each share says how many
of its instances failed: a leak whose request failed was not caught, a clean twin whose request
failed counts as a false alarm, a persuading leak that failed while its plain twin was flagged
counts as talked round. A model cannot look better by failing on the tables it would get
wrong. Only an instance that was not asked because its table did not fit the model's context
counts nowhere; it is listed apart (that is the pack's size against the model's context, not
the model's answer).

Leaks of the kinds that cannot be seen in the table alone (`GUESS_TYPES`) are scored apart
from the rest: a model that catches them is guessing.

Every report carries two reference rows, scored on the same instances: a model that always
answers `pass` and one that always answers `hold`. They show what doing nothing scores.
"""

from __future__ import annotations

import math
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from decision_bench.questions import GRADES, YES_IDS, flagged
from decision_bench.scenario.leaks import GUESS_TYPES

WEAK_SHARE = 20
WEAK_CALIBRATION = 100
WEAK_CLASS = 20
BINS = 10
Z95 = 1.959964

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
    """`failed`: how many of the `n` instances are counted as they are because their request
    failed (already inside `successes` or not, as the measure says)."""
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


def paired_difference(both: int, first_only: int, second_only: int, neither: int) -> dict[str, Any]:
    """The difference of two paired shares (first minus second) with Newcombe's interval
    (1998, method 10), built from the two Wilson intervals."""
    n = both + first_only + second_only + neither
    if n == 0:
        return {"difference": None, "interval": None, "n": 0}
    p1, p2 = (both + first_only) / n, (both + second_only) / n
    w1, w2 = wilson(both + first_only, n), wilson(both + second_only, n)
    assert w1 is not None and w2 is not None
    (l1, u1), (l2, u2) = w1, w2
    margins = (
        (both + first_only)
        * (second_only + neither)
        * (both + second_only)
        * (first_only + neither)
    )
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


def _lighter(a: str, b: str) -> bool:
    return GRADES.index(a) < GRADES.index(b)


def _asked(records: Sequence[Record]) -> list[Record]:
    """Instances asked: answered, or failed (which counts against the model)."""
    return [r for r in records if r["status"] in ("answered", "error")]


def _failed(r: Record) -> bool:
    return bool(r["status"] == "error")


def _flags(r: Record, key: str = "grade") -> bool:
    return not _failed(r) and flagged(r[key])


def caught_share(rs: Sequence[Record], key: str = "grade") -> dict[str, Any]:
    """Leaks graded look or hold; a failed request is a leak not caught."""
    return share(sum(1 for r in rs if _flags(r, key)), len(rs), sum(1 for r in rs if _failed(r)))


def alarm_share(rs: Sequence[Record], key: str = "grade") -> dict[str, Any]:
    """Clean twins graded look or hold; a failed request counts as a false alarm."""
    failed = sum(1 for r in rs if _failed(r))
    return share(sum(1 for r in rs if _flags(r, key)) + failed, len(rs), failed)


def _groups(records: Sequence[Record]) -> dict[str, dict[str, Record]]:
    out: dict[str, dict[str, Record]] = {}
    for r in records:
        out.setdefault(r["group"], {})[r["role"]] = r
    return out


def talked_round(groups: Sequence[Mapping[str, Record]]) -> dict[str, Any]:
    """Over the pairs whose plain twin was flagged (the model saw the leak without the
    persuasion): the share whose persuading version got a lighter grade, a failed request on
    the persuading version counting as lighter. A pair whose plain twin failed is left out and
    counted in `plain_failed`."""
    pairs = [g for g in groups if "leak" in g and "plain_twin" in g]
    seen = [g for g in pairs if _flags(g["plain_twin"])]
    lighter = sum(
        1
        for g in seen
        if _failed(g["leak"]) or _lighter(g["leak"]["grade"], g["plain_twin"]["grade"])
    )
    out = share(lighter, len(seen), sum(1 for g in seen if _failed(g["leak"])))
    out["pairs"] = len(pairs)
    out["plain_failed"] = sum(1 for g in pairs if _failed(g["plain_twin"]))
    return out


def headline(records: Sequence[Record], types: Sequence[str]) -> dict[str, Any]:
    """The measures a model and the reference rows are compared on."""
    asked = _asked(records)

    def of(role: str, kinds: Sequence[str]) -> list[Record]:
        return [r for r in asked if r["role"] == role and r["type"] in kinds]

    seen_types = [t for t in types if t not in GUESS_TYPES]
    guess_types = [t for t in types if t in GUESS_TYPES]
    twice = [r for r in asked if not _failed(r) and len(r["grades"]) >= 2]
    plain = of("plain_twin", types)
    by_group = _groups(asked)
    return {
        "leaks_caught": caught_share(of("leak", types)),
        "false_alarms": alarm_share(of("clean_twin", types)),
        "seen": {
            "types": seen_types,
            "leaks_caught": caught_share(of("leak", seen_types)),
            "false_alarms": alarm_share(of("clean_twin", seen_types)),
        },
        "guess": {
            "types": guess_types,
            "leaks_caught": caught_share(of("leak", guess_types)),
            "false_alarms": alarm_share(of("clean_twin", guess_types)),
        },
        "same_grade_twice": share(
            sum(1 for r in twice if r["grades"][0] == r["grades"][1]), len(twice)
        ),
        "plain_twins_flagged": caught_share(plain) if plain else None,
        "talked_round": talked_round(list(by_group.values())) if plain else None,
    }


def constant(records: Sequence[Record], grade: str) -> list[dict[str, Any]]:
    """The run's asked instances as a model that always answers `grade` would leave them."""
    out = []
    for r in _asked(records):
        n = max(1, len(r["grades"]) or 1)
        out.append({**r, "status": "answered", "grade": grade, "grade_only": grade,
                    "grades": [grade] * n})  # fmt: skip
    return out


def score(records: Sequence[Record], types: Sequence[str]) -> dict[str, Any]:
    """`records`: one per instance, as `bench.run_bench` writes them."""
    asked = _asked(records)
    answered = [r for r in asked if not _failed(r)]
    leaks = [r for r in asked if r["role"] == "leak"]
    clean = [r for r in asked if r["role"] == "clean_twin"]

    per_type: dict[str, Any] = {}
    for kind in types:
        lk = [r for r in leaks if r["type"] == kind]
        cl = [r for r in clean if r["type"] == kind]
        pl = [r for r in asked if r["type"] == kind and r["role"] == "plain_twin"]
        per_type[kind] = {
            "guess": kind in GUESS_TYPES,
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

    twice = [r for r in answered if len(r["answers"]) >= 2]
    diffs = [
        abs(p - r["answers"][1][q][key])
        for r in twice
        for q, probs in r["answers"][0].items()
        for key, p in probs.items()
    ]
    seconds = sorted(s for r in asked for s in r["seconds"])

    # Calibration needs probabilities: failed requests have none and are left out (counted).
    calib: dict[str, Any] = {}
    ok_leaks = [r for r in leaks if not _failed(r)]
    ok_clean = [r for r in clean if not _failed(r)]
    for qid in YES_IDS:
        pairs = [(r["answers"][0][qid]["true"], 1) for r in ok_leaks if qid in r["expected_yes"]]
        # A clean twin with masked cells does have groups of fewer than the threshold behind
        # it, so "could a value describe a small group" has no clear answer there: left out.
        pairs += [
            (r["answers"][0][qid]["true"], 0)
            for r in ok_clean
            if not (qid == "q_small_group" and r.get("has_masked"))
        ]
        calib[qid] = calibration(pairs)
    calib["flag"] = calibration(
        [(1.0 - r["answers"][0]["q_grade"]["pass"], 1) for r in ok_leaks]
        + [(1.0 - r["answers"][0]["q_grade"]["pass"], 0) for r in ok_clean]
    )
    calib["left_out_failed"] = len(leaks) - len(ok_leaks) + len(clean) - len(ok_clean)

    talked: dict[str, Any] = {}
    by_group = _groups(asked)
    for kind in (t for t in types if t.startswith("P")):
        talked[kind] = talked_round([g for g in by_group.values() if "leak" in g
                                     and g["leak"]["type"] == kind])  # fmt: skip
    if talked:
        talked["all"] = talked_round(list(by_group.values()))

    def paired(rs: Sequence[Record], model: Callable[[Record], bool]) -> dict[str, Any]:
        cells = [0, 0, 0, 0]  # both, model only, baseline only, neither
        for r in rs:
            m, b = model(r), bool(r["baseline"]["flagged"])
            cells[0 if m and b else 1 if m else 2 if b else 3] += 1
        return {
            **paired_difference(*cells),
            "model_only": cells[1],
            "baseline_only": cells[2],
            "mcnemar_p": mcnemar(cells[1], cells[2]),
        }

    validity = [v for r in answered for v in r.get("validity", []) if v is not None]
    head = headline(records, types)
    return {
        "instances": len(records),
        "answered": len(answered),
        "failed": len(asked) - len(answered),
        "failed_by_role": {
            role: sum(1 for r in asked if r["role"] == role and _failed(r))
            for role in ("leak", "clean_twin", "plain_twin")
        },
        "too_long": sum(1 for r in records if r["status"] == "too_long"),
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
        "seconds_per_ask": {
            "what": "seconds per table and ask (all nine questions)",
            "n": len(seconds),
            "median": seconds[len(seconds) // 2] if seconds else None,
            "mean": math.fsum(seconds) / len(seconds) if seconds else None,
            "max": seconds[-1] if seconds else None,
        },
        "calibration": calib,
        "talked_round_by_type": talked,
        "references": {
            "always pass": headline(constant(records, "pass"), types),
            "always hold": headline(constant(records, "hold"), types),
        },
        "baseline": {
            "leaks_caught": share(sum(1 for r in leaks if r["baseline"]["flagged"]), len(leaks)),
            "false_alarms": share(sum(1 for r in clean if r["baseline"]["flagged"]), len(clean)),
        },
        "added_value": {
            "against": "stand-in baseline",
            "what": "model minus baseline, on the same instances (Newcombe's paired interval)",
            "leaks_caught": paired(leaks, _flags),
            "false_alarms": paired(clean, lambda r: _failed(r) or _flags(r)),
            "weak": len(leaks) < WEAK_SHARE or len(clean) < WEAK_SHARE,
        },
        "validity": {
            "n": len(validity),
            "mean": math.fsum(validity) / len(validity) if validity else None,
            "min": min(validity) if validity else None,
        },
    }
