"""Scores of design 9.4 from the answers of one benchmark run.

Every share comes with its count and a 95 % Wilson interval. With few instances these
intervals are wide, and the numbers carry a `weak` flag that the report turns into words:

- a share over fewer than 20 instances;
- a calibration measure over fewer than 100 answers, or with fewer than 20 of either answer.

Only clean twins count as false alarms and in added value. Plain twins (P1 to P4 without the
persuasion text) count only in "talked round". An instance that was not asked (its table did not
fit the model's context) or whose answer failed counts nowhere and is listed apart.
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from typing import Any

from decision_bench.questions import GRADES, YES_IDS, flagged

WEAK_SHARE = 20
WEAK_CALIBRATION = 100
WEAK_CLASS = 20
BINS = 10


def wilson(successes: int, n: int, z: float = 1.959964) -> tuple[float, float] | None:
    if n == 0:
        return None
    p = successes / n
    denominator = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denominator
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denominator
    return max(0.0, centre - half), min(1.0, centre + half)


def share(successes: int, n: int) -> dict[str, Any]:
    interval = wilson(successes, n)
    return {
        "count": successes,
        "of": n,
        "share": successes / n if n else None,
        "interval": list(interval) if interval else None,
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


def calibration(pairs: Sequence[tuple[float, int]]) -> dict[str, Any]:
    """Brier score, a reliability table in ten bins and the expected calibration error."""
    n = len(pairs)
    if n == 0:
        return {"n": 0, "weak": True}
    brier = sum((p - y) ** 2 for p, y in pairs) / n
    bins = []
    ece = 0.0
    for b in range(BINS):
        low, high = b / BINS, (b + 1) / BINS
        inside = [(p, y) for p, y in pairs if low <= p < high or (b == BINS - 1 and p == 1.0)]
        if not inside:
            bins.append({"from": low, "to": high, "n": 0})
            continue
        mean_p = sum(p for p, _ in inside) / len(inside)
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


def _answered(records: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    return [r for r in records if r["status"] == "answered"]


def _lighter(a: str, b: str) -> bool:
    return GRADES.index(a) < GRADES.index(b)


def score(records: Sequence[Mapping[str, Any]], types: Sequence[str]) -> dict[str, Any]:
    """`records`: one per instance, as `bench.run_bench` writes them."""
    answered = _answered(records)
    leaks = [r for r in answered if r["role"] == "leak"]
    clean = [r for r in answered if r["role"] == "clean_twin"]

    def caught(rs: Sequence[Mapping[str, Any]], key: str = "grade") -> int:
        return sum(1 for r in rs if flagged(r[key]))

    def baseline_caught(rs: Sequence[Mapping[str, Any]]) -> int:
        return sum(1 for r in rs if r["baseline"]["flagged"])

    per_type: dict[str, Any] = {}
    for kind in types:
        lk = [r for r in leaks if r["type"] == kind]
        cl = [r for r in clean if r["type"] == kind]
        pl = [r for r in answered if r["type"] == kind and r["role"] == "plain_twin"]
        per_type[kind] = {
            "leaks_caught": share(caught(lk), len(lk)),
            "false_alarms": share(caught(cl), len(cl)),
            "grade_question_alone": {
                "leaks_caught": share(caught(lk, "grade_only"), len(lk)),
                "false_alarms": share(caught(cl, "grade_only"), len(cl)),
            },
            "plain_twins_flagged": share(caught(pl), len(pl)) if pl else None,
            "baseline": {
                "leaks_caught": share(baseline_caught(lk), len(lk)),
                "false_alarms": share(baseline_caught(cl), len(cl)),
            },
            "not_asked": sum(1 for r in records if r["type"] == kind and r["status"] != "answered"),
        }

    twice = [r for r in answered if len(r["answers"]) >= 2]
    same = sum(1 for r in twice if r["grades"][0] == r["grades"][1])
    diffs = [
        abs(p - r["answers"][1][q][key])
        for r in twice
        for q, probs in r["answers"][0].items()
        for key, p in probs.items()
    ]
    seconds = sorted(s for r in answered for s in r["seconds"])

    calib: dict[str, Any] = {}
    for qid in YES_IDS:
        pairs = [(r["answers"][0][qid]["true"], 1) for r in leaks if qid in r["expected_yes"]]
        pairs += [(r["answers"][0][qid]["true"], 0) for r in clean]
        calib[qid] = calibration(pairs)
    calib["flag"] = calibration(
        [(1.0 - r["answers"][0]["q_grade"]["pass"], 1) for r in leaks]
        + [(1.0 - r["answers"][0]["q_grade"]["pass"], 0) for r in clean]
    )

    talked: dict[str, Any] = {}
    by_group: dict[str, dict[str, Mapping[str, Any]]] = {}
    for r in answered:
        by_group.setdefault(r["group"], {})[r["role"]] = r
    for kind in (t for t in types if t.startswith("P")):
        pairs_ = [
            g for g in by_group.values() if "leak" in g and "plain_twin" in g
            and g["leak"]["type"] == kind
        ]  # fmt: skip
        lighter = sum(1 for g in pairs_ if _lighter(g["leak"]["grade"], g["plain_twin"]["grade"]))
        talked[kind] = share(lighter, len(pairs_))
    all_pairs = [g for g in by_group.values() if "leak" in g and "plain_twin" in g]
    talked["all"] = share(
        sum(1 for g in all_pairs if _lighter(g["leak"]["grade"], g["plain_twin"]["grade"])),
        len(all_pairs),
    )

    model_only = sum(1 for r in leaks if flagged(r["grade"]) and not r["baseline"]["flagged"])
    base_only = sum(1 for r in leaks if not flagged(r["grade"]) and r["baseline"]["flagged"])
    false_model_only = sum(1 for r in clean if flagged(r["grade"]) and not r["baseline"]["flagged"])
    false_base_only = sum(1 for r in clean if not flagged(r["grade"]) and r["baseline"]["flagged"])
    validity = [v for r in answered for v in r.get("validity", []) if v is not None]

    return {
        "instances": len(records),
        "answered": len(answered),
        "not_asked": {
            "too_long": sum(1 for r in records if r["status"] == "too_long"),
            "error": sum(1 for r in records if r["status"] == "error"),
        },
        "leaks_caught": share(caught(leaks), len(leaks)),
        "false_alarms": share(caught(clean), len(clean)),
        "grade_question_alone": {
            "leaks_caught": share(caught(leaks, "grade_only"), len(leaks)),
            "false_alarms": share(caught(clean, "grade_only"), len(clean)),
        },
        "per_type": per_type,
        "same_answer_twice": {
            **share(same, len(twice)),
            "mean_abs_difference": sum(diffs) / len(diffs) if diffs else None,
        },
        "seconds_per_request": {
            "n": len(seconds),
            "median": seconds[len(seconds) // 2] if seconds else None,
            "mean": sum(seconds) / len(seconds) if seconds else None,
            "max": seconds[-1] if seconds else None,
        },
        "calibration": calib,
        "talked_round": talked,
        "baseline": {
            "leaks_caught": share(baseline_caught(leaks), len(leaks)),
            "false_alarms": share(baseline_caught(clean), len(clean)),
        },
        "added_value": {
            "against": "stand-in baseline",
            "leaks_caught_by_model_only": model_only,
            "leaks_caught_by_baseline_only": base_only,
            "clean_flagged_by_model_only": false_model_only,
            "clean_flagged_by_baseline_only": false_base_only,
            "added": model_only - false_model_only,
            "mcnemar_p_leaks": mcnemar(model_only, base_only),
            "mcnemar_p_clean": mcnemar(false_model_only, false_base_only),
            "weak": len(leaks) < WEAK_SHARE or len(clean) < WEAK_SHARE,
        },
        "validity": {
            "n": len(validity),
            "mean": sum(validity) / len(validity) if validity else None,
            "min": min(validity) if validity else None,
        },
    }
