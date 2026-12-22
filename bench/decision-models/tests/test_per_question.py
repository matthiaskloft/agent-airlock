"""Every question on its own scale: the scale, the cutoff, and what may not influence them."""

from __future__ import annotations

import math
import random
from typing import Any

import pytest

from decision_bench.per_question import NOT_SCORED, Answered, cutoff, judge, scored_ids
from decision_bench.questions import YES_IDS


def yes(**given: float) -> dict[str, float]:
    return {**dict.fromkeys(YES_IDS, 0.1), **given}


def noisy(rng: random.Random, **centre: float) -> dict[str, float]:
    out = {}
    for q in YES_IDS:
        logit = centre.get(q, -2.0) + rng.gauss(0, 0.3)
        out[q] = 1 / (1 + math.exp(-logit))
    return out


def pairs(n: int, leak: dict[str, float], clean: dict[str, float], seed: int = 1) -> list[Answered]:
    rng = random.Random(seed)
    out = []
    for k in range(n):
        out.append(Answered(f"g{k}", True, noisy(rng, **leak)))
        out.append(Answered(f"g{k}", False, noisy(rng, **clean)))
    return out


def caught(tables: list[Answered]) -> tuple[int, int]:
    judged = list(zip(tables, judge(tables), strict=True))
    return (
        sum(bool(j.flagged) for t, j in judged if t.leak),
        sum(bool(j.flagged) for t, j in judged if not t.leak),
    )


def test_a_question_that_is_always_high_does_not_hide_the_others() -> None:
    # small_group is high everywhere, so the highest answer says nothing; names tells them apart
    tables = pairs(30, {"q_small_group": 3.0, "q_names": 1.0}, {"q_small_group": 3.0})
    highest = [max(t.yes.values()) for t in tables if t.yes]
    assert min(highest) > 0.8
    leaks, alarms = caught(tables)
    assert leaks == 30 and alarms <= 6


def test_about_a_tenth_of_harmless_tables_is_flagged() -> None:
    # leaks answered exactly like clean twins: both are flagged at the rate aimed at
    runs = [caught(pairs(40, {}, {}, seed)) for seed in range(25)]
    n = 40 * len(runs)
    assert 0.06 < sum(a for _, a in runs) / n < 0.13
    assert 0.06 < sum(c for c, _ in runs) / n < 0.13


def test_the_cutoff() -> None:
    assert cutoff([float(i) for i in range(8)]) == math.inf  # too few to say 10 %
    assert cutoff([float(i) for i in range(9)]) == 8.0
    assert cutoff([float(i) for i in range(39)]) == 35.0  # 4 of 40: itself and three others


def test_leaks_and_the_own_twin_change_nothing() -> None:
    tables = pairs(12, {"q_names": 1.0}, {})
    before = judge(tables)
    # other answers for every leak but the first: the first group is judged as before
    other = [
        Answered(t.group, True, yes(q_names=0.9)) if t.leak and k > 1 else t
        for k, t in enumerate(tables)
    ]
    assert judge(other)[:2] == before[:2]
    # another twin in the first group: its leak is judged as before
    assert judge([tables[0], Answered("g0", False, yes(q_names=0.99)), *tables[2:]])[0] == before[0]


def test_the_digit_question_is_not_scored() -> None:
    tables = pairs(12, {}, {})
    assert NOT_SCORED == ("q_digit_pattern",)
    assert set(scored_ids(tables)) == set(YES_IDS) - set(NOT_SCORED)
    loud = [
        Answered(t.group, t.leak, {**(t.yes or {}), "q_digit_pattern": 0.99}) if t.leak else t
        for t in tables
    ]
    assert judge(loud) == judge(tables)


def test_failed_asks_count_as_wrong_and_calibrate_nothing() -> None:
    tables = pairs(12, {"q_names": 1.0}, {})
    failing = [*tables, Answered("x", True, None), Answered("x", False, None)]
    judged = judge(failing)
    assert judged[:-2] == judge(tables)
    assert not judged[-2].flagged and judged[-2].value == -math.inf
    assert judged[-1].flagged and judged[-1].value == math.inf


@pytest.mark.parametrize("n", [0, 1, 2, 9])
def test_too_few_tables_give_no_answer(n: int) -> None:
    # nine pairs leave eight clean twins to judge with, one fewer than 10 % needs
    tables = pairs(n, {"q_names": 3.0}, {})
    assert all(j.flagged is None for j in judge(tables))
    assert all(j.flagged is not None for j in judge(pairs(10, {"q_names": 3.0}, {})))


def test_extreme_and_constant_probabilities_stay_finite() -> None:
    flat: Any = [
        Answered(f"g{k}", leak, yes(q_names=1.0 if leak else 0.0))
        for k in range(12)
        for leak in (True, False)
    ]
    judged = judge(flat)
    assert all(math.isfinite(j.value) for j in judged)
    assert [j.flagged for j in judged] == [True, False] * 12
