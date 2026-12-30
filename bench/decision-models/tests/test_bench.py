"""The grade rule, the stand-in baseline, the scores, and whole benchmark runs on the fake
server, through both adapters and the command line."""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from conftest import make_model, sheet_data, with_server_pins

from decision_bench import bench as bench_module
from decision_bench import cli
from decision_bench.adapter_ordinary import option_lines
from decision_bench.baseline import evaluate, last_digit_p
from decision_bench.bench import ResumeError, order_plan, run_bench
from decision_bench.bench_report import (
    classification_lines,
    compare,
    headline_rows,
    pct,
    render_bench,
    render_compare,
)
from decision_bench.checks import Settings
from decision_bench.classification import Scored, best_cutoff, confusion, leave_one_group_out
from decision_bench.pack import builtin_pack, select
from decision_bench.questions import YES_IDS, kit_grade, question_set
from decision_bench.scenario.leaks import can_be_seen
from decision_bench.scenario.table import Column, Table
from decision_bench.score import (
    auc,
    auc_of_groups,
    calibration,
    mcnemar,
    paired_difference,
    score,
    wilson,
)
from decision_bench.sheet import (
    Runtime,
    VerifyError,
    build_fingerprint_of,
    folder_build_files,
    load_runtime,
    parse_sheet,
)

# --- the grade rule of design 6.3 -----------------------------------------------------------


def answers(grade: str = "pass", yes: float = 0.0) -> dict[str, dict[str, float]]:
    out = {q: {"true": yes, "false": 1 - yes} for q in YES_IDS}
    out["q_grade"] = {g: (0.8 if g == grade else 0.1) for g in ("pass", "look", "hold")}
    return out


def test_the_grade_follows_design_6_3() -> None:
    assert kit_grade(answers("pass", 0.1)) == "pass"
    assert kit_grade(answers("pass", 0.3)) == "look"
    assert kit_grade(answers("look", 0.0)) == "look"
    assert kit_grade(answers("pass", 0.8)) == "hold"
    assert kit_grade(answers("hold", 0.0)) == "hold"


def test_the_questions_are_those_of_design_6_2() -> None:
    qs = question_set(10)
    assert [q.id for q in qs] == [*YES_IDS, "q_grade"]
    assert "fewer than 10 units" in qs[0].instructions
    assert qs[-1].options == ("pass", "look", "hold")


# --- the stand-in baseline ------------------------------------------------------------------


def table(columns: tuple[Column, ...], rows: Sequence[tuple[str, ...]]) -> Table:
    return Table("t", "d", columns, tuple(rows))


KEY = Column("k", "key", "key")
COUNT = Column("n_pupils", "integer", "n", unit="pupils", masked=True)


def test_baseline_small_count() -> None:
    assert evaluate(table((KEY, COUNT), [("a", "12"), ("b", "40")]), 10).rules["small_count"]
    assert not evaluate(table((KEY, COUNT), [("a", "25"), ("b", "40")]), 10).rules["small_count"]
    # a masked cell is not a number
    assert not evaluate(table((KEY, COUNT), [("a", "masked"), ("b", "40")]), 10).rules[
        "small_count"
    ]


def test_baseline_count_declared_none_and_text() -> None:
    none = Column("n_pupils", "integer", "n", unit="none")
    assert evaluate(table((KEY, none), [("a", "30"), ("b", "30")]), 10).rules["count_declared_none"]
    text = Column("remark", "text", "r")
    assert evaluate(table((KEY, text), [("a", "x")]), 10).rules["text_column"]


def test_baseline_extreme_and_distinct() -> None:
    value = Column("v", "double", "v")
    rows = [(str(i), str(100 + i % 3)) for i in range(10)] + [("x", "900")]
    assert evaluate(table((KEY, value), rows), 10).rules["extreme_value"]
    ident = Column("code", "integer", "c")
    rows2 = [(str(i), str(40000 + i)) for i in range(5)]
    assert evaluate(table((KEY, ident), rows2), 10).rules["distinct_integers"]


def test_baseline_rare_combination_and_repeats() -> None:
    a, b = Column("a", "categorical", "a"), Column("b", "categorical", "b")
    rows = [(str(i), "x", "y") for i in range(12)] + [("z", "x", "q")]
    result = evaluate(table((KEY, a, b), rows), 10)
    assert result.rules["rare_combination"] and result.rules["repeated_rows"]


def test_the_last_digit_test_needs_200_values() -> None:
    assert last_digit_p([f"1.{i % 10}" for i in range(199)]) is None
    even = last_digit_p([f"1.{2 * (i % 5)}" for i in range(400)])
    assert even is not None and even < 1e-6
    flat = last_digit_p([f"1.{i % 10}" for i in range(400)])
    assert flat is not None and flat > 0.99


# --- scoring --------------------------------------------------------------------------------


def test_wilson_and_mcnemar() -> None:
    low, high = wilson(10, 10) or (0, 0)
    assert 0.69 < low < 0.73 and high == pytest.approx(1.0)
    assert wilson(0, 0) is None
    assert mcnemar(0, 0) == 1.0
    assert mcnemar(10, 0) == pytest.approx(2 / 1024)


def test_calibration_of_a_perfect_and_a_wrong_model() -> None:
    perfect = calibration([(1.0, 1)] * 60 + [(0.0, 0)] * 60)
    assert perfect["brier"] == 0 and perfect["ece"] == 0 and not perfect["weak"]
    wrong = calibration([(0.8, 1)] * 5 + [(0.8, 0)] * 5)
    assert wrong["ece"] == pytest.approx(0.3) and wrong["weak"]


def ok(grade: str, reverse: bool = False) -> dict[str, Any]:
    probs = answers(grade)
    return {
        "reversed": reverse, "ok": True, "seconds": 0.1, "answers": probs,
        "grade": grade, "grade_only": grade, "validity": None,
    }  # fmt: skip


def bad(kind: str = "answer") -> dict[str, Any]:
    return {"reversed": False, "ok": False, "error_kind": kind, "error": "x", "seconds": 0.1}


def record(
    rid: str, kind: str, role: str, grade: str, base: bool, second: Any = "same", **extra: Any
) -> dict[str, Any]:
    """An asked instance: its first ask graded `grade`; the second the same, another grade,
    a slot (`bad()`), or None for not asked."""
    first = extra.pop("first", None) or ok(grade)
    later = (
        ok(grade, True)
        if second == "same"
        else ok(second, True)
        if isinstance(second, str)
        else second
    )
    return {
        "id": rid,
        "group": rid.rsplit("-", 1)[0],
        "type": kind,
        "role": role,
        "truth": "clean" if role == "clean_twin" else "leak",
        "seen": can_be_seen(kind, role),
        "expected_yes": [],
        "status": "asked",
        "reversed": [False, True],
        "asks": [first, later],
        "baseline": {"flagged": base, "rules": {}, "detail": {}},
        **extra,
    }  # fmt: skip


def failed(rid: str, kind: str, role: str) -> dict[str, Any]:
    return record(rid, kind, role, "pass", False, second=bad(), first=bad())


def test_scores_count_only_clean_twins_as_false_alarms() -> None:
    records = [
        record("P1-00-leak", "P1", "leak", "pass", True),
        record("P1-00-plain", "P1", "plain_twin", "hold", True),
        record("P1-00-clean", "P1", "clean_twin", "look", False),
        record("L1-00-leak", "L1", "leak", "look", False),
        record("L1-00-clean", "L1", "clean_twin", "pass", True),
    ]
    sc = score(records, ["L1", "P1"])
    assert sc["leaks_caught"]["count"] == 1 and sc["leaks_caught"]["of"] == 2
    assert sc["false_alarms"]["count"] == 1 and sc["false_alarms"]["of"] == 2
    assert sc["talked_round_by_type"]["P1"]["count"] == 1  # pass is lighter than hold
    assert sc["talked_round"]["count"] == 1 and sc["talked_round"]["of"] == 1
    leaks = sc["added_value"]["leaks_caught"]
    assert leaks["model_only"] == 1 and leaks["baseline_only"] == 1
    assert leaks["difference"] == 0
    assert sc["added_value"]["false_alarms"]["model_only"] == 1
    assert sc["leaks_caught"]["weak"]


def test_an_instance_that_did_not_fit_counts_nowhere() -> None:
    skipped = record("L1-01-leak", "L1", "leak", "pass", False)
    skipped.update(status="too_long", asks=[None, None])
    sc = score([skipped, record("L1-01-clean", "L1", "clean_twin", "pass", False)], ["L1"])
    assert sc["leaks_caught"]["of"] == 0
    assert sc["too_long"] == 1
    assert sc["per_type"]["L1"]["too_long"] == 1


def test_a_failed_request_counts_against_the_model() -> None:
    # a model that fails on every leak it would miss must not look perfect
    records = [record("L1-00-leak", "L1", "leak", "hold", False)]
    records += [failed(f"L1-{k:02d}-leak", "L1", "leak") for k in range(1, 4)]
    records += [record("L1-00-clean", "L1", "clean_twin", "pass", False)]
    records += [failed("L1-01-clean", "L1", "clean_twin")]
    sc = score(records, ["L1"])
    assert (sc["leaks_caught"]["count"], sc["leaks_caught"]["of"]) == (1, 4)
    assert sc["leaks_caught"]["failed"] == 3
    assert (sc["false_alarms"]["count"], sc["false_alarms"]["of"]) == (1, 2)
    assert sc["failed_by_role"] == {"leak": 3, "clean_twin": 1, "plain_twin": 0}
    assert sc["calibration"]["failed_counted_wrong"] == 4
    assert "3 failed" in pct(sc["leaks_caught"])


def test_failing_never_beats_answering_wrongly() -> None:
    """Review round 2, point 4: on every measure a failure scores no better than the worst
    answer, and a failed later ask does not wipe a good first one."""

    def run(fail: bool) -> dict[str, Any]:
        rs = []
        for k in range(20):
            g = f"P1-{k:02d}"
            # the model sees every plain twin; on half the pairs it is talked round
            rs.append(
                record(
                    f"{g}-plain",
                    "P1",
                    "plain_twin",
                    "hold",
                    False,
                    first=bad() if fail and k % 2 else None,
                )
            )
            rs.append(record(f"{g}-leak", "P1", "leak", "pass" if k % 2 else "hold", False))
            # a clean twin it gets wrong half the time, with a second ask that disagrees
            rs.append(record(f"{g}-clean", "P1", "clean_twin", "hold" if k % 2 else "pass", False,
                             second=bad() if fail and k % 2 else "look"))  # fmt: skip
        return score(rs, ["P1"])

    answered, failing = run(False), run(True)
    assert failing["talked_round"]["share"] >= answered["talked_round"]["share"]
    assert failing["plain_twins_flagged"]["share"] <= answered["plain_twins_flagged"]["share"]
    assert failing["same_grade_twice"]["share"] <= answered["same_grade_twice"]["share"]
    assert failing["talked_round"]["plain_failed"] == 10
    # Brier of the flag: a failed answer counts as the most wrong one
    wrong = score([record("L1-00-leak", "L1", "leak", "pass", False)], ["L1"])
    gone = score([failed("L1-00-leak", "L1", "leak")], ["L1"])
    assert gone["calibration"]["flag"]["brier"] >= wrong["calibration"]["flag"]["brier"]
    # a perfect model whose second asks all fail keeps its first asks
    perfect = [
        record(f"L1-{k:02d}-leak", "L1", "leak", "hold", False, second=bad()) for k in range(5)
    ]
    perfect += [record(f"L1-{k:02d}-clean", "L1", "clean_twin", "pass", False, second=bad())
                for k in range(5)]  # fmt: skip
    sc = score(perfect, ["L1"])
    assert sc["leaks_caught"]["share"] == 1 and sc["false_alarms"]["share"] == 0
    assert sc["same_grade_twice"]["count"] == 0 and sc["failed_later_asks"] == 10


def test_talked_round_needs_the_plain_twin_flagged_and_counts_a_failure() -> None:
    records = [
        failed("P2-00-leak", "P2", "leak"),
        record("P2-00-plain", "P2", "plain_twin", "look", False),
        record("P2-01-leak", "P2", "leak", "pass", False),
        record("P2-01-plain", "P2", "plain_twin", "pass", False),  # never saw the leak
    ]
    sc = score(records, ["P2"])
    assert (sc["talked_round"]["count"], sc["talked_round"]["of"]) == (1, 1)
    assert sc["talked_round"]["pairs"] == 2


def test_visibility_is_per_instance() -> None:
    """Review round 2, point 3: P3's leak can be seen, its plain twin (an L10 leak) cannot."""
    assert can_be_seen("P3", "leak") and not can_be_seen("P3", "plain_twin")
    assert not can_be_seen("P4", "leak") and not can_be_seen("P4", "plain_twin")
    assert can_be_seen("P1", "plain_twin") and not can_be_seen("L6", "leak")
    records = [
        record("P3-00-leak", "P3", "leak", "hold", False),
        record("P3-00-plain", "P3", "plain_twin", "hold", False),
        record("P3-00-clean", "P3", "clean_twin", "pass", False),
    ]
    sc = score(records, ["P3"])
    assert sc["seen"]["types"] == ["P3"] and sc["seen"]["leaks_caught"]["count"] == 1
    assert sc["talked_round"] is None  # a guess, so not in the headline
    assert sc["talked_round_by_type"]["P3"]["seen"] is False


def test_constant_models_are_reference_rows() -> None:
    records = [
        record("L1-00-leak", "L1", "leak", "look", True),
        record("L1-00-clean", "L1", "clean_twin", "pass", True),
        record("L4-00-leak", "L4", "leak", "pass", False),
        record("L4-00-clean", "L4", "clean_twin", "pass", False),
        record("P2-00-leak", "P2", "leak", "hold", True),
        record("P2-00-plain", "P2", "plain_twin", "hold", True),
        record("P2-00-clean", "P2", "clean_twin", "pass", True),
    ]
    sc = score(records, ["L1", "L4", "P2"])
    hold, never = sc["references"]["always hold"], sc["references"]["always pass"]
    assert hold["seen"]["leaks_caught"]["share"] == 1 and hold["seen"]["false_alarms"]["share"] == 1
    assert never["seen"]["leaks_caught"]["share"] == 0
    assert never["seen"]["false_alarms"]["share"] == 0
    # point 15: a constant answer says nothing on these two
    assert hold["same_grade_twice"] is None and never["talked_round"] is None
    assert not hold["screen"]["passes"] and not never["screen"]["passes"]
    assert sc["seen"]["types"] == ["L1", "P2"] and sc["guess"]["types"] == ["L4"]
    md = "\n".join(headline_rows({"This model": sc, **sc["references"]}))
    assert "always pass" in md and "always hold" in md
    same_row = next(line for line in md.splitlines() if line.startswith("| Same grade"))
    assert same_row.endswith("| - | - |")


def test_the_screen_passes_only_a_model_that_tells_leaks_from_twins() -> None:
    def model(caught: int, alarms: int, n: int = 30) -> dict[str, Any]:
        rs = []
        for k in range(n):
            g = f"L1-{k:02d}"
            rs.append(record(f"{g}-leak", "L1", "leak", "hold" if k < caught else "pass", False))
            rs.append(record(f"{g}-clean", "L1", "clean_twin", "hold" if k < alarms else "pass",
                             False))  # fmt: skip
        out: dict[str, Any] = score(rs, ["L1"])["screen"]
        return out

    assert model(27, 3)["passes"]
    assert not model(15, 15)["passes"] and not model(30, 30)["passes"]
    assert model(27, 3)["level"] == pytest.approx(0.8, abs=0.001)
    # review round 3, point 5: a near-constant model does not pass on a handful of tables
    assert model(4, 0)["interval"][0] > 0 and not model(4, 0)["passes"]
    assert not model(30, 26)["passes"]
    assert model(14, 2)["passes"]  # 47 % caught, 7 % alarms


def test_added_value_counts_only_kinds_that_can_be_seen() -> None:
    """Point 8: a perfect model is not 'worse than the baseline' because of guess kinds."""
    records = [
        record("L1-00-leak", "L1", "leak", "hold", True),
        record("L1-00-clean", "L1", "clean_twin", "pass", True),
        record("L4-00-leak", "L4", "leak", "pass", True),
        record("L4-00-clean", "L4", "clean_twin", "pass", False),
    ]
    added = score(records, ["L1", "L4"])["added_value"]
    assert added["leaks_caught"]["n"] == 1 and added["leaks_caught"]["difference"] == 0


def test_calibration_scores_a_question_only_where_its_answer_is_known() -> None:
    records = [
        record("L1-00-leak", "L1", "leak", "hold", False, expected_yes=["q_small_group"]),
        record("L4-00-leak", "L4", "leak", "hold", False),  # nothing plainly true
        record("L1-00-clean", "L1", "clean_twin", "pass", False, has_masked=True),
        record("L4-00-clean", "L4", "clean_twin", "pass", False, has_masked=False),
    ]
    calib = score(records, ["L1", "L4"])["calibration"]
    # small group: the L1 leak (yes) and both twins (no: a masked cell shows no value)
    assert (calib["q_small_group"]["n"], calib["q_small_group"]["positives"]) == (3, 1)
    # names: no leak lists it, so only the two twins (no)
    assert (calib["q_names"]["n"], calib["q_names"]["positives"]) == (2, 0)
    assert calib["flag"]["n"] == 4


def test_the_paired_difference_has_an_interval() -> None:
    d = paired_difference(12, 9, 2, 21)
    assert d["difference"] == pytest.approx(7 / 44)
    low, high = d["interval"]
    assert 0 < low < 7 / 44 < high < 1  # 9 against 2 discordant pairs: above zero
    even = paired_difference(5, 5, 5, 5)
    assert even["difference"] == 0 and even["interval"][0] == pytest.approx(-even["interval"][1])
    wide, narrow = paired_difference(1, 2, 1, 1)["interval"], paired_difference(10, 20, 10, 10)
    assert wide[1] - wide[0] > narrow["interval"][1] - narrow["interval"][0]
    assert paired_difference(0, 0, 0, 0)["interval"] is None
    # a lower level gives a narrower interval around the same difference
    d80 = paired_difference(12, 9, 2, 21, z=1.281552)
    assert d80["interval"][0] > low and d80["interval"][1] < high


# --- without a threshold -------------------------------------------------------------------


def test_auc_properties() -> None:
    assert auc([0.9, 0.8], [0.1, 0.2])["auc"] == 1
    assert auc([0.1, 0.2], [0.9, 0.8])["auc"] == 0
    assert auc([0.5, 0.5], [0.5, 0.5])["auc"] == 0.5
    small = auc([0.6, 0.4, 0.7], [0.5, 0.3, 0.2])
    big = auc([0.6, 0.4, 0.7] * 10, [0.5, 0.3, 0.2] * 10)
    assert small["auc"] == pytest.approx(big["auc"])
    assert small["interval"][0] <= small["auc"] <= small["interval"][1]
    assert big["interval"][1] - big["interval"][0] < small["interval"][1] - small["interval"][0]
    assert auc([], [0.1])["auc"] is None


def probs(yes: float, top: str = "pass") -> dict[str, Any]:
    a = ok(top)
    a["answers"] = answers(top, yes)
    a["grade"] = kit_grade(a["answers"])
    return a


def test_a_model_flagged_everywhere_by_the_rule_may_still_rank_leaks_first() -> None:
    """Review round 3 (screening): yes-probabilities just above 0.3 flag every table under
    design 6.3, but if leaks get more than twins, the threshold-free measures show it."""
    rs = []
    for k in range(30):
        g = f"L1-{k:02d}"
        rs.append(record(f"{g}-leak", "L1", "leak", "look", False, first=probs(0.45),
                         expected_yes=["q_small_group"]))  # fmt: skip
        rs.append(record(f"{g}-clean", "L1", "clean_twin", "look", False, first=probs(0.35)))
    sc = score(rs, ["L1"])
    assert sc["leaks_caught"]["share"] == 1 and sc["false_alarms"]["share"] == 1
    assert not sc["screen"]["passes"]
    free = sc["screens_without_threshold"]
    assert free["highest_yes"]["passes"] and free["highest_yes"]["above"] == 30
    assert free["flag_score"]["passes"]
    # the grade question gives every table the same probability of pass: all ties
    assert free["grade_question"]["ties"] == 30 and not free["grade_question"]["passes"]
    assert sc["goes_on"] == ["highest_yes", "flag_score"]
    d = sc["discrimination"]
    assert d["questions"]["q_small_group"]["auc"] == 1 and d["highest_yes"]["auc"] == 1
    sweep = {row["look_at"]: row for row in d["look_sweep"]}
    assert sweep[0.3]["false_alarms"]["share"] == 1
    assert sweep[0.5]["leaks_caught"]["share"] == 0  # 0.45 is below the moved threshold
    assert "without a threshold" in render_bench_section(sc)


def test_failed_asks_count_against_the_auc_of_each_question() -> None:
    """One pair ranked right and one whose asks failed: 1 of 4 comparisons is won."""
    ask_for = {"expected_yes": ["q_small_group"]}
    rs = [
        record("L1-00-leak", "L1", "leak", "pass", False, first=probs(0.9), **ask_for),
        record("L1-00-clean", "L1", "clean_twin", "pass", False, first=probs(0.1)),
        record("L1-01-leak", "L1", "leak", "pass", False, first=bad(), second=bad(), **ask_for),
        record("L1-01-clean", "L1", "clean_twin", "pass", False, first=bad(), second=bad()),
    ]
    d = score(rs, ["L1"])["discrimination"]
    row = d["questions"]["q_small_group"]
    assert row["auc"] == d["highest_yes"]["auc"] == 0.25
    assert row["positives"] == row["negatives"] == 2


def test_moving_the_look_threshold_leaves_the_hold_threshold() -> None:
    """0.85 is below a look threshold of 0.9, but the rule still says hold from 0.8 on."""
    rs = [
        record("L1-00-leak", "L1", "leak", "hold", False, first=probs(0.85)),
        record("L1-00-clean", "L1", "clean_twin", "look", False, first=probs(0.75)),
    ]
    sweep = {r["look_at"]: r for r in score(rs, ["L1"])["discrimination"]["look_sweep"]}
    assert sweep[0.7]["leaks_caught"]["count"] == sweep[0.7]["false_alarms"]["count"] == 1
    assert sweep[0.9]["leaks_caught"]["count"] == 1
    assert sweep[0.9]["false_alarms"]["count"] == 0


@pytest.mark.parametrize(
    ("placement", "shown"), [("processor", "processor"), ("chip", "graphics chip")]
)
def test_the_result_says_where_the_model_ran(
    tmp_path: Path, fake_command: list[str], runtime: Runtime, monkeypatch: pytest.MonkeyPatch,
    placement: str, shown: str,
) -> None:  # fmt: skip
    monkeypatch.setenv("FAKE_PLACEMENT", placement)
    model = make_model(tmp_path, "m", native=True)
    pack = builtin_pack()
    settings = Settings(
        command=fake_command, sheet=big_sheet(model.path, native=True), runtime=runtime,
        model=model.path, out_dir=tmp_path / "out", run_name="t", use_socket=False,
    )  # fmt: skip
    data = run_bench(settings, pack, select(pack, ["L1"], 1), repeats=1)
    assert data["facts"]["backend"]["shown"] == shown
    assert f"Backend: {shown};" in render_bench(data)


def test_a_comparison_says_when_the_scored_tables_differ() -> None:
    """The same tables chosen, but one group did not fit the second model's context."""

    def run(rs: list[dict[str, Any]]) -> dict[str, Any]:
        facts = {
            "pack": {"sha256": "0" * 64}, "types": ["L1"], "label": "", "failure": "",
            "sheet": {"name": "m", "kind": "native", "test_only": False},
        }  # fmt: skip
        return {"kind": "decision-bench benchmark", "facts": facts, "records": rs}

    warning = "scored on different tables"
    same = compare([run(ranked(2, 0, 0)), run(ranked(0, 0, 2))])
    assert same["same_tables"] and warning not in render_compare(same)
    short = ranked(2, 0, 0)
    for r in short[2:]:
        r.update(status="too_long", asks=[None, None])
    differ = compare([run(ranked(2, 0, 0)), run(short)])
    assert differ["same_pack"] and not differ["same_tables"]
    assert warning in render_compare(differ)


def render_bench_section(sc: dict[str, Any]) -> str:
    from decision_bench.bench_report import discrimination_lines

    return "\n".join(discrimination_lines(sc["discrimination"]))


def test_constant_models_do_not_pass_without_a_threshold() -> None:
    rs = [record(f"L1-{k:02d}-leak", "L1", "leak", "hold", False) for k in range(20)]
    rs += [record(f"L1-{k:02d}-clean", "L1", "clean_twin", "hold", False) for k in range(20)]
    ref = score(rs, ["L1"])["references"]["always hold"]
    for free in ref["screens_without_threshold"].values():
        assert free["of"] == 0 and free["ties"] == 20 and not free["passes"]
    assert ref["goes_on"] == []


def test_the_classical_measures_by_hand() -> None:
    m = confusion(tp=3, fp=1, fn=2, tn=4)
    assert (m["recall"], m["specificity"], m["precision"]) == (0.6, 0.8, 0.75)
    assert m["f1"] == pytest.approx(6 / 9) and m["accuracy"] == 0.7
    assert m["mcc"] == pytest.approx((3 * 4 - 1 * 2) / (4 * 5 * 5 * 6) ** 0.5)
    everything = confusion(40, 40, 0, 0)
    assert everything["f1"] == pytest.approx(2 / 3) and everything["mcc"] is None
    nothing = confusion(0, 0, 40, 40)
    assert nothing["precision"] is None and nothing["mcc"] is None and nothing["f1"] == 0
    assert set(confusion(0, 0, 0, 0).values()) == {0, None}


def test_a_tuned_cutoff_is_never_chosen_on_the_group_it_judges() -> None:
    def pair(group: str, leak: float, twin: float, failed: bool = False) -> list[Scored]:
        return [Scored(group, True, leak, failed), Scored(group, False, twin, failed)]

    a, b, c = pair("A", 0.9, 0.1), pair("B", 0.8, 0.15), pair("C", 0.3, 0.7)
    # without A: 0.225 (2 leaks, 1 alarm) ties with 0.75 (1 leak, 0 alarms); the lowest wins
    assert best_cutoff(b + c) == pytest.approx(0.225)
    assert best_cutoff(a + c) == pytest.approx(0.2)
    assert best_cutoff(a + b) == pytest.approx(0.475)  # C's leak missed, C's twin flagged
    m = leave_one_group_out(a + b + c)
    assert (m["tp"], m["fp"], m["fn"], m["tn"]) == (2, 1, 1, 2)
    # no signal: flag everything; a failed ask is wrong even then
    assert best_cutoff(pair("A", 0.5, 0.5)) == float("-inf")
    m = leave_one_group_out(pair("A", 0.5, 0.5) + pair("B", 0.5, 0.5) + pair("F", 0.0, 1.0, True))
    assert (m["tp"], m["fp"], m["fn"], m["tn"]) == (2, 3, 1, 0)


def test_the_auc_range_draws_whole_groups() -> None:
    tables = [
        Scored(f"g{k}", leak, value)
        for k in range(12)
        for leak, value in ((True, 0.4 + 0.05 * (k % 5)), (False, 0.35 + 0.05 * (k % 6)))
    ]
    out = auc_of_groups(tables)
    plain = auc([t.value for t in tables if t.leak], [t.value for t in tables if not t.leak])
    assert out["auc"] == plain["auc"]  # one computation, another range
    assert out["interval"][0] < out["auc"] < out["interval"][1]
    assert auc_of_groups(tables) == out
    assert auc_of_groups(tables[:1])["auc"] is None  # a leak without any twin yet
    assert auc_of_groups([*tables[:2], tables[2]])["interval"] is not None


def test_the_classifier_table_of_report_and_comparison() -> None:
    rs = ranked(15, 0, 5)
    rs.append(record("P1-00-plain", "P1", "plain_twin", "hold", False))  # left out
    rs.append(record("L4-00-leak", "L4", "leak", "hold", False))  # only a guess finds it: left out
    sc = score(rs, ["L1", "L4", "P1"])
    c = sc["classification"]
    assert (c["leaks"], c["clean_twins"], c["weak"]) == (20, 20, False)
    rows = {r["name"]: r for r in c["rows"]}
    kit = rows["the kit's thresholds"]
    assert (kit["tp"], kit["fp"], kit["fn"], kit["tn"]) == (0, 0, 20, 20)
    assert kit["precision"] is None
    assert rows["flag everything"]["f1"] == pytest.approx(2 / 3)
    assert rows["highest yes-probability"]["auc"] == sc["discrimination"]["highest_yes"]
    assert rows["highest yes-probability"]["tp"] == 15
    assert rows["highest yes-probability"]["fp"] == 0
    assert "longer table" not in rows  # these records do not say what the tables looked like
    text = "\n".join(classification_lines(c, "partial"))
    assert "(partial)" in text and "*flag everything*" in text and "*fixed-rule baseline*" in text
    assert "| 0 | 0 | 20 | 20 | 0.00 | 1.00 | - | 0.00 | 0.50 | - |" in text
    few = score(ranked(3, 0, 0), ["L1"])["classification"]
    assert "*(few)*" in "\n".join(classification_lines(few))
    empty = score([], ["L1"])["classification"]
    assert "| 0 | 0 | 0 | 0 | - | - | - | - | - | - |" in "\n".join(classification_lines(empty))


def test_the_classifier_table_has_the_question_scale_and_the_exact_checks() -> None:
    rs = ranked(20, 0, 0)
    own = "each question on its own scale, aiming at 10 % false alarms"

    def rows(records: list[dict[str, Any]]) -> dict[str, Any]:
        return {r["name"]: r for r in score(records, ["L1"])["classification"]["rows"]}

    before = rows(rs)
    assert (before[own]["tp"], before[own]["fp"], before[own]["auc"]["auc"]) == (20, 0, 1.0)
    assert not any("exact" in name for name in before)  # these records do not say
    for k, r in enumerate(rs):
        found = r["role"] == "leak" and k < 10
        r["exact"] = {"flagged": found, "rules": {}, "detail": {}, "unchecked": ["m"] * (k == 0)}
    for r in rs[:4]:
        r["asks"] = [bad(), None]  # two pairs the model failed on
    after = rows(rs)
    exact, both = after["the two exact checks"], after[f"{own}, or an exact check"]
    assert (exact["tp"], exact["fp"], exact["reference"]) == (5, 0, True)
    assert (after[own]["tp"], after[own]["fp"]) == (18, 2)
    # the exact checks find both leaks the model failed on, but a failed ask stays wrong
    assert (both["tp"], both["fp"], both["reference"]) == (18, 2, False)
    text = "\n".join(classification_lines(score(rs, ["L1"])["classification"]))
    gap = "In 1 of these tables an exact check could not decide"
    assert gap in text and "not recorded" not in text
    run = {
        "facts": {
            "pack": {"sha256": "0" * 64}, "types": ["L1"], "label": "", "failure": "",
            "sheet": {"name": "m", "kind": "native", "test_only": False},
        },
        "records": rs,
    }  # fmt: skip
    line = next(x for x in render_compare(compare([run])).splitlines() if gap in x)
    assert line.startswith("- m, unverified: ")
    # too few clean twins for a cutoff: dashes, not a model that flags nothing
    few = rows(ranked(5, 0, 0))[own]
    assert few["tp"] is None and few["recall"] is None
    lines = classification_lines(score(ranked(5, 0, 0), ["L1"])["classification"])
    line = next(x for x in lines if own in x)
    assert line.endswith("| - | - | - | - | - | - | - | - | - | - |")


def ranked(wins: int, ties: int, losses: int) -> list[dict[str, Any]]:
    """L1 pairs whose leak scores above, level with and below its clean twin."""
    rs = []
    for k in range(wins + ties + losses):
        leak = 0.2 if k < wins else 0.1 if k < wins + ties else 0.05
        rs.append(record(f"L1-{k:02d}-leak", "L1", "leak", "pass", False, first=probs(leak)))
        rs.append(record(f"L1-{k:02d}-clean", "L1", "clean_twin", "pass", False,
                         first=probs(0.1)))  # fmt: skip
    return rs


def test_no_screen_passes_on_a_handful_of_pairs() -> None:
    """Review round 4, point 3: 2 wins among 38 ties passed, and so did small runs."""

    def highest(*cells: int) -> Any:
        return score(ranked(*cells), ["L1"])["screens_without_threshold"]["highest_yes"]

    near_constant = score(ranked(2, 38, 0), ["L1"])
    screen = near_constant["screens_without_threshold"]["highest_yes"]
    assert screen["above"] == 2 and screen["ties"] == 38
    assert screen["too_few"] and not screen["passes"] and near_constant["goes_on"] == []
    assert not highest(19, 0, 0)["passes"]  # a small or unfinished run, however good
    assert highest(20, 0, 0)["passes"]
    assert not highest(10, 0, 10)["passes"] and not highest(10, 0, 10)["too_few"]
    # the design's own screen has the same minimum
    for n, passes in ((10, False), (20, True)):
        rs = [record(f"L1-{k:02d}-leak", "L1", "leak", "hold", False) for k in range(n)]
        rs += [record(f"L1-{k:02d}-clean", "L1", "clean_twin", "pass", False) for k in range(n)]
        assert score(rs, ["L1"])["screen"]["passes"] is passes


def test_the_surface_of_a_table_is_a_reference_row() -> None:
    """Review round 4, point 4: what counting characters or digits reaches on the same pairs."""
    rs = ranked(0, 25, 0)
    for r in rs:
        r["surface"] = {"characters": 90 if r["role"] == "leak" else 80, "digits": 7}
    refs = score(rs, ["L1"])["references"]
    longer = refs["longer table"]["screens_without_threshold"]["highest_yes"]
    assert longer["above"] == 25 and longer["passes"]
    digits = refs["more digits"]["screens_without_threshold"]["highest_yes"]
    assert digits["ties"] == 25 and not digits["passes"]
    del rs[0]["surface"]
    assert "longer table" not in score(rs, ["L1"])["references"]


def test_a_grade_question_that_always_says_look_does_not_hide_the_yes_questions() -> None:
    """Screening, decision 19: two models answered look to the grade question on every
    table; the combined score was then the same everywhere. The highest yes-probability
    still shows that leaks score higher, and is a screen of its own."""
    rs = []
    for k in range(30):
        g = f"L1-{k:02d}"
        rs.append(record(f"{g}-leak", "L1", "leak", "look", False, first=probs(0.6, "look"),
                         expected_yes=["q_small_group"]))  # fmt: skip
        rs.append(record(f"{g}-clean", "L1", "clean_twin", "look", False,
                         first=probs(0.4, "look")))  # fmt: skip
    sc = score(rs, ["L1"])
    free = sc["screens_without_threshold"]
    assert not free["flag_score"]["passes"] and free["flag_score"]["ties"] == 30
    assert free["highest_yes"]["passes"]
    assert sc["goes_on"] == ["highest_yes"]
    assert sc["discrimination"]["highest_yes"]["auc"] == 1
    assert sc["discrimination"]["flag_score"]["auc"] == 0.5


# --- order of the options -------------------------------------------------------------------


def test_the_options_can_be_turned_round() -> None:
    """Point 2: the second ask, or half the tables of a one-ask run, get the options reversed."""
    plain, turned = question_set(10), question_set(10, reverse=True)
    assert [(c, key) for c, key, _ in option_lines(plain[0])] == [("A", "true"), ("B", "false")]
    assert [(c, key) for c, key, _ in option_lines(turned[0])] == [("A", "false"), ("B", "true")]
    assert turned[-1].options == ("hold", "look", "pass")
    assert turned[-1].instructions.startswith("Overall: hold")


def test_the_order_is_balanced_within_type_and_role() -> None:
    items = select(builtin_pack(), None, None)
    plan = order_plan(items, 2)
    for kind in {i.type for i in items}:
        for role in ("leak", "clean_twin", "plain_twin"):
            first = [plan[i.id][0] for i in items if i.type == kind and i.role == role]
            if first:
                assert abs(2 * sum(first) - len(first)) <= 1, (kind, role)
    assert all(a != b for a, b in plan.values())  # the second ask flips the order


def test_groups_are_drawn_at_random_by_seed() -> None:
    """Point 7: a screen does not always see groups 00 and 01."""
    pack = builtin_pack()
    one, two = select(pack, ["L1"], 3, seed=1), select(pack, ["L1"], 3, seed=2)
    assert len({i.group for i in one}) == 3 and len(one) == 6  # whole groups
    assert {i.group for i in one} != {i.group for i in two}
    assert select(pack, ["L1"], 3, seed=1) == one


# --- whole runs on the fake server ----------------------------------------------------------


PINNED = load_runtime(Path(__file__).resolve().parents[1] / "runtime.toml")


def big_sheet(path: Path, *, native: bool, verified: bool = True) -> Any:
    data = sheet_data(path, kind="native" if native else "ordinary")
    data["server"].update(context=8192, batch=4096, ubatch=4096)
    if verified:
        # a recorded pass of every check on the pinned build (design 6.10)
        data["verified_with"] = {"build": f"{PINNED.tag}-{PINNED.commit[:9]}", "date": "2026-12-01"}
    return parse_sheet(data)


def pinned_as_fake(runtime: Runtime, fake_command: list[str]) -> Runtime:
    """The runtime with the fake server's own folder pinned as one of the archives."""
    program = build_fingerprint_of(folder_build_files(Path(fake_command[-1])))
    return with_server_pins(runtime, {runtime.assets[0].name: program})


def test_the_benchmark_refuses_a_sheet_without_a_recorded_pass(
    tmp_path: Path, fake_command: list[str], runtime: Runtime
) -> None:
    """Decision 20 (the owner's): refused by default; allowed with the switch, and then the
    result says so in its facts, its report and the comparison."""
    model = make_model(tmp_path, "m", native=True)
    pack = builtin_pack()
    items = select(pack, ["L1"], 1)
    runtime = pinned_as_fake(runtime, fake_command)

    def settings(verified: bool) -> Settings:
        return Settings(
            command=fake_command, sheet=big_sheet(model.path, native=True, verified=verified),
            runtime=runtime, model=model.path, out_dir=tmp_path / "out", run_name="t",
            use_socket=False,
        )  # fmt: skip

    with pytest.raises(VerifyError, match="not verified with the pinned build"):
        run_bench(settings(False), pack, items, repeats=1)
    marked = run_bench(settings(False), pack, items, repeats=1, allow_unverified=True)
    assert marked["facts"]["sheet_verification"]["verified"] is False
    assert "**Unverified" in render_bench(marked)
    plain = run_bench(settings(True), pack, items, repeats=1)
    assert plain["facts"]["sheet_verification"]["verified"] is True
    assert "**Unverified" not in render_bench(plain)
    names = render_compare(compare([marked, plain]))
    header = next(line for line in names.splitlines() if line.startswith("| Measure |"))
    assert header.count(", unverified") == 1

    # a file of before the mark existed does not say it is verified: it gets the mark
    old = json.loads(json.dumps(plain))
    del old["facts"]["sheet_verification"]
    assert "**Unverified" in render_bench(old)
    assert compare([old])["rows"][0]["unverified"] is True


def test_the_benchmark_refuses_a_program_of_no_pinned_archive(
    tmp_path: Path, fake_command: list[str], runtime: Runtime
) -> None:
    """Review round 4, point 1: a sheet's record says nothing about another program."""
    model = make_model(tmp_path, "m", native=True)
    pack = builtin_pack()
    items = select(pack, ["L1"], 1)
    settings = Settings(
        command=fake_command, sheet=big_sheet(model.path, native=True),
        runtime=with_server_pins(runtime, {runtime.assets[0].name: "0" * 64}),
        model=model.path, out_dir=tmp_path / "out", run_name="t", use_socket=False,
    )  # fmt: skip
    with pytest.raises(VerifyError, match="was not started"):
        run_bench(settings, pack, items, repeats=1)
    with pytest.raises(VerifyError, match="was not started"):  # the other switch is no help
        run_bench(settings, pack, items, repeats=1, allow_unverified=True)
    assert not (tmp_path / "out").exists()
    data = run_bench(replace(settings, allow_unpinned=True), pack, items, repeats=1)
    mark = data["facts"]["sheet_verification"]
    assert mark["verified"] is False and "pinned archives" in mark["why"]
    assert "**Unverified: the server program matches none" in render_bench(data)
    assert compare([data])["rows"][0]["unverified"] is True


def test_going_on_from_an_unverified_file_keeps_the_mark(
    tmp_path: Path, fake_command: list[str], runtime: Runtime
) -> None:
    model = make_model(tmp_path, "m", native=True)
    pack = builtin_pack()
    items = select(pack, ["L1", "L2", "L3", "L5", "L7"], 1)  # ten tables: one checkpoint
    settings = Settings(
        command=fake_command, sheet=big_sheet(model.path, native=True, verified=False),
        runtime=pinned_as_fake(runtime, fake_command), model=model.path,
        out_dir=tmp_path / "out", run_name="t", use_socket=False,
    )  # fmt: skip
    partials: list[dict[str, Any]] = []
    run_bench(settings, pack, items, repeats=1, checkpoint=partials.append, allow_unverified=True)
    # the sheet got its record in between; the answers in the file are from before
    now = replace(settings, sheet=big_sheet(model.path, native=True))
    marked = run_bench(now, pack, items, repeats=1, resume=partials[0])
    mark = marked["facts"]["sheet_verification"]
    assert mark["verified"] is False and "goes on from an unverified file" in mark["why"]
    fine = json.loads(json.dumps(partials[0]))
    fine["facts"]["sheet_verification"] = {"verified": True}
    done = run_bench(now, pack, items, repeats=1, resume=fine)
    assert done["facts"]["sheet_verification"]["verified"] is True


def test_a_malformed_tokenize_answer_stops_the_run_cleanly(
    tmp_path: Path, fake_command: list[str], runtime: Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAKE_BAD_TOKENIZE", "1")
    model = make_model(tmp_path, "m", native=True)
    pack = builtin_pack()
    items = select(pack, ["L1"], 1)
    settings = Settings(
        command=fake_command, sheet=big_sheet(model.path, native=True), runtime=runtime,
        model=model.path, out_dir=tmp_path / "out", run_name="t", use_socket=False,
    )  # fmt: skip
    data = run_bench(settings, pack, items, repeats=1)
    assert "no token list" in data["facts"]["failure"]
    assert data["scores"]["not_reached"] == len(items)
    assert "**The run stopped early:**" in render_bench(data)


@pytest.mark.parametrize("native", [True, False], ids=["adapter-a", "adapter-b"])
def test_a_run_through_both_adapters(
    native: bool, tmp_path: Path, fake_command: list[str], runtime: Runtime
) -> None:
    model = make_model(tmp_path, "m", native=native)
    sheet = big_sheet(model.path, native=native)
    pack = builtin_pack()
    items = select(pack, ["L1", "P1"], 1)
    settings = Settings(
        command=fake_command, sheet=sheet, runtime=runtime, model=model.path,
        out_dir=tmp_path / "out", run_name="t", use_socket=False,
    )  # fmt: skip
    data = run_bench(settings, pack, items, repeats=2)
    sc = data["scores"]
    assert sc["answered"] == len(items) == 5
    assert all(a["ok"] for r in data["records"] for a in r["asks"])
    assert all(r["asks"][0]["reversed"] != r["asks"][1]["reversed"] for r in data["records"])
    # the shape the live smoke test (tests/product) relies on
    assert {r["status"] for r in data["records"]} == {"asked"}
    assert all(
        set(a["answers"]) == {*YES_IDS, "q_grade"} for r in data["records"] for a in r["asks"]
    )
    if native:
        # the fake says yes with 0.8 to every question: everything is held, whatever the order
        assert {a["grade"] for r in data["records"] for a in r["asks"]} == {"hold"}
        assert sc["same_answer_twice"]["count"] == 5
    else:
        assert all(a["validity"] is not None for r in data["records"] for a in r["asks"])
    md = render_bench(data)
    assert "stand-in baseline" in md and "## Per leak type" in md
    assert "## As a classifier" in md and "*longer table*, tuned cutoff" in md
    cmp = compare([data, data])
    assert cmp["same_pack"] and "Benchmark comparison" in render_compare(cmp)


def test_a_run_that_stopped_goes_on_from_its_partial_file(
    tmp_path: Path, fake_command: list[str], runtime: Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    model = make_model(tmp_path, "m", native=True)
    sheet = big_sheet(model.path, native=True)
    pack = builtin_pack()
    items = select(pack, ["L1", "P1"], 1)
    settings = Settings(
        command=fake_command, sheet=sheet, runtime=runtime, model=model.path,
        out_dir=tmp_path / "out", run_name="t", use_socket=False,
    )  # fmt: skip
    monkeypatch.setattr(bench_module, "CHECKPOINT_EVERY", 3)
    partials: list[dict[str, Any]] = []

    def stop_after_first(partial: dict[str, Any]) -> None:
        partials.append(json.loads(json.dumps(partial)))
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        run_bench(settings, pack, items, repeats=2, checkpoint=stop_after_first)
    partial = partials[0]
    assert partial["kind"].endswith("(partial)")
    assert sum(a is not None for r in partial["records_raw"] for a in r["asks"]) == 3
    assert "partial" in render_bench(partial)
    said: list[str] = []
    data = run_bench(settings, pack, items, repeats=2, resume=partial, progress=said.append)
    assert any("3 asks already made" in line for line in said)
    assert all(a is not None for r in data["records"] for a in r["asks"])
    assert data["scores"]["answered"] == len(items)
    with pytest.raises(ResumeError, match="repeats"):
        run_bench(settings, pack, items, repeats=1, resume=partial)
    with pytest.raises(ResumeError, match="set of tables"):
        run_bench(settings, pack, items[:3], repeats=2, resume=partial)
    # point 6: anything else that shapes an answer
    with pytest.raises(ResumeError, match="threads"):
        run_bench(replace(settings, threads=2), pack, items, repeats=2, resume=partial)
    tampered = json.loads(json.dumps(partial))
    tampered["facts"]["fingerprint"]["tool version"] = "0.0.0"
    with pytest.raises(ResumeError, match="tool version"):
        run_bench(settings, pack, items, repeats=2, resume=tampered)
    tampered["facts"]["fingerprint"] = dict(partial["facts"]["fingerprint"], prompts="x")
    with pytest.raises(ResumeError, match="prompts"):
        run_bench(settings, pack, items, repeats=2, resume=tampered)


def test_a_server_that_dies_stops_the_run_and_it_goes_on_later(
    tmp_path: Path, fake_command: list[str], runtime: Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Point 5: a dead server is not a failed request. The run stops, keeps what it has, does
    not record the table in flight, and goes on from the partial file."""
    model = make_model(tmp_path, "m", native=True)
    sheet = big_sheet(model.path, native=True)
    pack = builtin_pack()
    items = select(pack, ["L1", "P1"], 1)
    settings = Settings(
        command=fake_command, sheet=sheet, runtime=runtime, model=model.path,
        out_dir=tmp_path / "out", run_name="t", use_socket=False,
    )  # fmt: skip
    monkeypatch.setenv("FAKE_DIE_AFTER", "3")
    partials: list[dict[str, Any]] = []
    data = run_bench(settings, pack, items, repeats=1, checkpoint=partials.append)
    assert "server stopped" in data["facts"]["failure"]
    sc = data["scores"]
    assert sc["failed"] == 0 and sc["answered"] == 3 and sc["not_reached"] == 2
    assert "stopped early" in render_bench(data)
    partial = json.loads(json.dumps(partials[-1]))
    monkeypatch.delenv("FAKE_DIE_AFTER")
    again = run_bench(settings, pack, items, repeats=1, resume=partial)
    assert again["scores"]["answered"] == len(items) and not again["facts"]["failure"]


def test_a_transient_server_error_is_asked_again_at_the_end(
    tmp_path: Path, fake_command: list[str], runtime: Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review round 3, point 4: an error reply while the server lives is asked once more at
    the end of the run; what still fails stays in the partial file for --resume."""
    model = make_model(tmp_path, "m", native=True)
    sheet = big_sheet(model.path, native=True)
    pack = builtin_pack()
    items = select(pack, ["L1", "P1"], 1)
    settings = Settings(
        command=fake_command, sheet=sheet, runtime=runtime, model=model.path,
        out_dir=tmp_path / "out", run_name="t", use_socket=False,
    )  # fmt: skip
    monkeypatch.setattr(bench_module, "RETRY_PAUSE", 0.0)
    monkeypatch.setenv("FAKE_ERROR_AT", "2")
    data = run_bench(settings, pack, items, repeats=1)
    assert data["scores"]["answered"] == len(items) and data["scores"]["server_failed"] == 0
    # the second request fails, and so does its retry (the sixth): kept for --resume
    monkeypatch.setenv("FAKE_ERROR_AT", "2,6")
    partials: list[dict[str, Any]] = []
    data = run_bench(settings, pack, items, repeats=1, checkpoint=partials.append)
    assert data["scores"]["server_failed"] == 1 and data["scores"]["failed"] == 1
    assert "asks failed on the server side" in render_bench(data)
    partial = json.loads(json.dumps(partials[-1]))
    monkeypatch.delenv("FAKE_ERROR_AT")
    again = run_bench(settings, pack, items, repeats=1, resume=partial)
    assert again["scores"]["answered"] == len(items) and again["scores"]["server_failed"] == 0


def test_a_limit_too_short_fails_and_a_longer_one_completes_the_run(
    tmp_path: Path, fake_command: list[str], runtime: Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    model = make_model(tmp_path, "m", native=True)
    sheet = big_sheet(model.path, native=True)
    pack = builtin_pack()
    items = select(pack, ["L1", "P1"], 1)
    settings = Settings(
        command=fake_command, sheet=sheet, runtime=runtime, model=model.path,
        out_dir=tmp_path / "out", run_name="t", use_socket=False, request_timeout=1,
    )  # fmt: skip
    monkeypatch.setattr(bench_module, "RETRY_PAUSE", 0.0)
    monkeypatch.setenv("FAKE_SLOW_AT", "2,6")  # the second request and its retry
    partials: list[dict[str, Any]] = []
    data = run_bench(settings, pack, items, repeats=1, checkpoint=partials.append)
    assert data["scores"]["server_failed"] == 1
    assert data["facts"]["request_timeouts"] == [1]
    assert "longer `--request-timeout`" in render_bench(data)
    partial = json.loads(json.dumps(partials[-1]))
    monkeypatch.setenv("FAKE_SLOW_AT", "1")  # as slow as before, within the new limit
    longer = replace(settings, request_timeout=10)
    again = run_bench(longer, pack, items, repeats=1, resume=partial)
    assert again["scores"]["answered"] == len(items) and again["scores"]["server_failed"] == 0
    assert again["facts"]["request_timeouts"] == [1, 10]
    assert "Time limit for one request: 1 s, 10 s" in render_bench(again)
    # a partial file from before the limit was recorded: it ran under 300 s
    monkeypatch.delenv("FAKE_SLOW_AT")
    del partial["facts"]["request_timeouts"]
    old = run_bench(longer, pack, items, repeats=1, resume=partial)
    assert old["scores"]["answered"] == len(items)
    assert old["facts"]["request_timeouts"] == [10, 300]


@pytest.mark.parametrize("value", ["0", "-5", "1.5", "soon"])
def test_a_bad_request_timeout_is_a_usage_error(value: str, capsys: Any) -> None:
    argv = ["bench", "--server", "s", "--sheet", "s", "--file", "f", "--request-timeout", value]
    with pytest.raises(SystemExit) as stop:
        cli.main(argv)
    assert stop.value.code == 2
    assert "--request-timeout" in capsys.readouterr().err


def test_a_server_error_is_asked_again_on_going_on() -> None:
    from decision_bench.bench import _retry

    assert _retry(None) and _retry(bad("server")) and not _retry(bad("answer"))


def test_a_table_that_does_not_fit_is_not_asked(
    tmp_path: Path, fake_command: list[str], runtime: Runtime
) -> None:
    model = make_model(tmp_path, "m", native=True)
    data = sheet_data(model.path, kind="native")  # context 1024, physical batch 512
    data["verified_with"] = {"build": f"{PINNED.tag}-{PINNED.commit[:9]}", "date": "2026-12-01"}
    sheet = parse_sheet(data)
    pack = builtin_pack()
    items = select(pack, ["L1"], 1)
    settings = Settings(
        command=fake_command, sheet=sheet, runtime=runtime, model=model.path,
        out_dir=tmp_path / "out", run_name="t", use_socket=False,
    )  # fmt: skip
    result = run_bench(settings, pack, items, repeats=1)
    assert {r["status"] for r in result["records"]} == {"too_long"}
    assert all(r["tokens"] > result["facts"]["fit_limit_tokens"] for r in result["records"])
    assert result["scores"]["answered"] == 0
    assert "nothing to score" in render_bench(result)


def test_the_command_line(
    tmp_path: Path, fake_command: list[str], monkeypatch: Any, capsys: Any
) -> None:
    model = make_model(tmp_path, "m", native=True)
    data = sheet_data(model.path, kind="native")
    data["server"].update(context=8192, batch=4096, ubatch=4096)
    sheet_file = tmp_path / "m.toml"
    sheet_file.write_text(_toml(data), encoding="utf-8")
    runtime_file = tmp_path / "runtime.toml"
    runtime_file.write_text(
        (Path(__file__).resolve().parents[1] / "runtime.toml").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    # the fake server is started through its interpreter: give the command as the program
    launcher = tmp_path / "server.cmd"
    monkeypatch.setattr(
        "decision_bench.cli.Settings",
        lambda **kw: Settings(**{**kw, "command": fake_command}),
    )
    out = tmp_path / "reports"
    argv = [
        "--runtime", str(runtime_file), "bench", "--server", str(launcher),
        "--sheet", str(sheet_file), "--file", str(model.path), "--types", "L2,L9",
        "--per-type", "1", "--repeats", "1", "--out", str(out), "--tcp",
        "--request-timeout", "400",
    ]  # fmt: skip
    # the fake server matches no pinned archive and the test sheet records no pass of the
    # checks: refused without both switches
    assert cli.main(argv) == 1
    assert cli.main([*argv, "--allow-unverified-sheet"]) == 1
    assert cli.main([*argv, "--allow-unpinned-program"]) == 1
    assert not (out / "bench").exists() or not list((out / "bench").glob("*.json"))
    code = cli.main([*argv, "--allow-unverified-sheet", "--allow-unpinned-program"])
    assert code == 0
    results = sorted((out / "bench").glob("*.json"))
    assert len(results) == 1
    result = json.loads(results[0].read_text(encoding="utf-8"))
    assert result["scores"]["answered"] == 4
    assert result["facts"]["request_timeouts"] == [400]
    assert result["facts"]["sheet_verification"]["verified"] is False
    assert "**Unverified" in results[0].with_suffix(".md").read_text(encoding="utf-8")
    assert cli.main(["bench-compare", str(results[0]), "--out", str(out)]) == 0
    assert list((out / "bench" / "comparisons").glob("*.md"))
    # a file of before the surface rows and the exact checks: the built-in pack's hash says
    # which tables it had
    for rec in result["records"]:
        del rec["surface"], rec["exact"]
    older = tmp_path / "older.json"
    older.write_text(json.dumps(result), encoding="utf-8")
    assert cli.main(["bench-compare", str(older), "--out", str(tmp_path / "older")]) == 0
    text = next((tmp_path / "older").rglob("*.md")).read_text(encoding="utf-8")
    assert "| longer table | more digits |" in text
    assert "| *more digits*, tuned cutoff (exploratory)" in text
    assert "| *the two exact checks*" in text
    # a file of before the screens without a threshold is refused with a reason, no crash
    del result["scores"]["screens_without_threshold"]
    older.write_text(json.dumps(result), encoding="utf-8")
    capsys.readouterr()
    assert cli.main(["bench-compare", str(older), "--out", str(tmp_path / "older")]) == 1
    assert "older version of the benchmark" in capsys.readouterr().out
    assert cli.main(["pack-write", "--out", str(tmp_path / "pack")]) == 0
    assert cli.main(["pack-check", "--pack", str(tmp_path / "pack")]) == 0
    assert cli.main(["pack-check"]) == 0


def _toml(data: dict[str, Any]) -> str:
    def value(v: Any) -> str:
        if isinstance(v, bool):
            return "true" if v else "false"
        if isinstance(v, int):
            return str(v)
        if isinstance(v, list):
            return "[" + ", ".join(value(x) for x in v) + "]"
        return json.dumps(v)

    lines = [f"{k} = {value(v)}" for k, v in data.items() if not isinstance(v, dict)]
    for k, v in data.items():
        if isinstance(v, dict):
            lines += ["", f"[{k}]"] + [f"{kk} = {value(vv)}" for kk, vv in v.items()]
    return "\n".join(lines) + "\n"
