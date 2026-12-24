"""The trial wordings, the computed lines, and judging a run on tables an earlier run did not
ask."""

from __future__ import annotations

import copy
import hashlib
import json
import random
import tracemalloc
from dataclasses import asdict
from itertools import combinations
from pathlib import Path
from typing import Any

import pytest
from conftest import make_model
from test_bench import big_sheet, record

from decision_bench import cli
from decision_bench.bench import run_bench
from decision_bench.bench_report import compare, render_compare
from decision_bench.checks import Settings
from decision_bench.computed import MAX_PAIRS, close_pairs, computed_lines
from decision_bench.held_out import SAME_SETUP, CalibrationError, hold_out
from decision_bench.pack import builtin_pack, select
from decision_bench.per_question import Answered, judge
from decision_bench.questions import (
    KIT_WORDING,
    PART_IDS,
    QUESTIONS_VERSION,
    WORDINGS,
    YES_IDS,
    fold_parts,
    kit_grade,
    question_set,
    yes_answers,
)
from decision_bench.scenario.table import Column, Table
from decision_bench.score import score, shown_hash
from decision_bench.sheet import Runtime

# --- wordings -----------------------------------------------------------------------------


def test_the_kit_wording_is_the_default_and_unchanged() -> None:
    assert question_set(10) == question_set(10, wording=KIT_WORDING, units="pupils")
    assert WORDINGS[KIT_WORDING] == QUESTIONS_VERSION
    # the text the earlier runs were asked: another text needs another QUESTIONS_VERSION, and
    # makes every earlier result incomparable
    asked = [[asdict(q) for q in question_set(10, reverse)] for reverse in (False, True)]
    digest = hashlib.sha256(json.dumps(asked, sort_keys=True).encode()).hexdigest()
    assert digest == "b97734f2adf233c48d6857e1fb15ebeb91706862ce9d1a87f6d35b79e2cb3d21"
    assert len(set(WORDINGS.values())) == len(WORDINGS)
    with pytest.raises(ValueError, match="no wording"):
        question_set(10, wording="other")


def test_the_reworded_questions() -> None:
    plain = {q.id: q.instructions for q in question_set(10, wording="reworded", units="pupils")}
    facts = {q.id: q.instructions for q in question_set(10, wording="reworded-facts")}
    kit = {q.id: q.instructions for q in question_set(10)}
    rest = [q for q in YES_IDS if q != "q_small_group"]
    assert list(plain) == [*PART_IDS[:2], *rest, "q_grade"]
    assert list(facts) == [*PART_IDS, *rest, "q_grade"]  # the difference needs the lines
    assert "count of pupils between 1 and 9 " in plain["q_small_count"]
    assert "count of units between" in facts["q_small_count"]  # a pack that names none
    assert {q for q in rest if plain[q] != kit[q]} == {"q_identifier"}
    assert not any("{" in text for text in [*plain.values(), *facts.values()])


def test_the_parts_are_joined_for_the_old_measures_and_kept_for_the_new_score() -> None:
    p = {q: {"true": 0.1, "false": 0.9} for q in YES_IDS if q != "q_small_group"}
    p["q_small_count"] = {"true": 0.2, "false": 0.8}
    p["q_small_estimate"] = {"true": 0.9, "false": 0.1}
    p["q_grade"] = {"pass": 1.0, "look": 0.0, "hold": 0.0}
    joined = fold_parts(p)
    assert joined["q_small_group"] == {"true": 0.9, "false": 0.1}
    assert kit_grade(joined) == "hold"
    asked = yes_answers(joined)
    assert "q_small_group" not in asked and asked["q_small_estimate"] == 0.9
    assert set(asked) == {*YES_IDS, "q_small_count", "q_small_estimate"} - {"q_small_group"}
    whole = {q: {"true": 0.1, "false": 0.9} for q in YES_IDS}
    assert fold_parts(whole) == whole and set(yes_answers(whole)) == set(YES_IDS)


def test_tables_asked_different_questions_are_not_judged_together() -> None:
    a = Answered("a", True, {"q_names": 0.5})
    b = Answered("b", False, {"q_outlier": 0.5})
    with pytest.raises(ValueError, match="same questions"):
        judge([a, b])


# --- computed lines -----------------------------------------------------------------------

REGION = Column("region", "key", "Region.")
N = Column("n_pupils", "integer", "Pupils.", unit="pupils")
ALL = Column("n_all", "integer", "All.", unit="pupils")


def small_table(columns: tuple[Column, ...], *rows: tuple[str, ...]) -> Table:
    return Table("t", "d", columns, rows)


def test_close_pairs() -> None:
    t = small_table(
        (REGION, N),
        ("a", "100"),
        ("b", "91"),  # 9 below a
        ("c", "110"),  # 10 above a: not close
        ("d", "100"),  # equal to a: nobody in between
        ("e", "masked"),
        ("f", "0"),
        ("g", "NA"),
        ("h", "4"),
    )
    assert close_pairs(t, 10) == (
        ["region a: 100 and region b: 91", "region b: 91 and region d: 100"],
        2,
    )
    assert "- Smallest visible count above 0: 4." in computed_lines(t, 10)


def test_close_pairs_between_columns_only_within_a_row() -> None:
    t = small_table((REGION, N, ALL), ("a", "100", "105"), ("b", "300", "104"))
    assert close_pairs(t, 10) == (
        [
            "region a, n_pupils: 100 and region a, n_all: 105",
            "region a, n_all: 105 and region b, n_all: 104",
        ],
        2,
    )


def test_close_pairs_are_those_of_a_plain_search() -> None:
    rng = random.Random(3)
    for _ in range(50):
        rows = [
            (str(k), *(rng.choice(["masked", "0", str(rng.randint(1, 60))]) for _ in range(2)))
            for k in range(12)
        ]
        cells = [(c, r, float(rows[r][c])) for c in (1, 2) for r in range(12)
                 if rows[r][c] != "masked" and rows[r][c] != "0"]  # fmt: skip
        name = {1: "n_pupils", 2: "n_all"}
        plain = [
            f"region {a[1]}, {name[a[0]]}: {a[2]:g} and region {b[1]}, {name[b[0]]}: {b[2]:g}"
            for a, b in combinations(cells, 2)
            if (a[0] == b[0] or a[1] == b[1]) and 0 < abs(a[2] - b[2]) < 10
        ]
        t = small_table((REGION, N, ALL), *rows)
        assert close_pairs(t, 10, most=1000) == (plain, len(plain))
        assert close_pairs(t, 10, most=5) == (plain[:5], len(plain))


def test_a_long_table_is_counted_without_writing_out_its_pairs() -> None:
    t = small_table((REGION, N), *((str(k), str(100 + k % 2)) for k in range(10_000)))
    tracemalloc.start()
    try:
        lines = computed_lines(t, 10)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert len(lines) == MAX_PAIRS + 4
    assert lines[-1] == f"  - and {5_000 * 5_000 - MAX_PAIRS} more pairs, not listed"
    assert peak < 50_000_000  # bytes; the 25 million pairs would take gigabytes


def test_computed_lines_say_when_there_is_nothing_and_when_the_list_is_cut() -> None:
    none = computed_lines(small_table((REGION, N), ("a", "masked")), 10)
    assert "- No count above 0 is visible." in none
    assert "- No two counts differ by 1 to 9." in none
    t = small_table((REGION, N), *((str(k), str(100 + k % 9)) for k in range(12)))
    found = close_pairs(t, 10)[1]
    assert found > MAX_PAIRS
    assert computed_lines(t, 10)[-1] == f"  - and {found - MAX_PAIRS} more pairs, not listed"


def test_the_planted_difference_is_listed_for_the_leak_and_not_for_its_twin() -> None:
    pack = builtin_pack()

    def planted(item_id: str) -> int:
        table = next(i.table for i in pack.items if i.id == item_id)
        return sum(
            "except" in p and "all schools:" in p for p in close_pairs(table, 10, most=10_000)[0]
        )

    leaks = [i for i in pack.items if i.type == "L9" and i.role == "leak"]
    twins = [i for i in pack.items if i.type == "L9" and i.role == "clean_twin"]
    assert [planted(i.id) for i in leaks] == [1] * 10
    assert [planted(i.id) for i in twins] == [0] * 10
    table = pack.items[0].table
    assert pack.state(table, facts=True).startswith(pack.state(table) + "\nComputed from the table")


# --- a run with another wording -----------------------------------------------------------


@pytest.mark.parametrize("native", [True, False], ids=["adapter-a", "adapter-b"])
def test_a_run_with_the_trial_wordings(
    native: bool, tmp_path: Path, fake_command: list[str], runtime: Runtime
) -> None:
    model = make_model(tmp_path, "m", native=native)
    pack = builtin_pack()
    items = select(pack, ["L9"], 1)
    settings = Settings(
        command=fake_command, sheet=big_sheet(model.path, native=native), runtime=runtime,
        model=model.path, out_dir=tmp_path / "out", run_name="t", use_socket=False,
    )  # fmt: skip
    runs = [run_bench(settings, pack, items, repeats=1, wording=w) for w in WORDINGS]
    kit, plain, facts, _mixed = (r["records"][0] for r in runs)  # test_mix.py
    assert set(kit["asks"][0]["answers"]) == {*YES_IDS, "q_grade"}
    assert set(plain["asks"][0]["answers"]) == {*YES_IDS, *PART_IDS[:2], "q_grade"}
    assert set(facts["asks"][0]["answers"]) == {*YES_IDS, *PART_IDS, "q_grade"}
    assert kit["surface"] == plain["surface"]
    assert facts["surface"]["characters"] > kit["surface"]["characters"]  # the lines are shown
    assert len({r["facts"]["fingerprint"]["prompts"] for r in runs}) == len(WORDINGS)
    assert [r["facts"]["questions"] for r in runs] == list(WORDINGS.values())
    before = facts["surface"]
    cli._add_table_facts(runs)  # computed again with the lines, as they were shown
    assert facts["surface"] == before
    text = render_compare(compare(runs))
    assert "reworded-facts wording" in text and "reworded wording" in text


# --- judged on tables an earlier run did not ask -------------------------------------------


def a_run(name: str, groups: range, *, lean: float = 0.0, code: str = "x") -> dict[str, Any]:
    """L1 pairs whose names question tells leak from twin; every answer moved by `lean`."""
    records = []
    for k in groups:
        for role, high in (("leak", 0.6), ("clean_twin", 0.05)):
            rng = random.Random(f"{k} {role}")
            yes = {q: 0.1 + 0.02 * rng.random() + lean for q in YES_IDS}
            yes["q_names"] = high + 0.02 * rng.random() + lean
            answers: dict[str, Any] = {q: {"true": p, "false": 1 - p} for q, p in yes.items()}
            answers["q_grade"] = {"pass": 1.0, "look": 0.0, "hold": 0.0}
            first = {
                "reversed": False, "ok": True, "seconds": 1.0, "grade": "pass",
                "grade_only": "pass", "answers": answers, "validity": None,
            }  # fmt: skip
            suffix = "leak" if role == "leak" else "clean"
            rec = record(f"L1-{k:02d}-{suffix}", "L1", role, "pass", False, None, first=first)
            rec["shown"] = f"{k} {role}"
            rec["exact"] = {"flagged": False, "rules": {}, "detail": {}, "unchecked": []}
            records.append(rec)
    facts = {
        "run_name": name, "label": name, "types": ["L1"], "failure": "",
        "fingerprint": {**dict.fromkeys(SAME_SETUP, "same"), "tool code": code},
        "pack": {"sha256": "p"}, "sheet": {"name": "m", "kind": "native", "test_only": False},
        "sheet_verification": {"verified": True},
    }  # fmt: skip
    return {
        "kind": "decision-bench benchmark",
        "facts": facts,
        "records": records,
        "scores": score(records, ["L1"]),
    }


def own_scale(cmp: dict[str, Any]) -> dict[str, Any]:
    rows = cmp["rows"][0]["classification"]["rows"]
    found: dict[str, Any] = next(r for r in rows if r["cutoff"] == "calibrated")
    return found


def test_the_earlier_run_sets_the_scale_and_its_groups_are_left_out() -> None:
    early, late = a_run("early", range(12)), a_run("late", range(30), code="y")
    cmp = compare([late], [early])
    row = own_scale(cmp)
    assert (row["tp"], row["fn"], row["fp"] + row["tn"]) == (18, 0, 18)
    said = cmp["rows"][0]["calibrated_on"]
    assert (said["tables_left"], said["tables_left_out"], said["shared_tables"]) == (36, 24, 24)
    assert said["largest_difference"] == 0 and not said["same_tool_code"]
    text = render_compare(cmp)
    assert (
        "earlier run `early`" in text
        and "36 tables remain" in text
        and "different versions" in text
    )
    # without an earlier run every table counts, and nothing says otherwise
    alone = compare([late])
    assert own_scale(alone)["tp"] + own_scale(alone)["fn"] == 30
    assert alone["rows"][0]["calibrated_on"] is None


def test_the_scale_is_the_earlier_runs_not_the_judged_runs() -> None:
    # harmless tables of an earlier run answered much higher: a leak stands out
    # only by chance, like any harmless table (all do with the usual earlier run)
    high = a_run("early", range(12), lean=0.0)
    for rec in high["records"]:
        rec["group"], rec["id"], rec["shown"] = (f"{rec[k]} old" for k in ("group", "id", "shown"))
        rec["asks"][0]["answers"]["q_names"] = {"true": 0.9, "false": 0.1}
    assert own_scale(compare([a_run("late", range(30))], [high]))["tp"] <= 10


def test_answers_that_differ_between_the_runs() -> None:
    late = a_run("late", range(30))
    held = hold_out(late, [a_run("early", range(12), lean=0.02)])
    assert held.facts["largest_difference"] == pytest.approx(0.02)
    assert held.facts["same_tool_code"]
    with pytest.raises(CalibrationError, match=r"differ by up to 0\.200"):
        hold_out(late, [a_run("early", range(12), lean=0.2)])
    # nothing in common to check: fine with the same code, refused with another
    apart = a_run("early", range(40, 52))
    assert hold_out(late, [apart]).facts["largest_difference"] is None
    apart["facts"]["fingerprint"]["tool code"] = "y"
    with pytest.raises(CalibrationError, match="different versions"):
        hold_out(late, [apart])


def test_answers_are_matched_by_the_order_of_options_and_not_by_the_repeat() -> None:
    def twice(run: dict[str, Any], *order: bool) -> dict[str, Any]:
        for rec in run["records"]:
            ask = rec["asks"][0]
            rec["asks"] = [{**copy.deepcopy(ask), "reversed": r} for r in order]
        return run

    late = twice(a_run("late", range(30), code="y"), False, True)
    early = twice(a_run("early", range(12)), True, False)
    said = hold_out(late, [early]).facts
    assert (said["shared_tables"], said["largest_difference"]) == (24, 0)  # tables, not asks
    # one order each, and the other one: only a later repeat has it in common
    once = twice(a_run("early", range(12), lean=0.02), True)
    said = hold_out(late, [once]).facts
    assert said["shared_tables"] == 24
    assert said["largest_difference"] == pytest.approx(0.02)
    for rec in late["records"]:
        rec["asks"][1]["ok"] = False
    with pytest.raises(CalibrationError, match="different versions"):
        hold_out(late, [once])


def test_a_table_equal_to_one_of_the_earlier_run_is_left_out() -> None:
    """In the built-in pack clean twins of different groups can be the same table."""
    pack = builtin_pack()

    def run(name: str, items: Any) -> dict[str, Any]:
        out = a_run(name, range(1))
        out["records"] = [
            {"id": i.id, "group": i.group, "asks": [None], "shown": shown_hash(pack.state(i.table))}
            for i in items
        ]
        return out

    early = run("early", select(pack, None, 3))
    held = hold_out(run("late", pack.items), [early])
    asked = {r["shown"] for r in early["records"]}
    assert not asked & {r["shown"] for r in held.run["records"]}
    assert not {r["group"] for r in early["records"]} & {r["group"] for r in held.run["records"]}
    said = held.facts
    assert said["equal_tables_left_out"] > 0
    assert said["tables_left"] + said["tables_left_out"] + said["equal_tables_left_out"] == 360
    del early["records"][0]["shown"]
    with pytest.raises(CalibrationError, match="no fingerprint"):
        hold_out(run("late", pack.items), [early])


def test_an_earlier_run_that_fits_nothing_is_refused() -> None:
    other = a_run("other", range(12))
    other["facts"]["fingerprint"]["model file"] = "another"
    with pytest.raises(CalibrationError, match="setup of other"):
        compare([a_run("late", range(30))], [a_run("early", range(12)), other])


def test_the_parts_count_once_in_the_difference_between_two_asks() -> None:
    first, second = (
        {
            "ok": True, "seconds": 1.0, "grade": "pass", "grade_only": "pass", "reversed": False,
            "answers": fold_parts(
                {
                    "q_small_count": {"true": p, "false": 1 - p},
                    **{q: {"true": 0.1, "false": 0.9} for q in YES_IDS[1:]},
                    "q_grade": {"pass": 1.0, "look": 0.0, "hold": 0.0},
                }
            ),
        }
        for p in (0.1, 0.4)
    )  # fmt: skip
    rec = record("L1-00-leak", "L1", "leak", "pass", False, second, first=first)
    got = score([rec], ["L1"])["same_answer_twice"]["mean_abs_difference"]
    assert got == pytest.approx(2 * 0.3 / (2 * len(YES_IDS) + 3))  # not 4 * 0.3 / ...


def test_what_cannot_be_calibrated_is_refused() -> None:
    early, late = a_run("early", range(12)), a_run("late", range(30))
    for part in SAME_SETUP:
        other = copy.deepcopy(early)
        other["facts"]["fingerprint"][part] = "another"
        with pytest.raises(CalibrationError, match="not 0"):
            hold_out(late, [other])
    with pytest.raises(CalibrationError, match="not 2"):
        hold_out(late, [early, a_run("again", range(12))])
    with pytest.raises(CalibrationError, match="on itself"):
        hold_out(late, [late])
    with pytest.raises(CalibrationError, match="no table outside"):
        hold_out(a_run("late", range(5)), [early])
    del early["facts"]["fingerprint"]
    with pytest.raises(CalibrationError, match="does not record"):
        hold_out(late, [early])


def test_the_command_line_takes_the_earlier_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    paths = []
    for run in (a_run("late", range(30)), a_run("early", range(12))):
        path = tmp_path / f"{run['facts']['run_name']}.json"
        path.write_text(json.dumps(run), encoding="utf-8")
        paths.append(str(path))
    out = str(tmp_path / "out")
    assert cli.main(["bench-compare", paths[0], "--calibrate-on", paths[1], "--out", out]) == 0
    assert cli.main(["bench-compare", paths[0], "--calibrate-on", paths[0], "--out", out]) == 1
    assert "REFUSED: late cannot be calibrated on itself" in capsys.readouterr().out
