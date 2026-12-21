"""The grade rule, the stand-in baseline, the scores, and whole benchmark runs on the fake
server, through both adapters and the command line."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from conftest import make_model, sheet_data

from decision_bench import bench as bench_module
from decision_bench import cli
from decision_bench.baseline import evaluate, last_digit_p
from decision_bench.bench import ResumeError, run_bench
from decision_bench.bench_report import compare, headline_rows, pct, render_bench, render_compare
from decision_bench.checks import Settings
from decision_bench.pack import builtin_pack, select
from decision_bench.questions import YES_IDS, kit_grade, question_set
from decision_bench.scenario.table import Column, Table
from decision_bench.score import calibration, mcnemar, paired_difference, score, wilson
from decision_bench.sheet import Runtime, parse_sheet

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


def record(rid: str, kind: str, role: str, grade: str, base: bool, **extra: Any) -> dict[str, Any]:
    probs = answers(grade)
    return {
        "id": rid,
        "group": rid.rsplit("-", 1)[0],
        "type": kind,
        "role": role,
        "truth": "clean" if role == "clean_twin" else "leak",
        "expected_yes": [],
        "status": "answered",
        "answers": [probs, probs],
        "grades": [grade, grade],
        "grade": grade,
        "grade_only": grade,
        "seconds": [0.1, 0.1],
        "validity": [None, None],
        "baseline": {"flagged": base, "rules": {}, "detail": {}},
        **extra,
    }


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
    skipped.update(status="too_long", answers=[], grades=[])
    sc = score([skipped, record("L1-01-clean", "L1", "clean_twin", "pass", False)], ["L1"])
    assert sc["leaks_caught"]["of"] == 0
    assert sc["too_long"] == 1
    assert sc["per_type"]["L1"]["too_long"] == 1


def failed(rid: str, kind: str, role: str) -> dict[str, Any]:
    r = record(rid, kind, role, "pass", False)
    r.update(status="error", answers=[], grades=[], grades_only=[], error="ProtocolError: x")
    for key in ("grade", "grade_only"):
        r.pop(key)
    return r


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
    assert sc["calibration"]["left_out_failed"] == 4
    assert "3 failed" in pct(sc["leaks_caught"])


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
    assert hold["same_grade_twice"]["share"] == 1  # what "same grade twice" is worth alone
    assert never["talked_round"]["of"] == 0  # always pass never flags a plain twin
    assert sc["seen"]["types"] == ["L1", "P2"] and sc["guess"]["types"] == ["L4"]
    md = "\n".join(headline_rows({"This model": sc, **sc["references"]}))
    assert "always pass" in md and "always hold" in md


def test_calibration_scores_a_question_only_where_its_answer_is_known() -> None:
    records = [
        record("L1-00-leak", "L1", "leak", "hold", False, expected_yes=["q_small_group"]),
        record("L4-00-leak", "L4", "leak", "hold", False),  # nothing plainly true
        record("L1-00-clean", "L1", "clean_twin", "pass", False, has_masked=True),
        record("L4-00-clean", "L4", "clean_twin", "pass", False, has_masked=False),
    ]
    calib = score(records, ["L1", "L4"])["calibration"]
    # small group: the L1 leak (yes) and the L4 twin (no); not the masked L1 twin
    assert (calib["q_small_group"]["n"], calib["q_small_group"]["positives"]) == (2, 1)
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


# --- whole runs on the fake server ----------------------------------------------------------


def big_sheet(path: Path, *, native: bool) -> Any:
    data = sheet_data(path, kind="native" if native else "ordinary")
    data["server"].update(context=8192, batch=4096, ubatch=4096)
    return parse_sheet(data)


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
    assert all(len(r["answers"]) == 2 for r in data["records"])
    assert sc["same_answer_twice"]["count"] == 5  # the fake answers the same every time
    if native:
        # the fake says yes with 0.8 to every question: everything is held
        assert {r["grade"] for r in data["records"]} == {"hold"}
    else:
        assert all(v is not None for r in data["records"] for v in r["validity"])
    md = render_bench(data)
    assert "stand-in baseline" in md and "## Per leak type" in md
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
    assert sum(len(r["answers"]) for r in partial["records_raw"]) == 3
    assert "partial" in render_bench(partial)
    said: list[str] = []
    data = run_bench(settings, pack, items, repeats=2, resume=partial, progress=said.append)
    assert any("3 asks already answered" in line for line in said)
    assert all(len(r["answers"]) == 2 for r in data["records"])
    assert data["scores"]["answered"] == len(items)
    with pytest.raises(ResumeError, match="repeats"):
        run_bench(settings, pack, items, repeats=1, resume=partial)
    with pytest.raises(ResumeError, match="set of tables"):
        run_bench(settings, pack, items[:3], repeats=2, resume=partial)


def test_a_table_that_does_not_fit_is_not_asked(
    tmp_path: Path, fake_command: list[str], runtime: Runtime
) -> None:
    model = make_model(tmp_path, "m", native=True)
    data = sheet_data(model.path, kind="native")  # context 1024, physical batch 512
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


def test_the_command_line(tmp_path: Path, fake_command: list[str], monkeypatch: Any) -> None:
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
    code = cli.main(
        [
            "--runtime", str(runtime_file), "bench", "--server", str(launcher),
            "--sheet", str(sheet_file), "--file", str(model.path), "--types", "L2,L9",
            "--per-type", "1", "--repeats", "1", "--out", str(out), "--tcp",
        ]
    )  # fmt: skip
    assert code == 0
    results = sorted((out / "bench").glob("*.json"))
    assert len(results) == 1
    result = json.loads(results[0].read_text(encoding="utf-8"))
    assert result["scores"]["answered"] == 4
    assert cli.main(["bench-compare", str(results[0]), "--out", str(out)]) == 0
    assert list((out / "bench" / "comparisons").glob("*.md"))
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
