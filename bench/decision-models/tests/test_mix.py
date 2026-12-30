"""The mixed wording: two requests per table, and the same result put together from two runs."""

from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any

import pytest
from conftest import make_model
from test_bench import big_sheet, pinned_as_fake

from decision_bench import bench as bench_module
from decision_bench import cli, interface
from decision_bench.bench import run_bench
from decision_bench.bench_report import compare, render_bench, render_compare
from decision_bench.checks import Settings
from decision_bench.interface import Answer, DecisionRequest, ProtocolError
from decision_bench.mix import MixError, combine
from decision_bench.pack import builtin_pack, select
from decision_bench.questions import (
    FACTS_WORDING,
    MIXED_WORDING,
    NEEDS_FACTS,
    PART_IDS,
    SMALL_GROUP,
    question_set,
    requests_of,
    take_answers,
)
from decision_bench.sheet import Runtime

MARK = "Computed from the table"


def test_each_question_has_one_request_and_together_they_are_all_of_them() -> None:
    sent = requests_of(MIXED_WORDING)
    assert [(s.wording, s.facts) for s in sent] == [("reworded", False), (FACTS_WORDING, True)]
    asked = {s.name: {q.id: s.name for q in question_set(10, wording=s.wording)} for s in sent}
    answers, source = take_answers(MIXED_WORDING, asked)
    assert answers == source
    assert set(answers) == {q.id for q in question_set(10, wording=FACTS_WORDING)}
    assert [q for q, name in source.items() if name == "lines"] == [NEEDS_FACTS]
    with pytest.raises(ValueError, match="several requests"):
        question_set(10, wording=MIXED_WORDING)
    # a wording of one request takes everything it was asked
    assert take_answers(FACTS_WORDING, {"table": asked["lines"]})[0] == asked["lines"]


@pytest.mark.parametrize(
    ("wording", "digest"),
    [
        ("reworded", "f94095b601f6a37d1c545705494a0bac09932da9c40afc6a88b509551003294d"),
        (FACTS_WORDING, "207fe5e4b7e422feed3d9ac36098f5345df143841b41f29ad18d0c40fa5e42ed"),
    ],
)
def test_the_trial_wordings_ask_what_they_did(wording: str, digest: str) -> None:
    asked = [
        [asdict(q) for q in question_set(10, reverse, wording, "pupils")]
        for reverse in (False, True)
    ]
    assert hashlib.sha256(json.dumps(asked, sort_keys=True).encode()).hexdigest() == digest


@pytest.fixture
def heard(monkeypatch: pytest.MonkeyPatch) -> list[DecisionRequest]:
    """Every request, and answers that tell the two apart: a yes-probability of 0.9 to a
    request with the computed lines, 0.1 to one without."""
    requests: list[DecisionRequest] = []
    real = interface.ask

    def ask(adapter: Any, request: DecisionRequest) -> dict[str, Answer]:
        requests.append(request)
        yes = 0.9 if MARK in request.state else 0.1
        return {
            q: a if q == "q_grade" else replace(a, probabilities={"true": yes, "false": 1 - yes})
            for q, a in real(adapter, request).items()
        }

    monkeypatch.setattr(bench_module, "ask", ask)
    return requests


def settings_for(
    tmp_path: Path, command: list[str], runtime: Runtime, *, native: bool = True
) -> Settings:
    model = make_model(tmp_path, "m", native=native)
    return Settings(
        command=command, sheet=big_sheet(model.path, native=native),
        runtime=pinned_as_fake(runtime, command), model=model.path,
        out_dir=tmp_path / "out", run_name="t", use_socket=False,
    )  # fmt: skip


def chosen() -> list[Any]:
    return select(builtin_pack(), ["L9"], 1)


def asks_of(run: dict[str, Any]) -> list[dict[str, Any]]:
    return [a for r in run["records"] for a in r["asks"]]


def said(run: dict[str, Any]) -> list[tuple[Any, ...]]:
    """What a record says about the answers, without what differs between two runs."""
    keep = ("reversed", "ok", "answers", "grade", "grade_only", "validity")
    return [(r["id"], r["status"], [{k: a[k] for k in keep} for a in r["asks"]])
            for r in run["records"]]  # fmt: skip


@pytest.mark.parametrize("native", [True, False], ids=["adapter-a", "adapter-b"])
def test_a_mixed_run_and_the_calculated_mix_agree(
    native: bool,
    tmp_path: Path,
    fake_command: list[str],
    runtime: Runtime,
    heard: list[DecisionRequest],
) -> None:
    pack, items = builtin_pack(), chosen()
    settings = settings_for(tmp_path, fake_command, runtime, native=native)
    real = run_bench(settings, pack, items, repeats=2, wording=MIXED_WORDING)
    assert len(heard) == 2 * 2 * len(items)
    assert sum(MARK in r.state for r in heard) == 2 * len(items)
    for ask in asks_of(real):
        assert set(ask["answers"]) == {SMALL_GROUP, *ask["from"]}
        assert [q for q, name in ask["from"].items() if name == "lines"] == [NEEDS_FACTS]
        assert ask["answers"][NEEDS_FACTS]["true"] == 0.9
        assert ask["answers"][PART_IDS[0]]["true"] == 0.1
        assert ask["answers"][SMALL_GROUP]["true"] == 0.9  # folded after the two are merged
        assert [r["name"] for r in ask["requests"]] == ["table", "lines"]
        assert len({r["prompt"] for r in ask["requests"]}) == 2
        assert len({r["shown"] for r in ask["requests"]}) == 2
        assert all(r["seconds"] >= 0 and r["ok"] for r in ask["requests"])
    assert all(r["tokens"] == max(r["request_tokens"].values()) for r in real["records"])
    assert "two requests" in render_bench(real)

    plain = run_bench(settings, pack, items, repeats=2, wording="reworded")
    facts = run_bench(settings, pack, items, repeats=2, wording=FACTS_WORDING)
    mixed = combine(facts, plain, "made-mix-calculated")  # either order
    assert said(mixed) == said(real)
    assert [r["shown"] for r in mixed["records"]] == [r["shown"] for r in real["records"]]
    assert mixed["scores"]["classification"] == real["scores"]["classification"]
    assert mixed["facts"]["calculated"]["runs"] == {"table": "t", "lines": "t"}
    assert asks_of(mixed)[0]["seconds"] == pytest.approx(
        asks_of(plain)[0]["seconds"] + asks_of(facts)[0]["seconds"]
    )
    assert "Calculated, not run" in render_bench(mixed)
    assert "Calculated, not run" not in render_bench(real)
    text = render_compare(compare([real, mixed]))
    assert "reworded-mixed wording" in text and "calculated, not run" in text


def test_one_failed_request_fails_the_table(
    tmp_path: Path,
    fake_command: list[str],
    runtime: Runtime,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    answering = interface.ask

    def ask(adapter: Any, request: DecisionRequest) -> dict[str, Answer]:
        if MARK in request.state:
            raise ProtocolError("no such answer")
        return answering(adapter, request)

    monkeypatch.setattr(bench_module, "ask", ask)
    pack, items = builtin_pack(), chosen()
    settings = settings_for(tmp_path, fake_command, runtime)
    run = run_bench(settings, pack, items, repeats=1, wording=MIXED_WORDING)
    for slot in asks_of(run):
        assert not slot["ok"] and "answers" not in slot and "grade" not in slot
        assert slot["error"].startswith("request lines: ProtocolError")
        assert [r["ok"] for r in slot["requests"]] == [True, False]
    sc = run["scores"]
    assert sc["answered"] == 0 and sc["failed"] == len(items)
    assert sc["leaks_caught"]["count"] == 0 and sc["false_alarms"]["share"] == 1.0

    # the same from two runs of which one failed
    monkeypatch.setattr(bench_module, "ask", answering)
    plain = run_bench(settings, pack, items, repeats=1, wording="reworded")
    facts = run_bench(settings, pack, items, repeats=1, wording=FACTS_WORDING)
    facts["records"][0]["asks"][0] = {
        "reversed": facts["records"][0]["asks"][0]["reversed"], "ok": False,
        "error_kind": "answer", "error": "x", "seconds": 1.0,
    }  # fmt: skip
    mixed = combine(plain, facts, "made")
    first = mixed["records"][0]["asks"][0]
    assert not first["ok"] and "answers" not in first and first["error"] == "request lines: x"
    assert mixed["scores"]["failed"] == 1


def test_both_prompts_must_fit(
    tmp_path: Path, fake_command: list[str], runtime: Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    pack, items = builtin_pack(), chosen()
    settings = settings_for(tmp_path, fake_command, runtime)
    first = run_bench(settings, pack, items, repeats=1, wording=MIXED_WORDING)
    counted = first["records"][0]["request_tokens"]
    assert counted["lines"] > counted["table"]
    monkeypatch.setattr(bench_module, "fit_limit", lambda s, w: counted["lines"] - 1)
    run = run_bench(settings, pack, items, repeats=1, wording=MIXED_WORDING)
    record = run["records"][0]
    assert record["status"] == "too_long" and record["asks"] == [None]
    plain = run_bench(settings, pack, items, repeats=1, wording="reworded")
    facts = run_bench(settings, pack, items, repeats=1, wording=FACTS_WORDING)
    assert plain["records"][0]["status"] == "asked" and facts["records"][0]["status"] == "too_long"
    mixed = combine(plain, facts, "made")
    assert [r["status"] for r in mixed["records"]] == [r["status"] for r in run["records"]]


def test_a_mixed_run_goes_on_from_its_partial_file(
    tmp_path: Path, fake_command: list[str], runtime: Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    pack, items = builtin_pack(), chosen()
    settings = settings_for(tmp_path, fake_command, runtime)
    monkeypatch.setattr(bench_module, "RETRY_PAUSE", 0.0)
    # the second request of the first table fails, and again when asked at the end
    monkeypatch.setenv("FAKE_ERROR_AT", f"2,{2 * len(items) + 2}")
    partials: list[dict[str, Any]] = []
    run = run_bench(
        settings, pack, items, repeats=1, wording=MIXED_WORDING, checkpoint=partials.append
    )
    assert run["scores"]["server_failed"] == 1
    partial = json.loads(json.dumps(partials[-1]))
    monkeypatch.delenv("FAKE_ERROR_AT")
    again = run_bench(settings, pack, items, repeats=1, wording=MIXED_WORDING, resume=partial)
    assert again["scores"]["answered"] == len(items)
    assert all(len(a["requests"]) == 2 for a in asks_of(again))


def test_the_mix_is_refused_when_the_runs_differ(
    tmp_path: Path, fake_command: list[str], runtime: Runtime
) -> None:
    pack, items = builtin_pack(), chosen()
    settings = settings_for(tmp_path, fake_command, runtime)
    plain = run_bench(settings, pack, items, repeats=1, wording="reworded")
    facts = run_bench(settings, pack, items, repeats=1, wording=FACTS_WORDING)
    mixed = combine(plain, facts, "made")

    def refused(why: str, first: dict[str, Any], second: dict[str, Any]) -> None:
        with pytest.raises(MixError, match=why):
            combine(first, second, "made")

    def altered(change: Any) -> dict[str, Any]:
        other = copy.deepcopy(facts)
        change(other)
        return other

    refused("one run of", plain, plain)
    refused("one run of", plain, mixed)
    parts = ("model file", "set of tables", "pack", "sheet", "tool code", "threads", "look at")
    for part in (*parts, "order seed", "machine", "server program"):
        other = altered(lambda r, p=part: r["facts"]["fingerprint"].update({p: "other"}))
        refused(f"another {part}", plain, other)
    refused("does not record its pack", plain,
            altered(lambda r: r["facts"]["fingerprint"].pop("pack")))  # fmt: skip
    refused("partial", plain, altered(lambda r: r.update(kind=bench_module.PARTIAL_KIND)))
    refused("did not finish", plain, altered(lambda r: r["facts"].update(failure="stopped")))
    later = altered(lambda r: r["records"][0]["asks"].append(None))  # the first ask was made
    refused("did not finish", plain, later)
    refused("did not finish", plain,
            altered(lambda r: r["records"][0].update(status="not_asked")))  # fmt: skip
    refused("same backend", plain,
            altered(lambda r: r["facts"]["backend"].update(shown="graphics chip")))  # fmt: skip
    refused("same tables", plain, altered(lambda r: r["records"].pop()))
    refused("another reversed", plain,
            altered(lambda r: r["records"][0].update(reversed=[None])))  # fmt: skip
    refused("other questions", plain, altered(lambda r: r["facts"].update(questions="old")))
    refused("not those of its wording", plain,
            altered(lambda r: r["records"][0]["asks"][0]["answers"].pop(NEEDS_FACTS)))  # fmt: skip
    unverified = altered(lambda r: r["facts"].update(sheet_verification={"verified": False}))
    assert not combine(plain, unverified, "made")["facts"]["sheet_verification"]["verified"]


def test_the_command_puts_the_mix_together(
    tmp_path: Path,
    fake_command: list[str],
    runtime: Runtime,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pack, items = builtin_pack(), chosen()
    settings = settings_for(tmp_path, fake_command, runtime)
    paths = []
    for wording in ("reworded", FACTS_WORDING):
        path = tmp_path / f"{wording}.json"
        data = run_bench(settings, pack, items, repeats=1, wording=wording)
        data["facts"]["label"] = "source"
        if wording == "reworded":  # a file from before the limit was recorded
            del data["facts"]["request_timeouts"]
        else:
            data["facts"]["request_timeouts"] = [900]
        path.write_text(json.dumps(data), encoding="utf-8")
        paths.append(str(path))
    out = tmp_path / "reports"
    assert cli.main(["bench-mix", *paths, "--out", str(out)]) == 0
    assert "no model was run" in capsys.readouterr().out
    (made,) = (out / "bench").glob("*mix-calculated.json")
    assert json.loads(made.read_text(encoding="utf-8"))["facts"]["label"] == ""
    assert json.loads(made.read_text(encoding="utf-8"))["facts"]["request_timeouts"] == [300, 900]
    named = tmp_path / "named"
    assert cli.main(["bench-mix", *paths, "--out", str(named), "--label", "final"]) == 0
    (kept,) = (named / "bench").glob("*mix-calculated-final.json")
    before = kept.read_bytes()
    assert json.loads(before)["facts"]["label"] == "final"
    with monkeypatch.context() as frozen:  # the same name again: the same second, say
        frozen.setattr(cli, "run_stem", lambda *_: kept.stem)
        assert cli.main(["bench-mix", *paths, "--out", str(named)]) == 1
    assert kept.read_bytes() == before
    assert "nothing is overwritten" in capsys.readouterr().out.split("REFUSED")[-1]
    assert cli.main(["bench-compare", str(made), paths[0], "--out", str(out)]) == 0
    (report,) = (out / "bench" / "comparisons").glob("*.md")
    assert "calculated, not run" in report.read_text(encoding="utf-8")
    assert cli.main(["bench-mix", paths[0], paths[0], "--out", str(out)]) == 1
    assert cli.main(["bench-mix", paths[0], str(tmp_path / "none.json")]) == 1
    assert "REFUSED" in capsys.readouterr().out
