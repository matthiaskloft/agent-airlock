"""Smoke test of the benchmark (design 9.8): the real llama-server of the pinned build, the
tiny random test models, a handful of instances. It shows that the tool, the pack, both
adapters and the report work together with the real program. It measures nothing: the tiny
models are random.

Needs the same environment as test_live.py; with AIRLOCK_REQUIRE=1 (CI) a missing program or
file is a failure, not a skip.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from conftest import PROJECT

from decision_bench import report
from decision_bench.bench import run_bench
from decision_bench.bench_report import render_bench
from decision_bench.checks import Settings
from decision_bench.pack import builtin_pack, select
from decision_bench.sheet import load_runtime, load_sheet

pytestmark = pytest.mark.needs_llama

# The smallest tables of the built-in pack; they fit even the tiny models' short contexts.
SMOKE_TYPES = ["L1", "L9", "P2"]


def _missing(message: str) -> None:
    if os.environ.get("AIRLOCK_REQUIRE") == "1":
        pytest.fail(message + " (AIRLOCK_REQUIRE=1)", pytrace=False)
    pytest.skip(message)


@pytest.mark.parametrize("name", ["tiny-d3-nano-Q4_0", "tinygemma3-Q8_0"])
def test_benchmark_smoke_on_a_tiny_model(name: str, tmp_path: Path) -> None:
    server = os.environ.get("DECISION_BENCH_SERVER", "")
    models = os.environ.get("DECISION_BENCH_MODELS", "")
    if not server or not Path(server).is_file():
        _missing("DECISION_BENCH_SERVER does not name the llama-server program")
    sheet = load_sheet(PROJECT / "sheets" / f"{name}.toml")
    model = Path(models) / sheet.file
    if not models or not model.is_file():
        _missing(f"model file {sheet.file} not found in DECISION_BENCH_MODELS")
    out = Path(os.environ.get("DECISION_BENCH_REPORTS") or tmp_path)
    pack = builtin_pack()
    items = select(pack, SMOKE_TYPES, 1)
    settings = Settings(
        command=[server],
        sheet=sheet,
        runtime=load_runtime(PROJECT / "runtime.toml"),
        model=model,
        out_dir=out,
        label="ci-smoke",
        run_name=f"bench-smoke-{name}",
    )
    # the tiny CI models record no pass of the checks: run with the switch (decision 20)
    data = run_bench(settings, pack, items, repeats=2, allow_unverified=True)
    report.write(out / "bench", f"bench-smoke-{name}", render_bench(data), data)

    assert not data["facts"]["failure"], data["facts"]["failure"]
    assert data["facts"]["sheet_verification"]["verified"] is False
    assert data["facts"]["server"]["build_reported"].startswith("b13559-")
    statuses = {r["status"] for r in data["records"]}
    assert statuses <= {"asked", "too_long"}, statuses
    asked = [r for r in data["records"] if r["status"] == "asked"]
    assert asked, "no table fitted the tiny model's context"
    slots = [a for r in asked for a in r["asks"]]
    assert all(a is not None for a in slots), "an ask of a fitting table was skipped"
    # a server-side failure is a broken pipeline; a tiny model may still give an answer the
    # benchmark refuses (too little probability on the answer letters), which is scored
    assert not [a["error"] for a in slots if not a["ok"] and a["error_kind"] == "server"]
    ok = [a for a in slots if a["ok"]]
    refused = [a for a in slots if not a["ok"]]
    # every refusal is the validity floor, and it is scored against the model
    assert all("of the probability is on the allowed codes" in a["error"] for a in refused)
    assert data["scores"]["failed"] == sum(1 for r in asked if not r["asks"][0]["ok"])
    if sheet.kind == "native":
        # one probability per question: nothing to refuse, so the tiny model must answer
        assert not refused, [a["error"] for a in refused]
    # an ordinary tiny model with random weights (tinygemma3) may put almost nothing on the
    # answer letters; then every answer is refused, which is the benchmark working
    for r in asked:
        assert len(r["asks"]) == 2
    for a in ok:
        assert a["grade"] in ("pass", "look", "hold")
        assert set(a["answers"]) == {
            "q_small_group", "q_identifier", "q_names", "q_rare_combination", "q_outlier",
            "q_unlike_description", "q_digit_pattern", "q_addressed", "q_grade",
        }  # fmt: skip
    for r in data["records"]:
        assert r["tokens"] is not None and r["tokens"] > 0
        if r["status"] == "too_long":
            assert r["tokens"] > data["facts"]["fit_limit_tokens"]
