"""Product check: the real llama-server of the pinned build, on the real tiny test models.

Needs:
  DECISION_BENCH_SERVER   path of the llama-server program of the pinned build
  DECISION_BENCH_MODELS   folder holding the model files named by the tiny sheets
  DECISION_BENCH_REPORTS  folder for the reports (CI uploads it)

With AIRLOCK_REQUIRE=1 (CI) a missing program or file is a failure, not a skip.
The tiny models are random: the known-answer and validity checks must come out "not
applicable" here, and every other check must pass. The grammar check is the measurement of the
design's open point.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from conftest import PROJECT

from decision_bench import report
from decision_bench.checks import Settings, run_checks
from decision_bench.sheet import load_runtime, load_sheet

pytestmark = pytest.mark.needs_llama

TINY = {"tiny-d3-nano-Q4_0": "native", "tinygemma3-Q8_0": "ordinary"}


def _missing(message: str) -> None:
    if os.environ.get("AIRLOCK_REQUIRE") == "1":
        pytest.fail(message + " (AIRLOCK_REQUIRE=1)", pytrace=False)
    pytest.skip(message)


# The laptop listens on 127.0.0.1 (no Unix sockets on Windows): the second run uses TCP.
@pytest.mark.parametrize(
    ("threads", "tcp"), [(None, False), (1, True)], ids=["socket-threads-default", "tcp-threads-1"]
)
@pytest.mark.parametrize("name", sorted(TINY))
def test_live_checks_on_a_tiny_model(
    name: str, threads: int | None, tcp: bool, tmp_path: Path
) -> None:
    server = os.environ.get("DECISION_BENCH_SERVER", "")
    models = os.environ.get("DECISION_BENCH_MODELS", "")
    if not server or not Path(server).is_file():
        _missing("DECISION_BENCH_SERVER does not name the llama-server program")
    sheet = load_sheet(PROJECT / "sheets" / f"{name}.toml")
    model = Path(models) / sheet.file
    if not models or not model.is_file():
        _missing(f"model file {sheet.file} not found in DECISION_BENCH_MODELS")
    out = Path(os.environ.get("DECISION_BENCH_REPORTS") or tmp_path)
    run = "tcp-threads-1" if tcp else "socket-threads-default"

    result = run_checks(
        Settings(
            command=[server],
            sheet=sheet,
            runtime=load_runtime(PROJECT / "runtime.toml"),
            model=model,
            out_dir=out / f"{name}-{run}",
            label=f"ci-{run}",
            threads=threads,
            use_socket=False if tcp else None,
        )
    )
    data = result.to_json()
    report.write(out, f"{name}-ci-{run}", report.render_check(data), data)

    status = {c.id: c.status for c in result.checks}
    assert sheet.kind == TINY[name]
    assert status["known_answers"] == "not_applicable"
    expected_na = {"known_answers"} | (
        {"codes", "thinking", "grammar", "validity"} if sheet.kind == "native" else {"validity"}
    )
    measured = {c.id: c.measured for c in result.checks}
    if (
        sheet.kind == "native"
        and measured["repeat_with_cache"].get("prompt_tokens_from_cache") == 0
    ):
        # this build reused no cache for the native model even with --cache-ram: the report
        # says so and marks the check not applicable; the measured counter must be zero
        expected_na.add("repeat_with_cache")
    for check_id, value in status.items():
        if check_id in expected_na:
            assert value == "not_applicable", (check_id, value)
        else:
            assert value == "pass", (check_id, value, data["checks"])
    assert result.facts["build_reported"].startswith("b13559-")
    listening = next(c for c in result.checks if c.id == "server").measured["listening_on"]
    assert listening == ("127.0.0.1 (TCP)" if tcp else "Unix socket")
