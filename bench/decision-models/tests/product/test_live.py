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

import json
import os
from pathlib import Path
from typing import Any

import pytest
from conftest import PROJECT

from decision_bench import report
from decision_bench.adapter_native import NativeAdapter
from decision_bench.cases import CASES
from decision_bench.checks import Settings, probabilities, run_checks, server_settings
from decision_bench.interface import ask
from decision_bench.server import running_server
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
    runtime = load_runtime(PROJECT / "runtime.toml")
    if runtime.builds_pinned:
        # the program and libraries CI unpacked are those of the pinned Linux archive
        assert measured["server"]["program_from_pinned_archive"] == (
            "llama-b13559-bin-ubuntu-x64.tar.gz"
        )
    # The real server's own account of where the weights were, written as a typed JSON event
    # at its clean stop (--log-jsonl): the processor build holds them all in main memory.
    backend = result.facts["backend"]
    assert [p["shown"] for p in backend["placements"]] == [True, True], backend
    assert backend["shown"] == "processor", backend
    # whole MiB, rounded down by the server: the tiny native model (0.4 MB) reads 0
    assert backend["device_model_mib"] == 0, backend
    assert backend["host_model_mib"] >= (40 if sheet.size > 40 * 2**20 else 0), backend
    # -lv 4 lets the library's own load messages reach the log, for a person reading it;
    # here only that they appear at all is checked, the log is not read as data
    log = out / f"{name}-{run}" / result.facts["log_folder"] / "server-cache-on.log"
    assert "load_tensors" in log.read_text(encoding="utf-8", errors="replace")
    listening = next(c for c in result.checks if c.id == "server").measured["listening_on"]
    assert listening == ("127.0.0.1 (TCP)" if tcp else "Unix socket")


# --- a bounded probe of the native model's repeatability --------------------------------------

PROBE_REPEATS = 20
PROBE_SERVERS = {
    # name: (threads, prompt cache on)
    "threads-default-cache-on": (None, True),
    "threads-1-cache-on": (1, True),
    "threads-1-cache-off": (1, False),
}


def test_native_repeat_probe(tmp_path: Path) -> None:
    """Ask every case many times on three servers of the native tiny model; every answer must
    equal the first server's first answer. On processors with AMX the build drifted here while
    weight repacking was on (see the README); the tool now turns it off. This probe
    records every request so that a repeat can show where they start. It fails loudly."""
    server = os.environ.get("DECISION_BENCH_SERVER", "")
    models = os.environ.get("DECISION_BENCH_MODELS", "")
    if not server or not Path(server).is_file():
        _missing("DECISION_BENCH_SERVER does not name the llama-server program")
    sheet = load_sheet(PROJECT / "sheets" / "tiny-d3-nano-Q4_0.toml")
    model = Path(models) / sheet.file
    if not models or not model.is_file():
        _missing(f"model file {sheet.file} not found in DECISION_BENCH_MODELS")
    out = Path(os.environ.get("DECISION_BENCH_REPORTS") or tmp_path)
    runtime = load_runtime(PROJECT / "runtime.toml")
    reference: dict[str, dict[str, float]] = {}
    servers: dict[str, Any] = {}
    worst = 0.0
    for name, (threads, cache) in PROBE_SERVERS.items():
        settings = Settings(
            command=[server],
            sheet=sheet,
            runtime=runtime,
            model=model,
            out_dir=out,
            threads=threads,
        )
        rows: dict[str, list[float]] = {}
        with running_server(
            settings.command,
            server_settings(settings, cache_prompt=cache),
            out / "probe-logs" / f"{name}.log",
            start_timeout=120,
        ) as running:
            adapter = NativeAdapter(running.client)
            for _ in range(PROBE_REPEATS):
                for case in CASES:
                    got = probabilities(ask(adapter, case.request))
                    first = reference.setdefault(case.id, got)
                    diff = max(abs(v - first[k]) for k, v in got.items())
                    rows.setdefault(case.id, []).append(diff)
                    worst = max(worst, diff)
            counters = running.client.prompt_tokens()
        servers[name] = {
            "threads": threads,
            "prompt_cache": cache,
            "prompt_tokens_processed_and_cached": counters,
            "difference_to_first_answer_per_request": rows,
            "max_difference": max(max(r) for r in rows.values()),
        }
    record = {"repeats": PROBE_REPEATS, "servers": servers, "max_difference": worst}
    out.mkdir(parents=True, exist_ok=True)
    (out / "native-repeat-probe.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
    assert worst <= 1e-6, (
        f"the native tiny model did not repeat itself (largest difference {worst:.3g}); "
        "see native-repeat-probe.json in the reports"
    )
