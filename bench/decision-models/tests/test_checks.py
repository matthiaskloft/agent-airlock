"""The checks end to end against the fake server: every way out, and never a false pass."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import ModelFixture, make_model

from decision_bench.cases import CASES, KnownCase
from decision_bench.checks import CHECK_IDS, RunResult, Settings, graded, run_checks
from decision_bench.interface import Question
from decision_bench.sheet import Runtime

# Cases whose expected answer is the first option: the fake model favours it.
FIRST = tuple(KnownCase(c.id, c.state, c.question, c.question.answer_keys[0]) for c in CASES)


def run(
    command: list[str],
    model: ModelFixture,
    runtime: Runtime,
    tmp_path: Path,
    cases: tuple[KnownCase, ...] = FIRST,
) -> RunResult:
    return run_checks(
        Settings(
            command=command,
            sheet=model.sheet,
            runtime=runtime,
            model=model.path,
            out_dir=tmp_path / "out",
            cases=cases,
            start_timeout=30,
        )
    )


def by_id(result: RunResult) -> dict[str, str]:
    return {c.id: c.status for c in result.checks}


def test_graded() -> None:
    assert graded(0.0, 1e-6, 1e-3, higher=False) == "pass"
    assert graded(1e-4, 1e-6, 1e-3, higher=False) == "look"
    assert graded(1.0, 1e-6, 1e-3, higher=False) == "fail"
    assert graded(0.95, 0.9, 0.5, higher=True) == "pass"
    assert graded(0.6, 0.9, 0.5, higher=True) == "look"
    assert graded(0.1, 0.9, 0.5, higher=True) == "fail"


def test_ordinary_model_passes_every_check(
    fake_command: list[str], ordinary_model: ModelFixture, runtime: Runtime, tmp_path: Path
) -> None:
    result = run(fake_command, ordinary_model, runtime, tmp_path)
    assert by_id(result) == dict.fromkeys(CHECK_IDS, "pass"), result.to_json()["checks"]
    assert result.overall == "pass"
    grammar = next(c for c in result.checks if c.id == "grammar")
    assert grammar.measured["max_difference_with_grammar"] == 0.0
    assert grammar.measured["written_under_grammar_always_a_code"] is True
    assert set(result.answers) == {c.id for c in FIRST}
    assert all(0 < v <= 1 for v in result.validity.values())
    assert result.facts["build_reported"] == "b13559-6a72ead8"
    assert (tmp_path / "out" / "logs" / "server-cache-on.log").exists()


def test_native_model_marks_adapter_b_checks_not_applicable(
    fake_command: list[str], native_model: ModelFixture, runtime: Runtime, tmp_path: Path
) -> None:
    result = run(fake_command, native_model, runtime, tmp_path)
    status = by_id(result)
    for check_id in ("codes", "thinking", "grammar", "validity"):
        assert status[check_id] == "not_applicable"
    for check_id in (
        "file",
        "server",
        "kind",
        "known_answers",
        "repeat_with_cache",
        "repeat_without_cache",
    ):
        assert status[check_id] == "pass", check_id
    assert result.overall == "pass"


def test_wrong_known_answers_fail_on_a_real_model(
    fake_command: list[str], native_model: ModelFixture, runtime: Runtime, tmp_path: Path
) -> None:
    result = run(fake_command, native_model, runtime, tmp_path, cases=CASES)
    known = next(c for c in result.checks if c.id == "known_answers")
    assert known.status in ("look", "fail")
    assert known.measured["right"] < len(CASES)


def test_a_test_only_model_never_applies_known_answers(
    fake_command: list[str], runtime: Runtime, tmp_path: Path
) -> None:
    model = make_model(tmp_path, "tiny", native=False, test_only=True)
    result = run(fake_command, model, runtime, tmp_path, cases=CASES)
    status = by_id(result)
    assert status["known_answers"] == "not_applicable"
    assert status["validity"] == "not_applicable"
    known = next(c for c in result.checks if c.id == "known_answers")
    assert known.measured["asked"] == len(CASES)  # still measured and recorded


def test_probabilities_taken_after_the_grammar_fail_the_open_point(
    fake_command: list[str],
    ordinary_model: ModelFixture,
    runtime: Runtime,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FAKE_GRAMMAR_SHIFT", "1")
    result = run(fake_command, ordinary_model, runtime, tmp_path)
    assert by_id(result)["grammar"] == "fail"
    assert result.overall == "fail"


def test_probabilities_that_follow_the_sampler_fail_the_open_point(
    fake_command: list[str],
    ordinary_model: ModelFixture,
    runtime: Runtime,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FAKE_SAMPLER_SHIFT", "1")
    result = run(fake_command, ordinary_model, runtime, tmp_path)
    grammar = next(c for c in result.checks if c.id == "grammar")
    assert grammar.status == "fail"
    assert grammar.measured["max_difference_with_sampler_settings"] > 1e-3


def test_a_code_of_two_tokens_fails(
    fake_command: list[str],
    ordinary_model: ModelFixture,
    runtime: Runtime,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FAKE_MULTI_CODE", "B")
    result = run(fake_command, ordinary_model, runtime, tmp_path)
    status = by_id(result)
    assert status["codes"] == "fail"
    assert status["known_answers"] != "pass"
    assert result.overall == "fail"


def test_a_spaced_code_of_two_tokens_still_passes(
    fake_command: list[str],
    ordinary_model: ModelFixture,
    runtime: Runtime,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FAKE_SPACE_SPLIT", "1")
    result = run(fake_command, ordinary_model, runtime, tmp_path)
    codes = next(c for c in result.checks if c.id == "codes")
    assert codes.status == "pass"
    assert codes.measured["after_space_not_one_token"]


def test_an_open_thinking_block_fails(
    fake_command: list[str],
    ordinary_model: ModelFixture,
    runtime: Runtime,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FAKE_THINK", "1")
    result = run(fake_command, ordinary_model, runtime, tmp_path)
    thinking = next(c for c in result.checks if c.id == "thinking")
    assert thinking.status == "fail"
    assert thinking.measured["open_tag_at_end"] == "<think>"


@pytest.mark.parametrize("native", [True, False])
def test_noise_breaks_repeatability(
    fake_command: list[str],
    runtime: Runtime,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    native: bool,
) -> None:
    monkeypatch.setenv("FAKE_NOISE", "0.5")
    model = make_model(tmp_path, "noisy", native=native)
    status = by_id(run(fake_command, model, runtime, tmp_path))
    assert status["repeat_with_cache"] in ("look", "fail")
    assert status["repeat_without_cache"] == "fail"


def test_another_build_fails(
    fake_command: list[str],
    native_model: ModelFixture,
    runtime: Runtime,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FAKE_BUILD", "b13000-0123456")
    result = run(fake_command, native_model, runtime, tmp_path)
    assert by_id(result)["server"] == "fail"
    assert result.overall == "fail"


def test_a_kind_mismatch_fails(
    fake_command: list[str], native_model: ModelFixture, runtime: Runtime, tmp_path: Path
) -> None:
    import copy

    from decision_bench.sheet import parse_sheet

    data = copy.deepcopy(native_model.data)
    data["kind"] = "ordinary"
    data.pop("protocol")
    sheet = parse_sheet(data)
    # the file check refuses first, so nothing after it may pass
    result = run_checks(
        Settings(
            command=fake_command,
            sheet=sheet,
            runtime=runtime,
            model=native_model.path,
            out_dir=tmp_path,
            cases=FIRST,
        )
    )
    assert by_id(result)["file"] == "fail"
    assert all(c.status == "fail" for c in result.checks)


def test_a_refused_file_starts_no_server_and_passes_nothing(
    fake_command: list[str],
    native_model: ModelFixture,
    runtime: Runtime,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    argv_log = tmp_path / "argv.json"
    monkeypatch.setenv("FAKE_ARGV_LOG", str(argv_log))
    native_model.path.write_bytes(native_model.path.read_bytes() + b"tampered")
    result = run(fake_command, native_model, runtime, tmp_path)
    assert [c.status for c in result.checks] == ["fail"] * len(CHECK_IDS)
    assert result.checks[0].measured["refusal"] == "size_differs"
    assert not argv_log.exists()


def test_a_crashing_server_passes_nothing_after_the_file(
    fake_command: list[str],
    ordinary_model: ModelFixture,
    runtime: Runtime,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FAKE_CRASH", "1")
    result = run(fake_command, ordinary_model, runtime, tmp_path)
    assert result.checks[0].status == "pass"
    assert all(c.status == "fail" for c in result.checks[1:])
    assert "crashing as asked" in result.facts["server_error"]
    assert result.overall == "fail"


def test_every_check_appears_once_in_order(
    fake_command: list[str], ordinary_model: ModelFixture, runtime: Runtime, tmp_path: Path
) -> None:
    result = run(fake_command, ordinary_model, runtime, tmp_path)
    assert [c.id for c in result.checks] == list(CHECK_IDS)


def test_more_options_than_codes_is_refused() -> None:
    from decision_bench.adapter_ordinary import option_lines
    from decision_bench.interface import ProtocolError

    many = Question("m", "choice", "?", tuple(f"o{i}" for i in range(27)))
    with pytest.raises(ProtocolError):
        option_lines(many)


@pytest.mark.parametrize("native", [True, False])
def test_caching_that_reuses_nothing_is_not_a_pass(
    fake_command: list[str],
    runtime: Runtime,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    native: bool,
) -> None:
    monkeypatch.setenv("FAKE_NO_REUSE", "1")
    model = make_model(tmp_path, "no-reuse", native=native)
    result = run(fake_command, model, runtime, tmp_path)
    cached = next(c for c in result.checks if c.id == "repeat_with_cache")
    # native: there is no caching to test (reported as such); ordinary: caching was asked for
    assert cached.status == ("not_applicable" if native else "look")
    assert cached.measured["prompt_tokens_from_cache"] == 0


def test_cache_counters_are_reported(
    fake_command: list[str], native_model: ModelFixture, runtime: Runtime, tmp_path: Path
) -> None:
    result = run(fake_command, native_model, runtime, tmp_path)
    by = {c.id: c for c in result.checks}
    assert by["repeat_with_cache"].measured["prompt_tokens_from_cache"] > 0
    assert by["repeat_without_cache"].measured["prompt_tokens_from_cache"] == 0
    assert "--cache-ram" in result.facts["server_argv"]
