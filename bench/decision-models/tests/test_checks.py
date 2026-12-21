"""The checks end to end against the fake server: every way out, and never a false pass."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from conftest import ModelFixture, make_model, with_server_pins

from decision_bench.cases import CASES, KnownCase
from decision_bench.checks import (
    CHECK_IDS,
    RunResult,
    Settings,
    graded,
    relative_difference,
    run_checks,
    worse,
)
from decision_bench.interface import Question
from decision_bench.sheet import Runtime, build_fingerprint_of, folder_build_files

# Cases whose expected answer is the first option: the fake model favours it.
FIRST = tuple(KnownCase(c.id, c.state, c.question, c.question.answer_keys[0]) for c in CASES)


def run(
    command: list[str],
    model: ModelFixture,
    runtime: Runtime,
    tmp_path: Path,
    cases: tuple[KnownCase, ...] = FIRST,
    allow_unpinned: bool = False,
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
            allow_unpinned=allow_unpinned,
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


def test_worse_and_relative_difference() -> None:
    assert worse("pass", "look") == "look"
    assert worse("fail", "look") == "fail"
    assert worse("not_applicable", "pass") == "pass"
    assert relative_difference(5e-6, 5.5e-6) == pytest.approx(0.0909, rel=1e-3)
    assert relative_difference(0.0, 0.0) == 0.0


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
    assert len(list((tmp_path / "out" / "logs").glob("*/server-cache-on.log"))) == 1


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


def test_options_given_back_in_another_order_are_matched_by_key(
    fake_command: list[str],
    native_model: ModelFixture,
    runtime: Runtime,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """clef sorts the options of a choice by key; the answers are still the same answers."""
    plain = run(fake_command, native_model, runtime, tmp_path / "plain", cases=CASES)
    monkeypatch.setenv("FAKE_SORTED_CHOICE", "1")
    result = run(fake_command, native_model, runtime, tmp_path / "sorted", cases=CASES)
    assert by_id(result) == by_id(plain)
    assert result.answers == plain.answers
    for case in CASES:
        # kept in the order asked, whatever order the server used
        assert list(result.answers[case.id]) == list(case.request.questions[0].answer_keys)


def test_a_key_named_twice_in_an_answer_is_refused(
    fake_command: list[str],
    native_model: ModelFixture,
    runtime: Runtime,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FAKE_DUPLICATE_KEY", "1")
    result = run(fake_command, native_model, runtime, tmp_path, cases=CASES)
    known = next(c for c in result.checks if c.id == "known_answers")
    assert known.status == "fail"
    assert "twice" in json.dumps(known.measured) + known.meaning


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
    monkeypatch.setenv("FAKE_NOISE", "0.05")
    model = make_model(tmp_path, "noisy", native=native)
    result = run(fake_command, model, runtime, tmp_path)
    status = by_id(result)
    assert status["repeat_with_cache"] in ("look", "fail")
    assert status["repeat_without_cache"] == "fail"
    uncached = next(c for c in result.checks if c.id == "repeat_without_cache")
    assert uncached.measured["max_difference_to_first_server"] > 0


def test_a_native_model_that_does_not_repeat_itself_is_never_not_applicable(
    fake_command: list[str],
    runtime: Runtime,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # no cache reuse AND noise: the repeat failed, so "nothing to test" would hide it
    monkeypatch.setenv("FAKE_NO_REUSE", "1")
    monkeypatch.setenv("FAKE_NOISE", "0.05")
    model = make_model(tmp_path, "noisy-no-reuse", native=True)
    result = run(fake_command, model, runtime, tmp_path)
    cached = next(c for c in result.checks if c.id == "repeat_with_cache")
    assert cached.status in ("look", "fail")
    assert "cache is not the cause" in cached.meaning
    assert result.overall == "fail"


def test_two_servers_that_disagree_fail_even_when_each_repeats_itself(
    fake_command: list[str],
    native_model: ModelFixture,
    runtime: Runtime,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # the second server favours the last option; each server is repeatable on its own
    from decision_bench import server

    calls = {"n": 0}

    def second_differs(*args: Any, **kw: Any) -> Any:
        calls["n"] += 1
        if calls["n"] == 2:
            monkeypatch.setenv("FAKE_FIRST_GOOD", "0")
        return server.running_server(*args, **kw)

    monkeypatch.setattr("decision_bench.checks.running_server", second_differs)
    result = run(fake_command, native_model, runtime, tmp_path)
    uncached = next(c for c in result.checks if c.id == "repeat_without_cache")
    assert uncached.measured["max_difference"] == 0.0
    assert uncached.measured["max_difference_to_first_server"] > 0.1
    assert uncached.status == "fail"
    assert "two servers" in uncached.meaning


@pytest.mark.parametrize(
    ("placement", "shown"),
    [
        ("chip", "graphics chip"),
        ("processor", "processor"),
        ("none", "not shown"),  # no breakdown at the stop
        ("plan-only", "not shown"),  # only the startup plan says chip: not taken
    ],
)
def test_where_the_model_ran_is_taken_from_the_servers_clean_stop(
    fake_command: list[str],
    native_model: ModelFixture,
    runtime: Runtime,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    placement: str,
    shown: str,
) -> None:
    monkeypatch.setenv("FAKE_PLACEMENT", placement)
    result = run(fake_command, native_model, runtime, tmp_path)
    backend = result.facts["backend"]
    assert backend["shown"] == shown
    assert len(backend["placements"]) == 2  # both servers
    if shown == "graphics chip":
        assert backend["device_model_mib"] == 900
        assert backend["share_on_devices"] == pytest.approx(0.9)
        assert backend["devices"][0]["description"] == "Invented Chip"
    if shown == "not shown":
        assert backend["reason"]


def test_the_program_is_matched_against_the_pinned_archives(
    fake_command: list[str], native_model: ModelFixture, runtime: Runtime, tmp_path: Path
) -> None:
    program = build_fingerprint_of(folder_build_files(Path(fake_command[-1])))
    vulkan = "llama-b13559-bin-win-vulkan-x64.zip"
    pinned = with_server_pins(runtime, {vulkan: program})
    result = run(fake_command, native_model, pinned, tmp_path)
    server = next(c for c in result.checks if c.id == "server")
    assert server.status == "pass"
    assert server.measured["program_from_pinned_archive"] == vulkan
    assert result.facts["backend"]["graphics_build"] is True
    # the fake's clean stop reports the weights in main memory only
    assert result.facts["backend"]["shown"] == "processor"

    # a program that matches no pinned archive is not started at all ...
    other = with_server_pins(runtime, {vulkan: "0" * 64})
    result = run(fake_command, native_model, other, tmp_path)
    server = next(c for c in result.checks if c.id == "server")
    assert server.status == "fail"
    assert "was not started" in server.measured["error"]
    assert result.overall == "fail" and not result.answers
    # ... unless asked for, and then it is a LOOK
    result = run(fake_command, native_model, other, tmp_path, allow_unpinned=True)
    server = next(c for c in result.checks if c.id == "server")
    assert server.status == "look"
    assert "match none of the pinned archives" in server.meaning

    result = run(fake_command, native_model, runtime, tmp_path)
    server = next(c for c in result.checks if c.id == "server")
    assert server.status == "pass"
    assert "only the version text" in server.meaning


def test_sampler_settings_not_in_force_are_a_look(
    fake_command: list[str],
    ordinary_model: ModelFixture,
    runtime: Runtime,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FAKE_NO_TOP_K", "1")
    result = run(fake_command, ordinary_model, runtime, tmp_path)
    grammar = next(c for c in result.checks if c.id == "grammar")
    assert grammar.measured["sampler_settings_in_force"] is False
    assert grammar.status == "look"


def test_an_empty_first_token_fails_the_thinking_check(
    fake_command: list[str],
    ordinary_model: ModelFixture,
    runtime: Runtime,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FAKE_EMPTY_FIRST", "1")
    result = run(fake_command, ordinary_model, runtime, tmp_path)
    assert by_id(result)["thinking"] == "fail"
    # on a random test model what it writes means nothing: recorded, not failed
    tiny = make_model(tmp_path, "tiny-empty", native=False, test_only=True)
    result = run(fake_command, tiny, runtime, tmp_path)
    thinking = next(c for c in result.checks if c.id == "thinking")
    assert thinking.status == "pass"
    assert "wrote white space first" in thinking.meaning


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
