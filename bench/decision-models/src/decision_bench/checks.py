"""The verification checks of design section 9.7, run against the real server.

Every check ends in one of: pass, look (a person should look at the numbers), fail, or not
applicable (the check does not apply to this model, for a stated reason). A check that could
not run is a fail, never a pass. Every result carries the measured numbers.
"""

from __future__ import annotations

import datetime as dt
import platform
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal

from decision_bench import __version__
from decision_bench.adapter_native import NativeAdapter
from decision_bench.adapter_ordinary import CODES, OrdinaryAdapter, Scoring, option_lines
from decision_bench.cases import CASES, KnownCase
from decision_bench.interface import Adapter, Answer, ask
from decision_bench.server import (
    REQUEST_TIMEOUT,
    RunningServer,
    ServerError,
    ServerSettings,
    running_server,
)
from decision_bench.sheet import (
    ModelSheet,
    Runtime,
    VerifyError,
    build_fingerprint_of,
    folder_build_files,
    verify_model_file,
)

Status = Literal["pass", "look", "fail", "not_applicable"]

# Tolerances, stated in every report. Differences are absolute differences of probabilities.
TOLERANCES: dict[str, dict[str, float]] = {
    # Also relative: on a random test model the codes carry probabilities near 1e-5, where an
    # absolute 1e-6 alone would let a 10 % change pass.
    "grammar_and_sampler": {
        "pass_at_most": 1e-6,
        "look_at_most": 1e-3,
        "relative_pass_at_most": 1e-4,
    },
    "repeat_without_cache": {"pass_at_most": 1e-6, "look_at_most": 1e-3},
    # The answers of the first server (caching on) against the second (caching off): the same
    # file, build and settings must give the same probabilities.
    "between_servers": {"pass_at_most": 1e-6, "look_at_most": 1e-3},
    "repeat_with_cache": {"pass_at_most": 1e-3, "look_at_most": 2e-2},
    "validity": {"pass_at_least": 0.9, "look_at_least": 0.5},
    "known_answers": {"pass_at_least": 1.0, "look_at_least": 0.75},
}

# The prompt cache given to a native model's server (it is off by default for them).
CACHE_RAM_MIB = 512

THINK_TAGS: tuple[tuple[str, str], ...] = (
    ("<think>", "</think>"),
    ("<thinking>", "</thinking>"),
    ("<|think|>", "<|/think|>"),
    ("<|begin_of_thought|>", "<|end_of_thought|>"),
)

CHECK_IDS = (
    "file",
    "server",
    "kind",
    "codes",
    "thinking",
    "grammar",
    "validity",
    "known_answers",
    "repeat_with_cache",
    "repeat_without_cache",
)


@dataclass
class CheckResult:
    id: str
    title: str
    status: Status
    what: str  # what was tested, in ordinary words
    meaning: str  # what the result means, in ordinary words
    measured: dict[str, Any] = field(default_factory=dict)


@dataclass
class RunResult:
    facts: dict[str, Any]
    checks: list[CheckResult]
    answers: dict[str, dict[str, float]]  # case id -> probabilities (first pass)
    validity: dict[str, float]  # case id -> validity (adapter b)

    @property
    def overall(self) -> Status:
        statuses = {c.status for c in self.checks}
        if "fail" in statuses:
            return "fail"
        if "look" in statuses:
            return "look"
        return "pass"

    def to_json(self) -> dict[str, Any]:
        return {
            "kind": "decision-bench check",
            "overall": self.overall,
            "facts": self.facts,
            "checks": [asdict(c) for c in self.checks],
            "answers": self.answers,
            "validity": self.validity,
        }


TITLES = {
    "file": "Model file matches its sheet",
    "server": "Server started with the pinned build",
    "kind": "Server sees the model as the sheet says",
    "codes": "Every answer code is exactly one token",
    "thinking": "Thinking is off",
    "grammar": "Probabilities are taken before grammar and sampler (open point)",
    "validity": "Probability on the allowed codes",
    "known_answers": "Known answers",
    "repeat_with_cache": "Same request twice, prompt caching on",
    "repeat_without_cache": "Same request twice, prompt caching off",
}


ORDER: dict[Status, int] = {"not_applicable": 0, "pass": 1, "look": 2, "fail": 3}


def worse(a: Status, b: Status) -> Status:
    return a if ORDER[a] >= ORDER[b] else b


def relative_difference(a: float, b: float) -> float:
    top = max(abs(a), abs(b))
    return abs(a - b) / top if top > 0.0 else 0.0


def graded(value: float, pass_at: float, look_at: float, *, higher: bool) -> Status:
    if higher:
        return "pass" if value >= pass_at else "look" if value >= look_at else "fail"
    return "pass" if value <= pass_at else "look" if value <= look_at else "fail"


def max_difference(a: dict[str, dict[str, float]], b: dict[str, dict[str, float]]) -> float:
    """Largest absolute difference over all cases and keys; the key sets must be equal."""
    if a.keys() != b.keys():
        raise ValueError("different cases")
    worst = 0.0
    for case, probs in a.items():
        if probs.keys() != b[case].keys():
            raise ValueError(f"different answer keys in {case}")
        for key, value in probs.items():
            worst = max(worst, abs(value - b[case][key]))
    return worst


def failed(check_id: str, what: str, err: BaseException) -> CheckResult:
    return CheckResult(
        check_id,
        TITLES[check_id],
        "fail",
        what,
        "The check could not run, so it is not passed.",
        {"error": f"{type(err).__name__}: {err}"},
    )


def not_run(check_id: str, reason: str) -> CheckResult:
    return CheckResult(
        check_id,
        TITLES[check_id],
        "fail",
        "Not run.",
        f"Not run because {reason}. A check that did not run is not passed.",
    )


def not_applicable(
    check_id: str, what: str, reason: str, measured: dict[str, Any] | None = None
) -> CheckResult:
    return CheckResult(check_id, TITLES[check_id], "not_applicable", what, reason, measured or {})


@dataclass
class Settings:
    command: Sequence[str]  # the llama-server program (and, in tests, its interpreter)
    sheet: ModelSheet
    runtime: Runtime
    model: Path
    out_dir: Path
    gpu_layers: int | None = None
    threads: int | None = None
    seed: int = 42
    label: str = ""
    run_name: str = ""  # names the log folder; the command line uses it for the report too
    use_socket: bool | None = None
    start_timeout: float = 300.0
    request_timeout: int = REQUEST_TIMEOUT  # of the benchmark's requests
    cases: tuple[KnownCase, ...] = CASES
    # start a program that matches no pinned archive (its server check is then LOOK at best)
    allow_unpinned: bool = False


def server_settings(s: Settings, *, cache_prompt: bool) -> ServerSettings:
    spec = s.sheet.server
    return ServerSettings(
        model=s.model,
        context=spec.context,
        batch=spec.batch,
        ubatch=spec.ubatch,
        seed=s.seed,
        gpu_layers=s.gpu_layers,
        threads=s.threads,
        cache_prompt=cache_prompt,
        reasoning_off=s.sheet.kind == "ordinary",
        cache_ram_mib=CACHE_RAM_MIB if cache_prompt and s.sheet.kind == "native" else None,
        extra_flags=spec.flags,
    )


def make_adapter(
    s: Settings,
    server: RunningServer,
    scoring: Scoring | None = None,
    min_validity: float = 0.0,
) -> Adapter:
    """`min_validity` 0 for the checks, which record and grade validity themselves; the
    benchmark refuses an answer whose letters got too little probability (a failure that
    counts against the model) instead of renormalising it."""
    if s.sheet.kind == "native":
        return NativeAdapter(server.client)
    return OrdinaryAdapter(
        server.client, server.n_vocab, s.seed, scoring, min_validity=min_validity
    )


def probabilities(answers: dict[str, Answer]) -> dict[str, float]:
    (answer,) = answers.values()
    return dict(answer.probabilities)


# --- the checks ------------------------------------------------------------------------------


def executable_identity(s: Settings) -> dict[str, Any]:
    """The program, the libraries next to it, their fingerprint and the pinned archive it
    matches, if any."""
    program = Path(s.command[-1]).resolve()  # a link to the program: its real folder counts
    files = folder_build_files(program)
    fingerprint = build_fingerprint_of(files)
    asset = s.runtime.asset_for_build(fingerprint)
    return {
        "program": program.name,
        "sha256": files.get(program.name, ""),
        "build_files": files,
        "build_fingerprint": fingerprint,
        "pinned_archive": asset.name if asset else None,
        "graphics_build": asset.graphics if asset else None,
        "pinned_values_exist": s.runtime.builds_pinned,
    }


def unpinned_refusal(identity: dict[str, Any], allow: bool) -> str:
    """Why a program must not be started, or "" if it may.

    A program that matches none of the pinned archives is not started unless asked for
    (`--allow-unpinned-program`): it may be any build, and its answers would be read before
    the report could say so.
    """
    if identity["pinned_archive"] or not identity["pinned_values_exist"] or allow:
        return ""
    return (
        "the program and the libraries next to it match none of the pinned archives "
        "(runtime.toml), so it was not started; use a program unpacked from a pinned archive, "
        "or give --allow-unpinned-program to run it anyway"
    )


def check_server(s: Settings, server: RunningServer, identity: dict[str, Any]) -> CheckResult:
    what = (
        "Started llama-server for this one file, on localhost only, with fixed context, "
        "batch sizes, one slot, a fixed seed, offline, without its web interface and with "
        "weight repacking off (`--no-repack`; with it on, processors with Intel AMX gave "
        "answers that drift between requests). Read "
        "the build it reports, and compared one fingerprint of the program and the libraries "
        "next to it (the backend is a library) with those of the pinned release archives "
        "(runtime.toml, `build_fingerprint`)."
    )
    build = server.build_info
    expected = f"{s.runtime.tag}-{s.runtime.commit[:7]}"
    tag, _, commit = build.partition("-")
    ok = tag == s.runtime.tag and len(commit) >= 7 and s.runtime.commit.startswith(commit)
    measured = {
        "build_reported": build,
        "build_pinned": expected,
        "program_sha256": identity["sha256"],
        "build_fingerprint": identity["build_fingerprint"],
        "program_from_pinned_archive": identity["pinned_archive"],
        "listening_on": server.endpoint.describe(),
    }
    if not ok:
        status: Status = "fail"
        meaning = "The program is not the pinned build; nothing it answers counts."
    elif identity["pinned_archive"]:
        status = "pass"
        meaning = (
            f"The program and the libraries next to it are byte for byte those of the pinned "
            f"archive {identity['pinned_archive']}."
        )
    elif identity["pinned_values_exist"]:
        status = "look"
        meaning = (
            "The program reports the pinned version, but the program and its libraries match "
            "none of the pinned archives (built by hand, from another archive, or files of "
            "two archives in one folder). The version text is the same for the processor and "
            "the graphics-chip builds, so it does not say which build this is."
        )
    else:
        status = "pass"
        meaning = (
            "The program reports the pinned version. No build fingerprint is pinned, so only the "
            "version text was compared; it does not tell the processor and graphics-chip "
            "builds apart."
        )
    return CheckResult("server", TITLES["server"], status, what, meaning, measured)


def check_kind(s: Settings, server: RunningServer) -> CheckResult:
    what = (
        "Asked the server whether it serves the model as a native decision model "
        "(output kind `decisions`)."
    )
    native = "decisions" in server.output_modalities
    measured = {"output_modalities": server.output_modalities, "sheet_kind": s.sheet.kind}
    if native == (s.sheet.kind == "native"):
        return CheckResult(
            "kind",
            TITLES["kind"],
            "pass",
            what,
            "The server and the sheet agree on the kind of model.",
            measured,
        )
    return CheckResult(
        "kind",
        TITLES["kind"],
        "fail",
        what,
        "The server and the sheet disagree; the wrong adapter would be used.",
        measured,
    )


def needed_codes(cases: Sequence[KnownCase]) -> list[str]:
    most = max(len(option_lines(c.question)) for c in cases)
    return list(CODES[:most])


def check_codes(adapter: OrdinaryAdapter, cases: Sequence[KnownCase]) -> CheckResult:
    what = (
        "Asked the server's tokenizer (`/tokenize`) how it splits each letter code the "
        "cases use, alone and after a space."
    )
    rows = {}
    bad = []
    for code in needed_codes(cases):
        tokens = adapter.code_tokens(code)
        rows[code] = {
            "alone": list(tokens.bare),
            "after_space": list(tokens.spaced),
            "counted_ids": list(tokens.ids),
        }
        if not tokens.single:
            bad.append(code)
    spaced_multi = [c for c, r in rows.items() if len(r["after_space"]) != 1]
    measured: dict[str, Any] = {
        "codes": rows,
        "not_one_token": bad,
        "after_space_not_one_token": spaced_multi,
    }
    if bad:
        return CheckResult(
            "codes",
            TITLES["codes"],
            "fail",
            what,
            f"Codes {', '.join(bad)} are more than one token; adapter b does "
            "not work for this model.",
            measured,
        )
    note = "Each code is one token alone. " + (
        f"After a space, {', '.join(spaced_multi)} split into more tokens, so only the code "
        "alone is counted for those."
        if spaced_multi
        else "After a space each is one token too; both forms are counted for the same answer."
    )
    return CheckResult("codes", TITLES["codes"], "pass", what, note, measured)


def open_think_tag(prompt: str) -> str | None:
    """The thinking tag the prompt leaves open at its end, if any."""
    for opener, closer in THINK_TAGS:
        at = prompt.rfind(opener)
        if at >= 0 and prompt.find(closer, at) < 0:
            return opener
    return None


def check_thinking(
    adapter: OrdinaryAdapter, case: KnownCase, *, test_only: bool = False
) -> CheckResult:
    what = (
        "Rendered one prompt with the model's chat template, thinking switched off, and "
        "once with it switched on; looked for an open thinking tag at the end and at "
        "the first token the model would write."
    )
    off = adapter.render(case.state, case.question, thinking=False)
    on = adapter.render(case.state, case.question, thinking=True)
    tokens = [adapter.code_tokens(c) for c in needed_codes([case])]
    result = adapter.token_probs(
        off, [t for item in tokens for t in item.ids], Scoring(), [item.code for item in tokens]
    )
    first = result.content
    opener = open_think_tag(off)
    starts_thinking = any(first.strip().startswith(o) for o, _c in THINK_TAGS)
    measured = {
        "template_reacts_to_switch": on != off,
        "open_tag_at_end": opener,
        "first_token": first,
        "server_flag": "--reasoning off",
    }
    limit = (
        " Measured under the server's `--reasoning off`, the setting the answers use; it "
        "does not show what the model would do without that flag."
    )
    empty_note = ""
    if not first.strip() and test_only:
        # what a random test model writes means nothing; the template part still applies
        empty_note = (
            " The random test model (sheet: test_only) wrote white space first; on a real "
            "model that fails this check."
        )
    elif not first.strip():
        return CheckResult(
            "thinking",
            TITLES["thinking"],
            "fail",
            what,
            "The model's first token is empty or white space, so the answer would not be "
            "read at the first token." + limit,
            measured,
        )
    if opener is None and not starts_thinking:
        meaning = (
            "No thinking block is open and the model does not start one: the answer "
            "token is read at the first position."
        )
        if on == off:
            meaning += " The template has no thinking switch."
        return CheckResult(
            "thinking", TITLES["thinking"], "pass", what, meaning + empty_note + limit, measured
        )
    return CheckResult(
        "thinking",
        TITLES["thinking"],
        "fail",
        what,
        "The model would think before answering; the letter would not be the first token.",
        measured,
    )


def check_grammar(adapter: OrdinaryAdapter, cases: Sequence[KnownCase]) -> CheckResult:
    what = (
        "For every case, sent the same rendered prompt with caching off: plain (greedy), "
        "with a grammar that allows only the letter codes, and with sampler settings "
        "(temperature 1, top-k 40, top-p 0.9, min-p 0.05). Compared every reported token "
        "probability (`n_probs`, all reported tokens, not only the codes). To show the "
        "grammar was in force, compared what the model wrote with and without it. For "
        "information only, also read the probabilities after sampling "
        "(`post_sampling_probs`) under the grammar. To show the sampler settings were in "
        "force, read the probabilities after sampling with the sampler settings and no "
        "grammar: top-k 40 leaves at most 40 tokens."
    )
    tol = TOLERANCES["grammar_and_sampler"]
    worst_grammar = 0.0
    worst_sampler = 0.0
    worst_relative = 0.0
    sampler_kept_most = 0
    same_tokens = True
    written_codes = True
    changed_by_grammar = 0
    post_mass_min = 1.0
    compared = 0
    per_case = {}
    for case in cases:
        lines = option_lines(case.question)
        codes = [code for code, _k, _l in lines]
        tokens = [adapter.code_tokens(c) for c in codes]
        needed = [t for item in tokens for t in item.ids]
        prompt = adapter.render(case.state, case.question)
        plain = adapter.token_probs(prompt, needed, Scoring(), codes)
        gram = adapter.token_probs(prompt, needed, Scoring(grammar=True), codes, plain.n_probs)
        samp = adapter.token_probs(
            prompt, needed, Scoring(sampler="sampling"), codes, plain.n_probs
        )
        post = adapter.token_probs(
            prompt,
            needed,
            Scoring(grammar=True, sampler="sampling", post_sampling=True),
            codes,
            len(codes),
        )
        kept = adapter.token_probs(
            prompt,
            needed,
            Scoring(sampler="sampling", post_sampling=True),
            codes,
            plain.n_probs,
        )
        sampler_kept_most = max(sampler_kept_most, len(kept.probs))
        if set(plain.probs) != set(gram.probs) or set(plain.probs) != set(samp.probs):
            same_tokens = False
        d_gram = max((abs(p - gram.probs.get(t, 0.0)) for t, p in plain.probs.items()), default=0.0)
        d_samp = max((abs(p - samp.probs.get(t, 0.0)) for t, p in plain.probs.items()), default=0.0)
        rel = max(
            (
                relative_difference(p, other.probs.get(t, 0.0))
                for other in (gram, samp)
                for t, p in plain.probs.items()
            ),
            default=0.0,
        )
        worst_grammar = max(worst_grammar, d_gram)
        worst_sampler = max(worst_sampler, d_samp)
        worst_relative = max(worst_relative, rel)
        code_ids = set(needed)
        mass_post = sum(p for t, p in post.probs.items() if t in code_ids)
        post_mass_min = min(post_mass_min, mass_post)
        wrote_code = gram.content in codes
        written_codes = written_codes and wrote_code
        changed_by_grammar += plain.content not in codes and wrote_code
        compared += len(plain.probs)
        per_case[case.id] = {
            "n_probs": plain.n_probs,
            "max_diff_grammar": d_gram,
            "max_diff_sampler": d_samp,
            "max_relative_diff": rel,
            "tokens_left_by_sampler": len(kept.probs),
            "written_without_grammar": plain.content,
            "written_under_grammar": gram.content,
            "post_sampling_mass_on_codes": mass_post,
        }
    worst = max(worst_grammar, worst_sampler)
    sampler_in_force = 0 < sampler_kept_most <= 40
    measured: dict[str, Any] = {
        "max_difference_with_grammar": worst_grammar,
        "max_difference_with_sampler_settings": worst_sampler,
        "max_relative_difference": worst_relative,
        "token_probabilities_compared": compared,
        "same_token_list": same_tokens,
        "written_under_grammar_always_a_code": written_codes,
        "cases_where_the_grammar_changed_the_written_token": changed_by_grammar,
        "most_tokens_left_by_the_sampler_settings": sampler_kept_most,
        "sampler_settings_in_force": sampler_in_force,
        "information_min_post_sampling_mass_on_codes": post_mass_min,
        "tolerance": tol,
        "per_case": per_case,
    }
    status = graded(worst, tol["pass_at_most"], tol["look_at_most"], higher=False)
    if status == "pass" and worst_relative > tol["relative_pass_at_most"]:
        status = "look"
    if not same_tokens:
        status = "fail"
    if status == "pass" and not (written_codes and sampler_in_force):
        status = "look"  # grammar or sampler not shown in force: the comparison may show nothing
    if status == "pass":
        meaning = (
            f"The reported probabilities are the same with and without the grammar and the "
            f"sampler settings (largest difference {worst:.3g}, relative "
            f"{worst_relative:.3g}): they are taken before grammar and sampler. The sampler "
            f"settings were in force (at most {sampler_kept_most} tokens left after them). "
        )
        if changed_by_grammar:
            meaning += (
                f"The grammar was in force: it changed what the model wrote in "
                f"{changed_by_grammar} of {len(cases)} cases, and the probabilities stayed "
                "the same."
            )
        else:
            meaning += (
                "The model wrote a letter even without the grammar, so this run cannot show "
                "the grammar changing anything; the equality is still measured."
            )
    elif status == "look":
        meaning = (
            "Small differences, or the model wrote something the grammar forbids, or the "
            "sampler settings were not shown in force; look at the numbers before relying "
            "on adapter b."
        )
    else:
        meaning = (
            "The probabilities change with the grammar or the sampler settings; "
            "adapter b cannot rely on them for this model and build."
        )
    return CheckResult("grammar", TITLES["grammar"], status, what, meaning, measured)


def check_validity(s: Settings, validity: dict[str, float]) -> CheckResult:
    what = (
        "For every case, the share of the model's probability for its first token that "
        "fell on the allowed letter codes, before renormalising."
    )
    tol = TOLERANCES["validity"]
    low = min(validity.values())
    measured = {
        "lowest": low,
        "mean": sum(validity.values()) / len(validity),
        "per_case": validity,
        "tolerance": tol,
    }
    if s.sheet.test_only:
        return not_applicable(
            "validity",
            what,
            "This is a random test model (sheet: "
            "test_only); it is not expected to answer with a letter. The "
            "numbers are recorded; the threshold applies to real models.",
            measured,
        )
    status = graded(low, tol["pass_at_least"], tol["look_at_least"], higher=True)
    meaning = {
        "pass": "The model answers with one of the letters; the renormalised probabilities "
        "rest on most of its probability.",
        "look": "A large share of the probability went elsewhere; the prompt or template may "
        "not suit this model.",
        "fail": "Most of the probability went elsewhere; the answers mean little.",
    }[status]
    return CheckResult("validity", TITLES["validity"], status, what, meaning, measured)


def check_known(s: Settings, answers: dict[str, dict[str, float]]) -> CheckResult:
    what = (
        f"Asked {len(s.cases)} invented questions whose answer is not in doubt "
        "(choice, yes/no and rating) and compared the most probable answer with the "
        "expected one."
    )
    rows = {}
    right = 0
    for case in s.cases:
        probs = answers[case.id]
        top = max(probs, key=lambda k: probs[k])
        rows[case.id] = {
            "expected": case.expected,
            "top": top,
            "probability_of_expected": probs[case.expected],
        }
        right += top == case.expected
    share = right / len(s.cases)
    tol = TOLERANCES["known_answers"]
    measured = {"right": right, "asked": len(s.cases), "per_case": rows, "tolerance": tol}
    if s.sheet.test_only:
        return not_applicable(
            "known_answers",
            what,
            "This is a random test model (sheet: "
            "test_only); it cannot know answers. The answers are recorded. "
            "On a real model (every sheet without test_only) this check "
            "applies.",
            measured,
        )
    status = graded(share, tol["pass_at_least"], tol["look_at_least"], higher=True)
    meaning = {
        "pass": "Every known answer is right: template, flags and protocol work together.",
        "look": "Some known answers are wrong; look at which before using the model.",
        "fail": "Many known answers are wrong: likely a wrong template, flags or protocol.",
    }[status]
    return CheckResult("known_answers", TITLES["known_answers"], status, what, meaning, measured)


def ask_twice(
    adapter: Adapter, cases: Sequence[KnownCase]
) -> tuple[dict[str, dict[str, float]], dict[str, dict[str, float]]]:
    first, second = {}, {}
    for case in cases:
        first[case.id] = probabilities(ask(adapter, case.request))
        second[case.id] = probabilities(ask(adapter, case.request))
    return first, second


def check_repeat(
    check_id: str,
    what: str,
    first: dict[str, dict[str, float]],
    second: dict[str, dict[str, float]],
    tol: dict[str, float],
    extra: dict[str, Any],
) -> CheckResult:
    worst = max_difference(first, second)
    per_case = {
        case: {
            "max_difference": max(abs(v - second[case][k]) for k, v in probs.items()),
            "top_first": max(probs, key=lambda k: probs[k]),
            "top_second": max(second[case], key=lambda k: second[case][k]),
        }
        for case, probs in first.items()
    }
    status = graded(worst, tol["pass_at_most"], tol["look_at_most"], higher=False)
    meaning = {
        "pass": f"Repeatable within the tolerance (largest difference {worst:.3g}).",
        "look": f"Small differences between repeats (largest {worst:.3g}); look before "
        "comparing models on differences of this size.",
        "fail": f"The same request gives different probabilities (largest difference {worst:.3g}).",
    }[status]
    return CheckResult(
        check_id,
        TITLES[check_id],
        status,
        what,
        meaning,
        {"max_difference": worst, "tolerance": tol, **extra, "per_case": per_case},
    )


# --- the run ---------------------------------------------------------------------------------


def _attempt(
    results: list[CheckResult], check_id: str, what: str, body: Callable[[], CheckResult]
) -> CheckResult | None:
    try:
        result = body()
    except Exception as err:  # a check that cannot run is a fail, with the reason
        results.append(failed(check_id, what, err))
        return None
    results.append(result)
    return result


def run_stem(name: str, label: str = "") -> str:
    """A name for one run's files, by local time to the second, safe as a file name."""
    now = dt.datetime.now().strftime("%Y-%m-%d-%H%M%S")
    text = f"{now}-{name}" + (f"-{label}" if label else "")
    return "".join(c if c.isalnum() or c in "._-" else "-" for c in text)


def backend_facts(
    s: Settings, identity: dict[str, Any], placements: list[dict[str, Any]] | None = None
) -> dict[str, Any]:
    """Where the model ran, as far as it is shown.

    Shown by the servers themselves: when each server stops cleanly it writes, as a typed JSON
    event, the memory every device held for the model (server.read_placement). "graphics chip"
    means some of the model's weights were on a device; "processor" means none were. Both
    servers of a run must agree. The number of layers placed is in message text only and is
    not read; the share of the weights on the devices is given instead, so a partial offload
    shows as a share below 1.
    """
    placements = placements or []
    shown_all = bool(placements) and all(p.get("shown") for p in placements)
    if not shown_all:
        reasons = sorted({str(p.get("reason")) for p in placements if not p.get("shown")})
        shown = "not shown"
        reason = "; ".join(reasons) or "no server ran"
    else:
        on_device = {p["device_model_mib"] > 0 for p in placements}
        if on_device == {True}:
            shown, reason = "graphics chip", ""
        elif on_device == {False}:
            shown, reason = "processor", ""
        else:
            shown, reason = "not shown", "the two servers placed the model differently"
    first = placements[0] if shown_all else {}
    return {
        "gpu_layers_asked": "build default" if s.gpu_layers is None else s.gpu_layers,
        "program_from_pinned_archive": identity["pinned_archive"],
        "graphics_build": identity["graphics_build"],
        "shown": shown,
        "reason": reason,
        "devices": first.get("devices", []),
        "device_model_mib": first.get("device_model_mib"),
        "host_model_mib": first.get("host_model_mib"),
        "share_on_devices": first.get("share_on_devices"),
        "placements": placements,
    }


def run_checks(s: Settings) -> RunResult:
    started = dt.datetime.now(dt.UTC)
    sheet = s.sheet
    try:
        identity = executable_identity(s)
        refusal = unpinned_refusal(identity, s.allow_unpinned)
    except VerifyError as err:  # a library link out of the program's folder
        refusal = str(err)
        identity = {
            "program": Path(s.command[-1]).name,
            "sha256": "",
            "build_files": {},
            "build_fingerprint": "",
            "pinned_archive": None,
            "graphics_build": None,
            "pinned_values_exist": s.runtime.builds_pinned,
        }
    facts: dict[str, Any] = {
        "tool_version": __version__,
        "label": s.label,
        "started": started.isoformat(timespec="seconds"),
        "machine": f"{platform.system()} {platform.machine()}",
        "sheet": {
            "name": sheet.name,
            "repository": sheet.repository,
            "commit": sheet.commit,
            "file": sheet.file,
            "size": sheet.size,
            "sha256": sheet.sha256,
            "quantisation": sheet.quantisation,
            "licence": sheet.licence,
            "licence_source": sheet.licence_source,
            "kind": sheet.kind,
            "test_only": sheet.test_only,
            "licence_use": sheet.licence_use,
            "protocol": asdict(sheet.protocol) if sheet.protocol else None,
            "server": asdict(sheet.server),
            "verified_with": {"build": sheet.verified_build, "date": sheet.verified_date},
        },
        "pinned_build": {"tag": s.runtime.tag, "commit": s.runtime.commit},
        "server_executable": identity,
        "backend": backend_facts(s, identity),  # filled in again when the servers stop
        "weight_repacking": "off",
        "threads": "build default" if s.threads is None else s.threads,
        "seed": s.seed,
        "tolerances": TOLERANCES,
        "cases": [c.id for c in s.cases],
    }
    results: list[CheckResult] = []
    answers: dict[str, dict[str, float]] = {}
    validity: dict[str, float] = {}
    servers: list[RunningServer] = []

    def finish() -> RunResult:
        # the servers have stopped by now, so each knows where it held the model
        facts["backend"] = backend_facts(s, identity, [sv.placement for sv in servers])
        done = {r.id for r in results}
        for check_id in CHECK_IDS:
            if check_id not in done:
                results.append(not_run(check_id, "an earlier step failed"))
        results.sort(key=lambda r: CHECK_IDS.index(r.id))
        facts["finished"] = dt.datetime.now(dt.UTC).isoformat(timespec="seconds")
        return RunResult(facts, results, answers, validity)

    # 1. the file, before any server sees it
    what_file = (
        "Compared the local file's size and SHA-256 with the sheet, read the file's "
        "own metadata, and checked that the pinned build implements its protocol."
    )
    try:
        file_check = verify_model_file(sheet, s.model, s.runtime)
    except VerifyError as err:
        results.append(
            CheckResult(
                "file",
                TITLES["file"],
                "fail",
                what_file,
                "Refused: the file may not be used.",
                {"refusal": err.code, "reason": str(err)},
            )
        )
        return finish()
    results.append(
        CheckResult(
            "file",
            TITLES["file"],
            "pass",
            what_file,
            "The file is exactly the one the sheet names, and its protocol is supported.",
            {
                "size": file_check.size,
                "sha256": file_check.sha256,
                "architecture": file_check.architecture,
                "decision_type": file_check.decision_type or "(none: ordinary model)",
                "version_keys_in_file": file_check.version_keys,
            },
        )
    )

    # one folder per run, so a second run on the same day keeps the first run's logs
    run_name = s.run_name or run_stem(sheet.name, s.label)
    safe_name = "".join(c if c.isalnum() or c in "._-" else "-" for c in run_name)
    log_dir = s.out_dir / "logs" / safe_name
    facts["log_folder"] = str(log_dir.relative_to(s.out_dir))
    ordinary_only = "This check is for adapter b (ordinary models) only."
    if refusal:
        results.append(
            failed("server", "Did not start llama-server.", VerifyError("refused", refusal))
        )
        return finish()
    try:
        with running_server(
            s.command,
            server_settings(s, cache_prompt=True),
            log_dir / "server-cache-on.log",
            use_socket=s.use_socket,
            start_timeout=s.start_timeout,
        ) as server:
            servers.append(server)
            facts["build_reported"] = server.build_info
            facts["server_argv"] = [
                Path(a).name if i == 0 else a for i, a in enumerate(server.argv)
            ]
            results.append(check_server(s, server, identity))
            results.append(check_kind(s, server))
            adapter = make_adapter(s, server)

            if isinstance(adapter, OrdinaryAdapter):
                ordinary = adapter
                _attempt(
                    results,
                    "codes",
                    "Tokenizer check of the letter codes.",
                    lambda: check_codes(ordinary, s.cases),
                )
                _attempt(
                    results,
                    "thinking",
                    "Thinking check.",
                    lambda: check_thinking(ordinary, s.cases[0], test_only=s.sheet.test_only),
                )
                _attempt(
                    results,
                    "grammar",
                    "Grammar and sampler check.",
                    lambda: check_grammar(ordinary, s.cases),
                )
            else:
                for check_id in ("codes", "thinking", "grammar"):
                    results.append(not_applicable(check_id, "Not run.", ordinary_only))

            def known() -> CheckResult:
                for case in s.cases:
                    got = ask(adapter, case.request)
                    answers[case.id] = probabilities(got)
                    (one,) = got.values()
                    if one.validity is not None:
                        validity[case.id] = one.validity
                return check_known(s, answers)

            _attempt(results, "known_answers", "Known-answer cases.", known)
            if isinstance(adapter, OrdinaryAdapter):
                if validity:
                    _attempt(results, "validity", "Validity.", lambda: check_validity(s, validity))
            else:
                results.append(not_applicable("validity", "Not run.", ordinary_only))

            what_cached = (
                "Asked every case twice in a row on a server with prompt caching on (for a "
                f"native model `--cache-ram {CACHE_RAM_MIB}`, which this build needs for them; "
                "for adapter b `cache_prompt` in each request), so the second answer can reuse "
                "the first one's cache. Read the server's own counters (`/metrics`) of prompt "
                "tokens processed and taken from the cache."
            )

            def cached() -> CheckResult:
                cached_adapter = make_adapter(s, server, Scoring(cache_prompt=True))
                before = server.client.prompt_tokens()
                first, second = ask_twice(cached_adapter, s.cases)
                after = server.client.prompt_tokens()
                reused = after[1] - before[1]
                result = check_repeat(
                    "repeat_with_cache",
                    what_cached,
                    first,
                    second,
                    TOLERANCES["repeat_with_cache"],
                    {
                        "prompt_tokens_processed": after[0] - before[0],
                        "prompt_tokens_from_cache": reused,
                    },
                )
                if reused <= 0 and s.sheet.kind == "native":
                    if result.status == "pass":
                        return not_applicable(
                            "repeat_with_cache",
                            what_cached,
                            f"Could not be tested on this model: the server took no prompt "
                            f"token from its cache although `--cache-ram {CACHE_RAM_MIB}` was "
                            "given, so caching does not touch its answers here. (Whether "
                            "another order of requests would use the cache is not tested.) "
                            f"Repeats agreed within {result.measured['max_difference']:.3g}.",
                            result.measured,
                        )
                    # not repeatable, and the cache cannot be the cause: keep the look or fail
                    result.meaning += (
                        " The server took no prompt token from its cache, so the cache is not "
                        "the cause: the model does not repeat its own answers."
                    )
                    return result
                if reused <= 0 and result.status == "pass":
                    result.status = "look"
                    result.meaning = (
                        "Repeatable, but the server took no prompt token from its cache, so "
                        "this run did not test caching."
                    )
                return result

            _attempt(results, "repeat_with_cache", what_cached, cached)
    except ServerError as err:
        facts["server_error"] = str(err)
        return finish()

    what_uncached = (
        "Started a second server with prompt caching off (`--no-cache-prompt`) "
        "and asked every case twice in a row. Also compared its answers with "
        "those of the first server."
    )
    try:
        with running_server(
            s.command,
            server_settings(s, cache_prompt=False),
            log_dir / "server-cache-off.log",
            use_socket=s.use_socket,
            start_timeout=s.start_timeout,
        ) as server:
            servers.append(server)

            def uncached() -> CheckResult:
                before = server.client.prompt_tokens()
                first, second = ask_twice(make_adapter(s, server), s.cases)
                after = server.client.prompt_tokens()
                reused = after[1] - before[1]
                extra: dict[str, Any] = {
                    "prompt_tokens_processed": after[0] - before[0],
                    "prompt_tokens_from_cache": reused,
                }
                between: float | None = None
                if answers and answers.keys() == first.keys():
                    between = max_difference(answers, first)
                extra["max_difference_to_first_server"] = between
                extra["tolerance_between_servers"] = TOLERANCES["between_servers"]
                result = check_repeat(
                    "repeat_without_cache",
                    what_uncached,
                    first,
                    second,
                    TOLERANCES["repeat_without_cache"],
                    extra,
                )
                if between is not None:
                    for case, row in result.measured["per_case"].items():
                        row["difference_to_first_server"] = max(
                            abs(v - answers[case][k]) for k, v in first[case].items()
                        )
                if reused > 0 and result.status == "pass":
                    result.status = "look"
                    result.meaning = (
                        "Repeatable, but the server took prompt tokens from a cache although "
                        "caching was switched off."
                    )
                tb = TOLERANCES["between_servers"]
                if between is None:
                    result.status = worse(result.status, "look")
                    result.meaning += (
                        " The first server gave no answers, so the two servers were not compared."
                    )
                else:
                    graded_between = graded(
                        between, tb["pass_at_most"], tb["look_at_most"], higher=False
                    )
                    if graded_between != "pass":
                        result.status = worse(result.status, graded_between)
                        result.meaning += (
                            f" The two servers (same file, build and settings) answer "
                            f"differently: largest difference {between:.3g}, tolerance "
                            f"{tb['pass_at_most']:g}."
                        )
                return result

            _attempt(results, "repeat_without_cache", what_uncached, uncached)
    except ServerError as err:
        facts["server_error_second"] = str(err)
        results.append(failed("repeat_without_cache", what_uncached, err))
    return finish()
