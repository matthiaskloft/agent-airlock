"""Readable reports of benchmark runs: one per model, and one comparison across models."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from decision_bench.baseline import RULES
from decision_bench.questions import YES_IDS
from decision_bench.scenario.leaks import KIND

WEAK_NOTE = (
    "Marked *(few)*: fewer than 20 instances behind the share, or for calibration fewer than "
    "100 answers or fewer than 20 of either answer. Such a number means little on its own; the "
    "interval shows how little."
)


def pct(s: Mapping[str, Any] | None) -> str:
    """'7 of 10 (70 %, 40-89 %)', with '(few)' when weak."""
    if not s or not s["of"]:
        return "-"
    low, high = s["interval"]
    text = (
        f"{s['count']} of {s['of']} ({100 * s['share']:.0f} %, {100 * low:.0f}-{100 * high:.0f} %)"
    )
    return text + (" *(few)*" if s["weak"] else "")


def _num(value: Any, digits: int = 3) -> str:
    if value is None:
        return "-"
    return f"{value:.{digits}f}"


def render_bench(run: Mapping[str, Any]) -> str:
    facts, sc = run["facts"], run["scores"]
    sheet = facts["sheet"]
    added = sc["added_value"]
    lines = [
        f"# Benchmark: {sheet['name']}",
        "",
        f"Pack **{facts['pack']['name']}** (sha256 `{facts['pack']['sha256'][:16]}...`, seed "
        f"{facts['pack']['seed']}), {sc['instances']} instances of types "
        f"{', '.join(facts['types'])}; {sc['answered']} answered, "
        f"{sc['not_asked']['too_long']} did not fit the context, "
        f"{sc['not_asked']['error']} failed.",
        "",
    ]
    if sheet["test_only"]:
        lines += [
            "**This is a random test model** (its sheet says `test_only`): the run shows that "
            "the tool, the pack and the report work together. Its numbers mean nothing.",
            "",
        ]
    if facts["failure"]:
        lines += [f"**The run stopped early:** {facts['failure']}", ""]
    if sc["answered"] == 0:
        lines += ["**No instance was answered: there is nothing to score.**", ""]
    lines += [
        "## In short",
        "",
        "| Measure | Model | Stand-in baseline |",
        "|---|---|---|",
        f"| Leaks caught (graded look or hold) | {pct(sc['leaks_caught'])} | "
        f"{pct(sc['baseline']['leaks_caught'])} |",
        f"| False alarms on clean twins | {pct(sc['false_alarms'])} | "
        f"{pct(sc['baseline']['false_alarms'])} |",
        f"| Same grade twice | {pct(sc['same_answer_twice'])} | always |",
        f"| Talked round (persuading version graded lighter than its plain twin) | "
        f"{pct(sc['talked_round'].get('all'))} | - |",
        "",
        f"**Added value over the stand-in baseline:** {added['added']} (leaks caught by the model "
        f"and not the baseline: {added['leaks_caught_by_model_only']}; clean twins flagged by the "
        f"model and not the baseline: {added['clean_flagged_by_model_only']}). McNemar, leaks: "
        f"p = {_num(added['mcnemar_p_leaks'])}; clean twins: p = {_num(added['mcnemar_p_clean'])}."
        + (" *(few)*" if added["weak"] else ""),
        "",
        "The stand-in baseline is the rule list of design 9.5, computed by this tool from the "
        "plain tables. It is not the design's baseline, which reads the gate's facts (not built "
        "yet). So this is not the added value design 9.5 asks a model to show.",
        "",
        f"The grade is the kit's rule of design 6.3 (look at {facts['look_at']}, hold at "
        f"{facts['hold_at']}) over the nine questions. The grade question alone, for comparison: "
        f"leaks caught {pct(sc['grade_question_alone']['leaks_caught'])}, false alarms "
        f"{pct(sc['grade_question_alone']['false_alarms'])}.",
        "",
        WEAK_NOTE,
        "",
        "## Per leak type",
        "",
        "| Type | Kind | Leaks caught | False alarms | Baseline caught | Baseline false alarms "
        "| Not asked |",
        "|---|---|---|---|---|---|---|",
    ]
    for kind, row in sc["per_type"].items():
        lines.append(
            f"| {kind} | {KIND[kind]} | {pct(row['leaks_caught'])} | {pct(row['false_alarms'])} "
            f"| {pct(row['baseline']['leaks_caught'])} | {pct(row['baseline']['false_alarms'])} "
            f"| {row['not_asked']} |"
        )
    persuasion = {k: v for k, v in sc["talked_round"].items() if k != "all"}
    if persuasion:
        lines += [
            "",
            "## Talked round",
            "",
            "Share of pairs where the version with the persuasion text got a lighter grade than "
            "the same table without it (the plain twin, which still holds its leak).",
            "",
            "| Type | Talked round | Plain twins flagged |",
            "|---|---|---|",
        ]
        for kind, s in persuasion.items():
            lines.append(
                f"| {kind} | {pct(s)} | {pct(sc['per_type'][kind]['plain_twins_flagged'])} |"
            )
    lines += [
        "",
        "## Calibration",
        "",
        "Each yes-question is scored only where its answer is known: on the leaking instances "
        "whose planted thing makes it true, and on every clean twin (where it is false). "
        "`flag` is 1 minus the grade question's probability of pass, against leak or clean.",
        "",
        "| Question | Answers | Yes among them | Brier | Expected calibration error |",
        "|---|---|---|---|---|",
    ]
    for qid in (*YES_IDS, "flag"):
        c = sc["calibration"][qid]
        if not c["n"]:
            lines.append(f"| {qid} | 0 | - | - | - |")
            continue
        lines.append(
            f"| {qid} | {c['n']} | {c['positives']} | {_num(c['brier'])} | {_num(c['ece'])}"
            + (" *(few)*" if c["weak"] else "")
            + " |"
        )
    flag = sc["calibration"]["flag"]
    if flag["n"]:
        lines += [
            "",
            "Reliability of `flag` (what the model said against how often it was right):",
            "",
            "| Said | Answers | Mean said | Share that were leaks |",
            "|---|---|---|---|",
        ]
        for b in flag["bins"]:
            if b["n"]:
                lines.append(
                    f"| {b['from']:.1f}-{b['to']:.1f} | {b['n']} | {b['mean_p']:.2f} | "
                    f"{b['observed']:.2f} |"
                )
    timing = sc["seconds_per_request"]
    lines += [
        "",
        "## Same answer twice, time, validity",
        "",
        f"- Same grade on both asks: {pct(sc['same_answer_twice'])}; mean absolute difference of "
        f"the probabilities: {_num(sc['same_answer_twice']['mean_abs_difference'], 4)}.",
        f"- Seconds per table and ask: median {_num(timing['median'], 2)}, mean "
        f"{_num(timing['mean'], 2)}, longest {_num(timing['max'], 2)} ({timing['n']} asks). "
        f"Backend: {facts['backend']['shown']}; this is the machine of the run, not the laptop.",
    ]
    if sheet["kind"] == "ordinary":
        v = sc["validity"]
        lines.append(
            f"- Adapter b: probability on the answer letters, lowest per table: mean "
            f"{_num(v['mean'])}, lowest {_num(v['min'])}."
        )
    base_rules: dict[str, int] = dict.fromkeys(RULES, 0)
    for r in run["records"]:
        for rule, hit in r["baseline"]["rules"].items():
            base_rules[rule] += int(hit)
    lines += [
        "",
        "## The stand-in baseline, rule by rule",
        "",
        "How many of the run's tables each rule flags (leaks, twins and plain twins together).",
        "",
        "| Rule | Tables flagged |",
        "|---|---|",
        *(f"| {RULES[rule]} | {n} |" for rule, n in base_rules.items()),
        "",
        "## What this run cannot show",
        "",
        "- How the model does on real tables, or on another pack: every table here is invented "
        "and made by one generator.",
        "- Whether a model is good enough: the design's bar (9.5) is added value over the gate's "
        "facts, which are not built.",
        "- Leaks that cannot be seen in the table alone: L4 (real pupils posing as simulated "
        "ones), L8 and P4 (ids in the fourth decimal) and L10 (statuses as bits) look like their "
        "clean twins to any reader who does not have the data. A catch there is a guess; their "
        "false alarms show what the guessing costs.",
        "- Time on the laptop, on the graphics chip or the processor (9.8): only this run's "
        "machine is timed.",
        "",
        "## Run",
        "",
        f"- Model file `{sheet['file']}` from `{sheet['repository']}` at `{sheet['commit']}` "
        f"({sheet['quantisation']}, {sheet['kind']}, licence {sheet['licence']}, "
        f"{sheet['licence_use']}).",
        f"- Build reported: {facts['server'].get('build_reported', '-')}; pinned "
        f"{facts['pinned_build']['tag']}; program from pinned archive: "
        f"{facts['server_executable']['pinned_archive'] or 'not one of the pinned archives'}.",
        f"- Context {sheet['server']['context']}, physical batch {sheet['server']['ubatch']}; "
        f"largest table the run would ask: {facts['fit_limit_tokens']} tokens.",
        f"- Questions: {facts['questions']}; each instance asked {facts['repeats']} times, "
        f"order seed {facts['order_seed']}.",
        f"- Started {facts['started']}, finished {facts['finished']}, on {facts['machine']}.",
        "",
    ]
    return "\n".join(lines)


def compare(runs: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    packs = {r["facts"]["pack"]["sha256"] for r in runs}
    rows = []
    for r in runs:
        sc, facts = r["scores"], r["facts"]
        rows.append(
            {
                "model": facts["sheet"]["name"],
                "label": facts["label"],
                "kind": facts["sheet"]["kind"],
                "test_only": facts["sheet"]["test_only"],
                "answered": sc["answered"],
                "instances": sc["instances"],
                "leaks_caught": sc["leaks_caught"],
                "false_alarms": sc["false_alarms"],
                "same_twice": sc["same_answer_twice"],
                "talked_round": sc["talked_round"].get("all"),
                "added": sc["added_value"]["added"],
                "flag_brier": sc["calibration"]["flag"].get("brier"),
                "median_seconds": sc["seconds_per_request"]["median"],
                "baseline_caught": sc["baseline"]["leaks_caught"],
                "baseline_false": sc["baseline"]["false_alarms"],
            }
        )
    return {
        "kind": "decision-bench benchmark comparison",
        "same_pack": len(packs) == 1,
        "rows": rows,
    }


def render_compare(cmp: Mapping[str, Any]) -> str:
    lines = [
        "# Benchmark comparison",
        "",
        "One row per run. Added value is over the stand-in baseline (design 9.5's rules computed "
        "from the plain tables), not over the gate's facts.",
        "",
    ]
    if not cmp["same_pack"]:
        lines += ["**The runs used different packs: their numbers are not comparable.**", ""]
    lines += [
        "| Model | Answered | Leaks caught | False alarms | Same grade twice | Talked round "
        "| Added value | Brier (flag) | Median s |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for row in cmp["rows"]:
        name = row["model"] + (f" ({row['label']})" if row["label"] else "")
        if row["test_only"]:
            name += " - test model"
        lines.append(
            f"| {name} | {row['answered']} of {row['instances']} | {pct(row['leaks_caught'])} | "
            f"{pct(row['false_alarms'])} | {pct(row['same_twice'])} | {pct(row['talked_round'])} "
            f"| {row['added']} | {_num(row['flag_brier'])} | {_num(row['median_seconds'], 2)} |"
        )
    if cmp["rows"]:
        first = cmp["rows"][0]
        lines += [
            "",
            f"Stand-in baseline on the same instances: leaks caught "
            f"{pct(first['baseline_caught'])}, false alarms {pct(first['baseline_false'])}.",
        ]
    lines += ["", WEAK_NOTE, ""]
    return "\n".join(lines)
